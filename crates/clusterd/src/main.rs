mod executables;
mod jobs;
mod join;
mod service;
mod upgrade;

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::prelude::*;
use uuid::Uuid;

use clusterd_core::config::{self, Config, Role};
use clusterd_core::heads::HeadState;
use clusterd_core::identity::{self, write_secret, CertRole, PemPair, Validity};
use clusterd_core::jobs::human_bytes;
use clusterd_core::nodes::NodeStatus;
use clusterd_core::{ipc, revocation, tls};

/// Shown under `clusterd --help`: the whole of ordinary use.
const QUICK_START: &str = "\
Quick start:
  clusterd init               on the machine that is to be the head
  clusterd join user@host     on the head, once for each other machine
  clusterd join --standby user@host
                              on the head, for a second head that takes over
  clusterd status             on the head, to see the cluster
  clusterd run -- COMMAND     on the head, to run a command where there is room
  clusterd jobs               on the head, to see what is running
  clusterd upgrade            on the head, run from a new version, to upgrade every machine";

#[derive(Parser)]
#[command(
    name = "clusterd",
    version = executables::VERSION,
    about = "Pools a few Linux machines into one cluster",
    after_help = QUICK_START
)]
struct Cli {
    /// Where this machine keeps its configuration and certificates
    /// [default: ~/.local/share/clusterd]
    #[arg(long, global = true, env = "CLUSTERD_DATA_DIR", hide_env = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

// The first line of each comment is what `clusterd --help` lists; the rest
// shows with `clusterd <command> --help`. In the order one meets them.
#[derive(Subcommand)]
enum Command {
    /// Make this machine the head of a new cluster
    ///
    /// Creates this machine's data directory with a new cluster CA and the
    /// head's own certificate, and starts its agent as a service. With no
    /// options, the head is named after this machine and listens on port
    /// 7700.
    ///
    /// Other machines are then added from here with `clusterd join`.
    /// (`--role worker` sets a worker up by hand instead.)
    Init(InitArgs),
    /// Add another machine to this cluster, over SSH
    ///
    /// Run on the head. Copies clusterd to the machine, gives it its
    /// certificate, and starts its agent there as a service. Needs nothing
    /// on that machine but an account you can ssh into, and no root.
    ///
    /// Run again on a machine that is already a worker, it repairs it: the
    /// machine keeps its identity and gets a new certificate and this
    /// head's version of clusterd.
    Join(join::JoinArgs),
    /// Show the machines of the cluster and how they are doing
    ///
    /// Run on the head.
    Status {
        /// Also show each machine's node id.
        #[arg(long)]
        ids: bool,
    },
    /// Run a command on whichever machine has room
    ///
    /// Run on the head. The command is queued, given to a machine that
    /// has the processors and the memory it asks for, and run there as
    /// the account that machine's agent runs as. What it prints is kept on
    /// the head: see `clusterd logs`.
    ///
    /// The command must exist on the machine that runs it, and so must
    /// the files it reads, unless they are sent with it: --copy sends
    /// files and directories along, and what the job leaves comes back
    /// with `clusterd fetch`. The job gets the environment of that
    /// machine's agent, not of this shell; pass what it needs with --env,
    /// or run it through `bash -lc '...'`.
    ///
    /// Examples:
    ///   clusterd run -- ./sim --seed 3
    ///   clusterd run --cpus 4 --mem 8G --follow -- python3 train.py
    ///   clusterd run --copy sim.py --copy data -- python3 sim.py data
    ///   clusterd run --array 1-20 --collect -- ./sim --seed {}
    #[command(verbatim_doc_comment)]
    Run(jobs::RunArgs),
    /// Show the jobs: waiting, running, and those that ended lately
    ///
    /// Run on the head.
    Jobs {
        /// Show everything about this one job instead of the list.
        job: Option<u64>,
        /// List every job the head remembers, not only the latest of
        /// those that have ended. A job is forgotten 30 days after it ends.
        #[arg(long, short = 'a')]
        all: bool,
    },
    /// Show what a job has printed
    ///
    /// Run on the head. Standard output and standard error of the job are
    /// one stream, in the order they were written.
    Logs {
        /// The job's number, as `clusterd run` and `clusterd jobs` give it.
        job: u64,
        /// Keep showing what the job prints until it ends, then exit with
        /// its exit code. Ctrl-C stops showing; the job goes on.
        #[arg(long, short = 'f')]
        follow: bool,
        /// Show what the run before this one printed, for a job that was
        /// run again — a service that crashed, say.
        #[arg(long, short = 'p', conflicts_with = "follow")]
        previous: bool,
    },
    /// Wait until jobs have ended
    ///
    /// Run on the head. Says how each job ended as it does. With one job,
    /// exits with that job's exit code; with several, with 0 if every one
    /// of them is done.
    Wait {
        /// The numbers of the jobs to wait for, or ranges of them such as
        /// 12-21. With none: every job that has not ended.
        jobs: Vec<String>,
    },
    /// Get the files a job left
    ///
    /// Run on the head. For a job that was submitted with --copy or
    /// --collect: unpacks what it left in its directory — the files it
    /// made or changed, not those that were sent with it and that it did
    /// not touch — into a new directory here, job-N. Nothing that is
    /// already there is ever written over.
    ///
    /// The head keeps what a job left for as long as it remembers the
    /// job: 30 days.
    Fetch {
        /// The numbers of the jobs, or ranges of them such as 12-21.
        #[arg(required = true)]
        jobs: Vec<String>,
        /// The directory to put the files of the one job in, instead of
        /// job-N. It must not exist yet, or be empty.
        #[arg(long, value_name = "DIR")]
        to: Option<PathBuf>,
    },
    /// Stop a job
    ///
    /// Run on the head. A job that is waiting is taken out of the queue. A
    /// job that is running is asked to stop (SIGTERM) and killed if it
    /// has not stopped ten seconds later.
    Cancel {
        /// The numbers of the jobs to stop, or ranges of them such as
        /// 12-21.
        #[arg(required = true)]
        jobs: Vec<String>,
    },
    /// Shut a machine out of the cluster, or let one back in
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Upgrade every machine of the cluster to this version of clusterd
    ///
    /// Run on the head in charge, from the new version — from the release
    /// you unpacked: `./clusterd upgrade`. One machine at a time, the
    /// standby head first, then the workers, then this head: each is sent
    /// the new executable over the cluster's own connections (no SSH),
    /// checks that it runs there, puts it in place of its own and starts
    /// again from it. Jobs go on running throughout.
    ///
    /// Machines of another kind than this one need the executable of this
    /// version for their kind: a release has one for each kind of Linux
    /// machine, found beside this one. It stops at the first machine that
    /// does not take the new version; run again, it takes up where it
    /// stopped.
    Upgrade(upgrade::UpgradeArgs),
    /// Run this machine's agent as a service
    ///
    /// Started now, restarted if it stops, started again when the machine
    /// boots. Needs no root. `clusterd init` and `clusterd join` do this
    /// already; use it by hand to put a new version of clusterd into
    /// service, or to stop the agent for good.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Run this machine's agent in the foreground
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Issue certificates by hand
    ///
    /// For setting a worker up without `clusterd join`. Run against the
    /// head's data directory.
    Cert {
        #[command(subcommand)]
        command: CertCommand,
    },
    /// What `clusterd join` runs on the other machine.
    #[command(hide = true)]
    Internal {
        #[command(subcommand)]
        command: InternalCommand,
    },
}

#[derive(clap::Args)]
struct InitArgs {
    /// Display name: up to 64 ASCII letters, digits, '.', '_' or '-'.
    /// Default: this machine's host name.
    #[arg(long)]
    node_name: Option<String>,
    #[arg(long, value_enum, default_value = "head")]
    role: RoleArg,
    /// Head only: address to listen on. Default: 0.0.0.0:7700
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// Worker only: head's address to dial, as IP:PORT or HOST:PORT,
    /// e.g. 192.168.1.10:7700 or head.local:7700
    #[arg(long)]
    head: Option<String>,
    /// Head only: how many days the certificates of this cluster are
    /// valid (default 90). Nodes renew theirs by themselves at a third of
    /// this, so a node may be switched off for the other two thirds and
    /// still come back without help. Can be changed later in config.toml.
    #[arg(long)]
    cert_days: Option<u32>,
    /// Run no jobs on this machine. A job runs as the account the agent
    /// runs as, and can read what that can: on a head, that includes the
    /// key that makes certificates for this cluster. Use this if the jobs
    /// run programs you do not trust with that. Can be changed later
    /// (`accept_jobs` in config.toml).
    #[arg(long)]
    no_jobs: bool,
    /// Do not install and start the agent as a service.
    #[arg(long)]
    no_service: bool,
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// Install the agent as a service and start it. Run again to put a
    /// new version of clusterd into service.
    Install,
    /// Stop the service and remove it. The data directory is kept.
    Uninstall,
    /// Whether the service is running and enabled.
    Status,
}

#[derive(Subcommand)]
enum InternalCommand {
    /// The worker's half of `clusterd join`: prints a request, reads the
    /// head's answer from standard input, writes this machine's files.
    Join {
        #[arg(long)]
        node_name: String,
        #[arg(long)]
        head: String,
        /// As the standby head, listening on `--port`.
        #[arg(long)]
        standby: bool,
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[arg(long)]
        no_jobs: bool,
    },
    /// What an agent starts for each job: stays with the job in the given
    /// directory from before its command starts until after it has ended.
    JobRun { dir: PathBuf },
    /// What an agent starts once, the way it would start a job, to learn
    /// which limits that way puts on a job on this machine.
    JobProbe,
    /// Says in one line what this executable is: its version, the kind of
    /// machine it is for and its protocol. A machine asks this of an
    /// executable `clusterd upgrade` sends it, before it takes it.
    Identify,
}

#[derive(ValueEnum, Clone, Copy, PartialEq, Eq)]
enum RoleArg {
    Head,
    Worker,
}

#[derive(Subcommand)]
enum CertCommand {
    /// Issue a certificate for a node, signed by this data directory's CA.
    /// Only valid against a head's data directory. The certificate carries
    /// a node id, which is the node's identity in the cluster. Copy the
    /// resulting ca.crt/node.crt/node.key to the target machine to
    /// complete setup — `clusterd join` automates that copy starting in
    /// Phase 3.
    Issue {
        /// Name recorded in the certificate, for a human inspecting it.
        #[arg(long)]
        name: String,
        #[arg(long)]
        out: PathBuf,
        /// What the certificate entitles its holder to do. `head` is only
        /// for replacing the head's own certificate.
        #[arg(long, value_enum, default_value = "worker")]
        role: RoleArg,
        /// Reuse an existing node id instead of creating a new one: for
        /// replacing the certificate of a node that should stay the same
        /// node in `clusterd status`.
        #[arg(long)]
        node_id: Option<Uuid>,
    },
}

#[derive(Subcommand)]
enum NodeCommand {
    /// Shut a node out of the cluster: the head refuses it from now on,
    /// whatever certificate it holds, closes its connection and drops it
    /// from `status`. For a machine that is retired, lost or no longer
    /// trusted.
    Revoke {
        /// The node's name as shown by `clusterd status`, or its node id.
        node: String,
        /// Why, for whoever reads the list later.
        #[arg(long)]
        note: Option<String>,
    },
    /// Let a revoked node back in.
    Unrevoke {
        /// The node's name as it was when revoked, or its node id.
        node: String,
    },
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Run the agent in the foreground until it is interrupted (Ctrl-C) or
    /// terminated. This is what a systemd unit execs once Phase 3
    /// automates service installation; for now, run it directly (e.g.
    /// under `tmux`/`screen`).
    Run,
}

/// Port a head listens on unless told otherwise.
const DEFAULT_PORT: u16 = 7700;

/// Where a node keeps its files when `--data-dir` is not given: the
/// user's data directory, so that no command needs the option.
fn default_data_dir() -> PathBuf {
    let absolute = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    match (absolute("XDG_DATA_HOME"), absolute("HOME")) {
        (Some(data_home), _) => data_home.join("clusterd"),
        (None, Some(home)) => home.join(".local/share/clusterd"),
        (None, None) => PathBuf::from("clusterd-data"),
    }
}

/// A command whose output is cut short — `clusterd status | head` — stops
/// quietly, as other commands do, instead of reporting that it could not
/// print the rest: Rust leaves writing to a closed pipe to fail rather
/// than end the program, and `println!` then panics.
fn stop_quietly_on_a_closed_pipe() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = info.payload();
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("");
        if message.starts_with("failed printing to std") && message.contains("Broken pipe") {
            // What a shell reports for a command ended by SIGPIPE.
            std::process::exit(141);
        }
        report(info);
    }));
}

fn main() -> ExitCode {
    stop_quietly_on_a_closed_pipe();
    let cli = Cli::parse();

    // The supervisor of a job is this program too, but it is not a
    // command: it runs for as long as the job, once per job, and is to
    // cost the machine as little as possible. It gets no logging, no
    // threads to spare and no async runtime.
    match &cli.command {
        Command::Internal {
            command: InternalCommand::JobRun { dir },
        } => {
            return match clusterd_core::jobs::supervisor::run_as_process(dir) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    // To the job's `supervisor.log`, where the agent
                    // looks when a job has no result.
                    eprintln!("could not supervise the job in {}: {e}", dir.display());
                    ExitCode::FAILURE
                }
            };
        }
        Command::Internal {
            command: InternalCommand::JobProbe,
        } => {
            println!("{}", clusterd_core::jobs::supervisor::probe());
            return ExitCode::SUCCESS;
        }
        Command::Internal {
            command: InternalCommand::Identify,
        } => {
            println!("{}", clusterd_core::upgrade::identity());
            return ExitCode::SUCCESS;
        }
        _ => {}
    }

    init_tracing();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("Error: starting the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => {
            // As `main` returning the error would print it.
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);

    match cli.command {
        Command::Run(args) => return jobs::cmd_run(&data_dir, args).await,
        Command::Logs {
            job,
            follow,
            previous,
        } => return jobs::cmd_logs(&data_dir, job, follow, previous).await,
        Command::Jobs { job, all } => jobs::cmd_jobs(&data_dir, job, all).await,
        Command::Cancel { jobs } => jobs::cmd_cancel(&data_dir, &jobs).await,
        Command::Wait { jobs } => return jobs::cmd_wait(&data_dir, &jobs).await,
        Command::Fetch { jobs, to } => jobs::cmd_fetch(&data_dir, &jobs, to).await,
        Command::Init(args) => cmd_init(&data_dir, args),
        Command::Join(args) => join::cmd_join(&data_dir, args).await,
        Command::Service { command } => cmd_service(&data_dir, command),
        Command::Internal {
            command:
                InternalCommand::Join {
                    node_name,
                    head,
                    standby: true,
                    port,
                    no_jobs,
                },
        } => join::cmd_internal_join_standby(&data_dir, &node_name, &head, port, no_jobs).await,
        Command::Internal {
            command:
                InternalCommand::Join {
                    node_name,
                    head,
                    no_jobs,
                    ..
                },
        } => join::cmd_internal_join(&data_dir, &node_name, &head, no_jobs).await,
        Command::Internal {
            command:
                InternalCommand::JobRun { .. } | InternalCommand::JobProbe | InternalCommand::Identify,
        } => unreachable!("handled before the runtime was started"),
        Command::Upgrade(args) => return upgrade::cmd_upgrade(&data_dir, args).await,
        Command::Cert {
            command:
                CertCommand::Issue {
                    name,
                    out,
                    role,
                    node_id,
                },
        } => cmd_cert_issue(&data_dir, &name, &out, role, node_id),
        Command::Agent {
            command: AgentCommand::Run,
        } => cmd_agent_run(data_dir).await,
        Command::Node {
            command: NodeCommand::Revoke { node, note },
        } => cmd_node_revoke(&data_dir, &node, note.as_deref()).await,
        Command::Node {
            command: NodeCommand::Unrevoke { node },
        } => cmd_node_unrevoke(&data_dir, &node).await,
        Command::Status { ids } => cmd_status(&data_dir, ids).await,
    }?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_service(data_dir: &Path, command: ServiceCommand) -> anyhow::Result<()> {
    match command {
        ServiceCommand::Install => {
            // Without this, the service would be installed and then fail
            // to start, every ten seconds, with the reason only in the log.
            Config::load(data_dir).with_context(|| {
                format!(
                    "{} holds no node to run; create one with `clusterd init`, or add this \
                     machine from its head with `clusterd join`",
                    data_dir.display()
                )
            })?;
            let installed = service::install(data_dir)?;
            print_installed(&installed);
            keep_executables(data_dir);
        }
        ServiceCommand::Uninstall => {
            service::uninstall()?;
            println!(
                "The agent is stopped and will not start again. Its data in {} is untouched.",
                data_dir.display()
            );
            // Jobs are not part of the service, on purpose: say so,
            // rather than let "stopped" be taken to cover them.
            let jobs = std::fs::read_dir(config::jobs_dir(data_dir))
                .map(|entries| entries.count())
                .unwrap_or(0);
            if jobs > 0 {
                println!(
                    "{jobs} job(s) this machine holds are not stopped by this: those that are \
                     running run to their end, and what they report is kept until an agent \
                     runs here again. To stop them, `clusterd cancel` them on the head first."
                );
            }
        }
        ServiceCommand::Status => println!("{}", service::status()?),
    }
    Ok(())
}

/// On a head: keeps the executables for other kinds of machine that came
/// with this one, for `clusterd join` (see `executables`), and says which
/// there are. Not keeping them only means that `join` has to be told
/// where they are, so a failure is reported and not fatal.
fn keep_executables(data_dir: &Path) {
    if !Config::load(data_dir).is_ok_and(|config| config.role == Role::Head) {
        return;
    }
    let kept = std::env::current_exe()
        .context("finding this executable")
        .and_then(|exe| executables::keep(&exe, data_dir));
    match kept {
        Ok(kinds) if kinds.is_empty() => {}
        Ok(kinds) => println!(
            "For machines of other kinds, `clusterd join` copies those kept in {}: {}.",
            executables::dir(data_dir).display(),
            kinds.join(", ")
        ),
        Err(e) => println!(
            "The executables for other kinds of machine beside this one could not be kept for \
             `clusterd join` ({e:#}); pass them to it with --binary."
        ),
    }
}

fn print_installed(installed: &service::Installed) {
    println!(
        "The agent is running as a service ({}), from {}.",
        service::UNIT,
        installed.binary.display()
    );
    match &installed.starts_at_boot {
        Ok(()) => println!("It restarts by itself and starts when this machine boots."),
        Err(why) => println!(
            "It restarts by itself, but will not start at boot until someone logs in \
             ({why}). To fix that: sudo loginctl enable-linger $USER"
        ),
    }
    println!("Logs: journalctl -t clusterd -f");
}

fn cmd_init(data_dir: &Path, args: InitArgs) -> anyhow::Result<()> {
    // Re-initialising replaces this node's identity and, on a head, the
    // cluster CA — which silently cuts off every worker. Never do that
    // implicitly.
    let existing = [config::config_path(data_dir), config::ca_key_path(data_dir)];
    if let Some(found) = existing.iter().find(|p| p.exists()) {
        anyhow::bail!(
            "{} is already initialised ({} exists); re-initialising would replace this \
             node's identity{}. To really start over, delete the data directory first.",
            data_dir.display(),
            found.display(),
            if args.role == RoleArg::Head {
                " and the cluster CA, cutting off every worker"
            } else {
                ""
            }
        );
    }

    // Everything that can be wrong with the request is found, and every
    // key is generated, before the first byte is written: a failure up to
    // here leaves the disk untouched.
    let node_name = args.node_name.clone().unwrap_or_else(|| {
        join::node_name_from_host(&clusterd_core::resources::host_name().unwrap_or_default())
    });
    let config = match args.role {
        RoleArg::Head => {
            anyhow::ensure!(
                args.head.is_none(),
                "--head is for --role worker; a head takes --listen"
            );
            let listen_addr = args
                .listen
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], DEFAULT_PORT)));
            Config {
                node_name: node_name.clone(),
                role: Role::Head,
                listen_addr: Some(listen_addr),
                head_addr: None,
                heartbeat_interval_secs: clusterd_core::enroll::HEARTBEAT_INTERVAL_SECS,
                heartbeat_timeout_secs: clusterd_core::enroll::HEARTBEAT_TIMEOUT_SECS,
                // Written out even at its default, so that whoever opens
                // the file sees that the setting exists.
                cert_validity_days: Some(args.cert_days.unwrap_or(90)),
                accept_jobs: args.no_jobs.then_some(false),
            }
        }
        RoleArg::Worker => {
            anyhow::ensure!(
                args.listen.is_none(),
                "--listen is for --role head; a worker takes --head"
            );
            anyhow::ensure!(
                args.cert_days.is_none(),
                "--cert-days is for --role head, which issues every certificate"
            );
            let head_addr = args
                .head
                .clone()
                .context("--head is required for --role worker, e.g. --head 192.168.1.10:7700")?;
            Config {
                node_name: node_name.clone(),
                role: Role::Worker,
                listen_addr: None,
                head_addr: Some(head_addr),
                heartbeat_interval_secs: clusterd_core::enroll::HEARTBEAT_INTERVAL_SECS,
                heartbeat_timeout_secs: clusterd_core::enroll::HEARTBEAT_TIMEOUT_SECS,
                cert_validity_days: None,
                accept_jobs: args.no_jobs.then_some(false),
            }
        }
    };
    config.validate()?;

    let head_identity = if config.role == Role::Head {
        // Fail now rather than when the agent starts and can't bind its
        // control socket.
        ipc::check_socket_path(&config::uds_socket_path(data_dir))?;
        let node_id = Uuid::now_v7();
        let ca = identity::generate_ca().context("generating cluster CA")?;
        let node_cert = identity::issue_node_cert(
            &ca,
            &node_name,
            node_id,
            CertRole::Head,
            Validity::starting_now(config.cert_lifetime()),
        )
        .context("issuing head's own node certificate")?;
        Some((node_id, ca, node_cert))
    } else {
        None
    };

    let created_dir = !data_dir.exists();
    config::create_private_dir(data_dir)
        .with_context(|| format!("creating data directory {}", data_dir.display()))?;

    // From here on, undo on failure: a half-written directory would be
    // refused by the next `init` as "already initialised".
    let mut written: Vec<PathBuf> = Vec::new();
    let write_all = |written: &mut Vec<PathBuf>| -> anyhow::Result<()> {
        if let Some((_, ca, node_cert)) = &head_identity {
            for (path, key_pem) in [
                (config::ca_key_path(data_dir), &ca.key_pem),
                (config::node_key_path(data_dir), &node_cert.key_pem),
            ] {
                written.push(path.clone());
                write_secret(&path, key_pem)?;
            }
            for (path, cert_pem) in [
                (config::ca_cert_path(data_dir), &ca.cert_pem),
                (config::node_cert_path(data_dir), &node_cert.cert_pem),
            ] {
                written.push(path.clone());
                std::fs::write(&path, cert_pem)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
        }
        // Last: this is the file whose presence says "initialised".
        written.push(config::config_path(data_dir));
        config.save(data_dir)?;
        Ok(())
    };
    if let Err(e) = write_all(&mut written) {
        for path in &written {
            let _ = std::fs::remove_file(path);
            // What `write_secret` leaves if it fails half-way.
            let mut tmp = path.clone().into_os_string();
            tmp.push(".tmp");
            let _ = std::fs::remove_file(tmp);
        }
        if created_dir {
            let _ = std::fs::remove_dir(data_dir);
        }
        return Err(e.context(format!(
            "initialising {} failed; nothing was kept",
            data_dir.display()
        )));
    }

    match &head_identity {
        Some((node_id, _, _)) => {
            println!(
                "This machine is now the head '{node_name}' of a new cluster ({}).",
                data_dir.display()
            );
            println!("Node id: {node_id}");
            println!("Listening on {}", config.listen_addr.unwrap());
            println!();
            if args.no_service {
                println!("No agent was started, as asked. To start one: clusterd service install");
            } else {
                match service::install(data_dir) {
                    Ok(installed) => {
                        print_installed(&installed);
                        keep_executables(data_dir);
                    }
                    // The cluster exists; only running it is left to do.
                    Err(e) => println!("No agent was started: {e:#}"),
                }
            }
            println!();
            println!("To add a machine, from here: clusterd join user@host");
            println!(
                "Workers must be able to reach this machine on port {}; if it has a \
                 firewall, open it (on Ubuntu: sudo ufw allow {}/tcp).",
                config.listen_addr.unwrap().port(),
                config.listen_addr.unwrap().port()
            );
        }
        None => {
            println!(
                "Initialized worker config '{node_name}' in {}",
                data_dir.display()
            );
            println!(
                "Now copy ca.crt, node.crt, node.key (from `clusterd cert issue` run on the head) into {}",
                data_dir.display()
            );
            println!("Then start it: clusterd service install");
            println!("(`clusterd join`, run on the head, does all of this in one step.)");
        }
    }

    Ok(())
}

fn cmd_cert_issue(
    data_dir: &Path,
    name: &str,
    out: &Path,
    role: RoleArg,
    node_id: Option<Uuid>,
) -> anyhow::Result<()> {
    config::validate_node_name(name)?;
    let cert_pem = std::fs::read_to_string(config::ca_cert_path(data_dir)).with_context(|| {
        format!(
            "reading CA cert from {} (is this a head's data directory? run `clusterd init --role head` first)",
            data_dir.display()
        )
    })?;
    let key_pem = std::fs::read_to_string(config::ca_key_path(data_dir))
        .with_context(|| format!("reading CA key from {}", data_dir.display()))?;
    let ca = PemPair { cert_pem, key_pem };

    let node_id = node_id.unwrap_or_else(Uuid::now_v7);
    let cert_role = match role {
        RoleArg::Head => CertRole::Head,
        RoleArg::Worker => CertRole::Worker,
    };
    // As long as the head's configuration says; the default if this data
    // directory has none that can be read.
    let lifetime = Config::load(data_dir)
        .map(|config| config.cert_lifetime())
        .unwrap_or(identity::DEFAULT_CERT_LIFETIME);
    let validity = Validity::starting_now(lifetime);
    let node_cert = identity::issue_node_cert(&ca, name, node_id, cert_role, validity)
        .with_context(|| format!("issuing certificate for '{name}'"))?;

    config::create_private_dir(out)
        .with_context(|| format!("creating output directory {}", out.display()))?;
    // Writing into the head's own data directory would copy ca.crt onto
    // itself — which truncates it to zero bytes — and replace the head's own
    // certificate and key with the new node's.
    if std::fs::canonicalize(out)? == std::fs::canonicalize(data_dir)? {
        anyhow::bail!(
            "--out {} is the head's own data directory; writing there would destroy the \
             cluster CA certificate and the head's own key. Choose another directory.",
            out.display()
        );
    }
    std::fs::copy(config::ca_cert_path(data_dir), out.join("ca.crt"))?;
    std::fs::write(out.join("node.crt"), &node_cert.cert_pem)?;
    write_secret(&out.join("node.key"), &node_cert.key_pem)?;

    println!("Issued certificate for '{name}' in {}", out.display());
    println!("Node id: {node_id}");
    println!(
        "Valid until {}. A node that is running renews its certificate by itself, \
         starting {} days from now.",
        identity::date_of(validity.not_after),
        lifetime.as_secs() / 86_400 / 3
    );
    match role {
        RoleArg::Worker => {
            println!("Copy it to the target machine's data directory, e.g.:");
            println!(
                "  scp {}/ca.crt {}/node.crt {}/node.key user@host:/path/to/data-dir/",
                out.display(),
                out.display(),
                out.display()
            );
        }
        RoleArg::Head => {
            println!(
                "This is a head certificate. To put it in use, stop the head agent, copy \
                 {}/node.crt and {}/node.key over those in {}, and start the agent again.",
                out.display(),
                out.display(),
                data_dir.display()
            );
        }
    }

    Ok(())
}

async fn cmd_agent_run(data_dir: PathBuf) -> anyhow::Result<()> {
    loop {
        let restart = tokio::select! {
            // Returns if the agent fails, or once it has been upgraded.
            result = clusterd_core::agent::run(data_dir.clone()) => result?,
            // Dropping the agent's future, which leaving this `select!`
            // does, closes its connections and removes its control socket.
            signal = shutdown_signal() => {
                tracing::info!("stopping clusterd agent on {}", signal?);
                return Ok(());
            }
        };
        // Upgraded. This process goes on as the new executable: the same
        // process, which the supervisors of the jobs stay children of, and
        // which systemd, if it runs the agent, sees go on.
        let error = start_again(&data_dir, &restart.exe);
        tracing::error!(
            "could not start again from {}: {error}; going on with this version",
            restart.exe.display()
        );
    }
}

/// Replaces this process with `exe`, run with the arguments this one was
/// run with. Returns only if that fails.
fn start_again(data_dir: &Path, exe: &Path) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    if let Err(e) = clusterd_core::agent::prepare_restart(data_dir) {
        return e;
    }
    let mut args = std::env::args_os();
    let mut command = std::process::Command::new(exe);
    if let Some(arg0) = args.next() {
        command.arg0(arg0);
    }
    command.args(args).exec()
}

/// Resolves when the process is asked to stop, with the name of the signal.
async fn shutdown_signal() -> anyhow::Result<&'static str> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut interrupt = signal(SignalKind::interrupt()).context("listening for SIGINT")?;
    let mut terminate = signal(SignalKind::terminate()).context("listening for SIGTERM")?;
    Ok(tokio::select! {
        _ = interrupt.recv() => "SIGINT",
        _ = terminate.recv() => "SIGTERM",
    })
}

/// The date today (UTC), for notes.
fn today() -> String {
    identity::date_of(SystemTime::now())
}

/// What the agent of `data_dir` knows of the cluster, if it is running;
/// fails unless `data_dir` is that of the head in charge, which is where
/// nodes are managed: a standby's list of those shut out is the other
/// head's, sent to it again and again.
async fn ensure_in_charge(
    data_dir: &Path,
) -> anyhow::Result<Result<Cluster, clusterd_core::error::Error>> {
    ensure_head(data_dir)?;
    let known = ipc::query_cluster(&config::uds_socket_path(data_dir)).await;
    match &known {
        Ok((_, Some(heads))) => anyhow::ensure!(
            heads.in_charge,
            "this head is the standby; run this on the head in charge, {}",
            heads.active().map_or("(unknown)".to_string(), head_named)
        ),
        Ok((_, None)) => {}
        // Another head may be in charge by now. What was changed here would be
        // replaced by the list of that one when this head is back.
        Err(e) => {
            let heads = HeadState::load(data_dir)?
                .list
                .map_or(Vec::new(), |l| l.heads);
            let own = tls::load_node_identity(data_dir)?.node_id;
            if let Some(other) = heads.iter().find(|head| head.node_id != own) {
                anyhow::bail!(
                    "the agent of this head does not answer ({}), and {} may be in charge of the \
                     cluster by now: run this there, or start the agent here first",
                    e.chain(),
                    match other.addrs.first() {
                        Some(addr) => format!("{} ({addr})", other.name),
                        None => other.name.clone(),
                    }
                );
            }
        }
    }
    Ok(known)
}

/// What was changed on the list of those who are shut out.
#[derive(Clone, Copy)]
enum Changed {
    /// A worker, or so.
    ShutOut,
    /// The other head itself.
    HeadShutOut,
    LetIn,
}

/// Says what became of that in a cluster with several heads: whether it holds
/// if another takes over.
async fn say_whether_it_lasts(data_dir: &Path, changed: Changed) {
    let lasts = ipc::shut_out_lasts(&config::uds_socket_path(data_dir)).await;
    println!("{}", render_lasts(changed, lasts));
}

fn render_lasts(changed: Changed, lasts: Result<bool, clusterd_core::error::Error>) -> String {
    let would = match changed {
        Changed::ShutOut => "let the machine in",
        Changed::HeadShutOut => "",
        Changed::LetIn => "still refuse the machine",
    };
    match (lasts, changed) {
        (Ok(true), Changed::HeadShutOut) => "It cannot take over any more; `clusterd join \
             --standby` makes another machine the standby."
            .to_string(),
        (Ok(false), Changed::HeadShutOut) => "It might take over still, if it runs: too few of \
             the other machines know yet that it may not. Run this again to see whether they do \
             by then."
            .to_string(),
        (Ok(true), _) => "It stays that way if the other head takes over.".to_string(),
        (Ok(false), _) => format!(
            "The other head does not know yet: if it took over now, it would {would}. Run this \
             again to see whether it knows by then."
        ),
        (Err(e), _) => format!(
            "Whether that holds if the other head takes over could not be found out ({}). Run \
             this again to see.",
            e.chain()
        ),
    }
}

/// The machines as the head in charge has them, and the heads.
type Cluster = (Vec<NodeStatus>, Option<ipc::HeadsStatus>);

/// Fails unless `data_dir` is a head's.
fn ensure_head(data_dir: &Path) -> anyhow::Result<()> {
    let config = Config::load(data_dir)?;
    anyhow::ensure!(
        config.role == Role::Head,
        "'{}' is a worker; nodes are managed on the head ({})",
        config.node_name,
        config.head_addr.as_deref().unwrap_or("address unknown")
    );
    Ok(())
}

async fn cmd_node_revoke(data_dir: &Path, node: &str, note: Option<&str>) -> anyhow::Result<()> {
    let known = ensure_in_charge(data_dir).await?;
    let heads = known.as_ref().ok().and_then(|(_, heads)| heads.clone());
    let known = known.map(known_nodes);

    // By id, or by the name the running head knows the node under.
    let (node_id, name) = match node.parse::<Uuid>() {
        Ok(node_id) => {
            let name = known
                .ok()
                .and_then(|known| known.into_iter().find(|known| known.node_id == node_id))
                .map(|known| known.name);
            (node_id, name)
        }
        Err(_) => {
            let known = known.with_context(|| {
                format!(
                    "'{node}' is not a node id, and looking it up as a name needs the head \
                     agent to be running"
                )
            })?;
            let matches: Vec<_> = known.iter().filter(|known| known.name == node).collect();
            match matches.as_slice() {
                [only] => (only.node_id, Some(only.name.clone())),
                [] => anyhow::bail!(
                    "the head knows no node named '{node}'; see `clusterd status --ids`, or \
                     give the node id"
                ),
                several => anyhow::bail!(
                    "{} nodes are named '{node}'; give the id of the one you mean:\n{}",
                    several.len(),
                    several
                        .iter()
                        .map(|known| format!("  {}  {}", known.node_id, known.state))
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
            }
        }
    };
    if let Ok(own) = tls::load_node_identity(data_dir) {
        anyhow::ensure!(
            own.node_id != node_id,
            "that is this head itself; a head cannot shut itself out"
        );
    }

    let label = name.as_deref().unwrap_or("node");
    let mut entry_note = format!("{label} (revoked {})", today());
    if let Some(note) = note {
        entry_note.push_str(": ");
        entry_note.push_str(note);
    }
    if revocation::revoke(&config::revoked_path(data_dir), node_id, &entry_note)? {
        println!("Revoked {label} ({node_id}).");
        println!(
            "The head refuses it from now on and will not renew its certificate. A running \
             head agent picks this up within a few seconds: it closes the node's connection \
             and drops it from `clusterd status`."
        );
        println!("To undo: clusterd node unrevoke {node_id}");
    } else {
        println!("{label} ({node_id}) was already revoked.");
    }
    if let Some(heads) = heads {
        let changed = match heads.heads.iter().any(|head| head.node_id == node_id) {
            true => Changed::HeadShutOut,
            false => Changed::ShutOut,
        };
        say_whether_it_lasts(data_dir, changed).await;
    }
    Ok(())
}

/// A machine that `node revoke` can be told of by its name.
#[derive(Debug, PartialEq)]
struct Known {
    node_id: Uuid,
    name: String,
    /// For telling two of the same name apart.
    state: &'static str,
}

/// The machines the head knows of: those of `clusterd status`, and the
/// other heads. A standby that has not been back since this head started
/// is not among the first, and is just the one that has to be shut out for
/// another to take its place.
fn known_nodes((nodes, heads): Cluster) -> Vec<Known> {
    let mut known: Vec<Known> = nodes
        .into_iter()
        .map(|node| Known {
            node_id: node.node_id,
            name: node.node_name,
            state: if node.up { "up" } else { "down" },
        })
        .collect();
    for head in heads.map(|heads| heads.heads).unwrap_or_default() {
        if !known.iter().any(|known| known.node_id == head.node_id) {
            known.push(Known {
                node_id: head.node_id,
                name: head.name,
                state: "the standby head, not connected",
            });
        }
    }
    known
}

async fn cmd_node_unrevoke(data_dir: &Path, node: &str) -> anyhow::Result<()> {
    // With one head, the agent is not needed: it reads the list again as it
    // changes.
    let known = ensure_in_charge(data_dir).await?;
    let several_heads = known.is_ok_and(|(_, heads)| heads.is_some());
    let path = config::revoked_path(data_dir);

    let node_id = match node.parse::<Uuid>() {
        Ok(node_id) => node_id,
        Err(_) => {
            // The note of an entry starts with the name the node had.
            let entries = revocation::read(&path)?;
            let matches: Vec<_> = entries
                .iter()
                .filter(|e| e.note.split_whitespace().next() == Some(node))
                .collect();
            match matches.as_slice() {
                [only] => only.node_id,
                [] => anyhow::bail!(
                    "no revoked node is noted as '{node}' in {}; give the node id",
                    path.display()
                ),
                several => anyhow::bail!(
                    "{} revoked nodes are noted as '{node}'; give the id of the one you mean \
                     (see {})",
                    several.len(),
                    path.display()
                ),
            }
        }
    };
    if revocation::unrevoke(&path, node_id)? {
        println!("Node {node_id} is no longer revoked.");
        println!(
            "If its certificate has not expired in the meantime, it rejoins by itself; \
             otherwise issue it a new one with `clusterd cert issue --node-id {node_id}`."
        );
    } else {
        println!("Node {node_id} was not revoked.");
    }
    if several_heads {
        say_whether_it_lasts(data_dir, Changed::LetIn).await;
    }
    Ok(())
}

async fn cmd_status(data_dir: &Path, ids: bool) -> anyhow::Result<()> {
    // Only the head serves status. Say so, rather than let a worker's
    // missing control socket suggest that its agent is not running.
    if let Ok(config) = Config::load(data_dir) {
        if config.role == Role::Worker {
            anyhow::bail!(
                "'{}' is a worker, and the pool's status is kept by the head: run \
                 `clusterd status` on the head ({})",
                config.node_name,
                config.head_addr.as_deref().unwrap_or("address unknown")
            );
        }
    }

    let socket_path = config::uds_socket_path(data_dir);
    let (statuses, heads) = ipc::query_cluster(&socket_path)
        .await
        .context("querying local agent for status")?;
    match heads {
        Some(heads) if !heads.in_charge => print!("{}", render_standby(&heads)),
        Some(heads) => {
            print!("{}", render_heads(&heads, &statuses));
            println!();
            print!("{}", render_status(&statuses, ids));
        }
        None => print!("{}", render_status(&statuses, ids)),
    }
    Ok(())
}

/// A head's name and where it is, for a sentence.
fn head_named(head: &ipc::HeadStatus) -> String {
    match head.addrs.first() {
        Some(addr) => format!("{} ({addr})", head.name),
        None => head.name.clone(),
    }
}

/// A machine with less room than this on its disk may be unable to vote for a
/// head: a vote is written down before it is given, and there are filesystems
/// on which even that takes room.
const ROOM_FOR_A_VOTE: u64 = 64 * 1024;

/// With less of what jobs printed and left on its way to the standby, that is
/// not worth a word: there nearly always is some.
const WORTH_SAYING: u64 = 1 << 20;

/// What the head in charge says of the heads, above the table of machines.
fn render_heads(heads: &ipc::HeadsStatus, machines: &[NodeStatus]) -> String {
    use std::fmt::Write;
    let mut text = String::new();
    let active = heads.active().map_or("?", |head| head.name.as_str());
    let _ = writeln!(text, "Heads: {active} is in charge (term {}).", heads.term);
    if !heads.disk_trouble.is_empty() {
        let _ = writeln!(
            text,
            "       Its disk {}: it answers no other machine for now, so that the standby takes \
             over.",
            heads.disk_trouble
        );
    }
    for standby in heads.heads.iter().filter(|head| !head.active) {
        let state = if standby.eligible && heads.standby_bytes_left >= WORTH_SAYING {
            format!(
                "in step: it takes over if this head is lost. {} of what jobs printed and left \
                 are on their way to it still",
                human_bytes(heads.standby_bytes_left)
            )
        } else if standby.eligible {
            "in step: it takes over if this head is lost".to_string()
        } else if !heads.copy_trouble.is_empty() {
            format!(
                "and cannot keep its copy: {}. Until it can, it may not take over",
                heads.copy_trouble
            )
        } else if standby.connected {
            format!(
                "catching up: {} job(s) and {} of files to go",
                heads.standby_rows_left,
                human_bytes(heads.standby_bytes_left)
            )
        } else {
            "not connected: it may not take over until it is back and has caught up".to_string()
        };
        let _ = writeln!(
            text,
            "       {} is the standby, {state}.",
            head_named(standby)
        );
        if heads.files_to_come > 0 {
            let _ = writeln!(
                text,
                "       It was in charge before, and some of what jobs printed and left is only \
                 there: {} file(s) are on their way here.",
                heads.files_to_come
            );
        }
    }
    let voters = heads.heads.len() as u32 + heads.members;
    let up = 1
        + heads.members_up
        + heads
            .heads
            .iter()
            .filter(|h| !h.active && h.connected)
            .count() as u32;
    if voters < 3 {
        let _ = writeln!(
            text,
            "       Takeover is not automatic: with no worker, nobody can tell a lost head from \
             one out of the other's reach."
        );
    } else {
        let _ = write!(
            text,
            "       A takeover needs {} of the {voters} machines; {up} are connected to this head.",
            heads.majority
        );
        let is_worker = |id| heads.heads.iter().all(|head| head.node_id != id);
        for full in machines
            .iter()
            .filter(|m| m.up && is_worker(m.node_id) && m.disk_free_bytes < ROOM_FOR_A_VOTE)
        {
            let _ = write!(
                text,
                " The disk of {} is full: it may be unable to vote.",
                full.node_name
            );
        }
        text.push('\n');
    }
    if !heads.witnessed && !heads.heads.iter().any(|h| !h.active && h.eligible) {
        let _ = writeln!(
            text,
            "       Waiting for enough machines to know that the standby is out of step: until \
             then, nothing new is started."
        );
    }
    text
}

/// A standby that has heard from the head in charge within this time is
/// connected to it: they talk every second.
const IN_TOUCH: Duration = Duration::from_secs(5);

/// What a standby head says of itself, which is all it shows.
fn render_standby(heads: &ipc::HeadsStatus) -> String {
    use std::fmt::Write;
    let mut text = String::new();
    let this = heads
        .heads
        .iter()
        .find(|head| head.this_one)
        .map_or("This machine", |head| head.name.as_str());
    let active = heads.active();
    if heads.stands_again() {
        let voters = heads.heads.len() as u32 + heads.members;
        let _ = write!(
            text,
            "{this} was in charge of this cluster (term {}), and cannot tell whether the other \
             head has taken over since: it is asking the other machines for their votes.\nIt is \
             in charge again for certain once {} of the {voters} machines agree, or the other \
             head is back and has not taken over.",
            heads.term, heads.majority
        );
        if !heads.takeover_trouble.is_empty() {
            let _ = write!(text, " Until now: {}.", heads.takeover_trouble);
        }
        text.push('\n');
        return text;
    }
    let _ = writeln!(
        text,
        "{this} is the standby head of this cluster (term {}).",
        heads.term
    );
    let heard = match heads.heard_ms_ago {
        Some(ms) => format!("last heard from {:.1} s ago", ms as f64 / 1000.0),
        None => "not heard from since this agent started".to_string(),
    };
    let _ = writeln!(
        text,
        "The head in charge is {}, {heard}.",
        active.map_or_else(|| "unknown".to_string(), head_named)
    );
    let eligible = heads
        .heads
        .iter()
        .any(|head| head.this_one && head.eligible);
    let _ = writeln!(
        text,
        "{}",
        if eligible {
            // What it was last told: the head in charge may have let go of
            // it since, and the other machines know if it has.
            let in_touch = heads
                .heard_ms_ago
                .is_some_and(|ms| ms < IN_TOUCH.as_millis() as u64);
            let voters = heads.heads.len() as u32 + heads.members;
            let mut state = format!(
                "It {}{}",
                if in_touch {
                    "is in step with it"
                } else {
                    "was in step with it when it last heard from it"
                },
                if voters < 3 {
                    ", but does not take over by itself: with no worker, nobody can tell a lost \
                     head from one out of the other's reach."
                        .to_string()
                } else {
                    format!(
                        ", and takes over if it is lost, with {} of the {voters} machines \
                         agreeing.",
                        heads.majority
                    )
                }
            );
            if !heads.takeover_trouble.is_empty() {
                let _ = write!(state, " It cannot now: {}.", heads.takeover_trouble);
            }
            state
        } else {
            let mut state = "It is not in step with it yet, and would not take over.".to_string();
            if !heads.copy_trouble.is_empty() {
                let _ = write!(state, " It cannot keep its copy: {}.", heads.copy_trouble);
            }
            state
        }
    );
    let _ = writeln!(
        text,
        "The machines and the jobs are shown on the head in charge: run `clusterd status` there."
    );
    text
}

fn render_status(statuses: &[NodeStatus], ids: bool) -> String {
    use std::fmt::Write;

    if statuses.is_empty() {
        return "No nodes reporting yet.\n".to_string();
    }
    // Names are at most 64 characters; size the column to the longest so
    // the others stay aligned.
    let name_width = statuses
        .iter()
        .map(|s| s.node_name.len())
        .max()
        .unwrap_or(0)
        .max("NAME".len());

    let mut table = String::new();
    let _ = write!(
        table,
        "{:<name_width$} {:<5} {:>5} {:>9} {:>10} {:>10} {:>10} {:>5} {:<10} {:>7} {:>10}",
        "NAME",
        "UP",
        "CPUS",
        "CPU FREE",
        "MEM TOTAL",
        "MEM FREE",
        "DISK FREE",
        "JOBS",
        "VERSION",
        "CERT",
        "LAST SEEN"
    );
    let _ = writeln!(table, "{}", if ids { "  NODE ID" } else { "" });
    for s in statuses {
        // Days until the node's certificate expires. It is renewed long
        // before, so this normally stays above two thirds of the lifetime.
        let cert = if s.cert_days_left < 0 {
            "EXPIRED".to_string()
        } else {
            format!("{}d", s.cert_days_left)
        };
        let _ = write!(
            table,
            "{:<name_width$} {:<5} {:>5} {:>8.1}% {:>10} {:>10} {:>10} {:>5} {:<10} {:>7} {:>10}",
            s.node_name,
            if s.up { "up" } else { "DOWN" },
            s.cpu_count,
            s.cpu_free_pct,
            human_bytes(s.mem_total_bytes),
            human_bytes(s.mem_free_bytes),
            human_bytes(s.disk_free_bytes),
            s.running_jobs,
            s.agent_version,
            cert,
            format!("{}s ago", s.last_seen_secs_ago),
        );
        if ids {
            let _ = write!(table, "  {}", s.node_id);
        }
        let _ = writeln!(table);
    }
    // What the figures do not show.
    for s in statuses {
        if let Some(problem) = &s.problem {
            let _ = writeln!(table, "{} {problem}", s.node_name);
        }
    }
    table
}

/// Logs go where someone will look for them. Run by hand in a terminal,
/// that is the terminal. Otherwise — started by systemd, or with its output
/// redirected — it is the journal where there is one, with standard error
/// as the fallback. Always standard error, never standard output, which
/// belongs to what a command prints (the status table).
///
/// Who has redirected standard error to read it there says so with
/// `CLUSTERD_LOG=stderr`.
fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let interactive = std::io::stderr().is_terminal();

    #[cfg(target_os = "linux")]
    if !interactive && std::env::var_os("CLUSTERD_LOG").is_none_or(|to| to != "stderr") {
        if let Ok(journald_layer) = tracing_journald::layer() {
            tracing_subscriber::registry()
                .with(filter)
                .with(journald_layer)
                .init();
            return;
        }
    }

    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                // Told to say that it could not write a line, it says so
                // on the same standard error, in a way that ends the
                // program if that fails too: a log on a full disk would
                // take the agent down.
                .log_internal_errors(false)
                .with_ansi(interactive),
        )
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use clusterd_core::tls;

    fn head_args() -> InitArgs {
        InitArgs {
            node_name: Some("head-1".to_string()),
            role: RoleArg::Head,
            listen: Some("127.0.0.1:7700".parse().unwrap()),
            head: None,
            cert_days: None,
            // Tests must not install anything on the machine they run on.
            no_jobs: false,
            no_service: true,
        }
    }

    fn worker_args() -> InitArgs {
        InitArgs {
            node_name: Some("worker-1".to_string()),
            role: RoleArg::Worker,
            listen: None,
            head: Some("head.local:7700".to_string()),
            cert_days: None,
            no_jobs: false,
            no_service: true,
        }
    }

    fn node_id_of(dir: &Path) -> Uuid {
        tls::load_identity(&dir.join("node.crt"), &dir.join("node.key"))
            .unwrap()
            .node_id
    }

    /// The files in `dir`, sorted.
    fn files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn init_head_writes_a_config_a_ca_and_a_usable_identity() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("head");
        cmd_init(&data_dir, head_args()).unwrap();

        assert_eq!(
            files_in(&data_dir),
            ["ca.crt", "ca.key", "config.toml", "node.crt", "node.key"]
        );
        let config = Config::load(&data_dir).unwrap();
        assert_eq!(config.role, Role::Head);
        // Loads, and therefore carries a node id.
        node_id_of(&data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn init_creates_the_data_directory_for_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("nested").join("head");
        cmd_init(&data_dir, head_args()).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&data_dir), 0o700);
        assert_eq!(mode(&data_dir.join("ca.key")), 0o600);
        assert_eq!(mode(&data_dir.join("node.key")), 0o600);
    }

    #[test]
    fn init_worker_writes_only_a_config() {
        let dir = tempfile::tempdir().unwrap();
        cmd_init(dir.path(), worker_args()).unwrap();
        assert_eq!(files_in(dir.path()), ["config.toml"]);
        let config = Config::load(dir.path()).unwrap();
        assert_eq!(config.head_addr.as_deref(), Some("head.local:7700"));
    }

    #[test]
    fn init_refuses_an_already_initialised_head() {
        let dir = tempfile::tempdir().unwrap();
        cmd_init(dir.path(), head_args()).unwrap();
        let ca_before = std::fs::read(config::ca_cert_path(dir.path())).unwrap();

        let err = cmd_init(dir.path(), head_args()).unwrap_err();
        assert!(err.to_string().contains("already initialised"));
        assert_eq!(
            std::fs::read(config::ca_cert_path(dir.path())).unwrap(),
            ca_before,
            "the cluster CA must be left untouched"
        );
    }

    #[test]
    fn init_refuses_a_head_whose_socket_path_would_be_too_long() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("d".repeat(ipc::MAX_SOCKET_PATH_LEN));
        let err = cmd_init(&deep, head_args()).unwrap_err();
        assert!(format!("{err:#}").contains("use a shorter --data-dir"));
        assert!(!deep.exists(), "nothing should be written");
    }

    #[test]
    fn init_refuses_bad_arguments_before_writing_anything() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            InitArgs {
                node_name: Some("head one".to_string()),
                ..head_args()
            },
            InitArgs {
                node_name: Some("\x1b[31mhead".to_string()),
                ..head_args()
            },
            InitArgs {
                head: Some("10.0.0.1:7700".to_string()),
                ..head_args()
            },
            InitArgs {
                head: None,
                ..worker_args()
            },
            InitArgs {
                head: Some("no-port".to_string()),
                ..worker_args()
            },
            InitArgs {
                listen: Some("0.0.0.0:7700".parse().unwrap()),
                ..worker_args()
            },
            InitArgs {
                cert_days: Some(30),
                ..worker_args()
            },
            InitArgs {
                cert_days: Some(0),
                ..head_args()
            },
        ];
        for (i, args) in cases.into_iter().enumerate() {
            let data_dir = dir.path().join(format!("case-{i}"));
            assert!(cmd_init(&data_dir, args).is_err(), "case {i} should fail");
            assert!(!data_dir.exists(), "case {i} should write nothing");
        }
    }

    #[test]
    fn init_that_fails_half_way_leaves_nothing_behind() {
        // Regression test: config.toml used to be written first, so a
        // failure afterwards left a directory that the next `init` refused
        // as already initialised.
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("head");
        std::fs::create_dir(&data_dir).unwrap();
        // A directory where the head's certificate should go makes that
        // write fail, after both keys and the CA certificate were written.
        let obstacle = config::node_cert_path(&data_dir);
        std::fs::create_dir(&obstacle).unwrap();

        let err = cmd_init(&data_dir, head_args()).unwrap_err();
        assert!(format!("{err:#}").contains("nothing was kept"));
        assert_eq!(
            files_in(&data_dir),
            ["node.crt"],
            "only the obstacle remains"
        );

        std::fs::remove_dir(&obstacle).unwrap();
        cmd_init(&data_dir, head_args()).unwrap();
        node_id_of(&data_dir);
    }

    #[test]
    fn cert_issue_refuses_the_head_data_directory_as_output() {
        // Regression test: this used to truncate ca.crt to zero bytes.
        let dir = tempfile::tempdir().unwrap();
        cmd_init(dir.path(), head_args()).unwrap();
        let ca_before = std::fs::read(config::ca_cert_path(dir.path())).unwrap();
        let key_before = std::fs::read(config::node_key_path(dir.path())).unwrap();

        // Same directory, spelled differently.
        let same = dir.path().join(".");
        assert!(cmd_cert_issue(dir.path(), "worker-1", &same, RoleArg::Worker, None).is_err());
        assert_eq!(
            std::fs::read(config::ca_cert_path(dir.path())).unwrap(),
            ca_before
        );
        assert_eq!(
            std::fs::read(config::node_key_path(dir.path())).unwrap(),
            key_before
        );
    }

    #[test]
    fn cert_issue_writes_the_three_files_elsewhere() {
        let head = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        cmd_cert_issue(head.path(), "worker-1", out.path(), RoleArg::Worker, None).unwrap();
        assert_eq!(files_in(out.path()), ["ca.crt", "node.crt", "node.key"]);
    }

    #[test]
    fn every_issued_certificate_gets_its_own_node_id() {
        let head = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        let issue = |name: &str| {
            let out = tempfile::tempdir().unwrap();
            cmd_cert_issue(head.path(), name, out.path(), RoleArg::Worker, None).unwrap();
            node_id_of(out.path())
        };
        let ids = [
            node_id_of(head.path()),
            issue("worker-1"),
            issue("worker-2"),
        ];
        assert_ne!(ids[0], ids[1]);
        assert_ne!(ids[0], ids[2]);
        assert_ne!(ids[1], ids[2]);
    }

    #[test]
    fn cert_issue_can_keep_an_existing_node_id() {
        let head = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        let node_id = Uuid::now_v7();
        cmd_cert_issue(
            head.path(),
            "worker-1",
            out.path(),
            RoleArg::Worker,
            Some(node_id),
        )
        .unwrap();
        assert_eq!(node_id_of(out.path()), node_id);
    }

    #[test]
    fn cert_issue_refuses_an_unprintable_name() {
        let head = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        let out_dir = out.path().join("certs");
        assert!(cmd_cert_issue(head.path(), "bad name", &out_dir, RoleArg::Worker, None).is_err());
        assert!(!out_dir.exists(), "nothing should be written");
    }

    #[tokio::test]
    async fn status_on_a_worker_points_to_the_head() {
        // Used to fail with "is `clusterd agent run` running on this
        // host?", which on a worker it is.
        let dir = tempfile::tempdir().unwrap();
        cmd_init(dir.path(), worker_args()).unwrap();
        let err = cmd_status(dir.path(), false).await.unwrap_err();
        let message = err.to_string();
        assert!(message.contains("is a worker"), "{message}");
        assert!(message.contains("head.local:7700"), "{message}");
    }

    fn status(name: &str, up: bool) -> NodeStatus {
        NodeStatus {
            node_id: Uuid::now_v7(),
            node_name: name.to_string(),
            up,
            last_seen_secs_ago: 2,
            cpu_free_pct: 87.5,
            cpu_count: 4,
            mem_total_bytes: 4 * 1024 * 1024 * 1024,
            mem_free_bytes: 3 * 1024 * 1024 * 1024,
            disk_free_bytes: 50 * 1024 * 1024 * 1024,
            running_jobs: 0,
            agent_version: "0.1.0".to_string(),
            cert_days_left: 89,
            platform: "linux-aarch64".to_string(),
            build: Some([4; 32]),
            upgrade: None,
            problem: None,
        }
    }

    #[test]
    fn what_is_the_matter_with_a_machine_is_said_under_the_table() {
        let mut pi = status("pi", true);
        assert!(!render_status(&[pi.clone()], false).contains("could not"));
        pi.problem = Some("could not start the last jobs it was given: its disk is full".into());
        let text = render_status(&[pi, status("nuc", true)], false);
        assert_eq!(
            text.lines().last(),
            Some("pi could not start the last jobs it was given: its disk is full"),
            "{text}"
        );
    }

    #[test]
    fn status_table_stays_aligned_with_a_long_name() {
        let long_name = "n".repeat(64);
        let table = render_status(&[status("head-1", true), status(&long_name, false)], false);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        // The UP column starts at the same place on every line.
        let up_column = lines[0].find("UP").unwrap();
        assert_eq!(up_column, 65);
        assert_eq!(&lines[1][up_column..up_column + 2], "up");
        assert_eq!(&lines[2][up_column..up_column + 4], "DOWN");
        assert!(lines[1].contains(" 87.5%"));
        assert!(lines[1].contains("4.0GB"));
    }

    #[test]
    fn empty_status_says_so() {
        assert_eq!(render_status(&[], false), "No nodes reporting yet.\n");
    }

    #[test]
    fn status_shows_certificate_days_and_flags_an_expired_one() {
        let mut stale = status("worker-2", false);
        stale.cert_days_left = -3;
        let table = render_status(&[status("worker-1", true), stale], false);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].contains("CERT"));
        assert!(lines[1].contains(" 89d "), "{}", lines[1]);
        assert!(lines[2].contains("EXPIRED"), "{}", lines[2]);
        assert!(!table.contains("NODE ID"));
    }

    #[test]
    fn status_shows_node_ids_when_asked() {
        let node = status("worker-1", true);
        let table = render_status(std::slice::from_ref(&node), true);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].ends_with("NODE ID"));
        assert!(lines[1].ends_with(&node.node_id.to_string()));
    }

    fn validity_of(dir: &Path) -> Validity {
        tls::load_identity(&dir.join("node.crt"), &dir.join("node.key"))
            .unwrap()
            .validity
    }

    #[test]
    fn certificates_are_valid_for_ninety_days_unless_the_head_says_otherwise() {
        // Measured after issuing: a certificate issued this instant for 90
        // days has 89 whole days and a bit left.
        let days_left = |dir: &Path| validity_of(dir).days_left(SystemTime::now());

        let head = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        cmd_cert_issue(head.path(), "worker-1", out.path(), RoleArg::Worker, None).unwrap();
        assert_eq!(days_left(head.path()), 89);
        assert_eq!(days_left(out.path()), 89);
        assert_eq!(
            Config::load(head.path()).unwrap().cert_validity_days,
            Some(90),
            "written out so that it can be found and changed"
        );

        let head = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        let args = InitArgs {
            cert_days: Some(365),
            ..head_args()
        };
        cmd_init(head.path(), args).unwrap();
        cmd_cert_issue(head.path(), "worker-1", out.path(), RoleArg::Worker, None).unwrap();
        assert_eq!(days_left(head.path()), 364);
        assert_eq!(days_left(out.path()), 364);
    }

    #[tokio::test]
    async fn revoke_and_unrevoke_by_id_edit_the_head_list() {
        let head = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        let list = config::revoked_path(head.path());
        let node_id = Uuid::now_v7();

        cmd_node_revoke(head.path(), &node_id.to_string(), Some("stolen laptop"))
            .await
            .unwrap();
        let entries = revocation::read(&list).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].node_id, node_id);
        assert!(
            entries[0].note.contains("stolen laptop"),
            "{}",
            entries[0].note
        );
        assert!(entries[0].note.contains(&today()), "{}", entries[0].note);

        // Again is harmless.
        cmd_node_revoke(head.path(), &node_id.to_string(), None)
            .await
            .unwrap();
        assert_eq!(revocation::read(&list).unwrap().len(), 1);

        cmd_node_unrevoke(head.path(), &node_id.to_string())
            .await
            .unwrap();
        assert!(revocation::read(&list).unwrap().is_empty());
    }

    #[tokio::test]
    async fn revoke_refuses_what_it_should_not_do() {
        let head = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();

        // The head itself.
        let own_id = node_id_of(head.path()).to_string();
        let err = cmd_node_revoke(head.path(), &own_id, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("this head itself"), "{err}");

        // A name, with no running agent to look it up.
        let err = cmd_node_revoke(head.path(), "worker-1", None)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("agent to be running"),
            "{err:#}"
        );

        // On a worker.
        let worker = tempfile::tempdir().unwrap();
        cmd_init(worker.path(), worker_args()).unwrap();
        let id = Uuid::now_v7().to_string();
        let err = cmd_node_revoke(worker.path(), &id, None).await.unwrap_err();
        assert!(err.to_string().contains("is a worker"), "{err}");
        assert!(cmd_node_unrevoke(worker.path(), &id).await.is_err());

        assert!(!config::revoked_path(head.path()).exists());
        assert!(!config::revoked_path(worker.path()).exists());
    }

    #[test]
    fn a_standby_says_whether_it_is_in_touch_and_what_it_takes_to_take_over() {
        let head = |name: &str, active, eligible| ipc::HeadStatus {
            node_id: Uuid::now_v7(),
            name: name.to_string(),
            addrs: vec!["10.0.0.1:17700".to_string()],
            active,
            eligible,
            connected: false,
            this_one: !active,
        };
        let seen = |heard_ms_ago, eligible, members| {
            let text = render_standby(&ipc::HeadsStatus {
                term: 3,
                heads: vec![head("head-1", true, false), head("head-2", false, eligible)],
                members,
                majority: (2 + members) / 2 + 1,
                heard_ms_ago,
                ..ipc::HeadsStatus::default()
            });
            assert!(text.starts_with("head-2 is the standby head"), "{text}");
            text
        };
        let text = seen(Some(800), true, 1);
        assert!(text.contains("last heard from 0.8 s ago."), "{text}");
        assert!(
            text.contains(
                "It is in step with it, and takes over if it is lost, with 2 of the 3 machines \
                 agreeing."
            ),
            "{text}"
        );
        // Regression test: it said that it was in step for as long as it was
        // out of touch, when the head in charge had long let go of it.
        for heard in [Some(311_000), None] {
            let text = seen(heard, true, 1);
            assert!(
                text.contains("It was in step with it when it last heard from it, and takes"),
                "{text}"
            );
        }
        // Regression test: "with 2 of the 2 machines agreeing", of which one
        // was the lost head.
        let text = seen(Some(0), true, 0);
        assert!(text.contains("does not take over by itself"), "{text}");
        assert!(!text.contains("agreeing"), "{text}");
        let text = seen(Some(0), false, 1);
        assert!(text.contains("is not in step with it yet"), "{text}");
    }

    #[test]
    fn a_standby_that_is_gone_can_be_shut_out_by_its_name() {
        // Regression test: once this head had started again, it was in no
        // list that `node revoke` looked in, and only its id would do.
        let head = |name: &str, node_id, this_one| ipc::HeadStatus {
            node_id,
            name: name.to_string(),
            addrs: Vec::new(),
            active: this_one,
            eligible: this_one,
            connected: this_one,
            this_one,
        };
        let (own, gone) = (Uuid::now_v7(), Uuid::now_v7());
        let this = NodeStatus {
            node_id: own,
            ..status("head-1", true)
        };
        let heads = ipc::HeadsStatus {
            in_charge: true,
            heads: vec![head("head-1", own, true), head("head-2", gone, false)],
            ..ipc::HeadsStatus::default()
        };
        let known = known_nodes((vec![this, status("w-1", false)], Some(heads)));
        let listed: Vec<(&str, &str)> = known
            .iter()
            .map(|known| (known.name.as_str(), known.state))
            .collect();
        assert_eq!(
            listed,
            [
                ("head-1", "up"),
                ("w-1", "down"),
                ("head-2", "the standby head, not connected")
            ]
        );
        assert_eq!(known[2].node_id, gone);
    }

    #[test]
    fn a_head_whose_disk_is_of_no_use_says_why() {
        let head = |name: &str, active| ipc::HeadStatus {
            node_id: Uuid::now_v7(),
            name: name.to_string(),
            addrs: Vec::new(),
            active,
            eligible: true,
            connected: true,
            this_one: active,
        };
        let mut heads = ipc::HeadsStatus {
            term: 3,
            in_charge: true,
            heads: vec![head("head-1", true), head("head-2", false)],
            ..ipc::HeadsStatus::default()
        };
        let well = render_heads(&heads, &[]);
        assert!(well.starts_with("Heads: head-1 is in charge (term 3).\n"));
        assert!(!well.contains("disk"), "{well}");
        // It may take over before it has all that jobs printed and left; and
        // when it has, the head before has some that it has not.
        assert!(!well.contains("on their way"), "{well}");
        heads.standby_bytes_left = 3 << 20;
        heads.files_to_come = 2;
        let behind = render_heads(&heads, &[]);
        assert!(
            behind.contains(
                "head-2 is the standby, in step: it takes over if this head is lost. 3.0MB of \
                 what jobs printed and left are on their way to it still.\n       It was in \
                 charge before, and some of what jobs printed and left is only there: 2 file(s) \
                 are on their way here.\n"
            ),
            "{behind}"
        );
        (heads.standby_bytes_left, heads.files_to_come) = (0, 0);
        // A standby that cannot keep its copy says so on both.
        heads.heads[1].eligible = false;
        heads.copy_trouble = "writing heads.toml: No space left on device".to_string();
        let no_standby = render_heads(&heads, &[]);
        assert!(
            no_standby.contains(
                "head-2 is the standby, and cannot keep its copy: writing heads.toml: No space \
                 left on device. Until it can, it may not take over.\n"
            ),
            "{no_standby}"
        );
        heads.heads[0].this_one = false;
        heads.heads[1].this_one = true;
        let there = render_standby(&heads);
        assert!(
            there.contains(
                "It is not in step with it yet, and would not take over. It cannot keep its \
                 copy: writing heads.toml: No space left on device.\n"
            ),
            "{there}"
        );
        heads.heads[1].eligible = true;
        heads.copy_trouble.clear();
        // And one that is to take over, and cannot write that down.
        (heads.members, heads.majority) = (2, 3);
        assert!(!render_standby(&heads).contains("cannot"));
        heads.takeover_trouble = "writing heads.toml: No space left on device".to_string();
        let there = render_standby(&heads);
        assert!(
            there.contains(
                "takes over if it is lost, with 3 of the 4 machines agreeing. It cannot now: \
                 writing heads.toml: No space left on device.\n"
            ),
            "{there}"
        );
        // Nor is one a standby that was in charge itself, and does not know
        // whether it still is.
        assert!(!heads.stands_again());
        heads.in_charge = false;
        heads.heads[0].this_one = true;
        heads.heads[1].this_one = false;
        heads.takeover_trouble = "none of the other machines agrees yet".to_string();
        assert_eq!(
            render_standby(&heads),
            "head-1 was in charge of this cluster (term 3), and cannot tell whether the other \
             head has taken over since: it is asking the other machines for their votes.\nIt is \
             in charge again for certain once 3 of the 4 machines agree, or the other head is \
             back and has not taken over. Until now: none of the other machines agrees yet.\n"
        );
        heads.takeover_trouble.clear();
        assert!(render_standby(&heads).ends_with("has not taken over.\n"));
        heads.in_charge = true;
        assert!(!heads.stands_again());

        heads.disk_trouble = "refuses what is to be recorded".to_string();
        let unwell = render_heads(&heads, &[]);
        assert!(
            unwell.starts_with(
                "Heads: head-1 is in charge (term 3).\n       Its disk refuses what is to be \
                 recorded: it answers no other machine for now, so that the standby takes over.\n"
            ),
            "{unwell}"
        );
    }

    #[test]
    fn a_worker_without_room_for_its_vote_is_named_before_it_is_needed() {
        let standby = Uuid::now_v7();
        let head = |name: &str, node_id, active| ipc::HeadStatus {
            node_id,
            name: name.to_string(),
            addrs: Vec::new(),
            active,
            eligible: true,
            connected: true,
            this_one: active,
        };
        let heads = ipc::HeadsStatus {
            in_charge: true,
            heads: vec![
                head("head-1", Uuid::now_v7(), true),
                head("head-2", standby, false),
            ],
            members: 3,
            members_up: 2,
            majority: 3,
            ..ipc::HeadsStatus::default()
        };
        let machine = |name: &str, up, disk_free_bytes| NodeStatus {
            node_id: if name == "head-2" {
                standby
            } else {
                Uuid::now_v7()
            },
            disk_free_bytes,
            ..status(name, up)
        };
        let needs = |machines: &[NodeStatus]| {
            let text = render_heads(&heads, machines);
            let line = text.lines().last().unwrap().trim_start().to_string();
            assert!(text.ends_with('\n'), "{text}");
            line
        };
        // The standby says itself what is wrong with it, and of a machine
        // that is away the last figure says nothing.
        let mut machines = vec![
            machine("head-2", true, 0),
            machine("w-1", true, 1 << 20),
            machine("w-2", true, 1 << 30),
            machine("w-3", false, 0),
        ];
        let well = "A takeover needs 3 of the 5 machines; 4 are connected to this head.";
        assert_eq!(needs(&machines), well);
        machines[1].disk_free_bytes = 4096;
        assert_eq!(
            needs(&machines),
            format!("{well} The disk of w-1 is full: it may be unable to vote.")
        );
    }

    #[test]
    fn whoever_shuts_a_machine_out_is_told_what_the_other_head_would_do() {
        let said = |changed, lasts| render_lasts(changed, lasts);
        for changed in [Changed::ShutOut, Changed::LetIn] {
            assert_eq!(
                said(changed, Ok(true)),
                "It stays that way if the other head takes over."
            );
        }
        assert_eq!(
            said(Changed::ShutOut, Ok(false)),
            "The other head does not know yet: if it took over now, it would let the machine in. \
             Run this again to see whether it knows by then."
        );
        assert!(said(Changed::LetIn, Ok(false)).contains("it would still refuse the machine. "));
        // It is that head itself: what it knows is no help.
        assert!(said(Changed::HeadShutOut, Ok(true)).starts_with("It cannot take over any more; "));
        let not_yet = said(Changed::HeadShutOut, Ok(false));
        assert!(not_yet.starts_with("It might take over still, if it runs: "));
        for changed in [Changed::ShutOut, Changed::HeadShutOut, Changed::LetIn] {
            let gone = clusterd_core::error::Error::AgentGone;
            let said = said(changed, Err(gone));
            assert!(said.contains("could not be found out ("), "{said}");
        }
    }

    #[tokio::test]
    async fn nobody_is_shut_out_where_another_head_may_be_in_charge() {
        // Regression test: with its agent stopped, a head took down who was
        // shut out, said that it had been done, and had the list replaced by
        // the other head's as soon as it was back.
        let head = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        let own = tls::load_node_identity(head.path()).unwrap().node_id;
        let entry = |node_id, name: &str, addrs| clusterd_core::heads::HeadEntry {
            node_id,
            name: name.to_string(),
            addrs,
            eligible: true,
        };
        let state = |heads| HeadState {
            term: 1,
            list: Some(clusterd_core::heads::HeadList {
                term: 1,
                version: 4,
                active: own,
                heads,
                members: Vec::new(),
            }),
            ..HeadState::default()
        };
        let this = entry(own, "head-1", Vec::new());
        let addrs = vec!["head-2.lan:7700".to_string()];
        let other = entry(Uuid::now_v7(), "head-2", addrs);
        state(vec![this.clone(), other]).save(head.path()).unwrap();

        let list = config::revoked_path(head.path());
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        revocation::revoke(&list, a, "worker-1 (revoked 2026-12-18)").unwrap();
        for refused in [
            cmd_node_revoke(head.path(), &b.to_string(), None).await,
            cmd_node_unrevoke(head.path(), "worker-1").await,
        ] {
            let why = refused.unwrap_err().to_string();
            assert!(
                why.contains("does not answer")
                    && why.contains("head-2 (head-2.lan:7700) may be in charge"),
                "{why}"
            );
        }
        let entries = revocation::read(&list).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].node_id, a);

        // The other one is off the list by now: there is none but this.
        state(vec![this]).save(head.path()).unwrap();
        cmd_node_unrevoke(head.path(), "worker-1").await.unwrap();
        cmd_node_revoke(head.path(), &b.to_string(), None)
            .await
            .unwrap();
        let entries = revocation::read(&list).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].node_id, b);
    }

    #[tokio::test]
    async fn unrevoke_finds_a_node_by_the_name_it_was_revoked_under() {
        let head = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        let list = config::revoked_path(head.path());
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        revocation::revoke(&list, a, "worker-1 (revoked 2026-12-18)").unwrap();
        revocation::revoke(&list, b, "worker-12 (revoked 2026-12-18): retired").unwrap();

        // Not a prefix match: worker-1 is not worker-12.
        cmd_node_unrevoke(head.path(), "worker-1").await.unwrap();
        let left = revocation::read(&list).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].node_id, b);

        assert!(cmd_node_unrevoke(head.path(), "worker-1").await.is_err());
    }

    #[test]
    fn init_with_nothing_but_defaults_makes_a_head_named_after_the_machine() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("head");
        let args = InitArgs {
            node_name: None,
            role: RoleArg::Head,
            listen: None,
            head: None,
            cert_days: None,
            no_jobs: false,
            no_service: true,
        };
        cmd_init(&data_dir, args).unwrap();

        let config = Config::load(&data_dir).unwrap();
        assert_eq!(config.role, Role::Head);
        assert_eq!(
            config.listen_addr,
            Some("0.0.0.0:7700".parse().unwrap()),
            "every address, the default port"
        );
        // Whatever this machine is called, the name made of it is valid.
        assert!(config::validate_node_name(&config.node_name).is_ok());
        node_id_of(&data_dir);
    }

    #[test]
    fn data_directory_defaults_to_the_users_own() {
        // Read from the environment, so check the rule rather than the
        // result on this machine: an absolute path that ends in the name.
        let dir = default_data_dir();
        assert!(dir.ends_with("clusterd") || dir == Path::new("clusterd-data"));
        if std::env::var_os("HOME").is_some_and(|h| Path::new(&h).is_absolute()) {
            assert!(dir.is_absolute(), "{}", dir.display());
        }
    }

    #[test]
    fn command_line_is_well_formed_and_join_needs_only_a_host() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        let cli = Cli::try_parse_from(["clusterd", "join", "ann@worker-1"]).unwrap();
        match cli.command {
            Command::Join(args) => {
                assert_eq!(args.target, "ann@worker-1");
                assert!(args.node_name.is_none() && args.head_addr.is_none());
                assert!(!args.no_service);
            }
            _ => panic!("expected join"),
        }
        // And `init` needs nothing at all.
        let cli = Cli::try_parse_from(["clusterd", "init"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Init(InitArgs {
                role: RoleArg::Head,
                ..
            })
        ));
        // The plumbing command is there but not advertised.
        let help = Cli::command().render_help().to_string();
        assert!(
            help.contains("join") && !help.contains("internal"),
            "{help}"
        );
    }

    #[test]
    fn run_takes_a_command_and_everything_after_it_belongs_to_the_command() {
        let parse = |args: &[&str]| {
            let all = [&["clusterd", "run"], args].concat();
            match Cli::try_parse_from(all).map(|cli| cli.command) {
                Ok(Command::Run(args)) => Ok(args),
                Ok(_) => panic!("expected run"),
                Err(e) => Err(e.to_string()),
            }
        };

        // Nothing but a command: one processor, the default memory.
        let plain = parse(&["./sim"]).unwrap();
        assert_eq!(plain.command, ["./sim"]);
        assert_eq!(plain.cpus, 1);
        assert!(plain.mem.is_none() && plain.on.is_none() && plain.dir.is_none());
        assert!(!plain.follow && plain.env.is_empty());
        assert!(plain.copy.is_empty() && !plain.collect && plain.array.is_none());
        assert_eq!((plain.time_limit, plain.retry), (None, 0));

        // Options of the command are the command's, with or without `--`.
        let with_dashes = parse(&["--", "./sim", "--seed", "3", "-f"]).unwrap();
        assert_eq!(with_dashes.command, ["./sim", "--seed", "3", "-f"]);
        assert!(!with_dashes.follow);
        let without = parse(&["./sim", "--seed", "3", "--cpus", "9"]).unwrap();
        assert_eq!(without.command, ["./sim", "--seed", "3", "--cpus", "9"]);
        assert_eq!(
            without.cpus, 1,
            "an option after the command is not clusterd's"
        );

        let full = parse(&[
            "--cpus", "4", "--mem", "8G", "--on", "pi", "--dir", "/data", "-e", "A=1", "--env",
            "B=2", "-f", "--", "python3", "train.py",
        ])
        .unwrap();
        assert_eq!(full.cpus, 4);
        assert_eq!(full.mem, Some(8 << 30));
        assert_eq!(full.on.as_deref(), Some("pi"));
        assert_eq!(full.dir.as_deref(), Some(Path::new("/data")));
        assert_eq!(full.env, ["A=1", "B=2"]);
        assert!(full.follow);
        assert_eq!(full.command, ["python3", "train.py"]);

        // Files to send, each named by an option of its own, so that
        // what follows them is still the command.
        let with_files = parse(&[
            "--copy",
            "sim.py",
            "--copy",
            "data/.",
            "--time-limit",
            "2h",
            "--retry",
            "3",
            "--array",
            "1-20",
            "python3",
            "sim.py",
            "{}",
        ])
        .unwrap();
        assert_eq!(with_files.copy, ["sim.py", "data/."]);
        assert_eq!(with_files.time_limit, Some(7200));
        assert_eq!(with_files.retry, 3);
        assert_eq!(with_files.array, Some((1, 20)));
        assert_eq!(with_files.command, ["python3", "sim.py", "{}"]);
        assert!(parse(&["--collect", "./sim"]).unwrap().collect);

        // A service, moved sooner than by default.
        let feeder = parse(&["--service", "--move-after", "15s", "./feeder"]).unwrap();
        assert!(feeder.service);
        assert_eq!(feeder.move_after, Some(15));
        // It keeps running: no time limit, and no number of runs.
        assert!(parse(&["--service", "--time-limit", "1h", "./feeder"]).is_err());
        assert!(parse(&["--service", "--retry", "2", "./feeder"]).is_err());
        assert!(parse(&["--move-after", "soon", "./feeder"])
            .unwrap_err()
            .contains("not a length of time"));

        // A job has one directory: the one it is told, or one of its own.
        assert!(parse(&["--dir", "/data", "--copy", "x", "./sim"]).is_err());
        assert!(parse(&["--dir", "/data", "--collect", "./sim"]).is_err());
        // Many jobs cannot all be followed.
        assert!(parse(&["--array", "1-3", "--follow", "./sim"]).is_err());
        assert!(parse(&["--time-limit", "90", "./sim"])
            .unwrap_err()
            .contains("no unit"));
        assert!(parse(&["--array", "5", "./sim"]).is_err());

        // No command, a size without a unit, an option clusterd does not
        // have before the command: refused, with the reason.
        assert!(parse(&[]).is_err());
        assert!(parse(&["--cpus", "2"]).is_err());
        assert!(parse(&["--mem", "4", "./sim"])
            .unwrap_err()
            .contains("no unit"));
        assert!(parse(&["--seed", "3", "./sim"]).is_err());
    }

    #[test]
    fn the_other_job_commands_take_job_numbers() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|cli| cli.command);
        assert!(matches!(
            parse(&["clusterd", "jobs"]),
            Ok(Command::Jobs {
                job: None,
                all: false
            })
        ));
        assert!(matches!(
            parse(&["clusterd", "jobs", "12"]),
            Ok(Command::Jobs { job: Some(12), .. })
        ));
        assert!(matches!(
            parse(&["clusterd", "jobs", "--all"]),
            Ok(Command::Jobs { all: true, .. })
        ));
        assert!(matches!(
            parse(&["clusterd", "logs", "-f", "12"]),
            Ok(Command::Logs {
                job: 12,
                follow: true,
                previous: false
            })
        ));
        match parse(&["clusterd", "cancel", "3", "12-21"]) {
            Ok(Command::Cancel { jobs }) => assert_eq!(jobs, ["3", "12-21"]),
            _ => panic!("expected cancel"),
        }
        assert!(parse(&["clusterd", "cancel"]).is_err());
        assert!(matches!(
            parse(&["clusterd", "logs", "--previous", "12"]),
            Ok(Command::Logs {
                job: 12,
                previous: true,
                follow: false
            })
        ));
        assert!(parse(&["clusterd", "logs", "--previous", "--follow", "12"]).is_err());
        match parse(&["clusterd", "wait"]) {
            Ok(Command::Wait { jobs }) => assert!(jobs.is_empty(), "every job"),
            _ => panic!("expected wait"),
        }
        match parse(&["clusterd", "wait", "12-21", "30"]) {
            Ok(Command::Wait { jobs }) => assert_eq!(jobs, ["12-21", "30"]),
            _ => panic!("expected wait"),
        }
        match parse(&["clusterd", "fetch", "12", "--to", "results"]) {
            Ok(Command::Fetch { jobs, to }) => {
                assert_eq!(jobs, ["12"]);
                assert_eq!(to.as_deref(), Some(Path::new("results")));
            }
            _ => panic!("expected fetch"),
        }
        assert!(parse(&["clusterd", "fetch"]).is_err());
        assert!(parse(&["clusterd", "logs"]).is_err());
        assert!(parse(&["clusterd", "logs", "twelve"]).is_err());

        // What an agent starts for a job is there, and not advertised.
        assert!(matches!(
            parse(&["clusterd", "internal", "job-run", "/some/dir"]),
            Ok(Command::Internal {
                command: InternalCommand::JobRun { .. }
            })
        ));
        assert!(matches!(
            parse(&["clusterd", "internal", "job-probe"]),
            Ok(Command::Internal {
                command: InternalCommand::JobProbe
            })
        ));
        use clap::CommandFactory;
        let help = Cli::command().render_help().to_string();
        for command in ["run", "jobs", "logs", "wait", "fetch", "cancel"] {
            assert!(
                help.contains(&format!("\n  {command} ")),
                "{command}:\n{help}"
            );
        }
        assert!(help.contains("clusterd run -- COMMAND"), "{help}");
    }

    #[test]
    fn service_install_refuses_a_directory_with_no_node_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let err = cmd_service(dir.path(), ServiceCommand::Install).unwrap_err();
        assert!(format!("{err:#}").contains("clusterd init"), "{err:#}");
    }
}
