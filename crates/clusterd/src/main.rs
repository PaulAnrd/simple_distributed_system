mod join;
mod service;

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::prelude::*;
use uuid::Uuid;

use clusterd_core::config::{self, Config, Role};
use clusterd_core::identity::{self, write_secret, CertRole, PemPair, Validity};
use clusterd_core::nodes::NodeStatus;
use clusterd_core::{ipc, revocation, tls};

/// Shown under `clusterd --help`: the whole of ordinary use.
const QUICK_START: &str = "\
Quick start:
  clusterd init               on the machine that is to be the head
  clusterd join user@host     on the head, once for each other machine
  clusterd status             on the head, to see the cluster";

#[derive(Parser)]
#[command(
    name = "clusterd",
    version,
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
    /// Shut a machine out of the cluster, or let one back in
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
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
    },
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);

    match cli.command {
        Command::Init(args) => cmd_init(&data_dir, args),
        Command::Join(args) => join::cmd_join(&data_dir, args).await,
        Command::Service { command } => cmd_service(&data_dir, command),
        Command::Internal {
            command: InternalCommand::Join { node_name, head },
        } => join::cmd_internal_join(&data_dir, &node_name, &head).await,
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
        } => cmd_node_unrevoke(&data_dir, &node),
        Command::Status { ids } => cmd_status(&data_dir, ids).await,
    }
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
            print_installed(&service::install(data_dir)?);
        }
        ServiceCommand::Uninstall => {
            service::uninstall()?;
            println!(
                "The agent is stopped and will not start again. Its data in {} is untouched.",
                data_dir.display()
            );
        }
        ServiceCommand::Status => println!("{}", service::status()?),
    }
    Ok(())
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
                heartbeat_interval_secs: 3,
                heartbeat_timeout_secs: 15,
                // Written out even at its default, so that whoever opens
                // the file sees that the setting exists.
                cert_validity_days: Some(args.cert_days.unwrap_or(90)),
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
                heartbeat_interval_secs: 3,
                heartbeat_timeout_secs: 15,
                cert_validity_days: None,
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
                    Ok(installed) => print_installed(&installed),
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
    tokio::select! {
        // Only returns if the agent fails.
        result = clusterd_core::agent::run(data_dir) => result.map_err(Into::into),
        // Dropping the agent's future, which leaving this `select!` does,
        // closes its connections and removes its control socket.
        signal = shutdown_signal() => {
            tracing::info!("stopping clusterd agent on {}", signal?);
            Ok(())
        }
    }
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

/// Fails unless `data_dir` is a head's, which is where nodes are managed.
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
    ensure_head(data_dir)?;

    // By id, or by the name the running head knows the node under.
    let statuses = ipc::query_status(&config::uds_socket_path(data_dir)).await;
    let (node_id, name) = match node.parse::<Uuid>() {
        Ok(node_id) => {
            let name = statuses.ok().and_then(|statuses| {
                let status = statuses.into_iter().find(|s| s.node_id == node_id)?;
                Some(status.node_name)
            });
            (node_id, name)
        }
        Err(_) => {
            let statuses = statuses.with_context(|| {
                format!(
                    "'{node}' is not a node id, and looking it up as a name needs the head \
                     agent to be running"
                )
            })?;
            let matches: Vec<_> = statuses.iter().filter(|s| s.node_name == node).collect();
            match matches.as_slice() {
                [only] => (only.node_id, Some(only.node_name.clone())),
                [] => anyhow::bail!(
                    "the head knows no node named '{node}'; see `clusterd status --ids`, or \
                     give the node id"
                ),
                several => anyhow::bail!(
                    "{} nodes are named '{node}'; give the id of the one you mean:\n{}",
                    several.len(),
                    several
                        .iter()
                        .map(|s| format!("  {}", s.node_id))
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
    Ok(())
}

fn cmd_node_unrevoke(data_dir: &Path, node: &str) -> anyhow::Result<()> {
    ensure_head(data_dir)?;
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
    let statuses = ipc::query_status(&socket_path)
        .await
        .context("querying local agent for status")?;
    print!("{}", render_status(&statuses, ids));
    Ok(())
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
    table
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit_idx = 0;
    while value >= 1024.0 && unit_idx < UNITS.len() - 1 {
        value /= 1024.0;
        unit_idx += 1;
    }
    format!("{value:.1}{}", UNITS[unit_idx])
}

/// Logs go where someone will look for them. Run by hand in a terminal,
/// that is the terminal. Otherwise — started by systemd, or with its output
/// redirected — it is the journal where there is one, with standard error
/// as the fallback. Always standard error, never standard output, which
/// belongs to what a command prints (the status table).
fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let interactive = std::io::stderr().is_terminal();

    #[cfg(target_os = "linux")]
    if !interactive {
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
        }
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

        cmd_node_unrevoke(head.path(), &node_id.to_string()).unwrap();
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
        assert!(cmd_node_unrevoke(worker.path(), &id).is_err());

        assert!(!config::revoked_path(head.path()).exists());
        assert!(!config::revoked_path(worker.path()).exists());
    }

    #[test]
    fn unrevoke_finds_a_node_by_the_name_it_was_revoked_under() {
        let head = tempfile::tempdir().unwrap();
        cmd_init(head.path(), head_args()).unwrap();
        let list = config::revoked_path(head.path());
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        revocation::revoke(&list, a, "worker-1 (revoked 2026-12-18)").unwrap();
        revocation::revoke(&list, b, "worker-12 (revoked 2026-12-18): retired").unwrap();

        // Not a prefix match: worker-1 is not worker-12.
        cmd_node_unrevoke(head.path(), "worker-1").unwrap();
        let left = revocation::read(&list).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].node_id, b);

        assert!(cmd_node_unrevoke(head.path(), "worker-1").is_err());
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
    fn service_install_refuses_a_directory_with_no_node_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let err = cmd_service(dir.path(), ServiceCommand::Install).unwrap_err();
        assert!(format!("{err:#}").contains("clusterd init"), "{err:#}");
    }
}
