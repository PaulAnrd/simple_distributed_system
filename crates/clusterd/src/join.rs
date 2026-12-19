//! `clusterd join [user@]host`: makes another machine a worker of this
//! cluster, in one command run on the head.
//!
//! Everything on the other machine is done over the operator's own `ssh`,
//! as the operator: no agent has to be there first, nothing of ours is
//! reimplemented, and whatever lets the operator log in to that machine —
//! keys, an agent, a password, a jump host in `~/.ssh/config` — works
//! here too. No step needs root.
//!
//! 1. Look at the machine: its system, its name, and the address at which
//!    it sees this head (taken from the SSH connection itself, so nobody
//!    has to type it).
//! 2. Put the `clusterd` executable there.
//! 3. Enrol it (see `clusterd_core::enroll`): it generates a key, this head
//!    issues a certificate for it, it writes its files. Its private key
//!    never leaves it. It then tries a handshake with this head, so that a
//!    closed firewall is found now, with its remedy, and not later as a
//!    worker that never appears.
//! 4. Install and start the agent as a service there.
//! 5. Wait until the new worker shows up in this head's status.
//!
//! Run again on a machine that already is a worker, it does the same and
//! the machine keeps its identity. That makes `join` the repair for a
//! worker whose certificate ran out, and the way to bring one up to this
//! head's version of clusterd.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::Context;
use uuid::Uuid;

use clusterd_core::config::{self, Config, Role};
use clusterd_core::{agent, enroll, identity, ipc};

/// Where the executable lives on a joined machine, as the remote shell
/// spells it. The same place `clusterd service install` uses.
const REMOTE_BINARY: &str = "\"$HOME/.local/bin/clusterd\"";

/// How long to wait for a new worker to appear in this head's status.
const APPEARANCE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(clap::Args)]
pub struct JoinArgs {
    /// The machine to add, as you would give it to ssh: host or user@host.
    pub target: String,
    /// Name for the new worker. Default: that machine's host name.
    #[arg(long)]
    pub node_name: Option<String>,
    /// Address at which that machine reaches this head, as HOST:PORT.
    /// Default: the address its SSH connection comes from, with this
    /// head's port.
    #[arg(long)]
    pub head_addr: Option<String>,
    /// A clusterd executable built for that machine. Needed only if it is
    /// a different kind of machine than this one (another processor
    /// architecture or operating system).
    #[arg(long)]
    pub binary: Option<PathBuf>,
    /// Set the machine up but do not start an agent on it.
    #[arg(long)]
    pub no_service: bool,
    /// An option to pass to ssh as `-o OPTION`, e.g. `Port=2222`. May be
    /// given several times. Anything in ~/.ssh/config applies as well.
    #[arg(long = "ssh-option", value_name = "OPTION")]
    pub ssh_options: Vec<String>,
}

/// An SSH destination, with one authenticated connection shared by every
/// command sent to it — so that a password, if there is one, is asked for
/// once.
struct Ssh {
    target: String,
    options: Vec<String>,
    /// Directory of the shared connection's control socket, if sharing
    /// could be set up.
    control_dir: Option<PathBuf>,
}

impl Ssh {
    fn new(target: &str, extra_options: &[String]) -> anyhow::Result<Self> {
        // The target is handed to ssh as an argument; make sure it cannot
        // be taken for an option, or for more than one argument.
        anyhow::ensure!(
            !target.is_empty()
                && !target.starts_with('-')
                && !target.chars().any(|c| c.is_whitespace() || c.is_control()),
            "{target:?} is not a host: give it as you would to ssh, e.g. worker-1 or \
             ann@192.168.1.20"
        );
        let control_dir = Self::create_control_dir();
        let mut options = Vec::new();
        if let Some(dir) = &control_dir {
            options.extend([
                "-o".to_string(),
                "ControlMaster=auto".to_string(),
                "-o".to_string(),
                format!("ControlPath={}", dir.join("s").display()),
                "-o".to_string(),
                "ControlPersist=60".to_string(),
            ]);
        }
        for option in extra_options {
            options.extend(["-o".to_string(), option.clone()]);
        }
        Ok(Self {
            target: target.to_string(),
            options,
            control_dir,
        })
    }

    /// A directory only this user can enter, with a short path: a control
    /// socket's path is limited to about a hundred bytes.
    fn create_control_dir() -> Option<PathBuf> {
        use std::os::unix::fs::DirBuilderExt;

        let dir = PathBuf::from(format!("/tmp/clusterd-join-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .ok()
            .map(|()| dir)
    }

    /// `ssh` set up to run `script` on the target, through `sh` whatever
    /// the user's login shell is.
    fn command(&self, script: &str) -> Command {
        debug_assert!(
            !script.contains('\''),
            "scripts are wrapped in single quotes"
        );
        let mut command = Command::new("ssh");
        command
            .args(&self.options)
            .arg("--")
            .arg(&self.target)
            .arg(format!("sh -c '{script}'"));
        command
    }

    /// Runs `script` on the target, feeding it `stdin`, and returns what
    /// it printed. Fails with what it wrote to standard error.
    fn run(&self, script: &str, stdin: Option<&[u8]>) -> anyhow::Result<String> {
        let mut child = self
            .command(script)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting ssh (is it installed?)")?;
        if let Some(input) = stdin {
            // Dropped at the end of the statement, which closes the pipe.
            let _ = child.stdin.take().expect("piped").write_all(input);
        }
        let output = child.wait_with_output().context("waiting for ssh")?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        // When the other side's clusterd is what failed, its message
        // starts with the "Error: " every command's failure does.
        anyhow::ensure!(
            output.status.success(),
            "{}",
            stderr.trim().trim_start_matches("Error: ")
        );
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl Drop for Ssh {
    fn drop(&mut self) {
        if let Some(dir) = &self.control_dir {
            // Close the shared connection rather than leave it to time out.
            let _ = Command::new("ssh")
                .args(&self.options)
                .args(["-O", "exit", "--"])
                .arg(&self.target)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Quotes `value` for the remote shell. Only what `join` itself validated
/// reaches this, so anything surprising is a bug to stop at.
fn sh_quote(value: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\'' | '"' | '\\' | '$' | '`')),
        "{value:?} cannot be passed to the other machine"
    );
    Ok(format!("\"{value}\""))
}

/// What the first look at the other machine found.
#[derive(Debug, PartialEq)]
struct Probe {
    /// Operating system and processor, in the words Rust uses for them.
    platform: (String, String),
    /// Its own name for itself.
    host: String,
    /// The address this head's SSH connection arrived from.
    head_ip: Option<IpAddr>,
    /// Output of `clusterd --version` there, if it has one installed.
    installed_version: Option<String>,
}

const PROBE_SCRIPT: &str = "echo os=$(uname -s); echo arch=$(uname -m); echo host=$(uname -n); \
     echo conn=$SSH_CONNECTION; \
     if [ -x \"$HOME/.local/bin/clusterd\" ]; then \
     echo have=$(\"$HOME/.local/bin/clusterd\" --version 2>/dev/null); fi";

impl Probe {
    fn parse(output: &str) -> anyhow::Result<Self> {
        // Only the lines the script printed count; a login shell may have
        // printed others around them.
        let fields: HashMap<&str, &str> = output
            .lines()
            .filter_map(|line| line.trim().split_once('='))
            .collect();
        let field = |name: &str| fields.get(name).copied().unwrap_or("").trim();
        anyhow::ensure!(
            !field("os").is_empty() && !field("arch").is_empty(),
            "the other machine did not answer as expected (got {output:?})"
        );
        Ok(Self {
            platform: normalise_platform(field("os"), field("arch")),
            host: field("host").to_string(),
            // SSH_CONNECTION is "client-ip client-port server-ip server-port".
            head_ip: field("conn")
                .split_whitespace()
                .next()
                .and_then(|ip| ip.parse().ok()),
            installed_version: Some(field("have").to_string()).filter(|v| !v.is_empty()),
        })
    }
}

/// Maps what `uname` prints to the names in `std::env::consts`.
fn normalise_platform(os: &str, arch: &str) -> (String, String) {
    let os = match os {
        "Linux" => "linux",
        "Darwin" => "macos",
        other => other,
    };
    let arch = match arch {
        "arm64" | "aarch64" => "aarch64",
        "amd64" | "x86_64" => "x86_64",
        other => other,
    };
    (os.to_string(), arch.to_string())
}

fn this_platform() -> (String, String) {
    (
        std::env::consts::OS.to_string(),
        std::env::consts::ARCH.to_string(),
    )
}

/// Turns a host name into a node name: the first label, with anything a
/// node name may not contain replaced.
pub fn node_name_from_host(host: &str) -> String {
    let label = host.split('.').next().unwrap_or("");
    let name: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    if name.is_empty() {
        "node".to_string()
    } else {
        name
    }
}

/// What this program reports as its version, which is what a copy of it on
/// another machine must report too.
fn own_version() -> String {
    format!("clusterd {}", env!("CARGO_PKG_VERSION"))
}

/// Puts a `clusterd` that runs on the other machine in place there.
fn install_binary(ssh: &Ssh, probe: &Probe, given: Option<&Path>) -> anyhow::Result<()> {
    let source = match given {
        Some(path) => Some(path.to_path_buf()),
        None if probe.platform == this_platform() => {
            Some(std::env::current_exe().context("finding this executable")?)
        }
        None => None,
    };
    let Some(source) = source else {
        // Another kind of machine, and no executable for it was given. If
        // it already has this version, that will do.
        anyhow::ensure!(
            probe.installed_version.as_deref() == Some(&own_version()),
            "{} is a {} {} machine and this head is {} {}, so this head's executable does not \
             run there. Build clusterd on a machine like that one and pass it with \
             --binary PATH",
            ssh.target,
            probe.platform.0,
            probe.platform.1,
            this_platform().0,
            this_platform().1
        );
        return Ok(());
    };

    let bytes = std::fs::read(&source).with_context(|| format!("reading {}", source.display()))?;
    // Under another name first, then renamed over: that works even while
    // an agent is running from the old file.
    ssh.run(
        "mkdir -p \"$HOME/.local/bin\" && cat > \"$HOME/.local/bin/clusterd.new\" && \
         chmod 755 \"$HOME/.local/bin/clusterd.new\" && \
         mv \"$HOME/.local/bin/clusterd.new\" \"$HOME/.local/bin/clusterd\"",
        Some(&bytes),
    )
    .context("copying the clusterd executable")?;

    // It has to run there, and be this version. A wrong architecture or
    // an older C library shows up here, in the other machine's own words.
    let reported = ssh
        .run(&format!("{REMOTE_BINARY} --version 2>&1 || true"), None)?
        .trim()
        .to_string();
    anyhow::ensure!(
        reported == own_version(),
        "the executable copied to {} does not run there as expected. It should report \
         `{}` and reports: {reported}\n\
         If that machine is of another kind than the one the executable was built on, build \
         clusterd on a machine like it and pass that executable with --binary PATH",
        ssh.target,
        own_version()
    );
    Ok(())
}

/// How the other machine's half of the enrolment ended.
#[derive(Debug, PartialEq)]
struct Joined {
    node_id: Uuid,
    head_reachable: Result<(), String>,
}

impl Joined {
    /// Parses the line `clusterd internal join` prints when it is done.
    fn parse(output: &str) -> Option<Self> {
        let line = output
            .lines()
            .find_map(|line| line.trim().strip_prefix("clusterd-joined "))?;
        let mut words = line.splitn(3, ' ');
        let node_id = words.next()?.parse().ok()?;
        let head_reachable = match words.next()? {
            "reachable" => Ok(()),
            "unreachable" => Err(words.next().unwrap_or("").to_string()),
            _ => return None,
        };
        Some(Self {
            node_id,
            head_reachable,
        })
    }
}

/// Runs the enrolment exchange with the other machine: its request comes
/// in on the command's output, this head's answer goes out on its input.
fn enrol(
    ssh: &Ssh,
    data_dir: &Path,
    node_name: &str,
    head_addr: &str,
) -> anyhow::Result<(enroll::Issued, Joined)> {
    let script = format!(
        "{REMOTE_BINARY} internal join --node-name {} --head {}",
        sh_quote(node_name)?,
        sh_quote(head_addr)?
    );
    let mut child = ssh
        .command(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting ssh")?;
    let mut stdin = child.stdin.take().expect("piped");
    let mut stdout = BufReader::new(child.stdout.take().expect("piped"));
    let mut stderr = child.stderr.take().expect("piped");
    // What the other machine said went wrong, once it has stopped.
    let mut failure = |child: &mut std::process::Child| {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        let _ = child.wait();
        text.trim().trim_start_matches("Error: ").to_string()
    };

    let mut request = String::new();
    stdout.read_line(&mut request).context("reading from ssh")?;
    if request.trim().is_empty() {
        drop(stdin);
        anyhow::bail!("{}", failure(&mut child));
    }
    let issued = match enroll::issue(data_dir, node_name, request.trim()) {
        Ok(issued) => issued,
        Err(e) => {
            // Closing its input without an answer makes the other side
            // give up, having written nothing.
            drop(stdin);
            let _ = failure(&mut child);
            return Err(e.into());
        }
    };
    stdin
        .write_all(issued.response.as_bytes())
        .context("sending the certificate")?;
    drop(stdin);

    let mut rest = String::new();
    stdout
        .read_to_string(&mut rest)
        .context("reading from ssh")?;
    match Joined::parse(&rest) {
        Some(joined) => {
            let _ = child.wait();
            Ok((issued, joined))
        }
        None => anyhow::bail!("{}", failure(&mut child)),
    }
}

pub async fn cmd_join(data_dir: &Path, args: JoinArgs) -> anyhow::Result<()> {
    let config = Config::load(data_dir).with_context(|| {
        format!(
            "{} is not an initialised head; run `clusterd init` here first",
            data_dir.display()
        )
    })?;
    anyhow::ensure!(
        config.role == Role::Head,
        "'{}' is a worker; machines are added from the head ({})",
        config.node_name,
        config.head_addr.as_deref().unwrap_or("address unknown")
    );
    let port = config
        .listen_addr
        .expect("validated by Config::load")
        .port();
    if let Some(name) = &args.node_name {
        config::validate_node_name(name)?;
    }
    if let Some(addr) = &args.head_addr {
        config::validate_head_addr(addr)?;
    }

    let ssh = Ssh::new(&args.target, &args.ssh_options)?;
    println!("Joining {} to this cluster.", args.target);

    // 1. Look at the machine.
    let probe = Probe::parse(
        &ssh.run(PROBE_SCRIPT, None)
            .with_context(|| format!("connecting to {} over SSH", args.target))?,
    )?;
    let node_name = args
        .node_name
        .unwrap_or_else(|| node_name_from_host(&probe.host));
    let head_addr = match args.head_addr {
        Some(addr) => addr,
        None => {
            let ip = probe.head_ip.with_context(|| {
                format!(
                    "{} did not say which address this connection comes from; give the \
                     address at which it reaches this head with --head-addr HOST:{port}",
                    args.target
                )
            })?;
            SocketAddr::new(ip, port).to_string()
        }
    };
    println!(
        "  {} is a {} {} machine; it will be '{node_name}' and reach this head at {head_addr}",
        args.target, probe.platform.0, probe.platform.1
    );

    // 2. The executable.
    install_binary(&ssh, &probe, args.binary.as_deref())?;
    println!("  installed {}", own_version());

    // 3. Enrol it.
    let (issued, joined) = enrol(&ssh, data_dir, &node_name, &head_addr)?;
    println!(
        "  {} as node {}; its certificate is valid until {} and renews by itself",
        if issued.rejoined {
            "enrolled again"
        } else {
            "enrolled"
        },
        issued.node_id,
        identity::date_of(issued.validity.not_after)
    );
    // Whether this head's own agent is there to be connected to. If it is
    // not, that — and not anything about the other machine — is why the
    // other machine could not reach it just now.
    let socket = config::uds_socket_path(data_dir);
    let head_running = ipc::query_status(&socket).await.is_ok();
    let problem = match &joined.head_reachable {
        Err(why) if head_running => Some(connection_problem(
            why,
            &args.target,
            &head_addr,
            port,
            !args.no_service,
        )),
        _ => None,
    };

    // 4. The service.
    if args.no_service {
        println!("  no agent started, as asked. To start one there: clusterd service install");
        if let Some(problem) = problem {
            println!("\nWarning: {problem}");
        }
        return Ok(());
    }
    match ssh.run(&format!("{REMOTE_BINARY} service install"), None) {
        Ok(output) => {
            for line in output.lines().filter(|line| !line.trim().is_empty()) {
                println!("  {}", line.trim());
            }
        }
        Err(e) => {
            println!(
                "\n'{node_name}' is set up, but no agent could be started on it as a service:\n\
                 {e:#}\n\
                 Start one there yourself: ~/.local/bin/clusterd agent run"
            );
            return Ok(());
        }
    }

    // The agent there has been started, or restarted, by now: anything
    // heard from the machine after this instant comes from that agent.
    let agent_started = Instant::now();

    // 5. See it arrive.
    if !head_running {
        println!(
            "\n'{node_name}' is set up and its agent is running. This head's own agent is \
             not running, so nothing can connect yet: start it with `clusterd service \
             install`, then see `clusterd status`."
        );
        return Ok(());
    }
    if let Some(problem) = problem {
        // No point in waiting for what was just seen to fail.
        anyhow::bail!("'{node_name}' is set up and its agent is running, but: {problem}");
    }
    let deadline = Instant::now() + APPEARANCE_TIMEOUT;
    loop {
        let statuses = ipc::query_status(&socket).await.unwrap_or_default();
        // Up, and heard from since its agent was (re)started: a machine
        // that is joined again was up before, on the strength of its old
        // agent's heartbeats, and that proves nothing about the new one.
        let arrived = |s: &clusterd_core::nodes::NodeStatus| {
            s.node_id == issued.node_id
                && s.up
                && Duration::from_secs(s.last_seen_secs_ago) < agent_started.elapsed()
        };
        if statuses.iter().any(arrived) {
            let up = statuses.iter().filter(|s| s.up).count();
            println!(
                "\n'{node_name}' has joined: {up} of {} machines are up. See `clusterd status`.",
                statuses.len()
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // It could reach this head a moment ago and has not appeared since.
    // Its own log is where the reason is; fetch it rather than ask the
    // operator to.
    let log = ssh
        .run(
            "journalctl -t clusterd -n 8 --no-pager -o cat 2>/dev/null",
            None,
        )
        .unwrap_or_default();
    anyhow::bail!(
        "'{node_name}' is set up and its agent is running, but it has not appeared in this \
         head's status within {}s. {}",
        APPEARANCE_TIMEOUT.as_secs(),
        if log.trim().is_empty() {
            format!(
                "Its log says why: ssh {} journalctl -t clusterd -n 20",
                args.target
            )
        } else {
            format!("The last lines of its log:\n{}", indent(&log))
        }
    )
}

fn indent(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| format!("  {}", line.trim()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Explains, to the operator, why the machine just enrolled could not
/// complete a handshake with this head, and what to do about it. `why` is
/// that machine's own account of the attempt.
fn connection_problem(
    why: &str,
    target: &str,
    head_addr: &str,
    port: u16,
    agent_running: bool,
) -> String {
    let afterwards = if agent_running {
        "Its agent keeps trying, so it will then join by itself: there is no need to run \
         this command again."
    } else {
        "Then start its agent."
    };
    let lower = why.to_lowercase();
    let advice = if lower.contains("not completed") || lower.contains("timed out") {
        // The connection is swallowed rather than refused: a firewall.
        format!(
            "Something between the two machines drops the connection, which is what a \
             firewall on this head does. Open port {port} here (on Ubuntu: `sudo ufw allow \
             {port}/tcp`; on macOS: allow incoming connections to clusterd in the firewall \
             settings). {afterwards}"
        )
    } else if lower.contains("refused")
        || lower.contains("unreachable")
        || lower.contains("no route")
        || lower.contains("resolve")
        || lower.contains("lookup")
    {
        format!(
            "Nothing answers there. If this head has several addresses, {target} may need \
             another one: run this command again with --head-addr HOST:{port}."
        )
    } else {
        // The head answered, and said no; its reason is in `why`.
        String::new()
    };
    format!("from {target}, this head cannot be joined at {head_addr}: {why}.\n{advice}")
        .trim_end()
        .to_string()
}

/// How long the other machine gives its trial handshake with the head.
const HEAD_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// The other machine's half of `clusterd join`, run there over SSH by the
/// head: prints a request on standard output, reads the head's answer
/// from standard input, writes this machine's files, and reports whether
/// it can now complete a handshake with the head.
pub async fn cmd_internal_join(
    data_dir: &Path,
    node_name: &str,
    head_addr: &str,
) -> anyhow::Result<()> {
    let (pending, request) = enroll::begin(data_dir, node_name, head_addr)?;
    println!("{request}");
    std::io::stdout().flush()?;

    let mut response = String::new();
    std::io::stdin().read_to_string(&mut response)?;
    anyhow::ensure!(
        !response.trim().is_empty(),
        "the head sent no certificate; nothing was changed on this machine"
    );
    let enrolled = pending.complete(&response)?;
    match agent::check_head(data_dir, HEAD_CHECK_TIMEOUT).await {
        Ok(()) => println!("clusterd-joined {} reachable", enrolled.node_id),
        Err(e) => println!(
            "clusterd-joined {} unreachable {}",
            enrolled.node_id,
            e.chain().to_string().replace(['\n', '\r'], " ")
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_output_is_read_whatever_surrounds_it() {
        // As a machine with a chatty login shell might answer.
        let output = "Welcome to Ubuntu!\n\
                      os=Linux\narch=aarch64\nhost=pi.attlocal.net\n\
                      conn=192.168.1.124 63677 192.168.1.188 22\n\
                      have=clusterd 0.1.0\nbye\n";
        assert_eq!(
            Probe::parse(output).unwrap(),
            Probe {
                platform: ("linux".to_string(), "aarch64".to_string()),
                host: "pi.attlocal.net".to_string(),
                head_ip: Some("192.168.1.124".parse().unwrap()),
                installed_version: Some("clusterd 0.1.0".to_string()),
            }
        );
    }

    #[test]
    fn probe_copes_with_what_may_be_missing() {
        let probe = Probe::parse("os=Darwin\narch=arm64\nhost=\nconn=\n").unwrap();
        assert_eq!(probe.platform, ("macos".to_string(), "aarch64".to_string()));
        assert_eq!(probe.head_ip, None);
        assert_eq!(probe.installed_version, None);

        let v6 = Probe::parse("os=Linux\narch=x86_64\nconn=fe80::1 5 fe80::2 22\n").unwrap();
        assert_eq!(v6.head_ip, Some("fe80::1".parse().unwrap()));
        // Which then becomes an address a worker can be given.
        let addr = SocketAddr::new(v6.head_ip.unwrap(), 7700).to_string();
        assert_eq!(addr, "[fe80::1]:7700");
        assert!(config::validate_head_addr(&addr).is_ok());

        assert!(Probe::parse("").is_err());
        assert!(Probe::parse("command not found\n").is_err());
    }

    #[test]
    fn platforms_are_compared_in_one_vocabulary() {
        let same = |os: &str, arch: &str, expected: (&str, &str)| {
            assert_eq!(
                normalise_platform(os, arch),
                (expected.0.to_string(), expected.1.to_string())
            )
        };
        same("Linux", "aarch64", ("linux", "aarch64"));
        same("Linux", "arm64", ("linux", "aarch64"));
        same("Linux", "x86_64", ("linux", "x86_64"));
        same("Linux", "amd64", ("linux", "x86_64"));
        same("Darwin", "arm64", ("macos", "aarch64"));
        same("FreeBSD", "riscv64", ("FreeBSD", "riscv64"));
        // And this machine's own, from the compiler, is in that vocabulary.
        let (os, arch) = this_platform();
        assert_eq!(normalise_platform(&os, &arch), (os.clone(), arch.clone()));
    }

    #[test]
    fn host_names_become_valid_node_names() {
        for (host, name) in [
            ("pi", "pi"),
            ("pi.attlocal.net", "pi"),
            ("Worker_3", "Worker_3"),
            ("my host!", "my-host-"),
            ("", "node"),
            (".local", "node"),
        ] {
            let derived = node_name_from_host(host);
            assert_eq!(derived, name, "{host:?}");
            assert!(config::validate_node_name(&derived).is_ok(), "{derived:?}");
        }
        assert_eq!(node_name_from_host(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn only_plain_values_are_passed_to_the_remote_shell() {
        assert_eq!(sh_quote("worker-1").unwrap(), "\"worker-1\"");
        assert_eq!(sh_quote("[fe80::1]:7700").unwrap(), "\"[fe80::1]:7700\"");
        for dangerous in ["a'b", "a\"b", "$(reboot)", "`reboot`", "a\\b", "a\nb"] {
            assert!(sh_quote(dangerous).is_err(), "{dangerous:?}");
        }
    }

    #[test]
    fn target_cannot_be_mistaken_for_an_ssh_option() {
        for bad in ["", "-oProxyCommand=evil", "a b", "host\n"] {
            assert!(Ssh::new(bad, &[]).is_err(), "{bad:?}");
        }
        let ssh = Ssh::new("ann@worker-1", &["Port=2222".to_string()]).unwrap();
        let command = ssh.command("true");
        let args: Vec<_> = command.get_args().map(|a| a.to_string_lossy()).collect();
        // Options first, then `--`, then the target as one argument.
        let dashes = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(args[dashes + 1], "ann@worker-1");
        assert_eq!(args[dashes + 2], "sh -c 'true'");
        assert!(args[..dashes].windows(2).any(|w| w == ["-o", "Port=2222"]));
    }

    #[test]
    fn remote_scripts_survive_being_wrapped_in_single_quotes() {
        assert!(!PROBE_SCRIPT.contains('\''));
        assert!(!REMOTE_BINARY.contains('\''));
    }

    #[test]
    fn final_line_of_the_other_side_is_parsed() {
        let id = Uuid::now_v7();
        assert_eq!(
            Joined::parse(&format!("clusterd-joined {id} reachable\n")),
            Some(Joined {
                node_id: id,
                head_reachable: Ok(())
            })
        );
        assert_eq!(
            Joined::parse(&format!(
                "noise\nclusterd-joined {id} unreachable Connection refused (os error 111)\n"
            )),
            Some(Joined {
                node_id: id,
                head_reachable: Err("Connection refused (os error 111)".to_string())
            })
        );
        for bad in [
            "",
            "clusterd-joined",
            "clusterd-joined x reachable",
            "done\n",
        ] {
            assert_eq!(Joined::parse(bad), None, "{bad:?}");
        }
    }

    /// The two halves of `join` as they run on the two machines, joined
    /// here by a pair of pipes instead of an SSH connection.
    #[test]
    fn both_halves_of_the_enrolment_agree() {
        use clusterd_core::identity::{CertRole, Validity};

        // A head, as `clusterd init` leaves it.
        let head = tempfile::tempdir().unwrap();
        let ca = identity::generate_ca().unwrap();
        let own = identity::issue_node_cert(
            &ca,
            "head-1",
            Uuid::now_v7(),
            CertRole::Head,
            Validity::starting_now(identity::DEFAULT_CERT_LIFETIME),
        )
        .unwrap();
        for (path, text) in [
            (config::ca_cert_path(head.path()), &ca.cert_pem),
            (config::ca_key_path(head.path()), &ca.key_pem),
            (config::node_cert_path(head.path()), &own.cert_pem),
            (config::node_key_path(head.path()), &own.key_pem),
        ] {
            std::fs::write(path, text).unwrap();
        }
        Config {
            node_name: "head-1".to_string(),
            role: Role::Head,
            listen_addr: Some("127.0.0.1:7700".parse().unwrap()),
            head_addr: None,
            heartbeat_interval_secs: 3,
            heartbeat_timeout_secs: 15,
            cert_validity_days: None,
        }
        .save(head.path())
        .unwrap();

        let worker = tempfile::tempdir().unwrap();
        let (pending, request) = enroll::begin(worker.path(), "worker-1", "127.0.0.1:1").unwrap();
        let issued = enroll::issue(head.path(), "worker-1", &request).unwrap();
        let enrolled = pending.complete(&issued.response).unwrap();
        assert_eq!(enrolled.node_id, issued.node_id);
        assert!(Config::load(worker.path()).is_ok());
    }

    #[test]
    fn a_failed_handshake_is_explained_by_what_it_looked_like() {
        let explain = |why: &str, agent_running: bool| {
            connection_problem(why, "ann@w1", "192.168.1.10:7700", 7700, agent_running)
        };

        // Swallowed: a firewall. Once it is open the worker joins by itself.
        let dropped = explain("handshake not completed within 5s", true);
        assert!(dropped.contains("firewall") && dropped.contains("ufw allow 7700/tcp"));
        assert!(
            dropped.contains("no need to run this command again"),
            "{dropped}"
        );
        assert!(explain("io error: connection timed out", false).contains("start its agent"));

        // Refused or unroutable: the address.
        for why in [
            "io error: Connection refused (os error 111)",
            "io error: No route to host (os error 113)",
            "io error: Network is unreachable",
        ] {
            let text = explain(why, true);
            assert!(text.contains("--head-addr HOST:7700"), "{text}");
            assert!(!text.contains("firewall"), "{text}");
        }

        // The head said no: its reason stands on its own.
        let refused = explain("head rejected connection: this node has been revoked", true);
        assert!(
            refused.ends_with("this node has been revoked."),
            "{refused}"
        );
    }
}
