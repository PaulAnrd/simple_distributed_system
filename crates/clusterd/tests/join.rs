//! `clusterd join`, end to end, with the real executable on both sides.
//!
//! The one thing replaced is `ssh` itself: a stand-in on the `PATH` runs
//! the command it is given on this machine, as "another machine" whose
//! home directory is a temporary one. Everything else is what happens for
//! real — the probe, the copy of the executable, the enrolment exchange
//! over the command's input and output, and then real agents connecting
//! to each other over TLS.
//!
//! The service step is left out (`--no-service`): it would install a
//! service on whatever machine runs the tests.

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const CLUSTERD: &str = env!("CARGO_BIN_EXE_clusterd");

/// The stand-in for `ssh`. It skips ssh's own options, drops the target,
/// and runs the rest as a remote login shell would, with the environment
/// of the "other machine".
const FAKE_SSH: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -O) exit 0 ;;
    -o) shift 2 ;;
    --) shift; break ;;
    *) echo "fake ssh: unexpected option $1" >&2; exit 2 ;;
  esac
done
case "$1" in
  unreachable*) echo "ssh: connect to host $1 port 22: Connection refused" >&2; exit 255 ;;
esac
shift
exec env -u XDG_DATA_HOME -u CLUSTERD_DATA_DIR HOME="$FAKE_REMOTE_HOME" \
  SSH_CONNECTION="127.0.0.1 50000 127.0.0.1 22" sh -c "$*"
"#;

/// A head on localhost, a fake `ssh`, and somewhere to be "remote".
struct Lab {
    root: tempfile::TempDir,
    port: u16,
    agents: Vec<Child>,
}

impl Lab {
    fn new() -> Self {
        // Under /tmp rather than the default temporary directory, which on
        // macOS is deep enough to push a control socket's path over the
        // limit for Unix sockets.
        let root = tempfile::Builder::new()
            .prefix("cj")
            .tempdir_in("/tmp")
            .unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let ssh = bin.join("ssh");
        std::fs::write(&ssh, FAKE_SSH).unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();

        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let lab = Self {
            root,
            port,
            agents: Vec::new(),
        };
        let init = lab.clusterd(
            &lab.head_dir(),
            &[
                "init",
                "--node-name",
                "head-1",
                "--listen",
                &format!("127.0.0.1:{port}"),
                "--no-service",
            ],
        );
        assert!(init.status.success(), "{}", text(&init.stderr));
        lab
    }

    fn head_dir(&self) -> PathBuf {
        self.root.path().join("head")
    }

    /// Home directory of the "other machine" called `name`.
    fn remote_home(&self, name: &str) -> PathBuf {
        let home = self.root.path().join("remote").join(name);
        std::fs::create_dir_all(&home).unwrap();
        home
    }

    fn remote_data_dir(&self, name: &str) -> PathBuf {
        self.remote_home(name).join(".local/share/clusterd")
    }

    fn remote_binary(&self, name: &str) -> PathBuf {
        self.remote_home(name).join(".local/bin/clusterd")
    }

    /// Runs `clusterd` on the head's data directory.
    fn clusterd(&self, data_dir: &Path, args: &[&str]) -> Output {
        Command::new(CLUSTERD)
            .arg("--data-dir")
            .arg(data_dir)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Runs `clusterd join` from the head, towards the machine `name`.
    fn join(&self, name: &str, extra: &[&str]) -> Output {
        let path = format!(
            "{}:{}",
            self.root.path().join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        Command::new(CLUSTERD)
            .arg("--data-dir")
            .arg(self.head_dir())
            .args(["join", name, "--no-service"])
            .args(extra)
            .env("PATH", path)
            .env("FAKE_REMOTE_HOME", self.remote_home(name))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Starts an agent as a plain process; stopped when the lab is dropped.
    fn start_agent(&mut self, binary: &Path, data_dir: &Path) {
        let agent = Command::new(binary)
            .arg("--data-dir")
            .arg(data_dir)
            .args(["agent", "run"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.agents.push(agent);
    }

    fn status(&self) -> String {
        text(&self.clusterd(&self.head_dir(), &["status", "--ids"]).stdout)
    }

    /// Waits until the head's status has a line for `name` saying `state`.
    fn wait_for(&self, name: &str, state: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let status = self.status();
            let line = status.lines().find(|line| {
                let mut words = line.split_whitespace();
                words.next() == Some(name) && words.next() == Some(state)
            });
            if let Some(line) = line {
                return line.to_string();
            }
            assert!(
                Instant::now() < deadline,
                "{name} never became {state}; status:\n{status}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for agent in &mut self.agents {
            let _ = agent.kill();
            let _ = agent.wait();
        }
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn node_id_in(status_line: &str) -> &str {
    status_line.split_whitespace().last().unwrap()
}

#[test]
fn join_turns_a_bare_machine_into_a_worker_that_connects() {
    let mut lab = Lab::new();
    lab.start_agent(Path::new(CLUSTERD), &lab.head_dir());
    lab.wait_for("head-1", "up");

    // One command, one argument beyond the host: nothing about addresses,
    // certificates or directories.
    let joined = lab.join("worker-a", &["--node-name", "worker-a"]);
    let out = text(&joined.stdout);
    assert!(joined.status.success(), "{out}\n{}", text(&joined.stderr));
    // The head's address was taken from the SSH connection.
    assert!(
        out.contains(&format!("reach this head at 127.0.0.1:{}", lab.port)),
        "{out}"
    );
    assert!(out.contains("enrolled as node"), "{out}");

    // The other machine now has the executable and a complete identity,
    // readable by its owner only.
    let data_dir = lab.remote_data_dir("worker-a");
    let mut files: Vec<String> = std::fs::read_dir(&data_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, ["ca.crt", "config.toml", "node.crt", "node.key"]);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&data_dir), 0o700);
    assert_eq!(mode(&data_dir.join("node.key")), 0o600);
    assert_eq!(mode(&lab.remote_binary("worker-a")), 0o755);
    // The head's CA key stayed where it belongs.
    assert!(!data_dir.join("ca.key").exists());

    // And an agent started there, from the copied executable, joins.
    lab.start_agent(&lab.remote_binary("worker-a"), &data_dir);
    let line = lab.wait_for("worker-a", "up");
    assert!(
        out.contains(node_id_in(&line)),
        "the id join announced: {out}"
    );
}

#[test]
fn joining_again_keeps_the_machine_the_same_node() {
    let mut lab = Lab::new();
    lab.start_agent(Path::new(CLUSTERD), &lab.head_dir());

    let first = lab.join("worker-b", &["--node-name", "worker-b"]);
    assert!(first.status.success(), "{}", text(&first.stderr));
    let data_dir = lab.remote_data_dir("worker-b");
    lab.start_agent(&lab.remote_binary("worker-b"), &data_dir);
    let before = lab.wait_for("worker-b", "up");
    let key_before = std::fs::read(data_dir.join("node.key")).unwrap();

    // Again: the repair for a worker whose certificate has run out.
    let again = lab.join("worker-b", &["--node-name", "worker-b"]);
    let out = text(&again.stdout);
    assert!(again.status.success(), "{out}\n{}", text(&again.stderr));
    assert!(out.contains("enrolled again as node"), "{out}");
    assert!(out.contains(node_id_in(&before)), "the same node id: {out}");
    assert_ne!(
        std::fs::read(data_dir.join("node.key")).unwrap(),
        key_before,
        "with a new key"
    );
    // One row, not two.
    let rows = lab
        .status()
        .lines()
        .filter(|line| line.starts_with("worker-b "))
        .count();
    assert_eq!(rows, 1);
}

#[test]
fn join_names_the_worker_after_the_machine_unless_told_otherwise() {
    let lab = Lab::new();
    let joined = lab.join("worker-c", &[]);
    assert!(joined.status.success(), "{}", text(&joined.stderr));
    // The stand-in runs on this machine, so "its" host name is this one's;
    // whatever that is, the name made of it must have been accepted.
    let config =
        std::fs::read_to_string(lab.remote_data_dir("worker-c").join("config.toml")).unwrap();
    assert!(config.contains("role = \"worker\""), "{config}");
    assert!(
        config.contains(&format!("head_addr = \"127.0.0.1:{}\"", lab.port)),
        "{config}"
    );
}

#[test]
fn join_says_what_went_wrong_and_leaves_the_other_machine_alone() {
    let lab = Lab::new();

    // The machine cannot be reached over SSH: ssh's own words are passed on.
    let failed = lab.join("unreachable-host", &[]);
    assert!(!failed.status.success());
    let err = text(&failed.stderr);
    assert!(
        err.contains("connecting to unreachable-host over SSH"),
        "{err}"
    );
    assert!(err.contains("Connection refused"), "{err}");

    // The machine is itself a head: it must not lose its cluster.
    let other_head = lab.remote_data_dir("other-head");
    let init = lab.clusterd(
        &other_head,
        &["init", "--listen", "127.0.0.1:1", "--no-service"],
    );
    assert!(init.status.success(), "{}", text(&init.stderr));
    let ca_before = std::fs::read(other_head.join("ca.key")).unwrap();
    let failed = lab.join("other-head", &[]);
    assert!(!failed.status.success());
    let err = text(&failed.stderr);
    assert!(err.contains("head") && err.contains("CA key"), "{err}");
    assert_eq!(std::fs::read(other_head.join("ca.key")).unwrap(), ca_before);

    // A name the cluster does not accept is refused before anything is
    // sent anywhere.
    let failed = lab.join("worker-d", &["--node-name", "bad name"]);
    assert!(!failed.status.success());
    assert!(!lab.remote_binary("worker-d").exists());

    // A revoked machine is not let back in by joining it again.
    let joined = lab.join("worker-e", &["--node-name", "worker-e"]);
    assert!(joined.status.success(), "{}", text(&joined.stderr));
    let out = text(&joined.stdout);
    let node_id = out
        .split("as node ")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .unwrap()
        .to_string();
    let revoked = lab.clusterd(&lab.head_dir(), &["node", "revoke", &node_id]);
    assert!(revoked.status.success(), "{}", text(&revoked.stderr));
    let failed = lab.join("worker-e", &["--node-name", "worker-e"]);
    assert!(!failed.status.success());
    let err = text(&failed.stderr);
    assert!(err.contains("revoked") && err.contains("unrevoke"), "{err}");
}

#[test]
fn join_is_run_from_the_head() {
    let lab = Lab::new();
    let joined = lab.join("worker-f", &[]);
    assert!(joined.status.success(), "{}", text(&joined.stderr));

    // From the worker that was just made, towards a third machine.
    let path = format!(
        "{}:{}",
        lab.root.path().join("bin").display(),
        std::env::var("PATH").unwrap()
    );
    let from_worker = Command::new(CLUSTERD)
        .arg("--data-dir")
        .arg(lab.remote_data_dir("worker-f"))
        .args(["join", "worker-g", "--no-service"])
        .env("PATH", path)
        .env("FAKE_REMOTE_HOME", lab.remote_home("worker-g"))
        .output()
        .unwrap();
    assert!(!from_worker.status.success());
    let err = text(&from_worker.stderr);
    assert!(err.contains("is a worker") && err.contains("head"), "{err}");
}

/// The head is there, but the new machine cannot get through to it. `join`
/// finds that out by having the machine try, and says which of the two
/// usual reasons it looks like, instead of leaving a worker that never
/// shows up.
#[test]
fn join_says_why_the_new_machine_cannot_reach_the_head() {
    let mut lab = Lab::new();
    lab.start_agent(Path::new(CLUSTERD), &lab.head_dir());
    lab.wait_for("head-1", "up");

    // An address where the connection opens and nothing ever answers,
    // which is what a firewall that swallows the traffic looks like.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_addr = silent.local_addr().unwrap().to_string();
    let joined = lab.join(
        "worker-h",
        &["--node-name", "worker-h", "--head-addr", &silent_addr],
    );
    let out = text(&joined.stdout);
    assert!(joined.status.success(), "{out}\n{}", text(&joined.stderr));
    assert!(out.contains("Warning:"), "{out}");
    assert!(
        out.contains(&format!("cannot be joined at {silent_addr}")),
        "{out}"
    );
    assert!(out.contains("firewall"), "{out}");
    drop(silent);

    // An address where nothing listens at all: the address is the suspect.
    let joined = lab.join(
        "worker-i",
        &["--node-name", "worker-i", "--head-addr", "127.0.0.1:1"],
    );
    let out = text(&joined.stdout);
    assert!(joined.status.success(), "{out}\n{}", text(&joined.stderr));
    assert!(out.contains("--head-addr HOST:"), "{out}");
    assert!(!out.contains("firewall"), "{out}");

    // And the ordinary case says nothing of the kind.
    let joined = lab.join("worker-j", &["--node-name", "worker-j"]);
    let out = text(&joined.stdout);
    assert!(joined.status.success(), "{out}\n{}", text(&joined.stderr));
    assert!(!out.contains("Warning:"), "{out}");
}
