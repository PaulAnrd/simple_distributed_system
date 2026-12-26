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

mod common;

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
if [ -n "$FAKE_SSH_CUT" ]; then
  # The connection breaks when so much of its input has got through.
  exec 0<<END
$(head -c "$FAKE_SSH_CUT")
END
fi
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

        let port = common::free_port();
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
        self.join_command(name, extra).output().unwrap()
    }

    fn join_command(&self, name: &str, extra: &[&str]) -> Command {
        let path = format!(
            "{}:{}",
            self.root.path().join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let mut command = Command::new(CLUSTERD);
        command
            .arg("--data-dir")
            .arg(self.head_dir())
            .args(["join", name, "--no-service"])
            .args(extra)
            .env("PATH", path)
            .env("FAKE_REMOTE_HOME", self.remote_home(name))
            .env_remove("FAKE_SSH_CUT")
            .stdin(Stdio::null());
        command
    }

    /// Stops the agent started as the `n`th.
    fn stop_agent(&mut self, n: usize) {
        self.agents[n].kill().unwrap();
        self.agents[n].wait().unwrap();
    }

    /// Starts an agent as a plain process; stopped when the lab is dropped.
    fn start_agent(&mut self, binary: &Path, data_dir: &Path) {
        self.start_agent_after(":", binary, data_dir);
    }

    /// The same, of a shell that has run `first`.
    fn start_agent_after(&mut self, first: &str, binary: &Path, data_dir: &Path) {
        let log = std::fs::File::create(self.agent_log(self.agents.len())).unwrap();
        let agent = Command::new("sh")
            .arg("-c")
            .arg(format!("{first} && exec \"$0\" \"$@\""))
            .arg(binary)
            .arg("--data-dir")
            .arg(data_dir)
            .args(["agent", "run"])
            .env("CLUSTERD_LOG", "stderr")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.agents.push(agent);
    }

    fn agent_log(&self, n: usize) -> PathBuf {
        self.root.path().join(format!("agent-{n}.log"))
    }

    /// Waits until the agent started as the `n`th has logged `what`, and
    /// returns all that it has.
    fn wait_until_log_says(&self, n: usize, what: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let log = std::fs::read_to_string(self.agent_log(n)).unwrap();
            if log.contains(what) {
                return log;
            }
            assert!(Instant::now() < deadline, "never said {what:?}:\n{log}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// What the agents have logged, for a test that fails to show.
    fn agent_logs(&self) -> String {
        (0..self.agents.len())
            .map(|n| {
                let log = std::fs::read_to_string(self.agent_log(n)).unwrap_or_default();
                format!("agent {n}, process {}:\n{log}\n", self.agents[n].id())
            })
            .collect()
    }

    fn status(&self) -> String {
        self.status_of(&self.head_dir())
    }

    /// What `clusterd status` says on the head with this data directory.
    fn status_of(&self, data_dir: &Path) -> String {
        text(&self.clusterd(data_dir, &["status", "--ids"]).stdout)
    }

    /// Waits until `clusterd status`, on the head with this data directory,
    /// says `what`.
    fn wait_until_status_says(&self, data_dir: &Path, what: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let status = self.status_of(data_dir);
            if status.contains(what) {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "status never said {what:?}:\n{status}\n{}",
                self.agent_logs()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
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
                "{name} never became {state}; status:\n{status}\n{}",
                self.agent_logs()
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
        common::remove(self.root.path());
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
fn connections_that_say_nothing_do_not_use_up_the_files_a_head_may_open() {
    // Regression test: a terminal of macOS lets a program open 256 files. A
    // head started in one could be made to run out of them, and then let in no
    // node, answered no command and could write nothing down.
    let mut lab = Lab::new();
    assert!(lab
        .join("worker-a", &["--node-name", "worker-a"])
        .status
        .success());
    let silent = |port| {
        let connect = |_| std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        (0..80).map(connect).collect::<Vec<_>>()
    };
    let is_open = |mut tcp: &std::net::TcpStream| {
        tcp.set_nonblocking(true).unwrap();
        let read = std::io::Read::read(&mut tcp, &mut [0; 16]);
        read.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
    };

    // It asks the system for more, if it can have more, and has room for all.
    lab.start_agent_after("ulimit -S -n 64", Path::new(CLUSTERD), &lab.head_dir());
    lab.wait_for("head-1", "up");
    let strangers = silent(lab.port);
    let started = Instant::now();
    lab.start_agent(
        &lab.remote_binary("worker-a"),
        &lab.remote_data_dir("worker-a"),
    );
    lab.wait_for("worker-a", "up");
    assert_eq!(strangers.iter().filter(|tcp| is_open(tcp)).count(), 80);
    // (All of them have to go after ten seconds.)
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{}",
        lab.agent_logs()
    );
    lab.stop_agent(0);

    // If not, it keeps fewer connections, and those that say nothing go first.
    lab.start_agent_after("ulimit -n 64", Path::new(CLUSTERD), &lab.head_dir());
    lab.wait_for("head-1", "up");
    let strangers = silent(lab.port);
    let started = Instant::now();
    lab.wait_for("worker-a", "up");
    let open = strangers.iter().filter(|tcp| is_open(tcp)).count();
    assert!((8..=16).contains(&open), "{open} are open");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{}",
        lab.agent_logs()
    );
}

/// The name of a clusterd of this version for machines like this one, as
/// a release names it.
fn release_name() -> String {
    format!(
        "clusterd-{}-{}-{}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

/// The hash of the sources this clusterd was built from, as `clusterd
/// --version` says it: `clusterd 0.2.0 (0123456789abcdef)`.
fn sources() -> String {
    let version = Command::new(CLUSTERD).arg("--version").output().unwrap();
    let said = text(&version.stdout);
    let (_, sources) = said.trim().rsplit_once(" (").unwrap();
    sources.trim_end_matches(')').to_string()
}

fn executable_script(path: &Path, script: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Puts at `path` a clusterd that can be told from the real one: a script
/// that runs the real one, as a release's executable would run, and that
/// says it is built from the same sources, as that would.
fn stand_in_executable(path: &Path) {
    let mark = format!("clusterd-built-from={};", sources());
    executable_script(
        path,
        &format!("# from a release\n# {mark}\nexec \"{CLUSTERD}\" \"$@\""),
    );
}

#[test]
fn join_copies_the_executable_kept_for_that_kind_of_machine() {
    let mut lab = Lab::new();
    lab.start_agent(Path::new(CLUSTERD), &lab.head_dir());
    lab.wait_for("head-1", "up");
    // Kept on the head, as `service install` keeps those of a release.
    let kept = lab.head_dir().join("bin").join(release_name());
    stand_in_executable(&kept);

    let joined = lab.join("worker-k", &["--node-name", "worker-k"]);
    let out = text(&joined.stdout);
    assert!(joined.status.success(), "{out}\n{}", text(&joined.stderr));
    assert!(out.contains(&format!("({})", kept.display())), "{out}");
    // That one, and not the head's own, is on the other machine now...
    let copied = std::fs::read_to_string(lab.remote_binary("worker-k")).unwrap();
    assert!(copied.contains("# from a release"), "{copied}");
    // ... and the agent it runs joins.
    lab.start_agent(
        &lab.remote_binary("worker-k"),
        &lab.remote_data_dir("worker-k"),
    );
    lab.wait_for("worker-k", "up");
}

#[test]
fn join_takes_the_one_for_the_machine_from_a_directory_it_is_given() {
    let lab = Lab::new();
    let release = lab.root.path().join("release");
    stand_in_executable(&release.join(release_name()));

    let joined = lab.join(
        "worker-d",
        &[
            "--node-name",
            "worker-d",
            "--binary",
            release.to_str().unwrap(),
        ],
    );
    assert!(joined.status.success(), "{}", text(&joined.stderr));
    let copied = std::fs::read_to_string(lab.remote_binary("worker-d")).unwrap();
    assert!(copied.contains("# from a release"), "{copied}");

    // A directory without one for that machine: said, and nothing done.
    let empty = lab.root.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let refused = lab.join(
        "worker-e",
        &[
            "--node-name",
            "worker-e",
            "--binary",
            empty.to_str().unwrap(),
        ],
    );
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(
        said.contains(&format!("there is no {}", release_name())),
        "{said}"
    );
    assert!(!lab.remote_binary("worker-e").exists());
    assert!(!lab.remote_data_dir("worker-e").exists());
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

#[test]
fn what_does_not_arrive_or_does_not_run_there_leaves_the_one_that_is_there() {
    // Regression test: a copy that was cut short took the place of the
    // executable an agent was running from, which then could not start again.
    let lab = Lab::new();
    let there = lab.remote_binary("worker-l");
    let previous = there.with_file_name("clusterd.previous");
    executable_script(&there, "# the one before\necho clusterd 0.1.0");
    let before = std::fs::read(&there).unwrap();
    let unchanged = || {
        assert_eq!(std::fs::read(&there).unwrap(), before);
        let left: Vec<_> = std::fs::read_dir(there.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["clusterd"]);
        assert!(!lab.remote_data_dir("worker-l").exists());
    };

    let named = ["--node-name", "worker-l"];
    let cut = lab
        .join_command("worker-l", &named)
        .env("FAKE_SSH_CUT", "1000")
        .output()
        .unwrap();
    assert!(!cut.status.success());
    let said = text(&cut.stderr);
    assert!(said.contains("only a part of it arrived"), "{said}");
    unchanged();

    // One that is not for that machine.
    let wrong = lab.root.path().join("wrong");
    executable_script(&wrong, "echo cannot execute binary file >&2; exit 126");
    let failed = lab.join(
        "worker-l",
        &[&named[..], &["--binary", wrong.to_str().unwrap()]].concat(),
    );
    assert!(!failed.status.success());
    let said = text(&failed.stderr);
    assert!(said.contains("cannot execute binary file"), "{said}");
    unchanged();

    // One that will do takes its place, and the one before is kept, as an
    // upgrade keeps it: also when the machine is joined once more.
    for _ in 0..2 {
        let joined = lab.join("worker-l", &named);
        assert!(joined.status.success(), "{}", text(&joined.stderr));
        assert_eq!(
            std::fs::read(&there).unwrap(),
            std::fs::read(CLUSTERD).unwrap()
        );
        assert_eq!(std::fs::read(&previous).unwrap(), before);
    }
}

#[test]
fn join_says_when_the_executable_was_built_from_other_sources() {
    let lab = Lab::new();
    let other = lab.root.path().join("other-build");
    let version = env!("CARGO_PKG_VERSION");
    executable_script(
        &other,
        &format!(
            "case \"$1\" in --version) echo \"clusterd {version} (00000000deadbeef)\" ;; \
             *) exec \"{CLUSTERD}\" \"$@\" ;; esac"
        ),
    );
    let binary = ["--binary", other.to_str().unwrap()];
    let joined = lab.join("worker-m", &binary);
    let out = text(&joined.stdout);
    assert!(joined.status.success(), "{out}{}", text(&joined.stderr));
    assert!(out.contains("(00000000deadbeef)"), "{out}");
    assert!(out.contains("built from other sources"), "{out}");
    let ordinary = lab.join("worker-n", &[]);
    let out = text(&ordinary.stdout);
    assert!(ordinary.status.success(), "{}", text(&ordinary.stderr));
    assert!(out.contains(&sources()), "{out}");
    assert!(!out.contains("other sources"), "{out}");
}

#[test]
fn a_name_that_is_taken_is_refused_and_leaves_the_machine_alone() {
    let mut lab = Lab::new();
    lab.start_agent(Path::new(CLUSTERD), &lab.head_dir());
    lab.wait_for("head-1", "up");
    let first = lab.join("one", &["--node-name", "worker-o"]);
    assert!(first.status.success(), "{}", text(&first.stderr));
    lab.start_agent(&lab.remote_binary("one"), &lab.remote_data_dir("one"));
    lab.wait_for("worker-o", "up");

    for taken in ["worker-o", "head-1"] {
        let second = lab.join("two", &["--node-name", taken]);
        assert!(!second.status.success(), "{taken}");
        let said = text(&second.stderr);
        assert!(said.contains("--node-name NAME"), "{said}");
        assert!(!lab.remote_data_dir("two").exists());
    }
    // The first one itself may be joined again under its name, of course.
    let again = lab.join("one", &["--node-name", "worker-o"]);
    assert!(again.status.success(), "{}", text(&again.stderr));
}

#[test]
fn a_machine_can_be_joined_to_run_no_jobs_and_stays_so() {
    let lab = Lab::new();
    let config =
        || std::fs::read_to_string(lab.remote_data_dir("worker-p").join("config.toml")).unwrap();
    let joined = lab.join("worker-p", &["--no-jobs"]);
    assert!(joined.status.success(), "{}", text(&joined.stderr));
    assert!(config().contains("accept_jobs = false"), "{}", config());
    // Regression test: joined again, to repair it, it was given jobs.
    let again = lab.join("worker-p", &[]);
    assert!(again.status.success(), "{}", text(&again.stderr));
    assert!(config().contains("accept_jobs = false"), "{}", config());
}

#[test]
fn a_second_head_is_joined_and_shut_out_from_the_head_in_charge() {
    let mut lab = Lab::new();
    lab.start_agent(Path::new(CLUSTERD), &lab.head_dir());
    lab.wait_for("head-1", "up");
    let addr = format!("127.0.0.1:{}", common::free_port());
    let joined = lab.join(
        "head-2",
        &[
            "--node-name",
            "head-2",
            "--standby",
            "--standby-addr",
            &addr,
        ],
    );
    let out = text(&joined.stdout);
    assert!(joined.status.success(), "{out}{}", text(&joined.stderr));
    assert!(
        out.contains("it will be the standby head 'head-2'"),
        "{out}"
    );
    let standby = lab.remote_data_dir("head-2");
    let config = standby.join("config.toml");
    let shorter = std::fs::read_to_string(&config)
        .unwrap()
        .replace("heartbeat_timeout_secs = 15", "heartbeat_timeout_secs = 2");
    assert!(shorter.contains("heartbeat_timeout_secs = 2"), "{shorter}");
    std::fs::write(&config, shorter).unwrap();
    lab.start_agent(&lab.remote_binary("head-2"), &standby);
    lab.wait_until_status_says(&lab.head_dir(), "head-2 (");
    lab.wait_until_status_says(&lab.head_dir(), "is the standby, in step");
    let status = lab.wait_until_status_says(&standby, "head-2 is the standby head");
    assert!(status.contains("The head in charge is head-1"), "{status}");

    // Regression test: on the standby, a machine was "revoked" in a list
    // that nothing reads, and that is replaced by the other head's.
    let id = "0192f3a0-0000-7000-8000-000000000001";
    for command in ["revoke", "unrevoke"] {
        let refused = lab.clusterd(&standby, &["node", command, id]);
        assert!(!refused.status.success(), "{command}");
        let said = text(&refused.stderr);
        assert!(
            said.contains("this head is the standby") && said.contains("head-1"),
            "{said}"
        );
    }

    // Regression test: a standby that could not reach the head in charge
    // said so nowhere, and `status` there that it was in step.
    lab.stop_agent(0);
    let status = lab.wait_until_status_says(&standby, "when it last heard from it");
    assert!(status.contains("does not take over by itself"), "{status}");
    let log = lab.wait_until_log_says(1, "this head does not take over by itself");
    let cannot_reach = "cannot reach the head in charge at 127.0.0.1:";
    assert_eq!(log.matches(cannot_reach).count(), 1, "said once:\n{log}");

    // The standby is lost for good, and this head has started again since:
    // its name is enough to shut it out.
    lab.stop_agent(1);
    lab.start_agent(Path::new(CLUSTERD), &lab.head_dir());
    lab.wait_until_status_says(&lab.head_dir(), "head-2 (");
    let revoked = lab.clusterd(&lab.head_dir(), &["node", "revoke", "head-2"]);
    let said = text(&revoked.stdout);
    assert!(revoked.status.success(), "{}", text(&revoked.stderr));
    assert!(said.contains("Revoked head-2"), "{said}");
    // There is no worker that would have to know.
    assert!(said.contains("It cannot take over any more"), "{said}");
    let deadline = Instant::now() + Duration::from_secs(20);
    while lab.status().contains("head-2") {
        assert!(Instant::now() < deadline, "{}", lab.status());
        std::thread::sleep(Duration::from_millis(100));
    }
}
