//! `clusterd upgrade`, end to end, with real agents as separate processes:
//! a head and a worker, each run from a copy of clusterd of its own, as
//! `clusterd service install` and `clusterd join` put one on each machine;
//! and a new version of it — this program with bytes added at its end,
//! which makes it another build that runs as this one does.
//!
//! What the tests inside `clusterd-core` cannot show is shown here: that a
//! real executable is checked and put in place on each machine, that each
//! agent goes on as the same process, started again from the new one, and
//! that the jobs running meanwhile, supervised by processes the agents
//! started, go on and are collected when they end.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

mod common;

const CLUSTERD: &str = env!("CARGO_BIN_EXE_clusterd");

/// Long enough for anything that should happen "promptly" on a loaded
/// machine; tests that pass never wait this long.
const PATIENCE: Duration = Duration::from_secs(60);

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Polls `f` until it returns `Some`, or gives up with `None`.
fn wait_for<T>(mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Some(value) = f() {
            return Some(value);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Copies `from` to `to`, as an executable.
fn install(from: &Path, to: &Path) {
    std::fs::create_dir_all(to.parent().unwrap()).unwrap();
    std::fs::copy(from, to).unwrap();
    std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Where an upgrade keeps the executable it replaced.
fn previous(exe: &Path) -> PathBuf {
    let mut name = exe.file_name().unwrap().to_os_string();
    name.push(".previous");
    exe.with_file_name(name)
}

/// The children of `pid` that have ended and were not collected.
fn left_behind(pid: u32) -> Vec<String> {
    let listing = Command::new("ps")
        .args(["-A", "-o", "ppid=,stat=,pid="])
        .output()
        .unwrap();
    text(&listing.stdout)
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (parent, state, child) = (words.next()?, words.next()?, words.next()?);
            (parent == pid.to_string() && state.starts_with('Z')).then(|| child.to_string())
        })
        .collect()
}

/// A cluster on this machine: a head and workers, each an agent process
/// run from an executable of its own, with a data directory of its own.
struct Lab {
    root: tempfile::TempDir,
    port: u16,
    agents: HashMap<String, Child>,
}

impl Lab {
    /// A head, initialised and running.
    fn new() -> Self {
        // Under /tmp rather than the default temporary directory, which on
        // macOS is deep enough to push a control socket's path over the
        // limit for Unix sockets.
        let root = tempfile::Builder::new()
            .prefix("cu")
            .tempdir_in("/tmp")
            .unwrap();
        for dir in ["home", "work"] {
            std::fs::create_dir(root.path().join(dir)).unwrap();
        }
        let port = common::free_port();
        let mut lab = Self {
            root,
            port,
            agents: HashMap::new(),
        };
        let listen = format!("127.0.0.1:{port}");
        lab.ok(
            "head-1",
            &[
                "init",
                "--node-name",
                "head-1",
                "--listen",
                &listen,
                "--no-service",
            ],
        );
        lab.start("head-1");
        lab
    }

    fn dir(&self, node: &str) -> PathBuf {
        self.root.path().join(node)
    }

    /// The executable `node`'s agent runs: its own copy.
    fn exe(&self, node: &str) -> PathBuf {
        self.root
            .path()
            .join(format!("bin-{node}"))
            .join("clusterd")
    }

    /// `exe`, run on the data directory of `node`.
    fn command_with(&self, exe: &Path, node: &str) -> Command {
        let mut command = Command::new(exe);
        command
            .arg("--data-dir")
            .arg(self.dir(node))
            .current_dir(self.root.path().join("work"))
            .env("HOME", self.root.path().join("home"))
            .env_remove("CLUSTERD_DATA_DIR")
            .env_remove("XDG_DATA_HOME");
        command
    }

    /// Runs `exe` with `args` on the data directory of `node`.
    fn with(&self, exe: &Path, node: &str, args: &[&str]) -> Output {
        self.command_with(exe, node)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Runs this build of `clusterd` with `args` on the data directory of
    /// `node`; it must succeed. Returns what it printed.
    fn ok(&self, node: &str, args: &[&str]) -> String {
        let output = self.with(Path::new(CLUSTERD), node, args);
        assert!(
            output.status.success(),
            "`clusterd {}` failed: {}{}",
            args.join(" "),
            text(&output.stdout),
            text(&output.stderr)
        );
        text(&output.stdout)
    }

    /// Starts the agent of `node` from its own executable, and waits until
    /// the head lists it as up.
    fn start(&mut self, node: &str) {
        install(Path::new(CLUSTERD), &self.exe(node));
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.path().join(format!("{node}.log")))
            .unwrap();
        let agent = self
            .command_with(&self.exe(node), node)
            .args(["agent", "run"])
            .env("CLUSTERD_LOG", "stderr")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.agents.insert(node.to_string(), agent);
        let listed = wait_for(|| {
            let status = self.with(Path::new(CLUSTERD), "head-1", &["status"]);
            text(&status.stdout)
                .lines()
                .any(|line| line.starts_with(&format!("{node} ")) && line.contains(" up "))
                .then_some(())
        });
        assert!(
            listed.is_some(),
            "{node} never came up:\n{}",
            self.log(node)
        );
    }

    /// Sets up a worker by hand, as `doc/testing-vms.md` describes, and
    /// starts it.
    fn add_worker(&mut self, name: &str) {
        let certs = self.root.path().join(format!("{name}-certs"));
        self.ok(
            "head-1",
            &[
                "cert",
                "issue",
                "--name",
                name,
                "--out",
                certs.to_str().unwrap(),
            ],
        );
        let head = format!("127.0.0.1:{}", self.port);
        self.ok(
            name,
            &[
                "init",
                "--node-name",
                name,
                "--role",
                "worker",
                "--head",
                &head,
                "--no-service",
            ],
        );
        for file in ["ca.crt", "node.crt", "node.key"] {
            std::fs::copy(certs.join(file), self.dir(name).join(file)).unwrap();
        }
        self.start(name);
    }

    fn log(&self, node: &str) -> String {
        std::fs::read_to_string(self.root.path().join(format!("{node}.log"))).unwrap_or_default()
    }

    /// Submits a job with `clusterd run` and the given arguments; returns
    /// its number.
    fn submit(&self, args: &[&str]) -> u64 {
        let mut all = vec!["run"];
        all.extend_from_slice(args);
        let said = self.ok("head-1", &all);
        said.split_whitespace()
            .nth(1)
            .and_then(|number| number.parse().ok())
            .unwrap_or_else(|| panic!("`clusterd run` said: {said}"))
    }

    /// The job's state, from the first line of `clusterd jobs N`:
    /// `Job 3: done — exit code 0`.
    fn state(&self, job: u64) -> String {
        let description = self.ok("head-1", &["jobs", &job.to_string()]);
        let first = description.lines().next().unwrap_or_default();
        first
            .split_whitespace()
            .nth(2)
            .unwrap_or_default()
            .to_string()
    }

    fn wait_until(&self, job: u64, state: &str) {
        let reached = wait_for(|| (self.state(job) == state).then_some(()));
        assert!(
            reached.is_some(),
            "job {job} should have become {state}, and is {}\nhead:\n{}",
            self.state(job),
            self.log("head-1")
        );
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        // Whatever jobs a test left running are asked to stop, the way an
        // agent asks.
        for node in std::fs::read_dir(self.root.path()).into_iter().flatten() {
            let Ok(node) = node else { continue };
            let jobs = node.path().join("jobs");
            for job in std::fs::read_dir(jobs).into_iter().flatten().flatten() {
                let _ = std::fs::File::create(job.path().join("cancel"));
            }
        }
        for agent in self.agents.values_mut() {
            let _ = agent.kill();
            let _ = agent.wait();
        }
        std::thread::sleep(Duration::from_millis(600));
        common::remove(self.root.path());
    }
}

#[test]
fn every_machine_is_upgraded_one_at_a_time_and_the_jobs_go_on() {
    let mut lab = Lab::new();
    lab.add_worker("worker-1");
    let old = std::fs::read(CLUSTERD).unwrap();

    // A job on each machine, to run through the upgrade.
    let on_worker = lab.submit(&[
        "--on",
        "worker-1",
        "--",
        "sh",
        "-c",
        "sleep 4; echo the job on the worker went on",
    ]);
    let on_head = lab.submit(&[
        "--on",
        "head-1",
        "--",
        "sh",
        "-c",
        "sleep 4; echo the job on the head went on",
    ]);
    lab.wait_until(on_worker, "running");
    lab.wait_until(on_head, "running");

    // The new version: another build of the same program, where a release
    // would have been unpacked.
    let new_exe = lab.root.path().join("release/clusterd");
    install(Path::new(CLUSTERD), &new_exe);
    let mut new = old.clone();
    new.extend_from_slice(b"\nanother build\n");
    std::fs::write(&new_exe, &new).unwrap();

    // What it would do, which changes nothing.
    let plan = lab.with(&new_exe, "head-1", &["upgrade", "--dry-run"]);
    let said = text(&plan.stdout);
    assert!(plan.status.success(), "{said}{}", text(&plan.stderr));
    assert!(
        said.contains("worker-1") && said.contains("this head"),
        "{said}"
    );
    assert_eq!(std::fs::read(lab.exe("worker-1")).unwrap(), old);

    // Only on the head.
    let on_a_worker = lab.with(&new_exe, "worker-1", &["upgrade"]);
    assert!(!on_a_worker.status.success());
    assert!(
        text(&on_a_worker.stderr).contains("run `clusterd upgrade` on the head"),
        "{}",
        text(&on_a_worker.stderr)
    );

    let pids: HashMap<String, u32> = lab
        .agents
        .iter()
        .map(|(node, agent)| (node.clone(), agent.id()))
        .collect();
    let upgraded = lab.with(&new_exe, "head-1", &["upgrade"]);
    let said = text(&upgraded.stdout);
    assert!(
        upgraded.status.success(),
        "{said}{}\nhead:\n{}\nworker:\n{}",
        text(&upgraded.stderr),
        lab.log("head-1"),
        lab.log("worker-1")
    );
    let worker_at = said.find("Upgrading worker-1 (worker").expect(&said);
    let head_at = said.find("Upgrading head-1 (this head").expect(&said);
    assert!(
        worker_at < head_at,
        "the worker goes before this head:\n{said}"
    );
    assert!(said.contains("2 machine(s) run clusterd"), "{said}");

    for node in ["head-1", "worker-1"] {
        assert_eq!(std::fs::read(lab.exe(node)).unwrap(), new, "{node}");
        assert_eq!(
            std::fs::read(previous(&lab.exe(node))).unwrap(),
            old,
            "{node}"
        );
        // The same process, which started again as the new version.
        let agent = lab.agents.get_mut(node).unwrap();
        assert!(
            agent.try_wait().unwrap().is_none(),
            "{node}'s agent should still be running:\n{}",
            lab.log(node)
        );
        assert_eq!(agent.id(), pids[node]);
    }

    // Both jobs end as they would have, with all they printed.
    lab.wait_until(on_worker, "done");
    lab.wait_until(on_head, "done");
    assert_eq!(
        lab.ok("head-1", &["logs", &on_worker.to_string()]),
        "the job on the worker went on\n"
    );
    assert_eq!(
        lab.ok("head-1", &["logs", &on_head.to_string()]),
        "the job on the head went on\n"
    );
    // And what supervised them, which the agents started as the version
    // before, is collected now that it has ended.
    for node in ["head-1", "worker-1"] {
        let collected = wait_for(|| left_behind(pids[node]).is_empty().then_some(()));
        assert!(
            collected.is_some(),
            "{node} left {:?} uncollected",
            left_behind(pids[node])
        );
    }

    // Again: nothing to do.
    let again = lab.with(&new_exe, "head-1", &["upgrade"]);
    let said = text(&again.stdout);
    assert!(again.status.success(), "{said}{}", text(&again.stderr));
    assert!(said.contains("Nothing to do"), "{said}");
}
