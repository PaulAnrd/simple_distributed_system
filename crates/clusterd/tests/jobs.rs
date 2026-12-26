//! Jobs, end to end, with the real executable everywhere: real agents as
//! separate processes talking TLS to each other, the real `clusterd run`,
//! `jobs`, `logs`, `wait`, `fetch` and `cancel` against the head's control
//! socket, and the real supervisor process for every job — started in a
//! systemd scope where the machine running the tests has a systemd to
//! ask, as a plain process where it has not.
//!
//! What the tests inside `clusterd-core` cannot show is shown here: that a
//! job is a process of its own, which is still there after the agent that
//! started it has been killed, and which is really gone after it has been
//! cancelled; and that files named on a command line reach the job on
//! another machine and what it leaves comes back to a directory here.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

mod common;

const CLUSTERD: &str = env!("CARGO_BIN_EXE_clusterd");

/// Long enough for anything that should happen "promptly" on a loaded
/// machine; tests that pass never wait this long.
const PATIENCE: Duration = Duration::from_secs(30);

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

/// A cluster on this machine: a head, and as many workers as a test adds,
/// each an agent process with a data directory of its own.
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
            .prefix("cj")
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

    /// Where commands are typed, and so where jobs run unless told
    /// otherwise: a directory that is not under the home directory.
    fn work(&self) -> PathBuf {
        self.root.path().join("work")
    }

    fn command(&self, node: &str) -> Command {
        let mut command = Command::new(CLUSTERD);
        command
            .arg("--data-dir")
            .arg(self.dir(node))
            .current_dir(self.work())
            // A home of its own, so that nothing a job does there lands
            // in the home directory of whoever runs the tests.
            .env("HOME", self.root.path().join("home"))
            .env_remove("CLUSTERD_DATA_DIR")
            .env_remove("XDG_DATA_HOME");
        command
    }

    /// Runs `clusterd` with `args` on the data directory of `node`.
    fn clusterd(&self, node: &str, args: &[&str]) -> Output {
        self.command(node)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// The same, for a command that must succeed. Returns what it printed.
    fn ok(&self, node: &str, args: &[&str]) -> String {
        let output = self.clusterd(node, args);
        assert!(
            output.status.success(),
            "`clusterd {}` failed: {}{}",
            args.join(" "),
            text(&output.stdout),
            text(&output.stderr)
        );
        text(&output.stdout)
    }

    /// Runs `clusterd` on the head.
    fn head(&self, args: &[&str]) -> Output {
        self.clusterd("head-1", args)
    }

    /// Starts the agent of `node` and waits until the head lists it as up.
    fn start(&mut self, node: &str) {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.path().join(format!("{node}.log")))
            .unwrap();
        let agent = self
            .command(node)
            .args(["agent", "run"])
            .env("CLUSTERD_LOG", "stderr")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.agents.insert(node.to_string(), agent);
        let listed = wait_for(|| {
            let status = self.head(&["status"]);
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

    /// Kills the agent of `node` outright, as a crash would.
    fn kill(&mut self, node: &str) {
        let mut agent = self.agents.remove(node).expect("the agent is running");
        agent.kill().unwrap();
        agent.wait().unwrap();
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

    /// Submits a job with `clusterd run` and the given arguments, and
    /// returns its number.
    fn submit(&self, args: &[&str]) -> u64 {
        let mut all = vec!["run"];
        all.extend_from_slice(args);
        let said = self.ok("head-1", &all);
        // "Job 12 is on pi (...)." or "Job 12 is waiting (...)."
        said.split_whitespace()
            .nth(1)
            .and_then(|number| number.parse().ok())
            .unwrap_or_else(|| panic!("`clusterd run` said: {said}"))
    }

    /// What `clusterd jobs N` says.
    fn describe(&self, job: u64) -> String {
        self.ok("head-1", &["jobs", &job.to_string()])
    }

    /// The job's state, from the first line of its description:
    /// `Job 3: failed — exit code 2`.
    fn state(&self, job: u64) -> String {
        let description = self.describe(job);
        let first = description.lines().next().unwrap_or_default();
        first
            .split_whitespace()
            .nth(2)
            .unwrap_or_default()
            .to_string()
    }

    /// Waits until the job is in `state`; returns its description.
    fn wait_until(&self, job: u64, state: &str) -> String {
        let reached = wait_for(|| (self.state(job) == state).then_some(()));
        let description = self.describe(job);
        assert!(
            reached.is_some(),
            "job {job} should have become {state}:\n{description}\nhead:\n{}",
            self.log("head-1")
        );
        description
    }

    fn logs(&self, job: u64) -> String {
        self.ok("head-1", &["logs", &job.to_string()])
    }

    /// Waits until the job's output contains `needle`.
    fn wait_for_output(&self, job: u64, needle: &str) {
        let seen = wait_for(|| self.logs(job).contains(needle).then_some(()));
        assert!(
            seen.is_some(),
            "job {job} should have printed {needle:?}; it printed {:?}",
            self.logs(job)
        );
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        // Whatever jobs a test left running are asked to stop, the way an
        // agent asks: their supervisors are not children of this process,
        // and would otherwise outlive it.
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
        // Long enough for the supervisors to notice, so that they are
        // done with their directories before those are removed.
        std::thread::sleep(Duration::from_millis(600));
        common::remove(self.root.path());
    }
}

/// A script that prints `line 1` to `line N`, about five a second.
fn count_to(last: u32) -> String {
    format!("i=1; while [ $i -le {last} ]; do echo line $i; i=$((i+1)); sleep 0.2; done")
}

fn lines_to(last: u32) -> String {
    (1..=last).map(|i| format!("line {i}\n")).collect()
}

fn is_running(pid: &str) -> bool {
    Command::new("kill")
        .args(["-0", pid])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn run_follow_shows_what_the_job_prints_and_exits_as_the_job_did() {
    let lab = Lab::new();

    let failed = lab.head(&[
        "run",
        "--follow",
        "--",
        "sh",
        "-c",
        "echo to output; echo to error >&2; exit 7",
    ]);
    assert_eq!(failed.status.code(), Some(7), "{}", text(&failed.stderr));
    // The job's two streams are one, in order; what clusterd itself has
    // to say goes to standard error, so that the output is the job's.
    assert_eq!(text(&failed.stdout), "to output\nto error\n");
    let said = text(&failed.stderr);
    assert!(said.contains("Job 1 is on head-1"), "{said}");
    assert!(said.contains("Job 1 failed: exit code 7."), "{said}");

    let done = lab.head(&["run", "-f", "--", "sh", "-c", "echo fine"]);
    assert_eq!(done.status.code(), Some(0));
    assert_eq!(text(&done.stdout), "fine\n");
    assert!(text(&done.stderr).contains("Job 2 is done."));

    // Killed by a signal: reported as a shell would.
    let killed = lab.head(&["run", "-f", "--", "sh", "-c", "kill -9 $$"]);
    assert_eq!(killed.status.code(), Some(137));
    assert!(
        text(&killed.stderr).contains("killed by signal 9 (SIGKILL)"),
        "{}",
        text(&killed.stderr)
    );
}

#[test]
fn a_job_runs_on_a_worker_and_everything_about_it_can_be_asked_of_the_head() {
    let mut lab = Lab::new();
    lab.add_worker("worker-1");

    let job = lab.submit(&[
        "--on",
        "worker-1",
        "--cpus",
        "1",
        "--mem",
        "64M",
        "--env",
        "SEED=41",
        "--",
        "sh",
        "-c",
        "echo job $CLUSTERD_JOB seed $SEED in $(pwd)",
    ]);
    assert_eq!(job, 1);
    let description = lab.wait_until(job, "done");
    assert!(description.contains("machine    worker-1"), "{description}");
    assert!(
        description.contains("asked for  1 CPU, 64.0MB memory"),
        "{description}"
    );
    // It ran where the command was typed: the worker has that directory.
    let work = std::fs::canonicalize(lab.work()).unwrap();
    assert_eq!(
        lab.logs(job),
        format!("job 1 seed 41 in {}\n", work.display())
    );

    let table = lab.ok("head-1", &["jobs"]);
    let row = table.lines().nth(1).unwrap();
    assert!(row.contains("done") && row.contains("worker-1"), "{table}");
    assert!(table.lines().next().unwrap().starts_with("  JOB  STATE"));

    // The worker has nothing left of it.
    let left = wait_for(|| {
        std::fs::read_dir(lab.dir("worker-1").join("jobs"))
            .ok()?
            .next()
            .is_none()
            .then_some(())
    });
    assert!(left.is_some(), "the worker should have forgotten the job");
}

#[test]
fn a_job_is_still_there_after_the_agent_that_started_it_was_killed() {
    let mut lab = Lab::new();
    lab.add_worker("worker-1");

    let job = lab.submit(&["--on", "worker-1", "--", "sh", "-c", &count_to(25)]);
    lab.wait_until(job, "running");
    lab.wait_for_output(job, "line 3\n");

    // The agent dies without warning. The job is a process of its own,
    // with its own supervisor, and neither is a casualty.
    lab.kill("worker-1");
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(lab.state(job), "running", "the head leaves it be");

    // The agent that comes next takes the job up from its directory.
    lab.start("worker-1");
    lab.wait_until(job, "done");
    assert_eq!(
        lab.logs(job),
        lines_to(25),
        "every line once and in order, those written while no agent was there included"
    );
}

#[test]
fn jobs_go_on_and_end_properly_across_a_restart_of_the_head() {
    let mut lab = Lab::new();
    lab.add_worker("worker-1");
    let job = lab.submit(&["--on", "worker-1", "--", "sh", "-c", &count_to(20)]);
    let waiting = lab.submit(&["--on", "no-such-machine", "--", "true"]);
    lab.wait_for_output(job, "line 2\n");

    lab.kill("head-1");
    std::thread::sleep(Duration::from_millis(500));
    lab.start("head-1");

    assert_eq!(
        lab.state(waiting),
        "queued",
        "what was accepted is still there"
    );
    lab.wait_until(job, "done");
    assert_eq!(lab.logs(job), lines_to(20));
    assert_eq!(
        lab.submit(&["--", "true"]),
        3,
        "numbers go on from where they were"
    );
}

#[test]
fn a_cancelled_job_is_really_gone_and_so_is_what_it_started() {
    let lab = Lab::new();
    // A command that starts another and waits for it: two processes.
    let job = lab.submit(&["--", "sh", "-c", "sleep 300 & echo $! $$; wait"]);
    lab.wait_for_output(job, "\n");
    let output = lab.logs(job);
    let pids: Vec<&str> = output.split_whitespace().collect();
    assert_eq!(pids.len(), 2, "{output}");
    assert!(pids.iter().all(|pid| is_running(pid)), "{output}");

    let said = lab.ok("head-1", &["cancel", &job.to_string()]);
    assert!(said.contains("Asked head-1 to stop job 1"), "{said}");
    let description = lab.wait_until(job, "cancelled");
    assert!(description.starts_with("Job 1: cancelled"), "{description}");
    let gone = wait_for(|| pids.iter().all(|pid| !is_running(pid)).then_some(()));
    assert!(gone.is_some(), "processes {pids:?} should be gone");

    // Cancelling again, or something that was never there, is said plainly.
    let again = lab.ok("head-1", &["cancel", "1"]);
    assert!(again.contains("had already ended"), "{again}");
    let unknown = lab.head(&["cancel", "99"]);
    assert!(!unknown.status.success());
    assert!(
        text(&unknown.stderr).contains("there is no job 99"),
        "{}",
        text(&unknown.stderr)
    );
}

#[test]
fn a_job_that_cannot_start_says_why() {
    let lab = Lab::new();

    let missing = lab.head(&["run", "-f", "--", "./no-such-program", "--seed", "3"]);
    assert_eq!(missing.status.code(), Some(1));
    let said = text(&missing.stderr);
    assert!(
        said.contains("could not start `./no-such-program`"),
        "{said}"
    );
    assert!(said.contains("No such file or directory"), "{said}");

    // A directory that was asked for by name must be there.
    let nowhere = lab.head(&["run", "-f", "--dir", "/no/such/directory", "--", "true"]);
    assert_eq!(nowhere.status.code(), Some(1));
    let said = text(&nowhere.stderr);
    assert!(
        said.contains("/no/such/directory does not exist on this machine"),
        "{said}"
    );

    // What the command line itself refuses never becomes a job.
    for bad in [
        vec!["run", "--mem", "4", "--", "true"],
        vec!["run", "--mem", "1M", "--", "true"],
        vec!["run", "--cpus", "0", "--", "true"],
        vec!["run", "--env", "NOVALUE", "--", "true"],
        vec!["run"],
    ] {
        let refused = lab.head(&bad);
        assert!(!refused.status.success(), "{bad:?} should be refused");
    }
    let table = lab.ok("head-1", &["jobs", "--all"]);
    assert_eq!(
        table.lines().count(),
        3,
        "only the two that were accepted:\n{table}"
    );
}

#[test]
fn jobs_are_asked_of_the_head_and_a_worker_says_so() {
    let mut lab = Lab::new();
    lab.add_worker("worker-1");
    for args in [
        vec!["run", "--", "true"],
        vec!["jobs"],
        vec!["logs", "1"],
        vec!["cancel", "1"],
    ] {
        let refused = lab.clusterd("worker-1", &args);
        assert!(!refused.status.success(), "{args:?}");
        let said = text(&refused.stderr);
        assert!(said.contains("is a worker"), "{args:?}: {said}");
        assert!(said.contains(&format!("127.0.0.1:{}", lab.port)), "{said}");
    }
}

#[test]
fn logs_can_be_followed_and_cut_short_without_complaint() {
    let lab = Lab::new();
    let job = lab.submit(&["--", "sh", "-c", &count_to(8)]);

    let followed = lab.head(&["logs", "--follow", &job.to_string()]);
    assert_eq!(followed.status.code(), Some(0));
    assert_eq!(text(&followed.stdout), lines_to(8));
    assert!(text(&followed.stderr).contains("Job 1 is done."));

    // Read by something that stops reading: no error.
    let piped = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "'{CLUSTERD}' --data-dir '{}' logs {job} | head -n 2",
            lab.dir("head-1").display()
        ))
        .output()
        .unwrap();
    assert_eq!(text(&piped.stdout), lines_to(2));
    assert_eq!(text(&piped.stderr), "");
}

/// The names of what is in `dir`, sorted.
#[test]
fn whoever_waits_for_a_job_goes_on_waiting_while_the_head_starts_again() {
    // Regression test: an upgrade of the head, which is a restart of its
    // agent, cut short every `run -f`, `logs -f` and `wait`, with an error
    // that a script takes for the failure of the job.
    let mut lab = Lab::new();
    lab.add_worker("worker-1");
    // Neither job is over before the head is back, however slow the disk is.
    let count_to = |last: u32| {
        format!(
            "i=1; while [ $i -le {last} ]; do echo line $i; i=$((i+1)); sleep 0.2; \
             [ $i -ne 10 ] || until [ -e back ]; do sleep 0.1; done; done"
        )
    };
    let job = lab.submit(&["--on", "worker-1", "--", "sh", "-c", &count_to(25)]);
    lab.wait_for_output(job, "line 3\n");
    let number = job.to_string();
    let waiting = |args: &[&str]| {
        lab.command("head-1")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let follows = waiting(&["logs", "-f", &number]);
    let waits = waiting(&["wait", &number]);
    let submits = waiting(&[
        "run",
        "-f",
        "--on",
        "worker-1",
        "--",
        "sh",
        "-c",
        &count_to(20),
    ]);
    // Not before the head has the second job: a command that is cut off while
    // it submits one cannot know whether it did, and says so. With a busy disk
    // that takes seconds.
    let second = (job + 1).to_string();
    let runs = wait_for(|| {
        text(&lab.head(&["logs", &second]).stdout)
            .contains("line 1\n")
            .then_some(())
    });
    assert!(runs.is_some(), "job {second}:\n{}", lab.log("head-1"));
    std::thread::sleep(Duration::from_secs(1));

    lab.kill("head-1");
    // One that comes now is told at once: there may be nothing to wait for.
    let late = Instant::now();
    let refused = lab.head(&["logs", "-f", &number]);
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(said.contains("is `clusterd agent run` running"), "{said}");
    assert!(late.elapsed() < Duration::from_secs(5));
    lab.start("head-1");
    std::fs::write(lab.work().join("back"), "").unwrap();

    let [follows, waits, submits] =
        [follows, waits, submits].map(|child| child.wait_with_output().unwrap());
    for ended in [&follows, &waits, &submits] {
        let said = text(&ended.stderr);
        assert!(ended.status.success(), "{said}");
        // `wait` asks every other second, and may not have noticed.
        let times = said.matches("is starting again").count();
        assert!(
            times == 1 || times == 0 && ended.stdout == waits.stdout,
            "{said}"
        );
    }
    // All of it, each line once.
    assert_eq!(text(&follows.stdout), lines_to(25));
    assert_eq!(text(&submits.stdout), lines_to(20));
    assert_eq!(text(&waits.stdout), format!("Job {job} is done.\n"));
}

#[test]
fn of_a_job_that_prints_a_great_deal_the_end_is_there_to_be_read() {
    // Regression test: the first 64 MB were kept, and nothing after them: a
    // service that had been running for a month had stopped saying anything
    // weeks ago.
    let mut lab = Lab::new();
    lab.add_worker("worker-1");
    // Seven million lines of ten characters, which is more than is kept.
    let job = lab.submit(&[
        "--on",
        "worker-1",
        "--",
        "awk",
        "BEGIN { for (i = 1; i <= 7000000; i++) printf \"%09d\\n\", i }",
    ]);
    let description = lab.wait_until(job, "done");
    assert!(
        description.contains("66.8MB (not all of it is kept)"),
        "{description}"
    );

    let shown = lab.head(&["logs", &job.to_string()]);
    assert!(shown.status.success());
    let said = text(&shown.stderr);
    assert!(
        said.contains("printed before this is no longer kept"),
        "{said}"
    );
    let shown = text(&shown.stdout);
    assert!(shown.len() >= 32 << 20, "{}", shown.len());
    assert!(shown.ends_with("\n006999999\n007000000\n"));
    // Nothing is missing in between. (The first line may be half of one.)
    let mut lines = shown
        .lines()
        .skip(1)
        .map(|line| line.parse::<u32>().unwrap());
    let first = lines.next().unwrap();
    assert!(lines.eq(first + 1..=7_000_000));
}

fn listing(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn files_are_sent_with_a_job_and_what_it_leaves_is_fetched() {
    let mut lab = Lab::new();
    lab.add_worker("worker-1");
    // Something to send: a script, and a directory with a file in it
    // that is larger than one message between machines.
    let work = lab.work();
    std::fs::write(
        work.join("double.sh"),
        "while read n; do echo $((n * 2)); done < data/numbers.txt > doubled.txt\n\
         wc -c < data/big.bin | tr -d ' '\n",
    )
    .unwrap();
    std::fs::create_dir(work.join("data")).unwrap();
    std::fs::write(work.join("data/numbers.txt"), "1\n2\n3\n").unwrap();
    std::fs::write(work.join("data/big.bin"), vec![7u8; 300_000]).unwrap();

    let ran = lab.head(&[
        "run",
        "--mem",
        "64M",
        "--on",
        "worker-1",
        "--copy",
        "double.sh",
        "--copy",
        "data",
        "--follow",
        "--",
        "sh",
        "double.sh",
    ]);
    let said = text(&ran.stderr);
    assert_eq!(ran.status.code(), Some(0), "{said}");
    assert_eq!(text(&ran.stdout), "300000\n", "it ran among its files");
    assert!(said.contains("Job 1 left files"), "{said}");
    assert!(said.contains("clusterd fetch 1"), "{said}");

    let description = lab.describe(1);
    assert!(description.contains("machine    worker-1"), "{description}");
    assert!(
        description.contains("directory  one of its own"),
        "{description}"
    );
    assert!(description.contains("sent       "), "{description}");
    assert!(description.contains("— clusterd fetch 1"), "{description}");

    // Into a directory named after the job, where the command is typed:
    // what the job made, without what it was sent.
    let fetched = lab.ok("head-1", &["fetch", "1"]);
    assert!(fetched.contains("Job 1: 1 file"), "{fetched}");
    assert_eq!(listing(&work.join("job-1")), ["doubled.txt"]);
    assert_eq!(
        std::fs::read_to_string(work.join("job-1/doubled.txt")).unwrap(),
        "2\n4\n6\n"
    );
    // Never over what is there; anywhere else, as often as wanted.
    let again = lab.head(&["fetch", "1"]);
    assert!(!again.status.success());
    assert!(
        text(&again.stderr).contains("is not empty"),
        "{}",
        text(&again.stderr)
    );
    lab.ok("head-1", &["fetch", "1", "--to", "elsewhere"]);
    assert_eq!(listing(&work.join("elsewhere")), ["doubled.txt"]);

    // Nothing is left where the command put the files for the head to
    // take, and nothing of the job on the worker.
    let head = lab.dir("head-1");
    assert_eq!(listing(&head.join("job-files/incoming")), [""; 0]);
    let left = wait_for(|| {
        listing(&lab.dir("worker-1").join("jobs"))
            .is_empty()
            .then_some(())
    });
    assert!(left.is_some(), "the worker should have forgotten the job");

    // A job that was not to leave files has none to fetch, and one that
    // has not ended has none yet: both are said.
    let plain = lab.submit(&["--mem", "32M", "--", "true"]);
    lab.wait_until(plain, "done");
    let nothing = lab.head(&["fetch", &plain.to_string()]);
    assert!(!nothing.status.success());
    assert!(
        text(&nothing.stderr).contains("--collect"),
        "{}",
        text(&nothing.stderr)
    );
    let slow = lab.submit(&["--mem", "32M", "--collect", "--", "sleep", "300"]);
    let early = lab.head(&["fetch", &slow.to_string()]);
    assert!(!early.status.success());
    assert!(
        text(&early.stderr).contains("has not ended"),
        "{}",
        text(&early.stderr)
    );
    lab.ok("head-1", &["cancel", &slow.to_string()]);
}

#[test]
fn what_cannot_be_sent_with_a_job_is_said_and_nothing_is_submitted() {
    let lab = Lab::new();
    let work = lab.work();
    std::fs::write(work.join("a.txt"), "a").unwrap();
    std::fs::create_dir(work.join("sub")).unwrap();
    std::fs::write(work.join("sub/a.txt"), "another a").unwrap();
    for (args, why) in [
        (
            vec!["run", "--copy", "missing.txt", "--", "true"],
            "cannot be copied",
        ),
        (
            vec![
                "run",
                "--copy",
                "a.txt",
                "--copy",
                "sub/a.txt",
                "--",
                "true",
            ],
            "would both be `a.txt`",
        ),
        (
            vec!["run", "--copy", "a.txt", "--dir", "/tmp", "--", "true"],
            "cannot be used with",
        ),
    ] {
        let refused = lab.head(&args);
        assert!(!refused.status.success(), "{args:?}");
        let said = text(&refused.stderr);
        assert!(said.contains(why), "{args:?}: {said}");
    }
    assert!(lab.ok("head-1", &["jobs"]).starts_with("No jobs."));
    assert_eq!(
        listing(&lab.dir("head-1").join("job-files/incoming")),
        [""; 0]
    );
}

#[test]
fn an_array_of_jobs_is_submitted_waited_for_and_fetched_together() {
    let lab = Lab::new();
    let said = lab.ok(
        "head-1",
        &[
            "run",
            "--mem",
            "32M",
            "--array",
            "1-3",
            "--collect",
            "--env",
            "LABEL=run-{}",
            "--",
            "sh",
            "-c",
            "echo $LABEL $CLUSTERD_ARRAY_INDEX > made-{}.txt; exit $(({} - 1))",
        ],
    );
    assert!(
        said.starts_with("3 jobs submitted, for 1 to 3: 1-3 "),
        "{said}"
    );
    assert!(said.contains("clusterd wait 1-3"), "{said}");

    // Each is said as it ends, whichever that is first. Job 1 is done; the
    // others fail, each with the code its number gave it.
    let waited = lab.head(&["wait", "1-3"]);
    let ended = text(&waited.stdout);
    let mut ended: Vec<&str> = ended.lines().collect();
    ended.sort_unstable();
    assert_eq!(
        ended,
        [
            "Job 1 is done.",
            "Job 2 failed: exit code 1.",
            "Job 3 failed: exit code 2."
        ]
    );
    assert_eq!(waited.status.code(), Some(1), "not all of them are done");
    // One job: its own exit code.
    assert_eq!(lab.head(&["wait", "3"]).status.code(), Some(2));
    assert_eq!(lab.head(&["wait", "1"]).status.code(), Some(0));
    // Nothing left to wait for; and a job that never was.
    assert_eq!(
        lab.ok("head-1", &["wait"]),
        "No job is waiting or running.\n"
    );
    let unknown = lab.head(&["wait", "99"]);
    assert!(!unknown.status.success());
    assert!(
        text(&unknown.stderr).contains("there is no job 99"),
        "{}",
        text(&unknown.stderr)
    );

    lab.ok("head-1", &["fetch", "1-3"]);
    for index in 1..=3 {
        assert_eq!(
            std::fs::read_to_string(lab.work().join(format!("job-{index}/made-{index}.txt")))
                .unwrap(),
            format!("run-{index} {index}\n")
        );
    }
    // Waiting for everything that has not ended, when something has not.
    let slow = lab.submit(&["--mem", "32M", "--", "sh", "-c", "sleep 1"]);
    assert_eq!(
        lab.ok("head-1", &["wait"]),
        format!("Job {slow} is done.\n")
    );
    // And a whole range is stopped at once.
    lab.ok(
        "head-1",
        &[
            "run", "--mem", "32M", "--array", "1-2", "--", "sleep", "300",
        ],
    );
    let stopped = lab.ok("head-1", &["cancel", "5-6"]);
    assert_eq!(stopped.lines().count(), 2, "{stopped}");
    assert_eq!(lab.head(&["wait", "5-6"]).status.code(), Some(1));
}

#[test]
fn a_job_that_runs_longer_than_it_may_is_stopped() {
    let lab = Lab::new();
    let began = Instant::now();
    let stopped = lab.head(&[
        "run",
        "--mem",
        "32M",
        "--time-limit",
        "1s",
        "--follow",
        "--",
        "sh",
        "-c",
        "echo started; sleep 300",
    ]);
    let said = text(&stopped.stderr);
    assert_eq!(
        stopped.status.code(),
        Some(124),
        "as `timeout` does: {said}"
    );
    assert_eq!(text(&stopped.stdout), "started\n");
    assert!(
        said.contains("Job 1 failed: ran longer than its time limit of 0:01."),
        "{said}"
    );
    assert!(began.elapsed() < PATIENCE);
    let description = lab.describe(1);
    assert!(description.contains("time limit 0:01"), "{description}");
}

#[test]
fn a_job_whose_supervisor_is_killed_fails_or_is_run_again_if_that_was_asked() {
    let lab = Lab::new();
    // The first run of each job says what supervises it and who it is,
    // and then waits to be lost; a second run finds the mark the first
    // left where both run, and ends by itself.
    let script = |mark: &str| {
        format!(
            "if [ -e {mark} ]; then echo second run; else touch {mark}; echo $PPID $$; \
             sleep 300; fi"
        )
    };
    let lose = |job: u64| {
        lab.wait_for_output(job, "\n");
        let output = lab.logs(job);
        let pids: Vec<&str> = output.split_whitespace().collect();
        assert_eq!(pids.len(), 2, "{output}");
        assert!(is_running(pids[0]), "the supervisor, {output}");
        let killed = Command::new("kill").args(["-9", pids[0]]).status().unwrap();
        assert!(killed.success());
        pids[1].to_string()
    };
    // What the command left running, where there is no scope to take it
    // away with: its whole process group, which is named after it.
    let clear_away = |command: &str| {
        let _ = Command::new("kill")
            .args(["-9", "--", &format!("-{command}")])
            .stderr(Stdio::null())
            .status();
    };

    let once = lab.submit(&["--mem", "32M", "--", "sh", "-c", &script("mark-a")]);
    let command = lose(once);
    let description = lab.wait_until(once, "failed");
    assert!(
        description.contains("the process supervising the job was killed"),
        "{description}"
    );
    clear_away(&command);

    let again = lab.submit(&[
        "--mem",
        "32M",
        "--retry",
        "1",
        "--",
        "sh",
        "-c",
        &script("mark-b"),
    ]);
    let command = lose(again);
    let description = lab.wait_until(again, "done");
    assert!(
        description.contains("run        2 of at most 2"),
        "{description}"
    );
    assert!(
        description.contains(
            "earlier    run 1, on head-1, was lost: the process supervising the job was killed"
        ),
        "{description}"
    );
    assert_eq!(
        lab.logs(again),
        "second run\n",
        "the output of the run that counted"
    );
    clear_away(&command);
}

#[test]
fn a_service_is_started_again_until_it_is_cancelled_and_shows_its_run_before() {
    let lab = Lab::new();
    let job = lab.submit(&[
        "--mem",
        "32M",
        "--service",
        "--",
        "sh",
        "-c",
        "echo run $CLUSTERD_JOB_RUN; exit 3",
    ]);
    // Run 1 and run 2 end at once; run 3 starts three seconds later.
    let started_again = wait_for(|| {
        let description = lab.describe(job);
        description
            .lines()
            .find_map(|line| line.strip_prefix("  run        "))
            .and_then(|run| run.trim().parse::<u32>().ok())
            .filter(|run| *run >= 3)
    });
    let run = started_again.expect("the service should have been started a third time");
    let description = lab.describe(job);
    assert!(
        description.contains("  service    started again whenever it ends"),
        "{description}"
    );
    assert!(description.contains("ended (exit code 3)"), "{description}");

    // What the run before printed, and which run that was.
    let previous = lab.head(&["logs", "--previous", &job.to_string()]);
    assert!(previous.status.success(), "{}", text(&previous.stderr));
    let printed = text(&previous.stdout);
    assert!(
        printed.starts_with("run ") && printed.ends_with('\n'),
        "{printed}"
    );
    let printed_run: u32 = printed[4..].trim().parse().unwrap();
    assert!(printed_run >= run - 1, "{printed} while on run {run}");
    assert!(text(&previous.stderr).contains(&format!("of job {job}")));

    // Cancelled: over, and never started again.
    lab.ok("head-1", &["cancel", &job.to_string()]);
    lab.wait_until(job, "cancelled");

    // A plain job has no run before to show, and says so.
    let plain = lab.submit(&["--mem", "32M", "--", "true"]);
    lab.wait_until(plain, "done");
    let none = lab.head(&["logs", "--previous", &plain.to_string()]);
    assert!(!none.status.success());
    assert!(
        text(&none.stderr).contains("only one run"),
        "{}",
        text(&none.stderr)
    );
}

/// Whether jobs on this machine are held to the memory they ask for:
/// asked of a job that has run here.
#[cfg(target_os = "linux")]
fn limits_are_enforced(lab: &Lab) -> bool {
    let job = lab.submit(&["--", "true"]);
    lab.wait_until(job, "done").contains("(enforced)")
}

#[cfg(target_os = "linux")]
#[test]
fn a_job_that_uses_more_memory_than_it_asked_for_is_stopped_and_told_so() {
    let lab = Lab::new();
    if !limits_are_enforced(&lab) {
        eprintln!("skipped: this machine's systemd cannot limit a user's processes");
        return;
    }

    // A shell that holds 200 MB in a variable, with 64 MB to do it in.
    let hungry = "x=$(head -c 200000000 /dev/zero | tr '\\0' a); echo ${#x}";
    let stopped = lab.head(&["run", "-f", "--mem", "64M", "--", "sh", "-c", hungry]);
    let said = text(&stopped.stderr);
    assert!(!stopped.status.success(), "{said}");
    assert!(
        said.contains("out of memory: it used more than the 64.0MB it was given"),
        "{said}"
    );
    assert!(said.contains("Give it more with --mem."), "{said}");
    assert_eq!(
        text(&stopped.stdout),
        "",
        "it never got to print the length"
    );

    // With room for it, the same command runs, and what it used is known.
    let fits = lab.head(&["run", "-f", "--mem", "1G", "--", "sh", "-c", hungry]);
    assert_eq!(fits.status.code(), Some(0), "{}", text(&fits.stderr));
    assert_eq!(text(&fits.stdout), "200000000\n");
    let description = lab.describe(3);
    let used = description
        .lines()
        .find(|line| line.trim_start().starts_with("used"))
        .unwrap_or_else(|| panic!("no figures in:\n{description}"));
    assert!(used.contains("of memory at most"), "{used}");
    assert!(used.contains("of processor time"), "{used}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_job_in_a_scope_leaves_nothing_behind_even_outside_its_process_group() {
    let lab = Lab::new();
    if !limits_are_enforced(&lab) {
        eprintln!("skipped: jobs do not run in a systemd scope on this machine");
        return;
    }
    // `setsid` puts the second sleep in a session of its own, where a
    // signal to the job's process group does not reach it. The scope does.
    let job = lab.submit(&[
        "--",
        "sh",
        "-c",
        "setsid sleep 300 & echo $!; sleep 0.5; echo parent done",
    ]);
    lab.wait_until(job, "done");
    let output = lab.logs(job);
    let escaped = output.lines().next().unwrap().to_string();
    assert!(output.ends_with("parent done\n"), "{output}");
    let gone = wait_for(|| (!is_running(&escaped)).then_some(()));
    assert!(
        gone.is_some(),
        "process {escaped} should not outlive its job"
    );
}
