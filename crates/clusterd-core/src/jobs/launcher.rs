//! How a job's supervisor is started.
//!
//! Where the machine runs systemd, the supervisor is started inside a
//! transient *scope* of the user's own systemd, made for that one job
//! (`systemd-run --user --scope`). That gives the job a control group of
//! its own, which is what lets the kernel hold it to the memory and the
//! processors it was promised, account for what it used, and kill every
//! last process of it. It also puts the job outside the agent's own
//! service, so that stopping or restarting the agent does not touch it.
//! None of this needs root, for the same reason the agent's service does
//! not: it all happens within what the system has already delegated to
//! the user.
//!
//! Where there is no systemd to ask, the supervisor is started as a plain
//! process. The job then runs without enforced limits — the head still
//! places it by what it asked for — and that is said in the log and
//! recorded with the job.

use std::fs::OpenOptions;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use clusterd_proto::JobSpec;
use uuid::Uuid;

use super::dir::JobDir;
use super::supervisor::{self, scope_name};

/// How long a trial run of [`Launcher::detect`] may take. An agent finds
/// out how to start jobs when its first job arrives, and says nothing to
/// the head meanwhile: this, twice over, has to stay well within the
/// heartbeat timeout.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// What systemd is to do with a scope when the kernel kills a process in
/// it for exceeding the memory limit: nothing. Left to itself it stops
/// the whole scope — the job's supervisor included, which is the one
/// process that could have said why the job ended.
const OOM_POLICY: &str = "OOMPolicy=continue";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launcher {
    /// As a plain process: no limits.
    Direct,
    /// In a systemd scope of its own, which limits the job's memory
    /// and/or processor time as far as this machine's systemd may.
    Scope {
        memory: bool,
        cpu: bool,
        /// Whether this systemd is to be told to leave a scope alone
        /// when the kernel kills a process in it for exceeding the
        /// memory limit (see [`OOM_POLICY`]). Older ones do not know the
        /// setting, and never interfere.
        oom_policy: bool,
    },
    /// As a thread of this process, with a short grace period for jobs
    /// asked to stop. For tests, which have no `clusterd` executable to
    /// start a supervisor from; never chosen by [`Launcher::detect`].
    InProcess,
}

/// Runs `command` to its end, or kills it after `within`. Returns whether
/// it succeeded, and what it wrote to its standard output and error —
/// which must be little, since nothing reads it until the command ends.
pub(crate) fn run_briefly(
    mut command: Command,
    within: Duration,
) -> std::io::Result<(bool, String, String)> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + within;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no answer within {within:?}"),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = child.wait_with_output()?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
    Ok((status.success(), text(&output.stdout), text(&output.stderr)))
}

impl Launcher {
    /// Finds out how jobs can be started on this machine, by starting
    /// `exe` (this program) the way a job would be and asking it what
    /// limits it found itself under. Returns, with the answer, a few
    /// words on what is missing if memory cannot be limited.
    pub fn detect(exe: &Path) -> (Self, Option<String>) {
        if !cfg!(target_os = "linux") {
            return (
                Launcher::Direct,
                Some("limits are enforced with systemd, which this system does not have".into()),
            );
        }
        let mut why_not = String::new();
        // With the setting newer versions of systemd need, then without
        // it for those that do not know it.
        for oom_policy in [true, false] {
            let mut probe = Command::new("systemd-run");
            probe
                .args(["--user", "--scope", "--quiet", "--collect"])
                .arg(format!(
                    "--unit=clusterd-probe-{}-{}",
                    std::process::id(),
                    Uuid::now_v7().simple()
                ))
                .args(["-p", "MemoryMax=64M", "-p", "MemorySwapMax=0"])
                .args(["-p", "CPUQuota=100%"]);
            if oom_policy {
                probe.args(["-p", OOM_POLICY]);
            }
            probe.arg("--").arg(exe).args(["internal", "job-probe"]);
            match run_briefly(probe, PROBE_TIMEOUT) {
                Ok((true, answer, _)) => {
                    let memory = answer.contains("memory=yes");
                    let cpu = answer.contains("cpu=yes");
                    let missing = (!memory).then(|| {
                        "this machine's systemd may not limit the memory of a user's \
                         processes (the memory controller is not delegated to user sessions)"
                            .to_string()
                    });
                    let scope = Launcher::Scope {
                        memory,
                        cpu,
                        oom_policy,
                    };
                    return (scope, missing);
                }
                Ok((false, _, complaint)) => {
                    why_not = format!(
                        "systemd would not start a scope for this user: {}",
                        complaint.lines().last().unwrap_or("no reason given")
                    );
                }
                Err(e) => {
                    why_not = format!("systemd-run could not be used: {e}");
                    // Not there, or not answering: asking again without
                    // the setting would be no different.
                    break;
                }
            }
        }
        (Launcher::Direct, Some(why_not))
    }

    /// Whether jobs started this way are held to the memory they asked
    /// for.
    pub fn limits_memory(&self) -> bool {
        matches!(self, Launcher::Scope { memory: true, .. })
    }

    /// Starts the supervisor of the job in `dir`. Returns the process that
    /// was started, if one was, for its parent to collect when it ends.
    ///
    /// The job's lock is taken here and handed to the supervisor as its
    /// standard input, so that the job counts as supervised from before
    /// the supervisor exists until the moment it is gone, with no gap in
    /// which it could be taken for dead.
    pub(crate) fn launch(
        &self,
        exe: &Path,
        dir: &JobDir,
        spec: &JobSpec,
    ) -> std::io::Result<Option<Child>> {
        let lock = dir.take_lock()?;
        let mut command = match self {
            Launcher::InProcess => {
                let dir = dir.clone();
                let options = supervisor::Options {
                    cancel_grace: Duration::from_millis(500),
                    ..supervisor::Options::default()
                };
                std::thread::spawn(move || {
                    let _held_while_supervising = lock;
                    if let Err(e) = supervisor::supervise(&dir, options) {
                        tracing::error!("supervising job {}: {e}", dir.job_id());
                    }
                });
                return Ok(None);
            }
            Launcher::Direct => Command::new(exe),
            Launcher::Scope {
                memory,
                cpu,
                oom_policy,
            } => {
                let mut command = Command::new("systemd-run");
                command
                    .args(["--user", "--scope", "--quiet", "--collect"])
                    .arg(format!("--unit={}", scope_name(dir.job_id())))
                    .arg("--description=clusterd job");
                if *oom_policy {
                    command.args(["-p", OOM_POLICY]);
                }
                if *memory {
                    // No swap on top: the limit is the limit.
                    command
                        .arg("-p")
                        .arg(format!("MemoryMax={}", spec.mem_bytes))
                        .args(["-p", "MemorySwapMax=0"]);
                }
                if *cpu {
                    command
                        .arg("-p")
                        .arg(format!("CPUQuota={}%", u64::from(spec.cpus) * 100));
                }
                command.arg("--").arg(exe);
                command
            }
        };
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.supervisor_log_path())?;
        {
            use std::os::unix::process::CommandExt;
            // A process group of its own, so that what is typed at the
            // terminal an agent was started from (Ctrl-C) reaches the
            // agent and not its jobs.
            command.process_group(0);
        }
        let child = command
            .args(["internal", "job-run"])
            .arg(dir.path())
            .stdin(Stdio::from(lock))
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()?;
        // `command` goes here, and with it this process's own hold on the
        // lock: from now on only the supervisor has it.
        Ok(Some(child))
    }

    /// Kills whatever is left of a job whose supervisor is gone without
    /// having finished. Only a scope can be asked that: a plain process
    /// leaves nothing by which what it started could be found for sure.
    ///
    /// `launcher` is how this agent starts jobs. One that has not started
    /// any yet does not know; the job was then started by the agent before
    /// it, in a scope or not, and asking for a scope that never was does no
    /// harm.
    pub(crate) fn kill_leftovers(launcher: Option<&Self>, job_id: Uuid) {
        let may_be_a_scope = match launcher {
            Some(Launcher::Scope { .. }) => true,
            Some(Launcher::Direct | Launcher::InProcess) => false,
            None => cfg!(target_os = "linux"),
        };
        if may_be_a_scope {
            let mut kill = Command::new("systemctl");
            kill.args(["--user", "kill", "--signal=KILL"])
                .arg(scope_name(job_id));
            // Fails if nothing is left, which is the usual case.
            let _ = run_briefly(kill, Duration::from_secs(5));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::dir::tests::spec;
    use super::*;
    use clusterd_proto::JobOutcome;

    #[test]
    fn a_command_is_run_to_its_end_and_its_words_are_returned() {
        let mut command = Command::new("sh");
        command.args(["-c", "echo out; echo err >&2"]);
        let (ok, out, err) = run_briefly(command, Duration::from_secs(10)).unwrap();
        assert!(ok);
        assert_eq!((out.as_str(), err.as_str()), ("out", "err"));

        let mut command = Command::new("sh");
        command.args(["-c", "exit 4"]);
        assert!(!run_briefly(command, Duration::from_secs(10)).unwrap().0);
    }

    #[test]
    fn a_command_that_does_not_end_is_killed() {
        let mut command = Command::new("sleep");
        command.arg("30");
        let began = Instant::now();
        let outcome = run_briefly(command, Duration::from_millis(200));
        assert_eq!(outcome.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_program_that_cannot_be_started_is_an_error_not_a_hang() {
        let command = Command::new("/no/such/program");
        assert!(run_briefly(command, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn in_process_supervisor_holds_the_lock_while_it_runs_the_job() {
        let jobs = tempfile::tempdir().unwrap();
        let asked = spec(&["sh", "-c", "echo hello; sleep 0.3"]);
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &asked).unwrap();

        let child = Launcher::InProcess
            .launch(Path::new("/unused"), &dir, &asked)
            .unwrap();
        assert!(child.is_none());
        assert!(dir.supervised(), "from the moment it is launched");

        let deadline = Instant::now() + Duration::from_secs(10);
        while dir.supervised() {
            assert!(Instant::now() < deadline, "the job never ended");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Gone, so the result is there.
        assert_eq!(dir.result().unwrap().outcome, JobOutcome::Exited(0));
        assert!(!Launcher::InProcess.limits_memory());
    }

    #[test]
    fn a_job_already_supervised_is_not_started_again() {
        let jobs = tempfile::tempdir().unwrap();
        let asked = spec(&["true"]);
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &asked).unwrap();
        let _held = dir.take_lock().unwrap();
        assert!(Launcher::InProcess
            .launch(Path::new("/unused"), &dir, &asked)
            .is_err());
    }

    #[test]
    fn only_a_scope_that_limits_memory_says_so() {
        assert!(Launcher::Scope {
            memory: true,
            cpu: false,
            oom_policy: true
        }
        .limits_memory());
        assert!(!Launcher::Scope {
            memory: false,
            cpu: true,
            oom_policy: false
        }
        .limits_memory());
        assert!(!Launcher::Direct.limits_memory());
    }
}
