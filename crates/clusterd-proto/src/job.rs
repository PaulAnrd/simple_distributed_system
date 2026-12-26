//! What a job is, as the head tells a worker (`JobAssign`) and as the
//! worker tells the head how it ended (`JobResult`). Like the rest of
//! this crate, these are the forms the program works with: a value that
//! passes `validate` can be put on the wire, and a value that came off
//! the wire has passed it.

/// Most arguments a job's command line may have, the command included.
pub const MAX_JOB_ARGS: usize = 1024;
/// Longest command line, in bytes, counting one separator per argument.
pub const MAX_JOB_ARGV_BYTES: usize = 32 * 1024;
/// Most environment variables a job may be given.
pub const MAX_JOB_ENV_VARS: usize = 256;
/// Most bytes of environment a job may be given, names and values together.
pub const MAX_JOB_ENV_BYTES: usize = 16 * 1024;
/// Longest path of a job's working directory, in bytes.
pub const MAX_JOB_PATH_LEN: usize = 4096;
/// Least memory a job may ask for. The limit also has to hold the small
/// process that supervises the job, so anything much below this would
/// kill jobs that use nothing at all.
pub const MIN_JOB_MEM_BYTES: u64 = 16 * 1024 * 1024;
/// Most CPUs a job may ask for; far above any machine this is meant for.
pub const MAX_JOB_CPUS: u32 = 4096;
/// Most output one `JobOutput` carries. Half a frame, so that the rest of
/// the message always fits.
pub const MAX_JOB_OUTPUT_CHUNK: usize = 32 * 1024;
/// Longest reason a `JobResult` may give for a job that has no exit
/// status, and longest note about the files it left, in bytes.
pub const MAX_JOB_FAILURE_LEN: usize = 1024;
/// Most that can be sent with a job, as the length of the archive of its
/// files: 1 GiB. They go over the connection that carries the heartbeats,
/// and are kept on the head as well as on the machine that runs the job;
/// more than this belongs on storage the machines share.
pub const MAX_JOB_INPUT_BYTES: u64 = 1 << 30;

/// What to run, and what it was promised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    /// The command and its arguments, run as they are: no shell.
    pub argv: Vec<String>,
    /// Added to the environment of the worker's agent.
    pub env: Vec<(String, String)>,
    /// The directory to run in: absolute, or `~` or `~/...` for a path
    /// under the home directory of the account the worker runs as.
    pub cwd: String,
    /// Whether the job fails if `cwd` does not exist on the worker. If
    /// not, it runs in the home directory instead.
    pub cwd_required: bool,
    pub cpus: u32,
    pub mem_bytes: u64,
    /// How much of what the job writes is kept: all of it up to here, and
    /// of more, the end, at least half as long as this.
    pub max_output_bytes: u64,
    /// Whether the job runs in a new directory of its own — `cwd` is then
    /// not used — and the files it leaves there are brought back.
    pub collect: bool,
    /// The length of the archive of files that comes with the job and is
    /// unpacked into its directory before it starts; 0 for none.
    pub input_len: u64,
    /// The most that is brought back of the files the job leaves, as the
    /// length of their archive.
    pub max_files_bytes: u64,
    /// The job is stopped if it runs longer than this many seconds; 0 for
    /// no limit.
    pub time_limit_secs: u64,
}

impl JobSpec {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.argv.is_empty() || self.argv[0].is_empty() {
            return Err("a job needs a command to run");
        }
        if self.argv.len() > MAX_JOB_ARGS {
            return Err("a job's command may have at most 1024 arguments");
        }
        if self.argv.iter().any(|arg| arg.contains('\0')) {
            return Err("a job's command may not contain NUL bytes");
        }
        let argv_bytes: usize = self.argv.iter().map(|arg| arg.len() + 1).sum();
        if argv_bytes > MAX_JOB_ARGV_BYTES {
            return Err("a job's command may be at most 32 KiB long");
        }

        if self.env.len() > MAX_JOB_ENV_VARS {
            return Err("a job may be given at most 256 environment variables");
        }
        let mut env_bytes = 0;
        for (name, value) in &self.env {
            if name.is_empty() || name.contains(['=', '\0']) {
                return Err("an environment variable's name may not be empty or contain '='");
            }
            if value.contains('\0') {
                return Err("an environment variable's value may not contain NUL bytes");
            }
            env_bytes += name.len() + value.len() + 2;
        }
        if env_bytes > MAX_JOB_ENV_BYTES {
            return Err("a job's environment variables may be at most 16 KiB in all");
        }

        if self.cwd.len() > MAX_JOB_PATH_LEN || self.cwd.contains('\0') {
            return Err("a job's directory may be at most 4096 bytes long, without NUL bytes");
        }
        if !(self.cwd == "~" || self.cwd.starts_with("~/") || self.cwd.starts_with('/')) {
            return Err("a job's directory must be an absolute path, or start with ~/");
        }

        if self.cpus == 0 || self.cpus > MAX_JOB_CPUS {
            return Err("a job must ask for 1 to 4096 CPUs");
        }
        if self.mem_bytes < MIN_JOB_MEM_BYTES {
            return Err("a job must ask for at least 16 MiB of memory");
        }
        if self.max_output_bytes == 0 {
            return Err("a job must be allowed some output");
        }
        if self.input_len > MAX_JOB_INPUT_BYTES {
            return Err("at most 1 GiB of files can be sent with a job");
        }
        if self.input_len > 0 && !self.collect {
            return Err("files sent with a job need a directory of its own to go into");
        }
        if self.collect && self.max_files_bytes == 0 {
            return Err("a job whose files are collected must be allowed some");
        }
        Ok(())
    }
}

/// How a job's command ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobOutcome {
    /// It ran and exited with this code.
    Exited(u8),
    /// It ran and was killed by this signal.
    Signaled(u8),
    /// There is no exit status, and this is why: the command could not be
    /// started, or what became of it is not known.
    Failed(String),
}

/// What a worker reports about a job that is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobResult {
    pub outcome: JobOutcome,
    /// How much the job wrote in all.
    pub output_len: u64,
    /// Not all of that is kept: the beginning has gone, or some of it could
    /// not be written down.
    pub output_truncated: bool,
    /// It ended because it was asked to.
    pub cancelled: bool,
    /// Something in it was killed for exceeding the memory limit.
    pub out_of_memory: bool,
    /// The most memory it had in use at once, if the worker could tell.
    pub peak_mem_bytes: Option<u64>,
    /// Processor time it used, if the worker could tell.
    pub cpu_time_ms: Option<u64>,
    /// How long the command ran.
    pub wall_time_ms: u64,
    /// The length of the archive of files it left; 0 if there is none.
    pub files_len: u64,
    /// Something to know about those files: that they were too large to
    /// send and where they are, or that some were left out.
    pub files_note: Option<String>,
    /// It was stopped for running longer than its time limit.
    pub timed_out: bool,
    /// It did not end by itself. Its supervisor was gone, so that nobody saw
    /// it end; or its machine had run out of memory, and the kernel killed
    /// it for what others had used.
    pub lost: bool,
    /// Its command was certainly never started, for a reason of the
    /// machine's and not of the job's: it may be given out again, here or
    /// elsewhere, without any risk of running twice.
    pub refused: bool,
}

impl JobResult {
    /// The result of a job that has no exit status, for the reason given.
    /// The reason is made fit to send: see [`printable`].
    pub fn failed(reason: &str) -> Self {
        Self {
            outcome: JobOutcome::Failed(printable(reason, MAX_JOB_FAILURE_LEN)),
            output_len: 0,
            output_truncated: false,
            cancelled: false,
            out_of_memory: false,
            peak_mem_bytes: None,
            cpu_time_ms: None,
            wall_time_ms: 0,
            files_len: 0,
            files_note: None,
            timed_out: false,
            lost: false,
            refused: false,
        }
    }

    /// The result of a job that this machine could not take, for the
    /// reason given: see [`JobResult::refused`].
    pub fn refused(reason: &str) -> Self {
        Self {
            refused: true,
            ..Self::failed(reason)
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        match &self.outcome {
            JobOutcome::Exited(_) => {}
            JobOutcome::Signaled(signal) => {
                if !(1..=64).contains(signal) {
                    return Err("a signal number must be between 1 and 64");
                }
            }
            JobOutcome::Failed(reason) => {
                if reason.len() > MAX_JOB_FAILURE_LEN {
                    return Err("the reason a job failed may be at most 1024 bytes long");
                }
                if reason.chars().any(char::is_control) {
                    return Err("the reason a job failed contains control characters");
                }
            }
        }
        if self.refused && !matches!(self.outcome, JobOutcome::Failed(_)) {
            return Err("a job that ran cannot have been refused");
        }
        if let Some(note) = &self.files_note {
            if note.len() > MAX_JOB_FAILURE_LEN || note.chars().any(char::is_control) {
                return Err(
                    "a note about a job's files must be at most 1024 bytes of printable text",
                );
            }
        }
        Ok(())
    }
}

/// `text` made fit to show in a terminal and to send in a message that
/// allows `max` bytes: control characters become `?`, and what does not
/// fit is cut off, never in the middle of a character.
///
/// Used for text that comes from the machine rather than from a person —
/// an error from the operating system, a path — where refusing an odd
/// character would lose the message that explains a failure.
pub fn printable(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    for ch in text.chars() {
        let ch = if ch.is_control() { '?' } else { ch };
        if out.len() + ch.len_utf8() > max {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample_spec() -> JobSpec {
        JobSpec {
            argv: vec!["./sim".to_string(), "--seed".to_string(), "3".to_string()],
            env: vec![("OMP_NUM_THREADS".to_string(), "2".to_string())],
            cwd: "~/sim".to_string(),
            cwd_required: false,
            cpus: 2,
            mem_bytes: 1 << 30,
            max_output_bytes: 64 << 20,
            collect: false,
            input_len: 0,
            max_files_bytes: 0,
            time_limit_secs: 0,
        }
    }

    fn spec_with(change: impl FnOnce(&mut JobSpec)) -> JobSpec {
        let mut spec = sample_spec();
        change(&mut spec);
        spec
    }

    #[test]
    fn a_plain_job_is_valid() {
        assert_eq!(sample_spec().validate(), Ok(()));
        // An empty argument is an argument like any other; only the
        // command itself may not be empty.
        assert!(spec_with(|s| s.argv.push(String::new())).validate().is_ok());
        for cwd in ["~", "~/a/b", "/", "/srv/data"] {
            assert!(
                spec_with(|s| s.cwd = cwd.to_string()).validate().is_ok(),
                "{cwd}"
            );
        }
    }

    #[test]
    fn what_a_job_may_not_be() {
        let invalid = [
            spec_with(|s| s.argv.clear()),
            spec_with(|s| s.argv[0].clear()),
            spec_with(|s| s.argv = vec!["x".to_string(); MAX_JOB_ARGS + 1]),
            spec_with(|s| s.argv.push("nul\0byte".to_string())),
            spec_with(|s| s.argv.push("a".repeat(MAX_JOB_ARGV_BYTES))),
            spec_with(|s| s.env = vec![("A".to_string(), "b".to_string()); MAX_JOB_ENV_VARS + 1]),
            spec_with(|s| s.env = vec![(String::new(), "b".to_string())]),
            spec_with(|s| s.env = vec![("A=B".to_string(), "c".to_string())]),
            spec_with(|s| s.env = vec![("A".to_string(), "nul\0".to_string())]),
            spec_with(|s| s.env = vec![("A".to_string(), "b".repeat(MAX_JOB_ENV_BYTES))]),
            spec_with(|s| s.cwd = String::new()),
            spec_with(|s| s.cwd = "relative/path".to_string()),
            spec_with(|s| s.cwd = "~other/path".to_string()),
            spec_with(|s| s.cwd = format!("/{}", "d".repeat(MAX_JOB_PATH_LEN))),
            spec_with(|s| s.cwd = "/nul\0".to_string()),
            spec_with(|s| s.cpus = 0),
            spec_with(|s| s.cpus = MAX_JOB_CPUS + 1),
            spec_with(|s| s.mem_bytes = MIN_JOB_MEM_BYTES - 1),
            spec_with(|s| s.max_output_bytes = 0),
            // Files to send, and nowhere of its own to put them.
            spec_with(|s| s.input_len = 1),
            spec_with(|s| {
                s.collect = true;
                s.max_files_bytes = 1;
                s.input_len = MAX_JOB_INPUT_BYTES + 1;
            }),
            // Collected, and allowed nothing.
            spec_with(|s| s.collect = true),
        ];
        for spec in invalid {
            assert!(spec.validate().is_err(), "{spec:?} should be invalid");
        }
    }

    #[test]
    fn a_job_with_a_directory_of_its_own_may_have_files_sent_with_it() {
        let collected = spec_with(|s| {
            s.collect = true;
            s.max_files_bytes = 4 << 30;
        });
        assert_eq!(collected.validate(), Ok(()));
        let with_files = spec_with(|s| {
            s.collect = true;
            s.max_files_bytes = 1;
            s.input_len = MAX_JOB_INPUT_BYTES;
            s.time_limit_secs = 3600;
        });
        assert_eq!(with_files.validate(), Ok(()));
    }

    #[test]
    fn the_largest_valid_job_is_still_within_its_bounds() {
        // Exactly at each limit.
        let spec = spec_with(|s| {
            s.argv = vec!["a".repeat(31); MAX_JOB_ARGS];
            s.env = vec![("N".repeat(31), "v".repeat(31)); MAX_JOB_ENV_VARS];
            s.cwd = format!("/{}", "d".repeat(MAX_JOB_PATH_LEN - 1));
            s.cpus = MAX_JOB_CPUS;
            s.mem_bytes = MIN_JOB_MEM_BYTES;
        });
        assert_eq!(spec.validate(), Ok(()));
    }

    #[test]
    fn printable_text_has_no_control_characters_and_fits() {
        assert_eq!(printable("plain", 100), "plain");
        assert_eq!(printable("two\nlines\x1b[0m", 100), "two?lines?[0m");
        assert_eq!(printable("abcdef", 4), "abcd");
        // 'é' is two bytes and is not cut in half.
        assert_eq!(printable("aé", 2), "a");
        assert_eq!(printable("aé", 3), "aé");
        assert_eq!(printable("", 0), "");
    }

    #[test]
    fn a_failed_result_is_always_valid() {
        let long_and_odd = format!("{}\n\x07", "x".repeat(5000));
        let result = JobResult::failed(&long_and_odd);
        assert_eq!(result.validate(), Ok(()));
        match result.outcome {
            JobOutcome::Failed(reason) => assert_eq!(reason.len(), MAX_JOB_FAILURE_LEN),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn results_are_checked() {
        let with = |outcome| JobResult {
            outcome,
            ..JobResult::failed("x")
        };
        assert!(with(JobOutcome::Exited(0)).validate().is_ok());
        assert!(with(JobOutcome::Exited(255)).validate().is_ok());
        assert!(with(JobOutcome::Signaled(9)).validate().is_ok());
        assert!(with(JobOutcome::Signaled(0)).validate().is_err());
        assert!(with(JobOutcome::Signaled(65)).validate().is_err());
        assert!(with(JobOutcome::Failed("bell\x07".to_string()))
            .validate()
            .is_err());
        assert!(
            with(JobOutcome::Failed("x".repeat(MAX_JOB_FAILURE_LEN + 1)))
                .validate()
                .is_err()
        );

        let noted = |note: &str| JobResult {
            files_note: Some(note.to_string()),
            ..with(JobOutcome::Exited(0))
        };
        assert!(noted("kept on this machine in /home/ann/x")
            .validate()
            .is_ok());
        assert!(noted("two\nlines").validate().is_err());
        assert!(noted(&"x".repeat(MAX_JOB_FAILURE_LEN + 1))
            .validate()
            .is_err());
    }
}
