//! The commands about jobs: `run`, `jobs`, `logs`, `wait`, `fetch` and
//! `cancel`. Each asks the head's agent over its control socket and
//! prints the answer; what a job *is* and how it is run are in
//! `clusterd_core::jobs`.
//!
//! Two of them also touch the head's data directory themselves, which
//! they can because the command and the head's agent are the same account
//! on the same machine: `run --copy` packs the files to send with a job
//! and leaves the archive where the agent takes it, and `fetch` unpacks
//! the archive of what a job left. Neither goes through the control
//! socket, which carries requests, not gigabytes.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;
use uuid::Uuid;

use clusterd_core::config::{self, Config, Role};
use clusterd_core::ipc::{self, JobInfo, Piece, RunRequest, Seen};
use clusterd_core::jobs::archive::{self, PackError, Source, UnpackError};
use clusterd_core::jobs::{
    files_archive_path, human_bytes, staging_dir, JobState, DEFAULT_JOB_MEM_BYTES,
    MAX_JOB_INPUT_BYTES,
};
use clusterd_core::Error;

/// Most jobs one `clusterd run --array` submits, and most one `wait`,
/// `fetch` or `cancel` names.
const MAX_JOBS_AT_ONCE: u64 = 10_000;
/// The name of the environment variable in which a job of an array finds
/// its number in the array.
const ARRAY_INDEX_VAR: &str = "CLUSTERD_ARRAY_INDEX";
/// How long a command that waits for a job goes on when the agent stops
/// answering: the agent may be starting again, as a new version say, and
/// the job knows nothing of that.
const AGENT_AWAY: Duration = Duration::from_secs(30);
/// How often it looks whether the agent is there again.
const AGENT_AWAY_PAUSE: Duration = Duration::from_millis(250);

#[derive(clap::Args, Debug)]
pub struct RunArgs {
    /// Processors the job needs.
    #[arg(long, short = 'c', default_value_t = 1, value_name = "N")]
    pub cpus: u32,
    /// Memory the job needs, such as 500M or 4G [default: 1G]. A job is
    /// held to it where the machine can: one that uses more is stopped.
    #[arg(long, short = 'm', value_name = "SIZE", value_parser = parse_size)]
    pub mem: Option<u64>,
    /// Run it on this machine and no other. A service, too, then waits for
    /// that machine if it is lost.
    #[arg(long, value_name = "MACHINE")]
    pub on: Option<String>,
    /// The directory to run in, which must exist on the machine that runs
    /// the job. Without this, the job runs in the directory this command
    /// is typed in if the machine has it, and in the home directory if not.
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Send a file or a directory with the job. The job then runs in a
    /// new directory of its own that holds them, each under its own name
    /// (DIR/. sends what is in a directory, not the directory), and the
    /// files it leaves there are brought back: see `clusterd fetch`. May
    /// be given several times; 1G in all.
    #[arg(long, value_name = "PATH", conflicts_with = "dir")]
    pub copy: Vec<String>,
    /// Run the job in a new, empty directory of its own and bring back
    /// the files it leaves there: see `clusterd fetch`. Implied by --copy.
    #[arg(long, conflicts_with = "dir")]
    pub collect: bool,
    /// Stop the job if it runs longer than this, such as 90s, 30m or 12h.
    #[arg(long, value_name = "TIME", value_parser = parse_time)]
    pub time_limit: Option<u64>,
    /// Run the job again, up to N times, if it is lost: its machine
    /// restarted, was removed, or has not answered for 30 seconds (15 to
    /// be taken for down, 15 more to come back). Only for a job that does
    /// no harm if it runs twice: a machine that does not answer may still
    /// be running it.
    #[arg(long, value_name = "N", default_value_t = 0)]
    pub retry: u32,
    /// Keep the job running until it is cancelled: start it again whenever
    /// it ends — after a wait that grows if it keeps ending quickly — and
    /// on another machine if its own stops answering for 30 seconds. For a
    /// program meant to run until stopped, such as a feeder. It is started
    /// afresh, not carried over; and a machine that is only cut off from
    /// the head may still be running it for a while.
    #[arg(long, conflicts_with_all = ["retry", "time_limit"])]
    pub service: bool,
    /// How long the job's machine may fail to answer before the job is
    /// started on another, such as 10s or 5m [default: 30s]. At least 5s;
    /// a machine that goes silent rather than closing its connection is
    /// taken for down only after the heartbeat timeout, 15s by default.
    #[arg(long, value_name = "TIME", value_parser = parse_time)]
    pub move_after: Option<u64>,
    /// Submit one job for each number from A to B. `{}` in the command
    /// and in the values of --env is replaced by the number, which the job
    /// also finds in CLUSTERD_ARRAY_INDEX.
    #[arg(long, value_name = "A-B", value_parser = parse_range, conflicts_with = "follow")]
    pub array: Option<(u64, u64)>,
    /// Set an environment variable for the job. May be given several times.
    #[arg(long, short = 'e', value_name = "NAME=VALUE")]
    pub env: Vec<String>,
    /// Stay, show what the job prints, and exit with its exit code when it
    /// ends. Ctrl-C stops showing; the job goes on.
    #[arg(long, short = 'f')]
    pub follow: bool,
    /// The command and its arguments, run as they are (no shell).
    #[arg(required = true, trailing_var_arg = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

/// Reads a size such as `500M`, `4G` or `1.5GiB`. Units are powers of
/// 1024, as in what `clusterd status` prints. A unit is required: a bare
/// number means bytes to some programs and megabytes to others.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let expected = || format!("{text:?} is not a size; write it like 500M or 4G");
    let text = text.trim();
    let digits = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .ok_or_else(|| format!("{text:?} has no unit; write it like 500M or 4G"))?;
    let (number, unit) = text.split_at(digits);
    let number: f64 = number.parse().map_err(|_| expected())?;
    let unit = unit.trim().to_ascii_uppercase();
    let unit = unit
        .strip_suffix("IB")
        .or_else(|| unit.strip_suffix('B'))
        .unwrap_or(&unit);
    let factor: u64 = match unit {
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        _ => return Err(expected()),
    };
    let bytes = number * factor as f64;
    if !bytes.is_finite() || bytes >= u64::MAX as f64 {
        return Err(expected());
    }
    Ok(bytes.round() as u64)
}

/// Reads a length of time such as `90s`, `30m`, `12h` or `1.5d`, as whole
/// seconds. A unit is required, for the reason a size needs one.
pub fn parse_time(text: &str) -> Result<u64, String> {
    let expected = || format!("{text:?} is not a length of time; write it like 90s, 30m or 12h");
    let text = text.trim();
    let digits = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .ok_or_else(|| format!("{text:?} has no unit; write it like 90s, 30m or 12h"))?;
    let (number, unit) = text.split_at(digits);
    let number: f64 = number.parse().map_err(|_| expected())?;
    let factor: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "s" | "sec" | "secs" => 1.0,
        "m" | "min" | "mins" => 60.0,
        "h" | "hr" | "hrs" => 3_600.0,
        "d" | "day" | "days" => 86_400.0,
        _ => return Err(expected()),
    };
    let secs = (number * factor).ceil();
    // A hundred years is no limit at all, and is where this stops being
    // exact.
    if !(1.0..=3_153_600_000.0).contains(&secs) {
        return Err(format!(
            "{text:?} is not a time limit: it must be at least one second"
        ));
    }
    Ok(secs as u64)
}

/// Reads `A-B` as the numbers from A to B, both included.
pub fn parse_range(text: &str) -> Result<(u64, u64), String> {
    let expected = || format!("{text:?} is not a range of numbers; write it like 1-10");
    let (first, last) = text.trim().split_once('-').ok_or_else(expected)?;
    let first: u64 = first.trim().parse().map_err(|_| expected())?;
    let last: u64 = last.trim().parse().map_err(|_| expected())?;
    if first > last {
        return Err(format!(
            "{text:?} is an empty range: it ends before it starts"
        ));
    }
    if last - first >= MAX_JOBS_AT_ONCE {
        return Err(format!(
            "{text:?} is more than {MAX_JOBS_AT_ONCE} numbers, the most that are taken at once"
        ));
    }
    Ok((first, last))
}

/// The jobs named on a command line, where each word is a job's number
/// or a range of them (`12-21`): in the order given, each once.
pub fn job_numbers(words: &[String]) -> anyhow::Result<Vec<u64>> {
    let mut numbers = Vec::new();
    let mut seen = BTreeSet::new();
    for word in words {
        let (first, last) = match word.parse::<u64>() {
            Ok(number) => (number, number),
            Err(_) => parse_range(word).map_err(|_| {
                anyhow::anyhow!("{word:?} is not a job: give its number, or a range like 12-21")
            })?,
        };
        anyhow::ensure!(first >= 1, "jobs are numbered from 1");
        for number in first..=last {
            if seen.insert(number) {
                numbers.push(number);
            }
        }
        anyhow::ensure!(
            numbers.len() as u64 <= MAX_JOBS_AT_ONCE,
            "more than {MAX_JOBS_AT_ONCE} jobs at once"
        );
    }
    Ok(numbers)
}

/// Job numbers as one would type them: `12`, `12-21`, `12-14 16`.
fn numbers_text(numbers: &[u64]) -> String {
    let mut sorted = numbers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut text: Vec<String> = Vec::new();
    let mut run: Option<(u64, u64)> = None;
    let close = |run: (u64, u64), text: &mut Vec<String>| {
        text.push(if run.0 == run.1 {
            run.0.to_string()
        } else {
            format!("{}-{}", run.0, run.1)
        });
    };
    for number in sorted {
        run = match run {
            Some((first, last)) if number == last + 1 => Some((first, number)),
            Some(done) => {
                close(done, &mut text);
                Some((number, number))
            }
            None => Some((number, number)),
        };
    }
    if let Some(done) = run {
        close(done, &mut text);
    }
    text.join(" ")
}

/// `path`, written so that it names the same place on another machine: a
/// path under `home` becomes `~/...`, which each machine reads as under
/// the home directory of the account its agent runs as.
fn portable_path(path: &Path, home: Option<&Path>) -> anyhow::Result<String> {
    let under_home = home.and_then(|home| path.strip_prefix(home).ok());
    let portable = match under_home {
        Some(rest) if rest.as_os_str().is_empty() => PathBuf::from("~"),
        Some(rest) => Path::new("~").join(rest),
        None => path.to_path_buf(),
    };
    portable.into_os_string().into_string().map_err(|path| {
        anyhow::anyhow!("the directory {path:?} has a name that is not valid UTF-8")
    })
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

fn env_var(text: &str) -> anyhow::Result<(String, String)> {
    match text.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_string(), value.to_string())),
        _ => anyhow::bail!("--env takes NAME=VALUE, and {text:?} is not that"),
    }
}

/// The control socket of the head whose data directory is `data_dir`.
/// Fails, pointing to the head, if this is a worker: jobs are asked of
/// the head, and a worker's missing socket would otherwise suggest that
/// its agent is not running.
fn head_socket(data_dir: &Path) -> anyhow::Result<PathBuf> {
    if let Ok(config) = Config::load(data_dir) {
        anyhow::ensure!(
            config.role == Role::Head,
            "'{}' is a worker, and jobs are submitted and followed on the head: run this on \
             the head ({})",
            config.node_name,
            config.head_addr.as_deref().unwrap_or("address unknown")
        );
    }
    Ok(config::uds_socket_path(data_dir))
}

/// The archive of the files to send with a job, where the head takes it
/// from. It is this command's until the head has taken it for every job
/// that is to have it, and is removed when this goes.
struct Staged {
    path: PathBuf,
    /// Its name in the head's staging directory, which is what the head
    /// is told.
    name: String,
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Packs what `--copy` names into one archive in the staging directory of
/// the head whose data directory is `data_dir`. `None` if there is
/// nothing to send.
fn stage_files(data_dir: &Path, copy: &[String]) -> anyhow::Result<Option<Staged>> {
    if copy.is_empty() {
        return Ok(None);
    }
    let staging = staging_dir(data_dir);
    // The head's agent makes these when it starts; made here as well, the
    // same way, for a head that has not been started since it was set up.
    for dir in [config::job_files_dir(data_dir), staging.clone()] {
        config::create_private_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let name = format!("{}.tar", Uuid::now_v7());
    let staged = Staged {
        path: staging.join(&name),
        name,
    };
    let sources: Vec<Source> = copy.iter().map(|path| Source::parse(path)).collect();
    let packed =
        archive::pack_named(&sources, &staged.path, MAX_JOB_INPUT_BYTES).map_err(|e| match e {
            PackError::TooLarge { limit } => anyhow::anyhow!(
                "what --copy names is more than the {} that can be sent with a job. Put large \
                 data where the machine that runs the job can read it, and give the job its path",
                human_bytes(limit)
            ),
            PackError::Refused(why) => anyhow::anyhow!(why),
            PackError::Io(e) => {
                anyhow::Error::new(e).context("packing the files to send with the job")
            }
        })?;
    if packed.left_out > 0 {
        eprintln!(
            "Note: {} thing(s) in what --copy names are neither files nor directories (links, \
             mostly) and are not sent.",
            packed.left_out
        );
    }
    // Nothing in it — what is in an empty directory — is nothing to send.
    Ok((packed.archive_len > 0).then_some(staged))
}

/// The job of an array that has the number `index`: `{}` in its command
/// and in the values of its variables is that number, and it is told it.
fn for_index(request: &RunRequest, index: u64) -> RunRequest {
    let number = index.to_string();
    let mut request = request.clone();
    for arg in &mut request.argv {
        *arg = arg.replace("{}", &number);
    }
    for (_, value) in &mut request.env {
        *value = value.replace("{}", &number);
    }
    request.env.push((ARRAY_INDEX_VAR.to_string(), number));
    request
}

pub async fn cmd_run(data_dir: &Path, args: RunArgs) -> anyhow::Result<ExitCode> {
    let socket = head_socket(data_dir)?;
    let home = home_dir();
    let (cwd, cwd_required) = match &args.dir {
        Some(dir) => (
            std::path::absolute(dir).with_context(|| format!("resolving {}", dir.display()))?,
            true,
        ),
        None => (
            std::env::current_dir().context("finding the current directory")?,
            false,
        ),
    };
    let env = args
        .env
        .iter()
        .map(|var| env_var(var))
        .collect::<anyhow::Result<_>>()?;
    // Packed once, however many jobs are to have them.
    let staged = stage_files(data_dir, &args.copy)?;
    let request = RunRequest {
        argv: args.command,
        env,
        cwd: portable_path(&cwd, home.as_deref())?,
        cwd_required,
        cpus: args.cpus,
        mem_bytes: args.mem.unwrap_or(DEFAULT_JOB_MEM_BYTES),
        node: args.on,
        collect: args.collect || !args.copy.is_empty(),
        input_archive: staged.as_ref().map(|staged| staged.name.clone()),
        time_limit_secs: args.time_limit.unwrap_or(0),
        retries: args.retry,
        service: args.service,
        move_after_secs: args.move_after.unwrap_or(0),
        more_to_come: false,
    };

    let Some((first, last)) = args.array else {
        let job = ipc::submit(&socket, request)
            .await
            .context("submitting the job to the local agent")?;
        // The head has its own copy of them from here on.
        drop(staged);
        // To standard error when following: standard output then carries
        // the job's output and nothing else.
        let announcement = announce(&job);
        if job.unconfirmed {
            eprintln!("{NOT_WITH_THE_STANDBY}");
        }
        if !args.follow {
            println!("{announcement}");
            println!("What it prints: clusterd logs {}", job.number);
            if job.collect {
                println!("What it leaves: clusterd fetch {}", job.number);
            }
            return Ok(ExitCode::SUCCESS);
        }
        eprintln!("{announcement}");
        // The agent has just answered.
        let mut patience = Patience::none_yet();
        patience.answered();
        return follow(&socket, job.number, patience).await;
    };

    let mut submitted: Vec<JobInfo> = Vec::new();
    for index in first..=last {
        let request = RunRequest {
            more_to_come: index < last,
            ..for_index(&request, index)
        };
        match ipc::submit(&socket, request).await {
            Ok(job) => submitted.push(job),
            Err(e) => {
                if let (Some(from), Some(to)) = (submitted.first(), submitted.last()) {
                    eprintln!(
                        "Jobs {} to {} were submitted, for {first} to {}; the rest were not.",
                        from.number,
                        to.number,
                        index - 1
                    );
                }
                return Err(anyhow::Error::new(e)
                    .context(format!("submitting the job for {index} to the local agent")));
            }
        }
    }
    drop(staged);
    if submitted.last().is_some_and(|job| job.unconfirmed) {
        eprintln!("{NOT_WITH_THE_STANDBY}");
    }
    print!("{}", announce_array(&submitted, first, last));
    Ok(ExitCode::SUCCESS)
}

/// Said when a command was carried out on the head and its standby does not
/// have that yet: if the head were lost now, it would not have happened.
const NOT_WITH_THE_STANDBY: &str = "Note: this is written down here, and the standby head does \
     not have it yet. It takes effect once the standby has it, or once enough workers have \
     confirmed that the standby is gone (see `clusterd status`).";

/// What `clusterd run --array` says about the jobs it has just submitted.
fn announce_array(jobs: &[JobInfo], first: u64, last: u64) -> String {
    use std::fmt::Write;

    let numbers: Vec<u64> = jobs.iter().map(|job| job.number).collect();
    let numbers = numbers_text(&numbers);
    let mut text = String::new();
    let Some(any) = jobs.first() else {
        return text;
    };
    let _ = writeln!(
        text,
        "{} jobs submitted, for {first} to {last}: {numbers} ({} CPU{}, {} memory each).",
        jobs.len(),
        any.cpus,
        if any.cpus == 1 { "" } else { "s" },
        human_bytes(any.mem_bytes)
    );
    let _ = writeln!(text, "How they are doing: clusterd jobs");
    let _ = writeln!(text, "To wait for them:   clusterd wait {numbers}");
    if any.collect {
        let _ = writeln!(text, "What they leave:    clusterd fetch {numbers}");
    }
    text
}

/// What `clusterd run` says about the job it has just submitted.
fn announce(job: &JobInfo) -> String {
    let asked = format!(
        "{} CPU{}, {} memory",
        job.cpus,
        if job.cpus == 1 { "" } else { "s" },
        human_bytes(job.mem_bytes)
    );
    let mut text = match &job.node_name {
        Some(node) => format!("Job {} is on {node} ({asked}).", job.number),
        None => format!(
            "Job {} is waiting ({asked}): {}.",
            job.number,
            if job.note.is_empty() {
                "for a machine"
            } else {
                &job.note
            }
        ),
    };
    // Most services are meant to move.
    if let (true, Some(node)) = (job.service, &job.pinned_node) {
        text.push_str(&format!(
            "\nIt stays on {node} (--on): if {node} is lost, it does not move to another machine."
        ));
    }
    text
}

pub async fn cmd_logs(
    data_dir: &Path,
    number: u64,
    follow_it: bool,
    previous: bool,
) -> anyhow::Result<ExitCode> {
    let socket = head_socket(data_dir)?;
    if previous {
        let mut show = Show::new(number);
        let shown = ipc::previous_logs(&socket, number, |piece| show.piece(piece)).await;
        return match shown {
            Ok(job) => {
                eprintln!(
                    "(that was run {} of job {number}; it is on run {})",
                    job.attempt.saturating_sub(1),
                    job.attempt
                );
                Ok(ExitCode::SUCCESS)
            }
            Err(_) if show.reader_left => Ok(ExitCode::SUCCESS),
            Err(e) => Err(anyhow::Error::new(e)
                .context("reading the output of the run before from the local agent")),
        };
    }
    if follow_it {
        return follow(&socket, number, Patience::none_yet()).await;
    }
    if let Some((job, show)) = show_output(&socket, number, false, Patience::none_yet()).await? {
        if let Some(note) = show.incomplete(&job) {
            eprintln!("{note}");
        }
        // Nothing printed is ambiguous for a job that has not run yet.
        if job.state == JobState::Queued {
            let why = note(&job);
            eprintln!(
                "(job {number} has not started{})",
                if why.is_empty() {
                    String::new()
                } else {
                    format!(": {why}")
                }
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// How a command that waits for a job bears with an agent that is not
/// there: not at all before the agent has answered once, for then it is not
/// running; and after that, for [`AGENT_AWAY`].
struct Patience {
    has_answered: bool,
    away_since: Option<Instant>,
    said_so: bool,
}

impl Patience {
    /// With an agent that has not answered yet.
    fn none_yet() -> Self {
        Self {
            has_answered: false,
            away_since: None,
            said_so: false,
        }
    }

    /// The agent has answered.
    fn answered(&mut self) {
        self.has_answered = true;
        self.away_since = None;
    }

    /// Whether to ask again after the error `e`, which is after a moment.
    async fn again(&mut self, e: &Error) -> bool {
        if !self.has_answered || !matches!(e, Error::UdsConnect { .. } | Error::AgentGone) {
            return false;
        }
        let since = *self.away_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= AGENT_AWAY {
            return false;
        }
        if !self.said_so {
            eprintln!(
                "(the agent on this machine has stopped or is starting again; trying for {} s. \
                 Jobs go on without it)",
                AGENT_AWAY.as_secs()
            );
            self.said_so = true;
        }
        tokio::time::sleep(AGENT_AWAY_PAUSE).await;
        true
    }
}

/// Copies a job's output to standard output, and says on standard error
/// what one cannot see in it: that it is another run's from here on, or
/// that some of it is missing.
struct Show {
    number: u64,
    /// What has been shown.
    seen: Seen,
    /// Something was missing, and that was said.
    gaps: bool,
    /// Whoever was reading has stopped (`clusterd logs 3 | head`).
    reader_left: bool,
}

impl Show {
    fn new(number: u64) -> Self {
        Self {
            number,
            seen: Seen::default(),
            gaps: false,
            reader_left: false,
        }
    }

    fn piece(&mut self, piece: Piece) -> std::io::Result<()> {
        let number = self.number;
        let mut stdout = std::io::stdout().lock();
        if piece.run != self.seen.run {
            if self.seen.run != 0 {
                stdout.flush()?;
                eprintln!(
                    "\n(job {number} was lost and is run again: what follows is run {}, from \
                     its start)",
                    piece.run
                );
            } else if piece.run > 1 {
                eprintln!("(job {number} was run again: this is run {})", piece.run);
            }
            self.seen = Seen {
                run: piece.run,
                up_to: 0,
            };
        }
        let missing = piece.offset.saturating_sub(self.seen.up_to);
        if missing > 0 {
            stdout.flush()?;
            eprintln!(
                "({} that job {number} printed before this is no longer kept)",
                human_bytes(missing)
            );
            self.gaps = true;
        }
        let shown = stdout.write_all(piece.data).and_then(|()| stdout.flush());
        if let Err(e) = &shown {
            self.reader_left = e.kind() == std::io::ErrorKind::BrokenPipe;
        }
        shown?;
        self.seen.up_to = piece.offset + piece.data.len() as u64;
        Ok(())
    }

    /// What to say at the end of `job`'s output if that was not all of it, and
    /// nothing that was shown says so.
    fn incomplete(&self, job: &JobInfo) -> Option<String> {
        let number = self.number;
        let shown = if self.seen.run == job.attempt {
            self.seen.up_to
        } else {
            0
        };
        let missing = job.output_bytes.saturating_sub(shown);
        if job.state.is_over() && missing > 0 {
            return Some(format!(
                "(the last {} that job {number} printed are not here: {})",
                human_bytes(missing),
                still_to_come(job)
            ));
        }
        (job.output_truncated && !self.gaps)
            .then(|| format!("(not all that job {number} printed is kept)"))
    }
}

/// Why something that a job printed or left, which has ended, is not on the
/// head although the head knows of it, and what becomes of it. It was the
/// standby when the job ended, or not even that, and took over before all of
/// that had arrived. The machine that ran the job has it, unless it was told
/// to forget it; and then the head that told it so has.
fn still_to_come(job: &JobInfo) -> String {
    let node = job.node_name.as_deref();
    format!(
        "they had not arrived when this head took over, and come from {}, or from the head that \
         was in charge before, as soon as that is connected",
        node.unwrap_or("the machine that ran it")
    )
}

/// Shows a job's output: what there is of it, or with `follow`, all of it
/// until the job ends. `None` if whoever was reading it stopped, which is
/// no error.
async fn show_output(
    socket: &Path,
    number: u64,
    follow: bool,
    mut patience: Patience,
) -> anyhow::Result<Option<(JobInfo, Show)>> {
    let mut show = Show::new(number);
    loop {
        let (seen, asked) = (show.seen, Instant::now());
        match ipc::logs(socket, number, follow, seen, |piece| show.piece(piece)).await {
            Ok(job) => return Ok(Some((job, show))),
            Err(_) if show.reader_left => return Ok(None),
            Err(e) => {
                // It was there until now, if it said something, or if this
                // took a while.
                let was_there = matches!(e, Error::AgentGone)
                    && (show.seen != seen || asked.elapsed() > Duration::from_secs(1));
                if was_there {
                    patience.answered();
                }
                if !(follow && patience.again(&e).await) {
                    return Err(anyhow::Error::new(e)
                        .context("reading the job's output from the local agent"));
                }
            }
        }
    }
}

/// Shows a job's output until the job ends, then says how it ended and
/// returns the exit code that stands for it. Interrupted (Ctrl-C), it
/// stops showing and says that the job goes on.
async fn follow(socket: &Path, number: u64, patience: Patience) -> anyhow::Result<ExitCode> {
    let shown = tokio::select! {
        shown = show_output(socket, number, true, patience) => shown?,
        _ = tokio::signal::ctrl_c() => {
            eprintln!(
                "\nNo longer following job {number}, which goes on. To follow it again: \
                 clusterd logs -f {number}. To stop it: clusterd cancel {number}"
            );
            return Ok(ExitCode::from(130));
        }
    };
    let Some((job, show)) = shown else {
        return Ok(ExitCode::SUCCESS);
    };
    if let Some(note) = show.incomplete(&job) {
        eprintln!("{note}");
    }
    eprintln!("{}", ending(&job));
    if let Some(left) = what_it_left(&job) {
        eprintln!("{left}");
    }
    Ok(exit_code_of(&job))
}

/// Whether a job left files that are not here and will not come: they may
/// be on the machine that ran it still, and take up room there.
fn files_are_missing(job: &JobInfo) -> bool {
    job.collect && job.state.is_over() && job.files_bytes == 0 && job.files_note.is_some()
}

/// For a job that has ended and was to have its files brought back: what
/// became of them, in a sentence. `None` for any other job.
fn what_it_left(job: &JobInfo) -> Option<String> {
    if !job.collect || !job.state.is_over() {
        return None;
    }
    let number = job.number;
    Some(match (job.files_bytes, &job.files_note) {
        (0, None) => format!("Job {number} left no files."),
        (0, Some(note)) => format!(
            "The files job {number} left were not brought back: {}.",
            shown(note)
        ),
        (bytes, None) => format!(
            "Job {number} left files ({}): clusterd fetch {number}",
            human_bytes(bytes)
        ),
        (bytes, Some(note)) => format!(
            "Job {number} left files ({}): clusterd fetch {number}\n({})",
            human_bytes(bytes),
            shown(note)
        ),
    })
}

/// `clusterd wait`: stays until the jobs named — or, if none is, every
/// job that has not ended — are over, and says how each ended as it does.
/// The exit code is the job's own if there is one job, and otherwise
/// whether all of them are done.
pub async fn cmd_wait(data_dir: &Path, jobs: &[String]) -> anyhow::Result<ExitCode> {
    let socket = head_socket(data_dir)?;
    let mut patience = Patience::none_yet();
    let mut pending: BTreeSet<u64> = job_numbers(jobs)?.into_iter().collect();
    if pending.is_empty() {
        pending = going(&socket, &mut patience).await?;
        if pending.is_empty() {
            println!("No job is waiting or running.");
            return Ok(ExitCode::SUCCESS);
        }
    }
    let one_job = pending.len() == 1;
    let mut code = ExitCode::SUCCESS;
    let mut pause = Duration::from_millis(100);
    loop {
        // One question for all of them; then one for each that is no
        // longer among those that have not ended, to hear how it ended.
        let still_going = going(&socket, &mut patience).await?;
        for number in pending.clone() {
            if still_going.contains(&number) {
                continue;
            }
            let job = loop {
                match ipc::job(&socket, number).await {
                    Ok(job) => break job,
                    Err(e) if patience.again(&e).await => {}
                    Err(e) => {
                        return Err(anyhow::Error::new(e)
                            .context(format!("asking the local agent about job {number}")))
                    }
                }
            };
            patience.answered();
            // Lost and put back into the queue between the two questions.
            if !job.state.is_over() {
                continue;
            }
            println!("{}", ending(&job));
            if files_are_missing(&job) {
                println!("{}", what_it_left(&job).unwrap_or_default());
            }
            if one_job {
                code = exit_code_of(&job);
            } else if job.state != JobState::Done {
                code = ExitCode::FAILURE;
            }
            pending.remove(&number);
        }
        if pending.is_empty() {
            return Ok(code);
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_secs(2));
    }
}

/// The jobs that have not ended.
async fn going(socket: &Path, patience: &mut Patience) -> anyhow::Result<BTreeSet<u64>> {
    let jobs = loop {
        match ipc::list_jobs(socket, false).await {
            Ok((jobs, _)) => break jobs,
            Err(e) if patience.again(&e).await => {}
            Err(e) => {
                return Err(anyhow::Error::new(e).context("asking the local agent for its jobs"))
            }
        }
    };
    patience.answered();
    Ok(jobs
        .iter()
        .filter(|job| !job.state.is_over())
        .map(|job| job.number)
        .collect())
}

/// `clusterd fetch`: unpacks what each of the jobs left into a directory,
/// `job-N` here unless `to` names another for the one job.
pub async fn cmd_fetch(
    data_dir: &Path,
    jobs: &[String],
    to: Option<PathBuf>,
) -> anyhow::Result<()> {
    let socket = head_socket(data_dir)?;
    let numbers = job_numbers(jobs)?;
    anyhow::ensure!(
        to.is_none() || numbers.len() == 1,
        "--to names the directory for the files of one job; with several jobs, the files of \
         each go into a directory of its own, job-N"
    );
    let mut failed = 0;
    for &number in &numbers {
        let into = to
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("job-{number}")));
        match fetch(&socket, data_dir, number, &into).await {
            Ok(said) => println!("{said}"),
            Err(e) => {
                eprintln!("Job {number}: {e:#}");
                failed += 1;
            }
        }
    }
    anyhow::ensure!(
        failed == 0,
        "the files of {failed} of {} job(s) were not fetched",
        numbers.len()
    );
    Ok(())
}

/// Unpacks what job `number` left into `into`, and says what was done.
async fn fetch(socket: &Path, data_dir: &Path, number: u64, into: &Path) -> anyhow::Result<String> {
    let job = match ipc::job(socket, number).await {
        Ok(job) => job,
        Err(e) => anyhow::bail!("{}", e.chain()),
    };
    anyhow::ensure!(
        job.collect,
        "it did not run in a directory of its own, so there is nothing of it to fetch. Submit \
         a job with --collect, or with --copy, to have what it leaves brought back"
    );
    anyhow::ensure!(
        job.state.is_over(),
        "it has not ended (it is {}); what it leaves is brought back when it has. To wait for \
         it: clusterd wait {number}",
        job.state.as_str()
    );
    if job.files_bytes == 0 {
        return match &job.files_note {
            Some(note) => Err(anyhow::anyhow!(
                "the files it left were not brought back: {}",
                shown(note)
            )),
            None => Ok(format!("Job {number} left no files.")),
        };
    }
    let archive = files_archive_path(data_dir, job.job_id);
    anyhow::ensure!(
        archive.exists(),
        "the files it left are not here: {} ({} is not there)",
        still_to_come(&job),
        archive.display()
    );
    let (files, bytes) = unpack_into(&archive, into)?;
    let mut said = format!(
        "Job {number}: {files} file{} ({}) in {}",
        if files == 1 { "" } else { "s" },
        human_bytes(bytes),
        into.display()
    );
    if let Some(note) = &job.files_note {
        said.push_str(&format!("\n  ({})", shown(note)));
    }
    Ok(said)
}

/// Unpacks the archive at `archive` into the directory `into`, which must
/// not be there yet, or have nothing in it. Returns how many files that
/// made, and their size together.
///
/// The archive came from another machine. Unpacking it only ever makes
/// new files under `into` (see `clusterd_core::jobs::archive`); and that
/// directory is made complete under another name first and given its own
/// at the end, so that `into` is never found half filled.
fn unpack_into(archive_path: &Path, into: &Path) -> anyhow::Result<(usize, u64)> {
    let in_the_way = match std::fs::read_dir(into) {
        Ok(mut entries) => {
            anyhow::ensure!(
                entries.next().is_none(),
                "{} is there already, and is not empty; name another directory with --to",
                into.display()
            );
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(e).with_context(|| format!("{} cannot be used", into.display()));
        }
    };
    let name = into
        .file_name()
        .with_context(|| format!("{} is not a name a directory can be given", into.display()))?;
    let mut partial_name = name.to_os_string();
    partial_name.push(format!(".fetching-{}", std::process::id()));
    let partial = into.with_file_name(partial_name);
    anyhow::ensure!(
        !partial.exists(),
        "{} is in the way: it is what an earlier `clusterd fetch` left when it was interrupted, \
         and can be removed",
        partial.display()
    );

    let written = match archive::unpack(archive_path, &partial) {
        Ok(written) => written,
        Err(e) => {
            // Made by this command a moment ago, under a name of its own.
            let _ = std::fs::remove_dir_all(&partial);
            return Err(match e {
                UnpackError::Io(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::anyhow!(
                    "its files are no longer on the head ({} is not there)",
                    archive_path.display()
                ),
                other => anyhow::Error::new(other)
                    .context(format!("unpacking {}", archive_path.display())),
            });
        }
    };
    if in_the_way {
        std::fs::remove_dir(into).with_context(|| format!("replacing {}", into.display()))?;
    }
    std::fs::rename(&partial, into).with_context(|| {
        format!(
            "the files are in {}, which could not be renamed to {}",
            partial.display(),
            into.display()
        )
    })?;
    Ok((written.len(), written.iter().map(|(_, size)| size).sum()))
}

pub async fn cmd_cancel(data_dir: &Path, jobs: &[String]) -> anyhow::Result<()> {
    let socket = head_socket(data_dir)?;
    let numbers = job_numbers(jobs)?;
    let mut failed = 0;
    let mut unconfirmed = false;
    for &number in &numbers {
        match ipc::cancel(&socket, number).await {
            Ok((job, outcome)) => {
                println!("{}.", capitalised(&outcome));
                unconfirmed |= job.unconfirmed;
            }
            Err(e) => {
                eprintln!("Job {number}: {}", e.chain());
                failed += 1;
            }
        }
    }
    if unconfirmed {
        eprintln!("{NOT_WITH_THE_STANDBY}");
    }
    anyhow::ensure!(
        failed == 0,
        "{failed} of {} could not be cancelled",
        numbers.len()
    );
    Ok(())
}

pub async fn cmd_jobs(data_dir: &Path, number: Option<u64>, all: bool) -> anyhow::Result<()> {
    let socket = head_socket(data_dir)?;
    let now = SystemTime::now();
    match number {
        Some(number) => {
            let job = ipc::job(&socket, number)
                .await
                .context("asking the local agent about the job")?;
            print!("{}", render_job(&job, now));
        }
        None => {
            let (jobs, more_ended) = ipc::list_jobs(&socket, all)
                .await
                .context("asking the local agent for its jobs")?;
            print!("{}", render_jobs(&jobs, now, more_ended));
        }
    }
    Ok(())
}

fn capitalised(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// `text` with anything that could alter what a terminal shows replaced:
/// a command line is typed by its owner, but it is listed long after.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The command line of a job, as one would type it.
fn command_line(job: &JobInfo) -> String {
    job.argv
        .iter()
        .map(|arg| {
            let arg = shown(arg);
            if arg.is_empty() || arg.contains([' ', '\'', '"']) {
                format!("'{}'", arg.replace('\'', "'\\''"))
            } else {
                arg
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// At most `max` characters of `text`, the last a `…` if some were cut.
fn shortened(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut short: String = text.chars().take(max.saturating_sub(1)).collect();
    short.push('…');
    short
}

/// A length of time as `m:ss`, `h:mm:ss` or `Nd h:mm:ss`.
fn duration(length: Duration) -> String {
    let secs = length.as_secs();
    let (days, hours, minutes, seconds) = (
        secs / 86_400,
        secs % 86_400 / 3_600,
        secs % 3_600 / 60,
        secs % 60,
    );
    match (days, hours) {
        (0, 0) => format!("{minutes}:{seconds:02}"),
        (0, _) => format!("{hours}:{minutes:02}:{seconds:02}"),
        _ => format!("{days}d {hours}:{minutes:02}:{seconds:02}"),
    }
}

/// How long the job has run, or ran. `None` if it has not started.
fn run_time(job: &JobInfo, now: SystemTime) -> Option<Duration> {
    if let Some(ms) = job.wall_time_ms {
        return Some(Duration::from_millis(ms));
    }
    let started = job.started?;
    let until = job.finished.unwrap_or(now);
    Some(until.duration_since(started).unwrap_or_default())
}

fn signal_name(signal: u32) -> Option<&'static str> {
    Some(match signal {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        _ => return None,
    })
}

/// In a few words, what there is to know about the job beyond its state:
/// why it failed, what it is waiting for, what is odd about it. Empty if
/// nothing.
fn note(job: &JobInfo) -> String {
    let limit = human_bytes(job.mem_bytes);
    // For a job that was lost and is to be run again, if there is
    // nothing more pressing to say about it.
    let earlier = || job.earlier.clone().unwrap_or_default();
    match job.state {
        JobState::Queued if job.note.is_empty() => earlier(),
        JobState::Queued => job.note.clone(),
        JobState::Starting | JobState::Running => {
            let node = job.node_name.as_deref().unwrap_or("its machine");
            match (job.node_up, job.cancel_requested) {
                (false, _) => format!("{node} is not answering"),
                (true, true) => "being stopped".to_string(),
                (true, false) if job.note.is_empty() => earlier(),
                (true, false) => job.note.clone(),
            }
        }
        JobState::Done | JobState::Cancelled if files_are_missing(job) => {
            "the files it left were not brought back".to_string()
        }
        JobState::Done => String::new(),
        JobState::Cancelled => job.note.clone(),
        JobState::Failed => {
            if job.out_of_memory {
                return format!("out of memory: it used more than the {limit} it was given");
            }
            if job.timed_out {
                return format!(
                    "ran longer than its time limit of {}",
                    duration(Duration::from_secs(job.time_limit_secs))
                );
            }
            match (job.exit_code, job.signal) {
                (Some(code), _) => format!("exit code {code}"),
                (None, Some(signal)) => match signal_name(signal) {
                    Some(name) => format!("killed by signal {signal} ({name})"),
                    None => format!("killed by signal {signal}"),
                },
                (None, None) => job.note.clone(),
            }
        }
    }
}

/// One sentence on how a job that was followed to its end ended.
fn ending(job: &JobInfo) -> String {
    let number = job.number;
    let note = note(job);
    match job.state {
        JobState::Done => format!("Job {number} is done."),
        JobState::Cancelled => format!("Job {number} was cancelled."),
        JobState::Failed if job.out_of_memory => {
            format!("Job {number} failed: {note}. Give it more with --mem.")
        }
        JobState::Failed => format!("Job {number} failed: {note}."),
        // Not over: only reached when the output was not followed to the end.
        state => format!("Job {number} is {}.", state.as_str()),
    }
}

/// The exit code of a job that was stopped for running too long: that of
/// `timeout`, which people have scripts for.
const TIMED_OUT: u8 = 124;

/// The exit code that stands for how a job ended: its own, where it has
/// one; as a shell reports a signal, where it was killed by one. Only a job
/// that is done gives 0 — not one that was stopped for running too long and
/// then ended well.
fn exit_code_of(job: &JobInfo) -> ExitCode {
    match (job.state, job.exit_code, job.signal) {
        (JobState::Done, _, _) => ExitCode::SUCCESS,
        (JobState::Cancelled, _, _) => ExitCode::from(130),
        (JobState::Failed, _, _) if job.timed_out => ExitCode::from(TIMED_OUT),
        (_, Some(0), _) => ExitCode::FAILURE,
        (_, Some(code), _) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        (_, None, Some(signal)) => ExitCode::from(u8::try_from(128 + signal).unwrap_or(1)),
        _ => ExitCode::FAILURE,
    }
}

/// The table `clusterd jobs` prints. `more_ended` is whether there are
/// jobs that have ended and that `jobs` leaves out.
fn render_jobs(jobs: &[JobInfo], now: SystemTime, more_ended: bool) -> String {
    use std::fmt::Write;

    if jobs.is_empty() {
        return "No jobs. Submit one with: clusterd run -- COMMAND\n".to_string();
    }
    const COMMAND_WIDTH: usize = 32;
    // The whole of a note is in `clusterd jobs N`.
    const NOTE_WIDTH: usize = 56;
    let machine = |job: &JobInfo| job.node_name.clone().unwrap_or_else(|| "-".to_string());
    let machine_width = jobs
        .iter()
        .map(|job| machine(job).len())
        .max()
        .unwrap_or(0)
        .max("MACHINE".len());
    let notes: Vec<String> = jobs.iter().map(note).collect();
    let any_note = notes.iter().any(|note| !note.is_empty());

    let mut table = String::new();
    let _ = write!(
        table,
        "{:>5}  {:<9}  {:<machine_width$}  {:>4}  {:>8}  {:>10}  {}",
        "JOB",
        "STATE",
        "MACHINE",
        "CPUS",
        "MEM",
        "TIME",
        if any_note {
            format!("{:<COMMAND_WIDTH$}  NOTE", "COMMAND")
        } else {
            "COMMAND".to_string()
        }
    );
    let _ = writeln!(table);
    for (job, note) in jobs.iter().zip(&notes) {
        let command = shortened(&command_line(job), COMMAND_WIDTH);
        let line = format!(
            "{:>5}  {:<9}  {:<machine_width$}  {:>4}  {:>8}  {:>10}  {}",
            job.number,
            job.state.as_str(),
            machine(job),
            job.cpus,
            human_bytes(job.mem_bytes),
            run_time(job, now).map_or("-".to_string(), duration),
            if note.is_empty() {
                command
            } else {
                format!(
                    "{command:<COMMAND_WIDTH$}  {}",
                    shortened(&shown(note), NOTE_WIDTH)
                )
            }
        );
        let _ = writeln!(table, "{}", line.trim_end());
    }
    if more_ended {
        let _ = writeln!(
            table,
            "\nOlder jobs that have ended are not listed; `clusterd jobs --all` lists every one."
        );
    }
    table
}

/// A time as `2026-12-19 09:02:11 UTC`.
fn timestamp(time: SystemTime) -> String {
    let secs = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    // Days since 1970-01-01 to a date of the Gregorian calendar.
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// What `clusterd jobs N` prints: everything about one job.
fn render_job(job: &JobInfo, now: SystemTime) -> String {
    use std::fmt::Write;

    let mut text = String::new();
    let note = note(job);
    let _ = writeln!(
        text,
        "Job {}: {}{}",
        job.number,
        job.state.as_str(),
        if note.is_empty() {
            String::new()
        } else {
            format!(" — {}", shown(&note))
        }
    );
    let mut line = |label: &str, value: String| {
        let _ = writeln!(text, "  {label:<10} {value}");
    };

    line("command", command_line(job));
    let asked = format!(
        "{} CPU{}, {} memory",
        job.cpus,
        if job.cpus == 1 { "" } else { "s" },
        human_bytes(job.mem_bytes)
    );
    line(
        "asked for",
        match job.limits_enforced {
            Some(true) => format!("{asked} (enforced)"),
            Some(false) => format!("{asked} (not enforced on that machine)"),
            None => asked,
        },
    );
    if job.time_limit_secs > 0 {
        line(
            "time limit",
            duration(Duration::from_secs(job.time_limit_secs)),
        );
    }
    // Where it goes if its machine is lost.
    let where_to = match &job.pinned_node {
        Some(node) => format!("only on {node}"),
        None => {
            let after = match job.move_after_secs {
                0 => clusterd_core::jobs::MOVE_AFTER,
                secs => Duration::from_secs(secs),
            };
            format!(
                "on another machine after {} without its own",
                duration(after)
            )
        }
    };
    if job.service {
        line(
            "service",
            format!("started again whenever it ends; {where_to}"),
        );
        line("run", job.attempt.to_string());
    } else if job.retries > 0 || job.attempt > 1 {
        line(
            "run",
            format!(
                "{} of at most {}; {where_to}",
                job.attempt,
                u64::from(job.retries) + 1
            ),
        );
    }
    if let Some(earlier) = &job.earlier {
        line("earlier", shown(earlier));
    }
    match (&job.node_name, &job.pinned_node) {
        (Some(node), _) => line(
            "machine",
            format!(
                "{node}{}",
                if job.node_up || job.state.is_over() {
                    ""
                } else {
                    " (not answering)"
                }
            ),
        ),
        (None, Some(pinned)) => line("machine", format!("none yet; must be {pinned}")),
        (None, None) => line("machine", "none yet".to_string()),
    }
    match &job.cwd {
        _ if job.collect => line("directory", "one of its own".to_string()),
        Some(cwd) => line("directory", shown(cwd)),
        None => line(
            "directory",
            format!("{} (as asked)", shown(&job.requested_cwd)),
        ),
    }
    if job.input_bytes > 0 {
        line("sent", format!("{} of files", human_bytes(job.input_bytes)));
    }

    line("submitted", timestamp(job.submitted));
    if let Some(started) = job.started {
        line("started", timestamp(started));
    }
    if let Some(finished) = job.finished {
        line("ended", timestamp(finished));
    }
    if let Some(ran) = run_time(job, now) {
        line(
            if job.state.is_over() {
                "ran for"
            } else {
                "running"
            },
            duration(ran),
        );
    }
    let mut used = Vec::new();
    if let Some(peak) = job.peak_mem_bytes {
        used.push(format!("{} of memory at most", human_bytes(peak)));
    }
    if let Some(cpu) = job.cpu_time_ms {
        used.push(format!(
            "{} of processor time",
            duration(Duration::from_millis(cpu))
        ));
    }
    if !used.is_empty() {
        line("used", used.join(", "));
    }
    line(
        "output",
        format!(
            "{}{} — clusterd logs {}",
            human_bytes(job.output_bytes),
            if job.output_truncated {
                " (not all of it is kept)"
            } else {
                ""
            },
            job.number
        ),
    );
    if job.collect {
        let number = job.number;
        line(
            "files",
            match (job.state.is_over(), job.files_bytes) {
                (false, _) => "brought back when it has ended".to_string(),
                (true, 0) => "none".to_string(),
                (true, bytes) => format!("{} — clusterd fetch {number}", human_bytes(bytes)),
            },
        );
        if let Some(note) = &job.files_note {
            line("", shown(note));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    const GB: u64 = 1 << 30;

    fn at(secs: u64) -> SystemTime {
        // 2026-12-19 09:00:00 UTC.
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_670_800 + secs)
    }

    fn job(number: u64, state: JobState) -> JobInfo {
        let placed = state != JobState::Queued;
        JobInfo {
            number,
            job_id: Uuid::now_v7(),
            state,
            argv: vec!["./sim".to_string(), "--seed".to_string(), "3".to_string()],
            cpus: 1,
            mem_bytes: GB,
            pinned_node: None,
            node_name: placed.then(|| "pi".to_string()),
            node_up: placed,
            submitted: at(0),
            started: placed.then(|| at(1)),
            finished: state.is_over().then(|| at(42)),
            exit_code: None,
            signal: None,
            note: String::new(),
            cwd: placed.then(|| "/home/ann/sim".to_string()),
            requested_cwd: "~/sim".to_string(),
            limits_enforced: placed.then_some(true),
            cancel_requested: false,
            out_of_memory: false,
            output_truncated: false,
            output_bytes: 0,
            peak_mem_bytes: None,
            cpu_time_ms: None,
            wall_time_ms: None,
            collect: false,
            input_bytes: 0,
            files_bytes: 0,
            files_note: None,
            timed_out: false,
            time_limit_secs: 0,
            attempt: 1,
            retries: 0,
            earlier: None,
            service: false,
            move_after_secs: 0,
            has_previous: false,
            unconfirmed: false,
        }
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| word.to_string()).collect()
    }

    #[test]
    fn lengths_of_time_are_read_with_their_unit() {
        for (text, secs) in [
            ("90s", 90),
            ("30m", 1_800),
            ("12h", 43_200),
            ("2d", 172_800),
            ("1.5h", 5_400),
            ("0.5s", 1),
            (" 10 min ", 600),
            ("1H", 3_600),
        ] {
            assert_eq!(parse_time(text), Ok(secs), "{text}");
        }
        for bad in [
            "",
            "90",
            "s",
            "soon",
            "1w",
            "-5m",
            "1h30m",
            "0s",
            "1e3s",
            "99999999999d",
        ] {
            assert!(parse_time(bad).is_err(), "{bad:?} should be refused");
        }
        assert!(parse_time("90").unwrap_err().contains("no unit"));
    }

    #[test]
    fn ranges_and_job_numbers_are_read_as_they_are_typed() {
        assert_eq!(parse_range("1-10"), Ok((1, 10)));
        assert_eq!(parse_range("7-7"), Ok((7, 7)));
        assert_eq!(parse_range("0-3"), Ok((0, 3)));
        for bad in [
            "", "5", "a-b", "3-1", "1-", "-4", "1-2-3", "1..4", "1-10001",
        ] {
            assert!(parse_range(bad).is_err(), "{bad:?} should be refused");
        }
        assert!(parse_range("3-1").unwrap_err().contains("empty range"));
        assert!(parse_range("1-10000").is_ok());

        assert_eq!(job_numbers(&words(&["3"])).unwrap(), [3]);
        assert_eq!(
            job_numbers(&words(&["12-14", "3", "13", "20-21"])).unwrap(),
            [12, 13, 14, 3, 20, 21],
            "in the order given, each once"
        );
        assert!(job_numbers(&[]).unwrap().is_empty());
        for bad in [
            &["twelve"][..],
            &["0"],
            &["3", "0-2"],
            &["5-1"],
            &["1-10000", "20000"],
        ] {
            assert!(
                job_numbers(&words(bad)).is_err(),
                "{bad:?} should be refused"
            );
        }

        assert_eq!(numbers_text(&[12]), "12");
        assert_eq!(numbers_text(&[12, 13, 14, 15]), "12-15");
        assert_eq!(numbers_text(&[16, 12, 13, 14, 18, 19]), "12-14 16 18-19");
        assert_eq!(numbers_text(&[]), "");
        // And they read back as what they were.
        assert_eq!(
            job_numbers(&words(
                &numbers_text(&[16, 12, 13, 14])
                    .split(' ')
                    .collect::<Vec<_>>()
            ))
            .unwrap(),
            [12, 13, 14, 16]
        );
    }

    #[test]
    fn each_job_of_an_array_is_given_its_number() {
        let request = RunRequest {
            argv: words(&["./sim", "--seed", "{}", "--out", "run-{}.csv", "plain"]),
            env: vec![
                ("SEED".to_string(), "{}".to_string()),
                ("{}".to_string(), "kept".to_string()),
            ],
            cwd: "~".to_string(),
            cwd_required: false,
            cpus: 1,
            mem_bytes: GB,
            node: None,
            collect: true,
            input_archive: Some("x.tar".to_string()),
            time_limit_secs: 60,
            retries: 2,
            service: false,
            move_after_secs: 0,
            more_to_come: false,
        };
        let seventh = for_index(&request, 7);
        assert_eq!(
            seventh.argv,
            ["./sim", "--seed", "7", "--out", "run-7.csv", "plain"]
        );
        assert_eq!(
            seventh.env,
            [
                ("SEED".to_string(), "7".to_string()),
                // Names are left alone: only what a job is told changes.
                ("{}".to_string(), "kept".to_string()),
                ("CLUSTERD_ARRAY_INDEX".to_string(), "7".to_string()),
            ]
        );
        // Everything else is as it was asked, for every one of them.
        assert_eq!(
            RunRequest {
                argv: request.argv.clone(),
                env: request.env.clone(),
                ..seventh
            },
            request
        );
    }

    #[test]
    fn an_array_is_announced_with_what_to_do_about_all_of_it() {
        let jobs: Vec<JobInfo> = (12..=14).map(|n| job(n, JobState::Queued)).collect();
        assert_eq!(
            announce_array(&jobs, 1, 3),
            "\
3 jobs submitted, for 1 to 3: 12-14 (1 CPU, 1.0GB memory each).
How they are doing: clusterd jobs
To wait for them:   clusterd wait 12-14
"
        );
        let mut collected = jobs.clone();
        for job in &mut collected {
            job.collect = true;
        }
        assert!(announce_array(&collected, 1, 3)
            .ends_with("What they leave:    clusterd fetch 12-14\n"));
    }

    #[test]
    fn what_a_job_left_is_said_once_it_has_ended() {
        let mut ended = job(7, JobState::Done);
        assert_eq!(what_it_left(&ended), None, "it was not to leave any");
        ended.collect = true;
        assert_eq!(what_it_left(&ended).unwrap(), "Job 7 left no files.");
        ended.files_bytes = 12_600;
        assert_eq!(
            what_it_left(&ended).unwrap(),
            "Job 7 left files (12.3KB): clusterd fetch 7"
        );
        ended.files_note = Some("1 thing(s) were not brought back".to_string());
        assert!(what_it_left(&ended)
            .unwrap()
            .ends_with("\n(1 thing(s) were not brought back)"));
        ended.files_bytes = 0;
        ended.files_note = Some("they are more than 4.0GB; they are kept on pi, in /x".to_string());
        assert_eq!(
            what_it_left(&ended).unwrap(),
            "The files job 7 left were not brought back: they are more than 4.0GB; they are \
             kept on pi, in /x."
        );
        // The list of jobs and `wait` say so, too: it may be what a disk is
        // full of. Not of a job that has failed, which has more to say.
        for (state, said) in [
            (JobState::Done, "the files it left were not brought back"),
            (
                JobState::Cancelled,
                "the files it left were not brought back",
            ),
            (JobState::Failed, "exit code 3"),
        ] {
            ended.state = state;
            ended.exit_code = Some(3);
            assert!(files_are_missing(&ended));
            assert_eq!(note(&ended), said);
        }
        ended.files_bytes = 1;
        assert!(!files_are_missing(&ended));
        let mut running = job(7, JobState::Running);
        running.collect = true;
        assert_eq!(what_it_left(&running), None, "not before it has ended");
        assert!(!files_are_missing(&running));
    }

    #[test]
    fn files_are_unpacked_only_into_a_directory_that_holds_nothing() {
        let place = tempfile::tempdir().unwrap();
        let tree = place.path().join("tree");
        std::fs::create_dir_all(tree.join("out")).unwrap();
        std::fs::write(tree.join("a.txt"), b"alpha").unwrap();
        std::fs::write(tree.join("out/b.txt"), b"beta!").unwrap();
        let packed = place.path().join("files.tar");
        let everything = Source {
            path: tree,
            contents_only: true,
        };
        archive::pack_named(&[everything], &packed, u64::MAX).unwrap();
        let listing = |dir: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };

        // Into a directory that is not there.
        let fresh = place.path().join("job-1");
        assert_eq!(unpack_into(&packed, &fresh).unwrap(), (2, 10));
        assert_eq!(std::fs::read(fresh.join("out/b.txt")).unwrap(), b"beta!");
        // Into one that is there and empty.
        let empty = place.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        assert_eq!(unpack_into(&packed, &empty).unwrap(), (2, 10));
        assert_eq!(listing(&empty), ["a.txt", "out"]);

        // Not into one that holds something, whatever it is: and it is
        // left exactly as it was.
        let error = unpack_into(&packed, &fresh).unwrap_err().to_string();
        assert!(error.contains("is not empty"), "{error}");
        assert_eq!(listing(&fresh), ["a.txt", "out"]);
        // Not onto a file.
        let file = place.path().join("a-file");
        std::fs::write(&file, b"mine").unwrap();
        assert!(unpack_into(&packed, &file).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"mine");

        // An archive that is gone, or is no archive of a job's files:
        // said, and nothing is left behind — not the directory, not a
        // half of it under another name.
        let before = listing(place.path());
        let missing = unpack_into(&place.path().join("gone.tar"), &place.path().join("job-2"));
        let error = missing.unwrap_err().to_string();
        assert!(error.contains("no longer on the head"), "{error}");
        let hostile = place.path().join("hostile.tar");
        {
            let mut builder = tar::Builder::new(std::fs::File::create(&hostile).unwrap());
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            builder
                .append_link(&mut header, "link", "/etc/passwd")
                .unwrap();
            builder.finish().unwrap();
        }
        let refused = unpack_into(&hostile, &place.path().join("job-3"));
        let error = format!("{:#}", refused.unwrap_err());
        assert!(error.contains("not one of a job's files"), "{error}");
        let mut after = listing(place.path());
        after.retain(|name| name != "hostile.tar");
        assert_eq!(after, before);
    }

    #[test]
    fn what_had_not_arrived_when_this_head_took_over_is_said_to_be_missing() {
        // Regression test: what there was of it was shown as if it were all.
        let mut show = Show::new(3);
        let mut ended = job(3, JobState::Done);
        ended.output_bytes = 12_600;
        assert_eq!(
            show.incomplete(&ended).unwrap(),
            "(the last 12.3KB that job 3 printed are not here: they had not arrived when this \
             head took over, and come from pi, or from the head that was in charge before, as \
             soon as that is connected)"
        );
        show.seen = Seen {
            run: 1,
            up_to: 12_500,
        };
        let missing = show.incomplete(&ended).unwrap();
        assert!(missing.starts_with("(the last 100.0B that job 3 printed are not here: they"));
        // Of the run before, that is, and there is nothing here of this one.
        ended.attempt = 2;
        assert!(show.incomplete(&ended).unwrap().contains("the last 12.3KB"));
        (ended.attempt, show.seen.up_to) = (1, 12_600);
        assert_eq!(show.incomplete(&ended), None);
        // One that has not ended may have printed more since.
        (ended.state, show.seen.up_to) = (JobState::Running, 12_500);
        assert_eq!(show.incomplete(&ended), None);
        ended.output_truncated = true;
        assert_eq!(
            show.incomplete(&ended).unwrap(),
            "(not all that job 3 printed is kept)"
        );
    }

    #[test]
    fn sizes_are_read_with_their_unit() {
        for (text, bytes) in [
            ("500M", 500 << 20),
            ("4G", 4 * GB),
            ("4g", 4 * GB),
            ("4GB", 4 * GB),
            ("4GiB", 4 * GB),
            ("1.5G", 3 * GB / 2),
            ("64K", 64 << 10),
            ("2T", 2 << 40),
            (" 16M ", 16 << 20),
            ("0.5 G", GB / 2),
        ] {
            assert_eq!(parse_size(text), Ok(bytes), "{text}");
        }
        for bad in [
            "",
            "4",
            "4096",
            "G",
            "four gigs",
            "4X",
            "-1G",
            "1e3G",
            "4G!",
            "1..5G",
        ] {
            assert!(parse_size(bad).is_err(), "{bad:?} should be refused");
        }
        assert!(parse_size("4").unwrap_err().contains("no unit"));
        assert!(
            parse_size("99999999999T").is_err(),
            "too large to be a size"
        );
    }

    #[test]
    fn a_directory_under_home_is_written_so_that_any_machine_finds_it() {
        let home = Path::new("/home/ann");
        let portable = |path: &str| portable_path(Path::new(path), Some(home)).unwrap();
        assert_eq!(portable("/home/ann"), "~");
        assert_eq!(portable("/home/ann/sim/run 1"), "~/sim/run 1");
        assert_eq!(portable("/srv/data"), "/srv/data");
        // Another account's home is not this one's.
        assert_eq!(portable("/home/annette/sim"), "/home/annette/sim");
        assert_eq!(
            portable_path(Path::new("/home/ann/sim"), None).unwrap(),
            "/home/ann/sim"
        );
    }

    #[test]
    fn environment_variables_are_read_as_name_and_value() {
        assert_eq!(
            env_var("SEED=41").unwrap(),
            ("SEED".to_string(), "41".to_string())
        );
        assert_eq!(
            env_var("OPTS=a=b c").unwrap(),
            ("OPTS".to_string(), "a=b c".to_string())
        );
        assert_eq!(
            env_var("EMPTY=").unwrap(),
            ("EMPTY".to_string(), String::new())
        );
        assert!(env_var("NOVALUE").is_err());
        assert!(env_var("=value").is_err());
    }

    #[test]
    fn lengths_of_time_are_written_as_clocks_show_them() {
        let secs = |n| duration(Duration::from_secs(n));
        assert_eq!(secs(0), "0:00");
        assert_eq!(secs(41), "0:41");
        assert_eq!(secs(192), "3:12");
        assert_eq!(secs(3_723), "1:02:03");
        assert_eq!(secs(2 * 86_400 + 3 * 3_600 + 4 * 60 + 5), "2d 3:04:05");
    }

    #[test]
    fn times_are_written_as_dates() {
        assert_eq!(timestamp(SystemTime::UNIX_EPOCH), "1970-01-01 00:00:00 UTC");
        assert_eq!(timestamp(at(0)), "2026-12-19 09:00:00 UTC");
        assert_eq!(timestamp(at(15 * 3_600 - 1)), "2026-12-19 23:59:59 UTC");
        assert_eq!(timestamp(at(15 * 3_600)), "2026-12-20 00:00:00 UTC");
        // The last day of a February in a leap year, and the day after.
        let leap_day = SystemTime::UNIX_EPOCH + Duration::from_secs(1_835_395_200);
        assert_eq!(timestamp(leap_day), "2028-02-29 00:00:00 UTC");
        assert_eq!(
            timestamp(leap_day + Duration::from_secs(86_400)),
            "2028-03-01 00:00:00 UTC"
        );
    }

    #[test]
    fn a_command_line_is_shown_as_it_would_be_typed() {
        let mut odd = job(1, JobState::Queued);
        odd.argv = vec![
            "sh".to_string(),
            "-c".to_string(),
            "echo 'hi'; exit 3".to_string(),
            String::new(),
            "\x1b[2Jcleared".to_string(),
        ];
        assert_eq!(
            command_line(&odd),
            "sh -c 'echo '\\''hi'\\''; exit 3' '' ?[2Jcleared"
        );
        assert_eq!(shortened("short", 10), "short");
        assert_eq!(shortened("exactly ten", 11), "exactly ten");
        assert_eq!(shortened("a long command line", 10), "a long co…");
    }

    #[test]
    fn the_note_says_what_the_state_does_not() {
        let mut waiting = job(1, JobState::Queued);
        waiting.note = "waiting for room".to_string();
        assert_eq!(note(&waiting), "waiting for room");

        assert_eq!(note(&job(1, JobState::Running)), "");
        assert_eq!(note(&job(1, JobState::Done)), "");

        let mut away = job(1, JobState::Running);
        away.node_up = false;
        assert_eq!(note(&away), "pi is not answering");

        let mut stopping = job(1, JobState::Running);
        stopping.cancel_requested = true;
        assert_eq!(note(&stopping), "being stopped");

        // What the head has to say of a job that is on its machine, or is to
        // be sent there.
        for state in [JobState::Starting, JobState::Running] {
            let mut held_back = job(1, state);
            held_back.note = "held back: until the standby head answers".to_string();
            assert_eq!(note(&held_back), held_back.note);
            held_back.node_up = false;
            assert_eq!(note(&held_back), "pi is not answering");
        }

        let mut exited = job(1, JobState::Failed);
        exited.exit_code = Some(2);
        assert_eq!(note(&exited), "exit code 2");

        let mut killed = job(1, JobState::Failed);
        killed.signal = Some(11);
        assert_eq!(note(&killed), "killed by signal 11 (SIGSEGV)");
        killed.signal = Some(34);
        assert_eq!(note(&killed), "killed by signal 34");

        // Said as what it is, not as the signal that did it.
        let mut out_of_memory = job(1, JobState::Failed);
        out_of_memory.signal = Some(9);
        out_of_memory.out_of_memory = true;
        assert_eq!(
            note(&out_of_memory),
            "out of memory: it used more than the 1.0GB it was given"
        );

        let mut never_ran = job(1, JobState::Failed);
        never_ran.note = "could not start `./sim`: No such file or directory".to_string();
        assert_eq!(note(&never_ran), never_ran.note);

        // Stopped for running too long: said as that, not as the signal.
        let mut too_long = job(1, JobState::Failed);
        too_long.signal = Some(15);
        too_long.timed_out = true;
        too_long.time_limit_secs = 5_400;
        assert_eq!(note(&too_long), "ran longer than its time limit of 1:30:00");

        // A job that was lost and is run again says so, unless there is
        // something more pressing to say.
        let lost = "run 1, on pi, was lost: the machine restarted while the job was running";
        let mut again = job(1, JobState::Running);
        again.attempt = 2;
        again.earlier = Some(lost.to_string());
        assert_eq!(note(&again), lost);
        again.node_up = false;
        assert_eq!(note(&again), "pi is not answering");
        let mut requeued = job(1, JobState::Queued);
        requeued.earlier = Some(lost.to_string());
        assert_eq!(note(&requeued), lost);
        requeued.note = "waiting for room".to_string();
        assert_eq!(note(&requeued), "waiting for room");
        // Once it has ended, how it ended is what matters.
        let mut done = job(1, JobState::Done);
        done.earlier = Some(lost.to_string());
        assert_eq!(note(&done), "");
    }

    #[test]
    fn a_followed_job_ends_with_a_sentence_and_its_own_exit_code() {
        let code = |job: &JobInfo| format!("{:?}", exit_code_of(job));
        let expect = |n: u8| format!("{:?}", ExitCode::from(n));

        let done = job(7, JobState::Done);
        assert_eq!(ending(&done), "Job 7 is done.");
        assert_eq!(code(&done), expect(0));

        let mut exited = job(7, JobState::Failed);
        exited.exit_code = Some(3);
        assert_eq!(ending(&exited), "Job 7 failed: exit code 3.");
        assert_eq!(code(&exited), expect(3));

        let mut killed = job(7, JobState::Failed);
        killed.signal = Some(9);
        assert_eq!(code(&killed), expect(137), "as a shell reports it");

        let mut out_of_memory = killed.clone();
        out_of_memory.out_of_memory = true;
        assert!(ending(&out_of_memory).ends_with("Give it more with --mem."));

        let cancelled = job(7, JobState::Cancelled);
        assert_eq!(ending(&cancelled), "Job 7 was cancelled.");
        assert_eq!(code(&cancelled), expect(130));

        let mut never_ran = job(7, JobState::Failed);
        never_ran.note = "could not start".to_string();
        assert_eq!(code(&never_ran), expect(1));

        let mut too_long = job(7, JobState::Failed);
        too_long.signal = Some(15);
        too_long.timed_out = true;
        too_long.time_limit_secs = 30;
        assert_eq!(
            ending(&too_long),
            "Job 7 failed: ran longer than its time limit of 0:30."
        );
        assert_eq!(code(&too_long), expect(124));
        // Regression test: told to stop, it ended well, as a program should
        // — and passed for done, with exit code 0.
        too_long.signal = None;
        too_long.exit_code = Some(0);
        assert_eq!(code(&too_long), expect(124));
        too_long.timed_out = false;
        assert_eq!(
            code(&too_long),
            expect(1),
            "a job that failed never gives 0"
        );
    }

    #[test]
    fn a_new_job_is_announced_with_where_it_is_or_what_it_waits_for() {
        let placed = job(12, JobState::Starting);
        assert_eq!(announce(&placed), "Job 12 is on pi (1 CPU, 1.0GB memory).");

        let mut waiting = job(13, JobState::Queued);
        waiting.cpus = 4;
        waiting.mem_bytes = 8 * GB;
        waiting.note = "waiting for room".to_string();
        assert_eq!(
            announce(&waiting),
            "Job 13 is waiting (4 CPUs, 8.0GB memory): waiting for room."
        );

        // A service that is tied to a machine is told apart from one that
        // moves, before it matters.
        let mut feeder = placed.clone();
        feeder.service = true;
        assert_eq!(announce(&feeder), announce(&placed));
        feeder.pinned_node = Some("pi".to_string());
        assert_eq!(
            announce(&feeder),
            "Job 12 is on pi (1 CPU, 1.0GB memory).\nIt stays on pi (--on): if pi is lost, it \
             does not move to another machine."
        );
    }

    #[test]
    fn the_job_table_lines_up_and_shows_notes_only_when_there_are_some() {
        let mut running = job(13, JobState::Running);
        running.node_name = Some("thinkpad".to_string());
        running.cpus = 2;
        running.mem_bytes = 8 * GB;
        let table = render_jobs(&[job(12, JobState::Done), running], at(193), false);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3, "{table}");
        assert!(!lines[0].contains("NOTE"), "{table}");
        assert_eq!(
            lines[0],
            "  JOB  STATE      MACHINE   CPUS       MEM        TIME  COMMAND"
        );
        assert_eq!(
            lines[1],
            "   12  done       pi           1     1.0GB        0:41  ./sim --seed 3"
        );
        assert_eq!(
            lines[2],
            "   13  running    thinkpad     2     8.0GB        3:12  ./sim --seed 3"
        );

        let mut failed = job(14, JobState::Failed);
        failed.exit_code = Some(2);
        let mut waiting = job(15, JobState::Queued);
        waiting.note = "waiting for room".to_string();
        let table = render_jobs(&[failed, waiting], at(60), false);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].ends_with("NOTE"), "{table}");
        let note_column = lines[0].find("NOTE").unwrap();
        assert_eq!(&lines[1][note_column..], "exit code 2");
        assert_eq!(&lines[2][note_column..], "waiting for room");
        // A job that is waiting has no machine and no time.
        assert!(lines[2].contains("  -  "), "{table}");
    }

    #[test]
    fn the_job_table_says_when_it_leaves_ended_jobs_out() {
        let table = render_jobs(&[job(1, JobState::Done)], at(60), true);
        assert!(table.contains("clusterd jobs --all"), "{table}");
        let table = render_jobs(&[job(1, JobState::Done)], at(60), false);
        assert!(!table.contains("--all"), "{table}");
        assert_eq!(
            render_jobs(&[], at(0), false),
            "No jobs. Submit one with: clusterd run -- COMMAND\n"
        );
    }

    #[test]
    fn a_long_note_is_cut_in_the_table_and_whole_in_the_description() {
        let mut never_ran = job(3, JobState::Failed);
        never_ran.note = format!(
            "could not start `./sim` in /home/ann/{}",
            "deep/".repeat(30)
        );
        let table = render_jobs(std::slice::from_ref(&never_ran), at(60), false);
        let row = table.lines().nth(1).unwrap();
        assert!(row.ends_with('…'), "{row}");
        assert!(row.chars().count() < 160, "{row}");
        assert!(render_job(&never_ran, at(60)).contains(&never_ran.note));
    }

    #[test]
    fn a_long_command_does_not_push_the_note_out_of_line() {
        let mut failed = job(1, JobState::Failed);
        failed.argv = vec!["./a-rather-long-program-name".to_string(); 4];
        failed.exit_code = Some(1);
        let mut other = job(2, JobState::Failed);
        other.exit_code = Some(2);
        let table = render_jobs(&[failed, other], at(60), false);
        let lines: Vec<&str> = table.lines().collect();
        // Counted in characters: the shortened command ends in one that
        // is more than a byte long.
        let note_column = lines[0].find("NOTE").unwrap();
        let from_column = |line: &str| line.chars().skip(note_column).collect::<String>();
        assert_eq!(from_column(lines[1]), "exit code 1");
        assert_eq!(from_column(lines[2]), "exit code 2");
        assert!(lines[1].contains('…'));
    }

    #[test]
    fn one_job_is_described_in_full() {
        let mut ended = job(12, JobState::Failed);
        ended.exit_code = Some(2);
        ended.output_bytes = 12_600;
        ended.peak_mem_bytes = Some(812 << 20);
        ended.cpu_time_ms = Some(38_000);
        ended.wall_time_ms = Some(41_000);
        assert_eq!(
            render_job(&ended, at(100)),
            "\
Job 12: failed — exit code 2
  command    ./sim --seed 3
  asked for  1 CPU, 1.0GB memory (enforced)
  machine    pi
  directory  /home/ann/sim
  submitted  2026-12-19 09:00:00 UTC
  started    2026-12-19 09:00:01 UTC
  ended      2026-12-19 09:00:42 UTC
  ran for    0:41
  used       812.0MB of memory at most, 0:38 of processor time
  output     12.3KB — clusterd logs 12
"
        );

        let mut waiting = job(13, JobState::Queued);
        waiting.pinned_node = Some("thinkpad".to_string());
        waiting.note = "waiting for thinkpad, which is not answering".to_string();
        let text = render_job(&waiting, at(100));
        assert!(
            text.starts_with("Job 13: queued — waiting for thinkpad"),
            "{text}"
        );
        assert!(
            text.contains("machine    none yet; must be thinkpad"),
            "{text}"
        );
        assert!(text.contains("directory  ~/sim (as asked)"), "{text}");
        assert!(!text.contains("started"), "{text}");

        let mut away = job(14, JobState::Running);
        away.node_up = false;
        away.limits_enforced = Some(false);
        let text = render_job(&away, at(100));
        assert!(text.contains("machine    pi (not answering)"), "{text}");
        assert!(text.contains("(not enforced on that machine)"), "{text}");
        assert!(text.contains("running    1:39"), "{text}");
    }

    #[test]
    fn a_service_says_that_it_keeps_running_and_which_run_it_is_on() {
        let mut feeder = job(21, JobState::Running);
        feeder.service = true;
        feeder.attempt = 4;
        feeder.earlier = Some("run 3, on pi, ended (exit code 1)".to_string());
        let text = render_job(&feeder, at(100));
        assert!(
            text.contains(
                "  service    started again whenever it ends; on another machine after 0:30 \
                 without its own\n"
            ),
            "{text}"
        );
        assert!(text.contains("  run        4\n"), "{text}");
        assert!(
            text.contains("  earlier    run 3, on pi, ended (exit code 1)"),
            "{text}"
        );
        // In the list: what became of the run before, while nothing more
        // pressing is to be said.
        assert_eq!(note(&feeder), "run 3, on pi, ended (exit code 1)");

        // Moved later, as asked.
        feeder.move_after_secs = 45;
        assert!(render_job(&feeder, at(100)).contains("after 0:45 without its own"));
        // Never, if it was tied to its machine.
        feeder.pinned_node = Some("pi".to_string());
        assert!(render_job(&feeder, at(100))
            .contains("  service    started again whenever it ends; only on pi\n"));

        // Waiting to be started again.
        let mut resting = job(21, JobState::Queued);
        resting.service = true;
        resting.note = "starting again in 4 s".to_string();
        assert_eq!(note(&resting), "starting again in 4 s");
    }

    #[test]
    fn a_job_with_files_a_time_limit_and_more_than_one_run_says_all_of_it() {
        let mut ended = job(12, JobState::Done);
        ended.exit_code = Some(0);
        ended.wall_time_ms = Some(41_000);
        ended.collect = true;
        ended.cwd = Some("/home/ann/.local/share/clusterd/jobs/0190/work".to_string());
        ended.input_bytes = 3 << 20;
        ended.files_bytes = 12_600;
        ended.files_note =
            Some("1 thing(s) it left that are neither files nor directories".to_string());
        ended.time_limit_secs = 7_200;
        ended.retries = 2;
        ended.attempt = 2;
        ended.earlier = Some("run 1, on nuc, was lost: nuc did not answer for 5 min".to_string());
        assert_eq!(
            render_job(&ended, at(100)),
            "\
Job 12: done
  command    ./sim --seed 3
  asked for  1 CPU, 1.0GB memory (enforced)
  time limit 2:00:00
  run        2 of at most 3; on another machine after 0:30 without its own
  earlier    run 1, on nuc, was lost: nuc did not answer for 5 min
  machine    pi
  directory  one of its own
  sent       3.0MB of files
  submitted  2026-12-19 09:00:00 UTC
  started    2026-12-19 09:00:01 UTC
  ended      2026-12-19 09:00:42 UTC
  ran for    0:41
  output     0.0B — clusterd logs 12
  files      12.3KB — clusterd fetch 12
             1 thing(s) it left that are neither files nor directories
"
        );

        let mut running = job(13, JobState::Running);
        running.collect = true;
        let text = render_job(&running, at(100));
        assert!(
            text.contains("files      brought back when it has ended"),
            "{text}"
        );
        assert!(!text.contains("sent "), "{text}");
        let mut none = job(14, JobState::Done);
        none.collect = true;
        assert!(render_job(&none, at(100)).contains("files      none\n"));
        // A job that was to be run again and never had to be.
        let mut first = job(15, JobState::Running);
        first.retries = 1;
        let text = render_job(&first, at(100));
        assert!(text.contains("run        1 of at most 2"), "{text}");
        assert!(!text.contains("earlier"), "{text}");
        // And one that asked for none of this says none of it.
        let plain = render_job(&job(16, JobState::Done), at(100));
        for absent in ["time limit", "run  ", "files", "sent"] {
            assert!(!plain.contains(absent), "{absent}: {plain}");
        }
    }

    #[test]
    fn a_worker_is_pointed_to_its_head() {
        let dir = tempfile::tempdir().unwrap();
        Config {
            node_name: "worker-1".to_string(),
            role: Role::Worker,
            listen_addr: None,
            head_addr: Some("head.local:7700".to_string()),
            heartbeat_interval_secs: 3,
            heartbeat_timeout_secs: 15,
            cert_validity_days: None,
            accept_jobs: None,
        }
        .save(dir.path())
        .unwrap();
        let message = head_socket(dir.path()).unwrap_err().to_string();
        assert!(message.contains("is a worker"), "{message}");
        assert!(message.contains("head.local:7700"), "{message}");
        // A directory with nothing in it is not refused here: the missing
        // socket says what is wrong.
        let empty = tempfile::tempdir().unwrap();
        assert!(head_socket(empty.path()).is_ok());
    }
}
