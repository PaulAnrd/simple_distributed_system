//! The head's record of every job: one table in `state.db`, an SQLite
//! database in the head's data directory.
//!
//! The head changes a job's row at every step of its life *before* it
//! acts on the step — a job is written down before `clusterd run` is
//! told it was accepted, and a result before the machine that sent it is
//! told it may forget the job — and SQLite is asked to have each change
//! on disk before it returns. A head that stops at any moment, for any
//! reason, therefore starts again knowing every job it had accepted and
//! every result it had acknowledged.

use std::cell::Cell;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use clusterd_proto::{JobSpec, Message};
use rusqlite::config::DbConfig;
use rusqlite::{params, Connection, OptionalExtension, Row};
use uuid::Uuid;

use super::{Again, JobRecord, JobState};
use crate::error::Error;

/// The layout of the table. Raised whenever it changes; a database
/// written with a higher number is from a newer clusterd and is refused,
/// and one with a lower number is brought up to this one (see
/// [`UPGRADES`]).
const SCHEMA_VERSION: i64 = 3;

/// How many pages, of 4 KiB as a rule, SQLite gathers in its log before it
/// brings them into the main file and begins the log again from its start: a
/// quarter of what it would by itself, for the log is there in full from the
/// beginning (see [`Store::lay_out_log`]). In unit tests, of which many have a
/// database, it is a short one.
const LOG_PAGES: u32 = if cfg!(test) { 50 } else { 250 };
/// How long that log gets, with what the last change before that adds to it.
const LOG_BYTES: u64 = 32 + (LOG_PAGES + LOG_PAGES / 5) as u64 * (4096 + 24);

const SCHEMA: &str = "
CREATE TABLE jobs (
    -- What people call the job. AUTOINCREMENT, so that a number is never
    -- given twice, even after the job that had it is forgotten.
    number            INTEGER PRIMARY KEY AUTOINCREMENT,
    id                BLOB NOT NULL UNIQUE,
    state             TEXT NOT NULL,
    -- The JobAssign that describes it, as it goes on the wire.
    spec              BLOB NOT NULL,
    pinned            TEXT,
    node_id           BLOB,
    node_name         TEXT,
    -- Times are milliseconds since the Unix epoch.
    submitted         INTEGER NOT NULL,
    started           INTEGER,
    finished          INTEGER,
    cancel_requested  INTEGER NOT NULL DEFAULT 0,
    exit_code         INTEGER,
    signal            INTEGER,
    reason            TEXT,
    cwd               TEXT,
    limits_enforced   INTEGER,
    out_of_memory     INTEGER NOT NULL DEFAULT 0,
    output_truncated  INTEGER NOT NULL DEFAULT 0,
    output_bytes      INTEGER NOT NULL DEFAULT 0,
    peak_mem_bytes    INTEGER,
    cpu_time_ms       INTEGER,
    wall_time_ms      INTEGER,
    -- How many times it may be run again if it is lost, and which run
    -- this is, counting from 1.
    retries           INTEGER NOT NULL DEFAULT 0,
    attempt           INTEGER NOT NULL DEFAULT 1,
    -- How much the head has of the archive of files it left.
    files_bytes       INTEGER NOT NULL DEFAULT 0,
    files_note        TEXT,
    timed_out         INTEGER NOT NULL DEFAULT 0,
    -- How the run before this one ended, or why it was lost, for a job
    -- that was run again.
    earlier           TEXT,
    -- A service: started again whenever it ends, until it is cancelled.
    service           INTEGER NOT NULL DEFAULT 0,
    -- How long its machine may be out of contact before it is started on
    -- another, in seconds; 0 for the default.
    move_after_secs   INTEGER NOT NULL DEFAULT 0,
    -- The identifier of the run before this one, whose output is kept.
    previous_id       BLOB
);
CREATE INDEX jobs_by_state ON jobs (state);
";

/// What turns a database of each earlier layout into the next one:
/// `UPGRADES[n - 1]` goes from layout `n` to layout `n + 1`. Applied in
/// order, each with its change of version, in one transaction.
const UPGRADES: [&str; 2] = [
    // 1 to 2: jobs that are run again, and the files a job leaves.
    "ALTER TABLE jobs ADD COLUMN retries INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE jobs ADD COLUMN attempt INTEGER NOT NULL DEFAULT 1;
     ALTER TABLE jobs ADD COLUMN files_bytes INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE jobs ADD COLUMN files_note TEXT;
     ALTER TABLE jobs ADD COLUMN timed_out INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE jobs ADD COLUMN earlier TEXT;",
    // 2 to 3: services, and the output of the run before.
    "ALTER TABLE jobs ADD COLUMN service INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE jobs ADD COLUMN move_after_secs INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE jobs ADD COLUMN previous_id BLOB;",
];

const COLUMNS: &str = "number, id, state, spec, pinned, node_id, node_name, submitted, started, \
     finished, cancel_requested, exit_code, signal, reason, cwd, limits_enforced, out_of_memory, \
     output_truncated, output_bytes, peak_mem_bytes, cpu_time_ms, wall_time_ms, retries, attempt, \
     files_bytes, files_note, timed_out, earlier, service, move_after_secs, previous_id";

/// The states of a job that has not ended, as they are written.
const NOT_OVER: &str = "'queued', 'starting', 'running'";

pub struct Store {
    conn: Connection,
    path: PathBuf,
    /// See [`Store::refused`].
    refused: Cell<bool>,
}

fn to_ms(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

fn from_ms(ms: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}

/// SQLite holds signed 64-bit integers; a figure too large for one is
/// stored as the largest there is.
fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// Why a row is not a job this version can work with.
struct BadRow(String);

fn record_from(row: &Row<'_>) -> rusqlite::Result<Result<JobRecord, BadRow>> {
    let number: i64 = row.get(0)?;
    let id: Vec<u8> = row.get(1)?;
    let state: String = row.get(2)?;
    let spec: Vec<u8> = row.get(3)?;
    let node_id: Option<Vec<u8>> = row.get(5)?;
    let node_name: Option<String> = row.get(6)?;

    let bad = |what: &str| Ok(Err(BadRow(format!("job {number}: {what}"))));
    let Ok(id) = Uuid::from_slice(&id) else {
        return bad("its identifier is not 16 bytes long");
    };
    let Some(state) = JobState::parse(&state) else {
        return bad("its state is not one this version knows");
    };
    let spec: JobSpec = match Message::decode(&spec) {
        Ok(Some(Message::JobAssign { job_id, spec })) if job_id == id => spec,
        _ => return bad("its description cannot be read"),
    };
    let node = match (node_id, node_name) {
        (Some(node_id), Some(name)) => match Uuid::from_slice(&node_id) {
            Ok(node_id) => Some((node_id, name)),
            Err(_) => return bad("the identifier of its machine is not 16 bytes long"),
        },
        _ => None,
    };
    let previous_id = match row.get::<_, Option<Vec<u8>>>(30)? {
        Some(bytes) => match Uuid::from_slice(&bytes) {
            Ok(id) => Some(id),
            Err(_) => return bad("the identifier of its run before is not 16 bytes long"),
        },
        None => None,
    };
    let small = |value: Option<i64>| value.and_then(|v| u8::try_from(v).ok());

    Ok(Ok(JobRecord {
        number: to_u64(number),
        id,
        spec,
        pinned: row.get(4)?,
        state,
        node,
        submitted: from_ms(row.get(7)?),
        started: row.get::<_, Option<i64>>(8)?.map(from_ms),
        finished: row.get::<_, Option<i64>>(9)?.map(from_ms),
        cancel_requested: row.get(10)?,
        exit_code: small(row.get(11)?),
        signal: small(row.get(12)?),
        reason: row.get(13)?,
        cwd: row.get(14)?,
        limits_enforced: row.get(15)?,
        out_of_memory: row.get(16)?,
        output_truncated: row.get(17)?,
        output_bytes: to_u64(row.get(18)?),
        peak_mem_bytes: row.get::<_, Option<i64>>(19)?.map(to_u64),
        cpu_time_ms: row.get::<_, Option<i64>>(20)?.map(to_u64),
        wall_time_ms: row.get::<_, Option<i64>>(21)?.map(to_u64),
        retries: u32::try_from(row.get::<_, i64>(22)?).unwrap_or(0),
        attempt: u32::try_from(row.get::<_, i64>(23)?).unwrap_or(1),
        files_bytes: to_u64(row.get(24)?),
        files_note: row.get(25)?,
        timed_out: row.get(26)?,
        earlier: row.get(27)?,
        service: row.get(28)?,
        move_after_secs: to_u64(row.get(29)?),
        previous_id,
    }))
}

/// Whether this says that the disk refuses: it is full, or read-only, or
/// fails.
pub(crate) fn is_refusal(error: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode::{CannotOpen, DiskFull, ReadOnly, SystemIoFailure};
    matches!(
        error.sqlite_error_code(),
        Some(CannotOpen | DiskFull | ReadOnly | SystemIoFailure)
    )
}

impl Store {
    /// Opens the database at `path`, creating it if it does not exist.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let store = Self {
            conn: Connection::open(path).map_err(|source| Error::StateDb {
                path: path.to_path_buf(),
                source,
            })?,
            path: path.to_path_buf(),
            refused: Cell::new(false),
        };
        store.prepare().map_err(|source| store.failed(source))?;
        let version: i64 = store
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|source| store.failed(source))?;
        let bring_up_to_date = match version {
            0 => format!("{SCHEMA} PRAGMA user_version = {SCHEMA_VERSION};"),
            SCHEMA_VERSION => String::new(),
            older if (1..SCHEMA_VERSION).contains(&older) => {
                tracing::info!(
                    "bringing {} from layout {older} to layout {SCHEMA_VERSION}",
                    path.display()
                );
                let mut steps = String::new();
                for from in older..SCHEMA_VERSION {
                    steps.push_str(UPGRADES[(from - 1) as usize]);
                    steps.push_str(&format!(" PRAGMA user_version = {};", from + 1));
                }
                steps
            }
            found => {
                return Err(Error::StateDbVersion {
                    path: path.to_path_buf(),
                    found,
                    known: SCHEMA_VERSION,
                })
            }
        };
        if !bring_up_to_date.is_empty() {
            // All of it or none: a database is never left between two
            // layouts.
            store
                .conn
                .execute_batch(&format!("BEGIN; {bring_up_to_date} COMMIT;"))
                .map_err(|source| store.failed(source))?;
        }
        if let Err(e) = store.lay_out_log(LOG_BYTES) {
            tracing::debug!("the log of {} grows as it is needed: {e}", path.display());
        }
        Ok(store)
    }

    /// Has the log of the database be `len` bytes long at least, with nothing
    /// in what is added. From then on every change is written over something
    /// that is there. One that makes a file longer waits for the filesystem to
    /// write down that it is, too: on an SD card that something else kept busy
    /// for three seconds instead of a twentieth of one.
    ///
    /// SQLite reads its log up to the first thing in it that it has not
    /// written there since it last began it again; and here it only ever gets
    /// longer. So this takes nothing from it, whatever it is at.
    fn lay_out_log(&self, len: u64) -> std::io::Result<()> {
        let mut log = self.path.clone().into_os_string();
        log.push("-wal");
        let mut log = OpenOptions::new().append(true).open(log)?;
        let missing = len.saturating_sub(log.metadata()?.len());
        if missing == 0 {
            return Ok(());
        }
        log.write_all(&vec![0; missing as usize])?;
        log.sync_all()
    }

    fn prepare(&self) -> rusqlite::Result<()> {
        self.conn.busy_timeout(Duration::from_secs(5))?;
        // Write-ahead logging, and every commit on disk before it returns:
        // what the head has said it recorded survives the machine losing
        // power the moment after.
        self.conn
            .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        self.conn.execute_batch("PRAGMA synchronous = FULL")?;
        // On macOS that alone does not wait for the drive, only until it has
        // been given everything.
        self.conn
            .execute_batch("PRAGMA fullfsync = ON; PRAGMA checkpoint_fullfsync = ON")?;
        self.conn.query_row(
            &format!("PRAGMA wal_autocheckpoint = {LOG_PAGES}"),
            [],
            |_| Ok(()),
        )?;
        // What is in the log is on disk, and stays there when the database is
        // closed. To bring it into the main file then would be two more
        // writes, and a standby that takes over closes its copy to open it as
        // its own record, while everybody waits.
        self.conn
            .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        Ok(())
    }

    fn failed(&self, source: rusqlite::Error) -> Error {
        if is_refusal(&source) {
            self.refused.set(true);
        }
        Error::StateDb {
            path: self.path.clone(),
            source,
        }
    }

    /// Whether the disk has refused something — it is full, or has gone
    /// read-only, or fails — and has not taken anything since, as far as was
    /// tried ([`Store::can_write`]).
    pub(crate) fn refused(&self) -> bool {
        self.refused.get()
    }

    /// Tries whether the disk takes anything: the number of the layout, which
    /// is there already.
    pub(crate) fn can_write(&self) -> bool {
        let written = self
            .conn
            .pragma_update(None, "user_version", SCHEMA_VERSION);
        self.refused.set(written.is_err());
        written.is_ok()
    }

    /// For tests: makes every write fail from here on, or lets them through
    /// again, as a disk that is full, or gone read-only, does.
    pub(crate) fn refuse_writes(&self, refuse: bool) {
        self.conn
            .pragma_update(None, "query_only", refuse)
            .expect("setting a pragma");
    }

    /// For tests: makes every change to the job `number` fail from here on.
    #[cfg(test)]
    pub(crate) fn refuse_job(&self, number: u64) {
        let trigger = format!(
            "CREATE TEMP TRIGGER refuse_{number} BEFORE UPDATE ON jobs
             WHEN NEW.number = {number} BEGIN SELECT RAISE(ABORT, 'refused'); END"
        );
        self.conn.execute_batch(&trigger).expect("it is a trigger");
    }

    /// Records a new job, waiting for a machine, and returns it with the
    /// number it was given.
    pub fn insert(
        &self,
        id: Uuid,
        spec: &JobSpec,
        pinned: Option<&str>,
        again: Again,
        submitted: SystemTime,
    ) -> Result<JobRecord, Error> {
        let Again {
            retries,
            service,
            move_after_secs,
        } = again;
        let encoded = Message::JobAssign {
            job_id: id,
            spec: spec.clone(),
        }
        .encode()?;
        self.conn
            .execute(
                "INSERT INTO jobs (id, state, spec, pinned, retries, submitted, service, \
                 move_after_secs) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id.as_bytes().as_slice(),
                    JobState::Queued.as_str(),
                    encoded,
                    pinned,
                    retries,
                    to_ms(submitted),
                    service,
                    to_i64(move_after_secs)
                ],
            )
            .map_err(|source| self.failed(source))?;
        Ok(JobRecord {
            number: to_u64(self.conn.last_insert_rowid()),
            id,
            spec: spec.clone(),
            pinned: pinned.map(str::to_string),
            state: JobState::Queued,
            node: None,
            // As it will read back: to the millisecond.
            submitted: from_ms(to_ms(submitted)),
            started: None,
            finished: None,
            cancel_requested: false,
            exit_code: None,
            signal: None,
            reason: None,
            cwd: None,
            limits_enforced: None,
            out_of_memory: false,
            output_truncated: false,
            output_bytes: 0,
            peak_mem_bytes: None,
            cpu_time_ms: None,
            wall_time_ms: None,
            retries,
            attempt: 1,
            files_bytes: 0,
            files_note: None,
            timed_out: false,
            earlier: None,
            service,
            move_after_secs,
            previous_id: None,
        })
    }

    /// Writes the job as it now is — all of it but its number, when it
    /// was submitted, and where it must run, which never change. (What it
    /// is called between machines does: a job that is run again is run
    /// under a new identifier, so that nothing said about the run before
    /// can be taken to be about this one.)
    pub fn save(&self, job: &JobRecord) -> Result<(), Error> {
        let (node_id, node_name) = match &job.node {
            Some((id, name)) => (Some(id.as_bytes().to_vec()), Some(name.as_str())),
            None => (None, None),
        };
        let encoded = Message::JobAssign {
            job_id: job.id,
            spec: job.spec.clone(),
        }
        .encode()?;
        let changed = self
            .conn
            .execute(
                "UPDATE jobs SET state = ?2, node_id = ?3, node_name = ?4, started = ?5, \
                 finished = ?6, cancel_requested = ?7, exit_code = ?8, signal = ?9, reason = ?10, \
                 cwd = ?11, limits_enforced = ?12, out_of_memory = ?13, output_truncated = ?14, \
                 output_bytes = ?15, peak_mem_bytes = ?16, cpu_time_ms = ?17, wall_time_ms = ?18, \
                 id = ?19, spec = ?20, attempt = ?21, files_bytes = ?22, files_note = ?23, \
                 timed_out = ?24, earlier = ?25, previous_id = ?26 \
                 WHERE number = ?1",
                params![
                    to_i64(job.number),
                    job.state.as_str(),
                    node_id,
                    node_name,
                    job.started.map(to_ms),
                    job.finished.map(to_ms),
                    job.cancel_requested,
                    job.exit_code,
                    job.signal,
                    job.reason,
                    job.cwd,
                    job.limits_enforced,
                    job.out_of_memory,
                    job.output_truncated,
                    to_i64(job.output_bytes),
                    job.peak_mem_bytes.map(to_i64),
                    job.cpu_time_ms.map(to_i64),
                    job.wall_time_ms.map(to_i64),
                    job.id.as_bytes().as_slice(),
                    encoded,
                    job.attempt,
                    to_i64(job.files_bytes),
                    job.files_note,
                    job.timed_out,
                    job.earlier,
                    job.previous_id.map(|id| id.as_bytes().to_vec()),
                ],
            )
            .map_err(|source| self.failed(source))?;
        if changed == 1 {
            Ok(())
        } else {
            Err(Error::NoSuchJob(job.number))
        }
    }

    pub fn get(&self, number: u64) -> Result<Option<JobRecord>, Error> {
        let found = self
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM jobs WHERE number = ?1"),
                params![to_i64(number)],
                record_from,
            )
            .optional()
            .map_err(|source| self.failed(source))?;
        Ok(match found {
            Some(Ok(record)) => Some(record),
            Some(Err(BadRow(why))) => {
                tracing::error!("{}: {why}", self.path.display());
                None
            }
            None => None,
        })
    }

    /// The job that goes by `id` between machines, if there is one.
    pub fn by_id(&self, id: Uuid) -> Result<Option<JobRecord>, Error> {
        self.with("id", id)
    }

    /// The job whose run before the present one went by `id`, if there is one.
    /// This looks at every job there is.
    pub fn by_previous_id(&self, id: Uuid) -> Result<Option<JobRecord>, Error> {
        self.with("previous_id", id)
    }

    fn with(&self, column: &str, id: Uuid) -> Result<Option<JobRecord>, Error> {
        let found = self
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM jobs WHERE {column} = ?1"),
                params![id.as_bytes().as_slice()],
                record_from,
            )
            .optional()
            .map_err(|source| self.failed(source))?;
        Ok(found.and_then(Result::ok))
    }

    /// The jobs selected by `condition`, in the order given. A row this
    /// version cannot make sense of is reported in the log and left out:
    /// one damaged job must not keep the head from the others.
    fn select(&self, condition: &str, limit: Option<u32>) -> Result<Vec<JobRecord>, Error> {
        let sql = format!(
            "SELECT {COLUMNS} FROM jobs {condition} LIMIT {}",
            limit.map_or(-1, i64::from)
        );
        let mut statement = self
            .conn
            .prepare(&sql)
            .map_err(|source| self.failed(source))?;
        let rows = statement
            .query_map([], record_from)
            .map_err(|source| self.failed(source))?;
        let mut records = Vec::new();
        for row in rows {
            match row.map_err(|source| self.failed(source))? {
                Ok(record) => records.push(record),
                Err(BadRow(why)) => tracing::error!("{}: {why}", self.path.display()),
            }
        }
        Ok(records)
    }

    /// The jobs that have not ended, oldest first: the order they are
    /// given machines in.
    pub fn not_over(&self) -> Result<Vec<JobRecord>, Error> {
        self.select(
            &format!("WHERE state IN ({NOT_OVER}) ORDER BY number"),
            None,
        )
    }

    /// The `limit` jobs that ended most recently, the latest first.
    pub fn recently_over(&self, limit: u32) -> Result<Vec<JobRecord>, Error> {
        self.select(
            &format!("WHERE state NOT IN ({NOT_OVER}) ORDER BY finished DESC, number DESC"),
            Some(limit),
        )
    }

    /// Every job the head remembers, the latest first.
    pub fn all(&self) -> Result<Vec<JobRecord>, Error> {
        self.select("ORDER BY number DESC", None)
    }

    /// What every job the head remembers is called between machines,
    /// and what the run before the present one of each was called.
    pub fn ids(&self) -> Result<Vec<Uuid>, Error> {
        let mut statement = self
            .conn
            .prepare("SELECT id FROM jobs UNION ALL SELECT previous_id FROM jobs WHERE previous_id IS NOT NULL")
            .map_err(|source| self.failed(source))?;
        let ids = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
            .map_err(|source| self.failed(source))?;
        Ok(ids
            .iter()
            .filter_map(|id| Uuid::from_slice(id).ok())
            .collect())
    }

    /// Writes a job as another head has it, number and all: how a standby
    /// head keeps its copy of the record of the head in charge. A job of
    /// that number that is already here is replaced.
    pub fn put(&self, job: &JobRecord) -> Result<(), Error> {
        let (node_id, node_name) = match &job.node {
            Some((id, name)) => (Some(id.as_bytes().to_vec()), Some(name.as_str())),
            None => (None, None),
        };
        let encoded = Message::JobAssign {
            job_id: job.id,
            spec: job.spec.clone(),
        }
        .encode()?;
        self.conn
            .execute(
                &format!(
                    "INSERT OR REPLACE INTO jobs ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, \
                     ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, \
                     ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31)"
                ),
                params![
                    to_i64(job.number),
                    job.id.as_bytes().as_slice(),
                    job.state.as_str(),
                    encoded,
                    job.pinned,
                    node_id,
                    node_name,
                    to_ms(job.submitted),
                    job.started.map(to_ms),
                    job.finished.map(to_ms),
                    job.cancel_requested,
                    job.exit_code,
                    job.signal,
                    job.reason,
                    job.cwd,
                    job.limits_enforced,
                    job.out_of_memory,
                    job.output_truncated,
                    to_i64(job.output_bytes),
                    job.peak_mem_bytes.map(to_i64),
                    job.cpu_time_ms.map(to_i64),
                    job.wall_time_ms.map(to_i64),
                    job.retries,
                    job.attempt,
                    to_i64(job.files_bytes),
                    job.files_note,
                    job.timed_out,
                    job.earlier,
                    job.service,
                    to_i64(job.move_after_secs),
                    job.previous_id.map(|id| id.as_bytes().to_vec()),
                ],
            )
            .map_err(|source| self.failed(source))?;
        Ok(())
    }

    /// Forgets the jobs of these numbers. Returns the identifiers they and
    /// their runs before went by, for whoever keeps something else about
    /// them.
    pub fn forget(&self, numbers: &[u64]) -> Result<Vec<Uuid>, Error> {
        let mut ids = Vec::new();
        for &number in numbers {
            if let Some(job) = self.get(number)? {
                ids.push(job.id);
                ids.extend(job.previous_id);
            }
            self.conn
                .execute(
                    "DELETE FROM jobs WHERE number = ?1",
                    params![to_i64(number)],
                )
                .map_err(|source| self.failed(source))?;
        }
        Ok(ids)
    }

    /// The numbers of the jobs that ended before `before`: the first `most`
    /// of them.
    pub fn numbers_over_before(&self, before: SystemTime, most: usize) -> Result<Vec<u64>, Error> {
        let mut statement = self
            .conn
            .prepare(&format!(
                "SELECT number FROM jobs WHERE state NOT IN ({NOT_OVER}) AND finished < ?1 \
                 ORDER BY number LIMIT ?2"
            ))
            .map_err(|source| self.failed(source))?;
        let numbers = statement
            .query_map(params![to_ms(before), to_i64(most as u64)], |row| {
                row.get::<_, i64>(0)
            })
            .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
            .map_err(|source| self.failed(source))?;
        Ok(numbers.into_iter().map(to_u64).collect())
    }

    /// The number of every job the head remembers, lowest first.
    pub fn numbers(&self) -> Result<Vec<u64>, Error> {
        let mut statement = self
            .conn
            .prepare("SELECT number FROM jobs ORDER BY number")
            .map_err(|source| self.failed(source))?;
        let numbers = statement
            .query_map([], |row| row.get::<_, i64>(0))
            .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
            .map_err(|source| self.failed(source))?;
        Ok(numbers.into_iter().map(to_u64).collect())
    }

    /// The highest number a job was ever given here, forgotten ones
    /// included: the next job is given one more.
    pub fn last_number(&self) -> Result<u64, Error> {
        self.conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'jobs'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map(|seq| seq.map_or(0, to_u64))
            .map_err(|source| self.failed(source))
    }

    /// Makes sure the next job is given a number above `number`, as it
    /// would be by the head that gave `number`.
    pub fn raise_last_number(&self, number: u64) -> Result<(), Error> {
        if self.last_number()? >= number {
            return Ok(());
        }
        let changed = self
            .conn
            .execute(
                "UPDATE sqlite_sequence SET seq = ?1 WHERE name = 'jobs'",
                params![to_i64(number)],
            )
            .map_err(|source| self.failed(source))?;
        if changed == 0 {
            self.conn
                .execute(
                    "INSERT INTO sqlite_sequence (name, seq) VALUES ('jobs', ?1)",
                    params![to_i64(number)],
                )
                .map_err(|source| self.failed(source))?;
        }
        Ok(())
    }

    /// Runs `work` as one transaction: every change it makes is on disk
    /// together, with one wait for the disk, or none is.
    pub fn in_transaction<T>(&self, work: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.begin()?;
        match work() {
            Ok(value) => {
                self.commit()?;
                Ok(value)
            }
            Err(e) => {
                self.rollback();
                Err(e)
            }
        }
    }

    /// Starts a transaction; see [`Store::in_transaction`].
    pub fn begin(&self) -> Result<(), Error> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|source| self.failed(source))
    }

    /// Ends the transaction [`Store::begin`] started, keeping its changes.
    pub fn commit(&self) -> Result<(), Error> {
        self.conn
            .execute_batch("COMMIT")
            .map_err(|source| self.failed(source))
    }

    /// Ends the transaction [`Store::begin`] started, undoing its changes.
    pub fn rollback(&self) {
        let _ = self.conn.execute_batch("ROLLBACK");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::dir::tests::spec;
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.db")).unwrap();
        (dir, store)
    }

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + secs)
    }

    fn insert(store: &Store, argv: &[&str]) -> JobRecord {
        store
            .insert(Uuid::now_v7(), &spec(argv), None, Again::default(), at(0))
            .unwrap()
    }

    #[test]
    fn jobs_are_numbered_from_one_in_the_order_they_arrive() {
        let (_dir, store) = store();
        let first = insert(&store, &["a"]);
        let second = insert(&store, &["b"]);
        assert_eq!((first.number, second.number), (1, 2));
        assert_eq!(first.state, JobState::Queued);
        assert_eq!(store.get(1).unwrap(), Some(first));
        assert_eq!(store.get(2).unwrap(), Some(second));
        assert_eq!(store.get(3).unwrap(), None);
    }

    #[test]
    fn every_field_of_a_job_is_kept() {
        let (_dir, store) = store();
        let mut asked = spec(&["./sim", "--seed", "3"]);
        asked.env = vec![("A".to_string(), "b".to_string())];
        asked.cwd = "~/sim".to_string();
        asked.cwd_required = true;
        asked.cpus = 4;
        asked.collect = true;
        asked.input_len = 4096;
        asked.max_files_bytes = 1 << 30;
        asked.time_limit_secs = 600;
        let mut job = store
            .insert(
                Uuid::now_v7(),
                &asked,
                Some("pi"),
                Again {
                    retries: 2,
                    service: true,
                    move_after_secs: 20,
                },
                at(1),
            )
            .unwrap();
        assert_eq!(job.pinned.as_deref(), Some("pi"));
        assert_eq!((job.retries, job.attempt), (2, 1));
        assert_eq!((job.service, job.move_after_secs), (true, 20));
        assert_eq!(store.get(job.number).unwrap(), Some(job.clone()));

        job.state = JobState::Failed;
        job.node = Some((Uuid::now_v7(), "pi".to_string()));
        job.started = Some(at(2));
        job.finished = Some(at(50));
        job.cancel_requested = true;
        job.exit_code = Some(255);
        job.signal = Some(9);
        job.reason = Some("why".to_string());
        job.cwd = Some("/home/ann/sim".to_string());
        job.limits_enforced = Some(true);
        job.out_of_memory = true;
        job.output_truncated = true;
        job.output_bytes = 12_345;
        job.peak_mem_bytes = Some(3 << 30);
        job.cpu_time_ms = Some(0);
        job.wall_time_ms = Some(48_000);
        job.attempt = 3;
        job.files_bytes = 77_777;
        job.files_note = Some("2 thing(s) were not brought back".to_string());
        job.timed_out = true;
        job.earlier = Some("run 2 was lost: pi did not answer".to_string());
        job.previous_id = Some(Uuid::now_v7());
        store.save(&job).unwrap();
        assert_eq!(store.get(job.number).unwrap(), Some(job));
    }

    #[test]
    fn a_job_that_is_run_again_keeps_its_number_under_a_new_identifier() {
        let (_dir, store) = store();
        let mut job = insert(&store, &["a"]);
        let first_id = job.id;
        job.id = Uuid::now_v7();
        job.attempt = 2;
        store.save(&job).unwrap();
        let read = store.get(job.number).unwrap().unwrap();
        assert_eq!(read.id, job.id);
        assert_ne!(read.id, first_id);
        assert_eq!(read.attempt, 2);
        // Its description went with it: it reads back as this job's.
        assert_eq!(read.spec, job.spec);
        // And the identifier it had is free: nothing else is known by it.
        store
            .insert(first_id, &spec(&["b"]), None, Again::default(), at(0))
            .unwrap();
    }

    #[test]
    fn a_database_of_the_layout_before_is_brought_up_to_date_with_its_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        // A database as the first layout had it, with a job in it.
        let job_id = Uuid::now_v7();
        {
            let first_layout = SCHEMA
                .split("    -- How many times it may be run again")
                .next()
                .unwrap()
                .trim_end()
                .trim_end_matches(',')
                .to_string()
                + "\n); CREATE INDEX jobs_by_state ON jobs (state);";
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(&format!("{first_layout} PRAGMA user_version = 1;"))
                .unwrap();
            let encoded = Message::JobAssign {
                job_id,
                spec: spec(&["old"]),
            }
            .encode()
            .unwrap();
            conn.execute(
                "INSERT INTO jobs (id, state, spec, submitted) VALUES (?1, 'running', ?2, 5)",
                params![job_id.as_bytes().as_slice(), encoded],
            )
            .unwrap();
        }

        let store = Store::open(&path).unwrap();
        let jobs = store.not_over().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, job_id);
        assert_eq!(jobs[0].state, JobState::Running);
        // What the old layout did not have reads as it would for a job
        // that never had any of it.
        assert_eq!((jobs[0].retries, jobs[0].attempt), (0, 1));
        assert_eq!((jobs[0].files_bytes, jobs[0].timed_out), (0, false));
        assert_eq!((&jobs[0].files_note, &jobs[0].earlier), (&None, &None));
        assert_eq!(
            (
                jobs[0].service,
                jobs[0].move_after_secs,
                jobs[0].previous_id
            ),
            (false, 0, None)
        );
        // And the new layout works from here on.
        let mut job = jobs[0].clone();
        job.files_bytes = 10;
        store.save(&job).unwrap();
        assert_eq!(insert(&store, &["new"]).number, 2);
        // Opened again, there is nothing more to do.
        drop(store);
        assert_eq!(Store::open(&path).unwrap().all().unwrap().len(), 2);
    }

    #[test]
    fn a_job_that_is_not_there_cannot_be_saved() {
        let (_dir, store) = store();
        let mut job = insert(&store, &["a"]);
        job.number = 99;
        assert!(matches!(store.save(&job), Err(Error::NoSuchJob(99))));
    }

    #[test]
    fn the_same_job_cannot_be_recorded_twice() {
        let (_dir, store) = store();
        let id = Uuid::now_v7();
        store
            .insert(id, &spec(&["a"]), None, Again::default(), at(0))
            .unwrap();
        assert!(store
            .insert(id, &spec(&["a"]), None, Again::default(), at(0))
            .is_err());
        assert!(!store.refused(), "it was not the disk that refused it");
    }

    #[test]
    fn jobs_survive_the_database_being_closed_and_opened_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let job = {
            let store = Store::open(&path).unwrap();
            let mut job = insert(&store, &["a"]);
            job.state = JobState::Running;
            job.node = Some((Uuid::now_v7(), "pi".to_string()));
            store.save(&job).unwrap();
            job
        };
        let store = Store::open(&path).unwrap();
        assert_eq!(store.not_over().unwrap(), vec![job]);
        // And numbers go on from where they were.
        assert_eq!(insert(&store, &["b"]).number, 2);
    }

    #[test]
    fn closing_the_database_writes_nothing() {
        // Regression test: what was in its log was brought into the main
        // file, which takes two writes. A standby that takes over closes its
        // copy, and with a busy disk everybody waited for that.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let files = || {
            let log = dir.path().join("state.db-wal");
            (std::fs::read(&path).unwrap(), std::fs::read(log).unwrap())
        };
        let store = Store::open(&path).unwrap();
        let job = insert(&store, &["a"]);
        let as_it_was = files();
        drop(store);
        assert!(files() == as_it_was, "written as it was closed");
        // Nothing is missing for that, and this may go on for ever.
        for more in 0..3 {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.all().unwrap().len(), 1 + more);
            assert_eq!(store.get(1).unwrap().as_ref(), Some(&job));
            insert(&store, &["b"]);
        }
    }

    /// Forgets the jobs that ended before `before`, as the head does.
    fn forget(store: &Store, before: SystemTime) -> Vec<Uuid> {
        let numbers = store.numbers_over_before(before, 10).unwrap();
        store.forget(&numbers).unwrap()
    }

    #[test]
    fn a_number_is_never_given_twice_even_after_its_job_is_forgotten() {
        let (_dir, store) = store();
        let mut job = insert(&store, &["a"]);
        job.state = JobState::Done;
        job.finished = Some(at(10));
        store.save(&job).unwrap();
        assert_eq!(forget(&store, at(20)), vec![job.id]);
        assert_eq!(store.get(1).unwrap(), None);
        assert_eq!(insert(&store, &["b"]).number, 2);
    }

    #[test]
    fn jobs_are_listed_by_whether_they_have_ended() {
        let (_dir, store) = store();
        let mut jobs: Vec<JobRecord> = (0..6).map(|_| insert(&store, &["a"])).collect();
        for (job, (state, finished)) in jobs.iter_mut().zip([
            (JobState::Queued, None),
            (JobState::Done, Some(at(30))),
            (JobState::Running, None),
            (JobState::Failed, Some(at(10))),
            (JobState::Starting, None),
            (JobState::Cancelled, Some(at(20))),
        ]) {
            job.state = state;
            job.finished = finished;
            store.save(job).unwrap();
        }
        let numbers = |jobs: Vec<JobRecord>| jobs.iter().map(|j| j.number).collect::<Vec<_>>();

        assert_eq!(numbers(store.not_over().unwrap()), [1, 3, 5]);
        // By when they ended, not by when they were submitted.
        assert_eq!(numbers(store.recently_over(10).unwrap()), [2, 6, 4]);
        assert_eq!(numbers(store.recently_over(2).unwrap()), [2, 6]);
        assert_eq!(numbers(store.all().unwrap()), [6, 5, 4, 3, 2, 1]);
    }

    #[test]
    fn only_jobs_that_ended_long_enough_ago_are_forgotten() {
        let (_dir, store) = store();
        let mut old = insert(&store, &["old"]);
        let mut recent = insert(&store, &["recent"]);
        let mut running = insert(&store, &["running"]);
        old.state = JobState::Done;
        old.finished = Some(at(10));
        recent.state = JobState::Failed;
        recent.finished = Some(at(100));
        running.state = JobState::Running;
        running.started = Some(at(1));
        for job in [&old, &recent, &running] {
            store.save(job).unwrap();
        }

        let mut known = store.ids().unwrap();
        known.sort();
        assert_eq!(known, [old.id, recent.id, running.id]);

        assert_eq!(forget(&store, at(50)), vec![old.id]);
        assert_eq!(store.all().unwrap().len(), 2);
        assert!(forget(&store, at(50)).is_empty());
        assert_eq!(store.ids().unwrap().len(), 2);
    }

    #[test]
    fn a_database_from_a_newer_version_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        drop(Store::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version = 7")
            .unwrap();
        match Store::open(&path) {
            Err(Error::StateDbVersion { found: 7, .. }) => {}
            Err(other) => panic!("expected a version error, got {other:?}"),
            Ok(_) => panic!("expected a version error"),
        }
    }

    #[test]
    fn every_change_waits_for_the_disk_as_it_should() {
        let (_dir, store) = store();
        let is = |what: &str| {
            let value = store.conn.pragma_query_value(None, what, |row| row.get(0));
            value.unwrap()
        };
        assert_eq!(is("synchronous"), 2i64, "until it is on disk");
        // Which on macOS takes more than that.
        assert_eq!((is("fullfsync"), is("checkpoint_fullfsync")), (1, 1));
        // And SQLite was built to wait for what it wrote, and not for all that
        // the filesystem has to do besides. It does not say so itself.
        let flags = option_env!("LIBSQLITE3_FLAGS").unwrap_or_default();
        assert!(flags.contains("HAVE_FDATASYNC"), "see .cargo/config.toml");
    }

    /// The database in `dir`, and how long its log is.
    fn log_of(dir: &tempfile::TempDir) -> (PathBuf, u64) {
        let log = dir.path().join("state.db-wal");
        let len = std::fs::metadata(&log).unwrap().len();
        (log, len)
    }

    /// What a power cut leaves of the database in `dir`, with `log` as its log:
    /// how many jobs there are when it is opened again.
    fn after_a_power_cut(dir: &tempfile::TempDir, log: &[u8]) -> usize {
        let after = tempfile::tempdir().unwrap();
        let path = after.path().join("state.db");
        std::fs::copy(dir.path().join("state.db"), &path).unwrap();
        std::fs::write(after.path().join("state.db-wal"), log).unwrap();
        let store = Store::open(&path).unwrap();
        let intact: String = store
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(intact, "ok");
        let jobs = store.all().unwrap().len();
        // And it goes on from there.
        insert(&store, &["one more"]);
        assert_eq!(log_of(&after).1, LOG_BYTES.max(log.len() as u64));
        jobs
    }

    #[test]
    fn the_log_is_there_in_full_from_the_start_and_is_written_over_from_then_on() {
        let (dir, store) = store();
        assert_eq!(log_of(&dir).1, LOG_BYTES);
        let mut begun_again = 0;
        let mut before = Vec::new();
        for n in 1..=100 {
            insert(&store, &["a"]);
            let (log, len) = log_of(&dir);
            assert_eq!(len, LOG_BYTES, "after {n} jobs");
            let log = std::fs::read(log).unwrap();
            assert_eq!(after_a_power_cut(&dir, &log), n);
            // Its first bytes change when it is begun again.
            begun_again += usize::from(!before.is_empty() && log[..32] != before[..32]);
            before = log;
        }
        assert!(begun_again >= 3, "{begun_again} times");
    }

    #[test]
    fn a_log_from_before_is_laid_out_when_the_record_is_opened_and_nothing_is_lost() {
        // As a head left it that let it grow: what was changed last is in it,
        // and nowhere else.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let conn = Connection::open(&path).unwrap();
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
        conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
            .unwrap();
        conn.execute_batch(&format!("{SCHEMA} PRAGMA user_version = {SCHEMA_VERSION};"))
            .unwrap();
        let old = Store {
            conn,
            path: path.clone(),
            refused: Cell::new(false),
        };
        for _ in 0..3 {
            insert(&old, &["old"]);
        }
        let (log, short) = log_of(&dir);
        assert!(short < LOG_BYTES / 2, "{short}");
        let written = std::fs::read(&log).unwrap();

        // However much of it is there when the power fails, and whatever is in
        // the place of what is not.
        for missing in [0, 1, 4095, 4096, 4120, LOG_BYTES - short] {
            let mut log = written.clone();
            log.extend(vec![0; missing as usize]);
            assert_eq!(after_a_power_cut(&dir, &log), 3, "{missing}");
            let garbage = (0..missing).map(|n| (n * 7919 % 251) as u8);
            log.splice(written.len().., garbage);
            assert_eq!(after_a_power_cut(&dir, &log), 3, "{missing}");
        }

        // Also while somebody else is at it, who does not notice.
        let store = Store::open(&path).unwrap();
        assert_eq!(log_of(&dir).1, LOG_BYTES);
        for _ in 0..50 {
            insert(&old, &["old"]);
            insert(&store, &["new"]);
        }
        assert_eq!(store.all().unwrap(), old.all().unwrap());
        assert_eq!(store.all().unwrap().len(), 103);
        drop((store, old));
        assert_eq!(Store::open(&path).unwrap().all().unwrap().len(), 103);
        // Nothing is taken from one that is longer.
        let store = Store::open(&path).unwrap();
        store.lay_out_log(2 * LOG_BYTES).unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(log_of(&dir).1, 2 * LOG_BYTES);
        assert_eq!(store.all().unwrap().len(), 103);
    }

    #[test]
    fn a_file_that_is_not_a_database_is_an_error_that_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        std::fs::write(&path, b"this is not an SQLite database, whatever its name").unwrap();
        match Store::open(&path) {
            Err(Error::StateDb { path: named, .. }) => assert_eq!(named, path),
            Err(other) => panic!("expected a database error, got {other:?}"),
            Ok(_) => panic!("expected a database error"),
        }
    }

    #[test]
    fn a_row_that_makes_no_sense_is_left_out_and_the_others_are_kept() {
        let (_dir, store) = store();
        let good = insert(&store, &["good"]);
        let damaged = insert(&store, &["damaged"]);
        store
            .conn
            .execute(
                "UPDATE jobs SET spec = x'ffff' WHERE number = ?1",
                params![to_i64(damaged.number)],
            )
            .unwrap();
        assert_eq!(store.not_over().unwrap(), vec![good]);
        assert_eq!(store.get(damaged.number).unwrap(), None);
    }

    #[test]
    fn a_database_that_cannot_be_written_says_so_and_loses_nothing() {
        let (_dir, store) = store();
        let mut job = insert(&store, &["a"]);
        store.refuse_writes(true);
        assert!(!store.refused(), "nothing yet");

        assert!(matches!(
            store.insert(Uuid::now_v7(), &spec(&["b"]), None, Again::default(), at(0)),
            Err(Error::StateDb { .. })
        ));
        job.state = JobState::Done;
        assert!(matches!(store.save(&job), Err(Error::StateDb { .. })));
        // What was there is still there, as it was.
        assert_eq!(store.get(1).unwrap().unwrap().state, JobState::Queued);
        assert!(store.refused());
        assert!(!store.can_write() && store.refused());

        store.refuse_writes(false);
        assert!(store.refused(), "as far as is known");
        assert!(store.can_write() && !store.refused());
        store.save(&job).unwrap();
        assert_eq!(store.get(1).unwrap().unwrap().state, JobState::Done);
        assert_eq!(insert(&store, &["c"]).number, 2, "no number was lost");
    }

    #[test]
    fn times_are_kept_to_the_millisecond() {
        let (_dir, store) = store();
        let submitted = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_789);
        let job = store
            .insert(
                Uuid::now_v7(),
                &spec(&["a"]),
                None,
                Again::default(),
                submitted,
            )
            .unwrap();
        let expected = SystemTime::UNIX_EPOCH + Duration::new(1_800_000_000, 123_000_000);
        assert_eq!(job.submitted, expected);
        assert_eq!(store.get(1).unwrap().unwrap().submitted, expected);
    }

    #[test]
    fn a_copy_of_another_heads_record_keeps_its_numbers_and_gives_none_twice() {
        let (_dir, theirs) = store();
        for argv in ["a", "b", "c"] {
            insert(&theirs, &[argv]);
        }
        let mut second = theirs.get(2).unwrap().unwrap();
        second.state = JobState::Done;
        second.previous_id = Some(Uuid::now_v7());
        theirs.save(&second).unwrap();
        theirs.forget(&[3]).unwrap();

        // The standby's copy: rows put by number, with the highest number
        // the other head gave, whether or not that job is still there.
        let (_dir, ours) = store();
        for number in theirs.numbers().unwrap() {
            ours.put(&theirs.get(number).unwrap().unwrap()).unwrap();
        }
        ours.raise_last_number(theirs.last_number().unwrap())
            .unwrap();
        assert_eq!(ours.numbers().unwrap(), vec![1, 2]);
        assert_eq!(ours.get(2).unwrap(), Some(second.clone()));
        assert_eq!(insert(&ours, &["d"]).number, 4, "3 was given already");
        // Put again: replaced, not added.
        second.state = JobState::Failed;
        ours.put(&second).unwrap();
        assert_eq!(ours.get(2).unwrap().unwrap().state, JobState::Failed);
        assert_eq!(ours.numbers().unwrap(), vec![1, 2, 4]);
        // Forgetting says what the job and its run before were called.
        let ids = ours.forget(&[2]).unwrap();
        assert_eq!(ids, vec![second.id, second.previous_id.unwrap()]);
        assert_eq!(ours.numbers().unwrap(), vec![1, 4]);
        // A number never given is raised to, and lowering is not a thing.
        ours.raise_last_number(10).unwrap();
        ours.raise_last_number(5).unwrap();
        assert_eq!(ours.last_number().unwrap(), 10);
    }

    #[test]
    fn what_is_done_in_one_transaction_is_kept_whole_or_not_at_all() {
        let (_dir, store) = store();
        let job = insert(&store, &["a"]);
        let failed = store.in_transaction(|| {
            let mut done = job.clone();
            done.state = JobState::Done;
            store.save(&done)?;
            Err::<(), _>(Error::NoSuchJob(99))
        });
        assert!(failed.is_err());
        assert_eq!(store.get(1).unwrap().unwrap().state, JobState::Queued);
        store
            .in_transaction(|| {
                let mut done = job.clone();
                done.state = JobState::Done;
                store.save(&done)
            })
            .unwrap();
        assert_eq!(store.get(1).unwrap().unwrap().state, JobState::Done);
        assert_eq!(
            store.numbers_over_before(SystemTime::now(), 10).unwrap(),
            Vec::<u64>::new()
        );
    }
}
