//! `clusterd upgrade`: another version of clusterd put in place of the one
//! each machine of the cluster runs, from the head in charge and over the
//! cluster's own connections.
//!
//! The head sends a machine the executable piece by piece (see
//! `proto/wire.proto`, "Upgrades"). The machine writes it down beside its
//! own, checks that it is what was offered, that it runs on this machine
//! and that it speaks this protocol, puts it in place of its own — keeping
//! the one it replaces as `<name>.previous` — and starts again from it in
//! the same process (see `clusterd agent run`): the jobs it supervises go
//! on, systemd sees the same service, and nothing waits for a restart. The
//! head does the same with itself, last. The command decides the order,
//! and follows each machine until it is back with the new build.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use clusterd_proto::{Message, MAX_JOB_OUTPUT_CHUNK, MAX_REASON_LEN, PROTOCOL_VERSION};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, Notify};
use uuid::Uuid;

use crate::jobs::human_bytes;
use crate::jobs::launcher::run_briefly;

/// How much of an executable may be on its way to a machine and not yet
/// acknowledged: as much as of a file on its way to a standby head.
const WINDOW: u64 = 512 * 1024;
/// How long an executable that was sent is given to say what it is.
const IDENTIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// The kind of machine this is, as heartbeats name it: `linux-aarch64`.
pub fn platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// What `clusterd internal identify` prints: what a machine needs to know
/// to tell whether an executable will do in place of its own.
pub fn identity() -> String {
    format!(
        "clusterd {} {} protocol {PROTOCOL_VERSION}",
        env!("CARGO_PKG_VERSION"),
        platform()
    )
}

/// A build as people are shown it: the start of its SHA-256.
pub fn short(build: &[u8; 32]) -> String {
    build[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The SHA-256 of the file at `path`.
pub fn sha256_of(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0; 256 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => context.update(&buffer[..read]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(digest(context))
}

fn digest(context: Context) -> [u8; 32] {
    context
        .finish()
        .as_ref()
        .try_into()
        .expect("a SHA-256 is 32 bytes long")
}

/// A reason, as an `UpgradeDone` may carry it: printable, and short.
pub fn reason(text: &str) -> String {
    let printable: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut end = printable.len().min(MAX_REASON_LEN);
    while !printable.is_char_boundary(end) {
        end -= 1;
    }
    printable[..end].to_string()
}

// ---------------------------------------------------------------------
// The executable a machine runs
// ---------------------------------------------------------------------

/// The program an agent runs from.
#[derive(Debug, Clone)]
pub struct Executable {
    /// Where it is: the file an upgrade replaces, and starts again from.
    pub path: PathBuf,
    /// Its SHA-256, once it has been worked out.
    build: Arc<OnceLock<[u8; 32]>>,
}

/// The SHA-256 of this process's own executable, worked out once whatever
/// the number of agents the process runs (the tests run many).
static OWN_BUILD: OnceLock<Arc<OnceLock<[u8; 32]>>> = OnceLock::new();

impl Executable {
    /// This program. Its SHA-256 is worked out in the background: reading
    /// all of a large executable takes a moment, which an agent does not
    /// wait for to start. Until then its heartbeats say no build.
    pub fn current() -> io::Result<Self> {
        let path = without_deleted(std::env::current_exe()?);
        let build = OWN_BUILD
            .get_or_init(|| {
                let build: Arc<OnceLock<[u8; 32]>> = Arc::default();
                // On Linux, what this process runs, even if the file has
                // been replaced since it started.
                let image = if cfg!(target_os = "linux") {
                    PathBuf::from("/proc/self/exe")
                } else {
                    path.clone()
                };
                let setting = build.clone();
                let spawned = std::thread::Builder::new()
                    .name("own-build".to_string())
                    .spawn(move || match sha256_of(&image) {
                        Ok(digest) => {
                            let _ = setting.set(digest);
                        }
                        Err(e) => tracing::warn!(
                            "could not work out the SHA-256 of {}: {e}",
                            image.display()
                        ),
                    });
                if let Err(e) = spawned {
                    tracing::warn!("could not work out this executable's SHA-256: {e}");
                }
                build
            })
            .clone();
        Ok(Self { path, build })
    }

    /// The executable at `path`, its SHA-256 worked out now.
    pub fn at(path: &Path) -> io::Result<Self> {
        let build = OnceLock::new();
        let _ = build.set(sha256_of(path)?);
        Ok(Self {
            path: path.to_path_buf(),
            build: Arc::new(build),
        })
    }

    /// Its SHA-256, if it has been worked out yet.
    pub fn build(&self) -> Option<[u8; 32]> {
        self.build.get().copied()
    }
}

/// On Linux, `current_exe` names a file that was replaced or removed
/// after the process started `<path> (deleted)`: the path is what counts.
fn without_deleted(path: PathBuf) -> PathBuf {
    match path
        .to_str()
        .and_then(|text| text.strip_suffix(" (deleted)"))
    {
        Some(text) => PathBuf::from(text),
        None => path,
    }
}

// ---------------------------------------------------------------------
// Checking an executable and putting it in place
// ---------------------------------------------------------------------

/// Runs the executable at `candidate` to have it say what it is, and
/// checks that it will do here in place of this one: that it runs on this
/// machine, speaks this protocol and is of `version`. The reason it will
/// not, if it will not.
pub fn check(candidate: &Path, version: &str) -> Result<(), String> {
    let said = identify(candidate)?;
    let words: Vec<&str> = said.split_whitespace().collect();
    // A later version may have more to say of itself, after this.
    let [clusterd, their_version, their_platform, protocol, their_protocol, ..] = words[..] else {
        return Err(format!(
            "it does not say what it is in a way this version understands: {:?}",
            reason(&said).chars().take(80).collect::<String>()
        ));
    };
    if clusterd != "clusterd" || protocol != "protocol" {
        return Err(format!("it says it is something else: {:?}", reason(&said)));
    }
    let here = platform();
    if their_platform != here {
        return Err(format!(
            "it is for {their_platform} machines, and this one is {here}"
        ));
    }
    if their_protocol != PROTOCOL_VERSION.to_string() {
        return Err(format!(
            "it speaks protocol {their_protocol}, and this cluster protocol {PROTOCOL_VERSION}: \
             the machines of a cluster cannot change protocol one at a time"
        ));
    }
    if their_version != version {
        return Err(format!(
            "it says it is clusterd {their_version}, not {version}"
        ));
    }
    Ok(())
}

/// What the executable at `candidate` says it is.
fn identify(candidate: &Path) -> Result<String, String> {
    let mut busy = 0;
    loop {
        let mut command = Command::new(candidate);
        command.args(["internal", "identify"]);
        match run_briefly(command, IDENTIFY_TIMEOUT) {
            Ok((true, said, _)) => return Ok(said),
            Ok((false, _, complaint)) => {
                return Err(format!(
                    "it does not say what it is (a clusterd from before `clusterd upgrade`?): {}",
                    complaint
                        .lines()
                        .last()
                        .unwrap_or("it failed without a word")
                ))
            }
            // Linux starts no file that a process has open for writing. A
            // child that another thread was starting at the moment the
            // file was written may hold it open for an instant, until it
            // runs its own program.
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && busy < 20 => {
                busy += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("it does not run on this machine: {e}")),
        }
    }
}

/// Where a machine keeps the executable that an upgrade replaced: beside
/// it, as `<name>.previous`. Putting it back by hand is how an upgrade is
/// undone where the new one would not start.
pub fn previous_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(".previous");
    target.with_file_name(name)
}

/// Where an executable is written before it takes the place of `target`:
/// beside it, on the same file system, so that it can be renamed there.
fn staged_path(target: &Path) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(target.file_name().unwrap_or_default());
    name.push(".upgrade");
    target.with_file_name(name)
}

/// Copies the executable at `from` to `staged`: all of it, and on disk, or
/// nothing.
fn copy_whole(from: &Path, staged: &Path) -> io::Result<()> {
    let copied = fs::copy(from, staged).and_then(|_| File::open(staged)?.sync_all());
    if copied.is_err() {
        let _ = fs::remove_file(staged);
    }
    copied
}

/// Puts a copy of the executable at `from` in place of `target`, if there
/// is one there, as an upgrade does: whole at every moment, and with the
/// one before kept as its previous. For `clusterd service install`.
pub fn put_in_place(from: &Path, target: &Path) -> io::Result<()> {
    let staged = staged_path(target);
    copy_whole(from, &staged)?;
    let installed = install(&staged, target);
    if installed.is_err() {
        let _ = fs::remove_file(&staged);
    }
    installed
}

/// Puts `staged` in place of `target`, keeping what was there as its
/// previous. There is a whole executable at `target` at every moment.
fn install(staged: &Path, target: &Path) -> io::Result<()> {
    fs::set_permissions(staged, Permissions::from_mode(0o755))?;
    let there = match sha256_of(target) {
        Ok(there) => Some(there),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    // The same one again takes nothing's place: the previous one stays the
    // one that was another.
    if there.is_some() && there != Some(sha256_of(staged)?) {
        keep_as_previous(target)?;
    }
    fs::rename(staged, target)?;
    if let Some(dir) = target.parent() {
        crate::jobs::sync_dir(dir)?;
    }
    Ok(())
}

/// Keeps the executable at `target`, which another is about to take the
/// place of, as its previous.
fn keep_as_previous(target: &Path) -> io::Result<()> {
    let previous = previous_path(target);
    match fs::remove_file(&previous) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // The executable in place stays as it is, under a second name: by a
    // second link where the file system has them, as a copy otherwise.
    let kept = fs::hard_link(target, &previous).or_else(|_| fs::copy(target, &previous).map(drop));
    if let Err(e) = kept {
        tracing::warn!(
            "could not keep {} as {}: {e}",
            target.display(),
            previous.display()
        );
    }
    Ok(())
}

/// For the head's own upgrade: puts the executable of `order` — a file on
/// this machine, which the command looked at — in place of `me`, once it
/// is checked. Returns where to start again from.
pub fn install_from(order: &Order, me: &Executable) -> Result<PathBuf, String> {
    let target = &me.path;
    // Run from where it is to go: nothing to copy, only to check.
    let in_place = fs::canonicalize(&order.path).ok() == fs::canonicalize(target).ok();
    let staged = if in_place {
        target.clone()
    } else {
        let staged = staged_path(target);
        copy_whole(&order.path, &staged).map_err(|e| {
            format!(
                "{} could not be copied beside {}: {e}",
                order.path.display(),
                target.display()
            )
        })?;
        staged
    };
    let installed = (|| {
        let found = sha256_of(&staged).map_err(|e| format!("it could not be read: {e}"))?;
        if found != order.sha256 {
            return Err("it changed after the command looked at it".to_string());
        }
        fs::set_permissions(&staged, Permissions::from_mode(0o755))
            .map_err(|e| format!("it could not be made executable: {e}"))?;
        check(&staged, &order.version)?;
        if !in_place {
            install(&staged, target).map_err(|e| {
                format!("it could not be put in place of {}: {e}", target.display())
            })?;
        }
        Ok(target.clone())
    })();
    if installed.is_err() && !in_place {
        let _ = fs::remove_file(&staged);
    }
    installed
}

// ---------------------------------------------------------------------
// On a machine: receiving an executable
// ---------------------------------------------------------------------

/// An executable on its way here from the head, written down beside this
/// one as it arrives.
pub struct Receiving {
    target: PathBuf,
    staged: PathBuf,
    /// Until all of it is here.
    file: Option<File>,
    version: String,
    size: u64,
    sha256: [u8; 32],
    have: u64,
    context: Context,
}

impl Receiving {
    /// Makes room, beside `me`, for the executable offered. Why it cannot
    /// be taken, if it cannot.
    pub fn begin(
        me: &Executable,
        version: String,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<Self, String> {
        let staged = staged_path(&me.path);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o700)
            .open(&staged)
            .map_err(|e| {
                format!(
                    "it cannot be written down beside {}: {e}",
                    me.path.display()
                )
            })?;
        Ok(Self {
            target: me.path.clone(),
            staged,
            file: Some(file),
            version,
            size,
            sha256,
            have: 0,
            context: Context::new(&SHA256),
        })
    }

    /// How much of it is here.
    pub fn have(&self) -> u64 {
        self.have
    }

    /// Whether all of it is here.
    pub fn complete(&self) -> bool {
        self.have == self.size
    }

    /// Writes a piece down. Returns how much is here now: a piece that does
    /// not follow on from what is here is not taken, and the head is told
    /// again where things stand.
    pub fn piece(&mut self, offset: u64, data: &[u8]) -> Result<u64, String> {
        if offset != self.have {
            return Ok(self.have);
        }
        let end = offset.saturating_add(data.len() as u64);
        if end > self.size {
            return Err("more of it arrived than was offered".to_string());
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| "all of it had arrived already".to_string())?;
        file.write_all(data)
            .map_err(|e| format!("it could not be written down: {e}"))?;
        self.context.update(data);
        self.have = end;
        Ok(end)
    }

    /// Once all of it is here: checks it, and puts it in place of this
    /// executable. Takes as long as it takes the new one to say what it
    /// is. Returns where to start again from.
    pub fn finish(&mut self) -> Result<PathBuf, String> {
        if !self.complete() {
            return Err("not all of it arrived".to_string());
        }
        let file = self
            .file
            .take()
            .ok_or_else(|| "it was dealt with already".to_string())?;
        file.sync_all()
            .map_err(|e| format!("it could not be written down: {e}"))?;
        // Closed before it is run: see `identify`.
        drop(file);
        if digest(self.context.clone()) != self.sha256 {
            return Err("what arrived is not what was offered: its SHA-256 differs".to_string());
        }
        fs::set_permissions(&self.staged, Permissions::from_mode(0o755))
            .map_err(|e| format!("it could not be made executable: {e}"))?;
        check(&self.staged, &self.version)?;
        install(&self.staged, &self.target).map_err(|e| {
            format!(
                "it could not be put in place of {}: {e}",
                self.target.display()
            )
        })?;
        Ok(self.target.clone())
    }
}

impl Drop for Receiving {
    /// What arrived of an upgrade that did not happen goes. (Once it did,
    /// there is nothing left under this name.)
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.staged);
    }
}

// ---------------------------------------------------------------------
// On the head: sending an executable
// ---------------------------------------------------------------------

/// An executable for `clusterd upgrade` to send to a machine: a file on the
/// head, which the command has looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub path: PathBuf,
    pub version: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// An executable on its way from the head to a machine.
pub struct Sending {
    file: tokio::fs::File,
    size: u64,
    sent: u64,
}

impl Sending {
    /// Opens the executable of `order`; returns it with the offer to make.
    pub async fn open(order: &Order) -> io::Result<(Self, Message)> {
        let file = tokio::fs::File::open(&order.path).await?;
        let len = file.metadata().await?.len();
        if len != order.size {
            return Err(io::Error::other(format!(
                "{} is {len} bytes long now, not {}",
                order.path.display(),
                order.size
            )));
        }
        let offer = Message::UpgradeOffer {
            version: order.version.clone(),
            size: order.size,
            sha256: order.sha256,
        };
        Ok((
            Self {
                file,
                size: order.size,
                sent: 0,
            },
            offer,
        ))
    }

    /// What to send now that the machine has `have` bytes of it: what
    /// follows what was sent, as far as the window allows.
    pub async fn pieces(&mut self, have: u64) -> io::Result<Vec<Message>> {
        let mut pieces = Vec::new();
        // An acknowledgement of more than was sent is of nothing this
        // side sent.
        if have > self.sent {
            return Ok(pieces);
        }
        while self.sent < self.size && self.sent - have < WINDOW {
            let len = (self.size - self.sent).min(MAX_JOB_OUTPUT_CHUNK as u64) as usize;
            let mut data = vec![0; len];
            self.file.read_exact(&mut data).await?;
            pieces.push(Message::UpgradePiece {
                offset: self.sent,
                data,
            });
            self.sent += len as u64;
        }
        Ok(pieces)
    }
}

/// Where the upgrade of a machine stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    pub state: State,
    /// How much of the executable the machine has, and how long it is.
    pub have: u64,
    pub size: u64,
    /// The SHA-256 of the executable it is being given.
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The machine is being sent the executable.
    Sending,
    /// It has all of it, and is checking it.
    Checking,
    /// It said it put it in place, and is starting again from it.
    Restarting,
    /// It did not take it, for this reason.
    Failed(String),
}

impl State {
    /// As the control socket names it.
    pub fn name(&self) -> &'static str {
        match self {
            State::Sending => "sending",
            State::Checking => "checking",
            State::Restarting => "restarting",
            State::Failed(_) => "failed",
        }
    }

    /// The other way round; `reason` goes with a failure.
    pub fn from_name(name: &str, reason: String) -> Option<Self> {
        Some(match name {
            "sending" => State::Sending,
            "checking" => State::Checking,
            "restarting" => State::Restarting,
            "failed" => State::Failed(reason),
            _ => return None,
        })
    }
}

/// What a machine said about the executable it is being sent, for the
/// side of its connection that sends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// It has this much, and wants what follows.
    Acked(u64),
    /// It is done with it, one way or the other.
    Done,
}

/// On the head in charge: the upgrades that `clusterd upgrade` asked for,
/// and where each stands.
pub struct Upgrades {
    /// This head, which upgrades itself rather than being sent anything.
    own_id: Uuid,
    me: Option<Executable>,
    inner: Mutex<Inner>,
    /// The executable this head is to start again from, once asked to.
    restart: Mutex<Option<PathBuf>>,
    restart_now: Notify,
}

#[derive(Default)]
struct Inner {
    next_link: u64,
    links: HashMap<Uuid, Link>,
    progress: HashMap<Uuid, Progress>,
}

/// A connected machine, as one that can be sent an executable.
struct Link {
    id: u64,
    orders: mpsc::Sender<Order>,
}

/// A connected machine's place among those that can be sent an
/// executable, given up with its connection.
pub struct Attached {
    upgrades: Arc<Upgrades>,
    node_id: Uuid,
    id: u64,
    /// What the connection is to send, as `clusterd upgrade` asks.
    pub orders: mpsc::Receiver<Order>,
}

impl Drop for Attached {
    fn drop(&mut self) {
        let mut inner = self.upgrades.lock();
        if inner
            .links
            .get(&self.node_id)
            .is_some_and(|link| link.id == self.id)
        {
            inner.links.remove(&self.node_id);
        }
        // Once the machine has all of it, the connection may well end: it
        // is starting again, and its heartbeats will say with what.
        if let Some(progress) = inner.progress.get_mut(&self.node_id) {
            if progress.state == State::Sending {
                progress.state = State::Failed(format!(
                    "its connection ended with {} of {} sent",
                    human_bytes(progress.have),
                    human_bytes(progress.size)
                ));
            }
        }
    }
}

impl Upgrades {
    /// For the head `own_id`, which runs `me`.
    pub fn new(own_id: Uuid, me: Option<Executable>) -> Self {
        Self {
            own_id,
            me,
            inner: Mutex::default(),
            restart: Mutex::new(None),
            restart_now: Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The executable this head runs, if it can tell.
    pub fn me(&self) -> Option<&Executable> {
        self.me.as_ref()
    }

    /// Makes the machine `node_id`, which has just connected, one that can
    /// be sent an executable — over this connection, which takes the place
    /// of any earlier one.
    pub fn attach(self: &Arc<Self>, node_id: Uuid) -> Attached {
        // One at a time is all there ever is: the command waits for each.
        let (sender, orders) = mpsc::channel(1);
        let mut inner = self.lock();
        let id = inner.next_link;
        inner.next_link += 1;
        inner.links.insert(node_id, Link { id, orders: sender });
        Attached {
            upgrades: self.clone(),
            node_id,
            id,
            orders,
        }
    }

    /// Where the upgrade of `node_id` stands, if it was asked for since
    /// this head started.
    pub fn progress(&self, node_id: Uuid) -> Option<Progress> {
        self.lock().progress.get(&node_id).cloned()
    }

    /// The machine `node_id` has `offset` bytes of the executable.
    pub fn acked(&self, node_id: Uuid, offset: u64) {
        if let Some(progress) = self.lock().progress.get_mut(&node_id) {
            if progress.state == State::Sending {
                progress.have = offset.min(progress.size);
                if progress.have == progress.size {
                    progress.state = State::Checking;
                }
            }
        }
    }

    /// The machine `node_id` says what it did with the executable.
    pub fn done(&self, node_id: Uuid, installed: bool, reason: String) {
        if let Some(progress) = self.lock().progress.get_mut(&node_id) {
            if matches!(progress.state, State::Sending | State::Checking) {
                progress.state = if installed {
                    progress.have = progress.size;
                    State::Restarting
                } else {
                    State::Failed(reason)
                };
            }
        }
    }

    /// The executable could not be sent to the machine `node_id`.
    pub fn failed(&self, node_id: Uuid, reason: String) {
        if let Some(progress) = self.lock().progress.get_mut(&node_id) {
            progress.state = State::Failed(reason);
        }
    }

    /// `clusterd upgrade`, for one machine: this head itself, or one of the
    /// machines connected to it, which is then sent the executable. For
    /// this head, it is checked and put in place, and the answer is where
    /// this head is to start again from, once it has said so: see
    /// [`Upgrades::restart`]. The machine is the one with this node id,
    /// whatever others are called; its name is for people.
    pub async fn ask(
        &self,
        node_id: Uuid,
        node_name: &str,
        order: Order,
    ) -> Result<Option<PathBuf>, String> {
        if node_id == self.own_id {
            let me = self
                .me
                .clone()
                .ok_or_else(|| "this head cannot tell where its own executable is".to_string())?;
            let exe = tokio::task::spawn_blocking(move || install_from(&order, &me))
                .await
                .map_err(|e| format!("checking the executable failed: {e}"))??;
            return Ok(Some(exe));
        }
        let mut inner = self.lock();
        let orders = match inner.links.get(&node_id) {
            Some(link) => link.orders.clone(),
            None => return Err(format!("{node_name} is not connected to this head")),
        };
        if inner
            .progress
            .get(&node_id)
            .is_some_and(|progress| matches!(progress.state, State::Sending | State::Checking))
        {
            return Err(format!("{node_name} is being upgraded already"));
        }
        let progress = Progress {
            state: State::Sending,
            have: 0,
            size: order.size,
            sha256: order.sha256,
        };
        orders.try_send(order).map_err(|_| {
            format!("the connection to {node_name} is not taking anything at the moment")
        })?;
        inner.progress.insert(node_id, progress);
        Ok(None)
    }

    /// Has this head start again from `exe`.
    pub fn restart(&self, exe: PathBuf) {
        *self.restart.lock().unwrap_or_else(PoisonError::into_inner) = Some(exe);
        self.restart_now.notify_one();
    }

    /// Resolves when this head is to start again, with the executable to
    /// start from.
    pub async fn restart_requested(&self) -> PathBuf {
        loop {
            let notified = self.restart_now.notified();
            if let Some(exe) = self
                .restart
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                return exe;
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in for clusterd that says it is `said`.
    fn saying(dir: &Path, name: &str, said: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\necho '{said}'\n")).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// The executable an agent would run, in a directory of its own.
    fn own(dir: &Path) -> Executable {
        let path = saying(dir, "clusterd", "clusterd 0.0.1 old-kind protocol 0");
        Executable::at(&path).unwrap()
    }

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        let mut context = Context::new(&SHA256);
        context.update(bytes);
        digest(context)
    }

    const VERSION: &str = env!("CARGO_PKG_VERSION");

    #[test]
    fn a_machine_says_what_it_is_in_one_line() {
        assert_eq!(
            identity(),
            format!(
                "clusterd {VERSION} {}-{} protocol {PROTOCOL_VERSION}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        );
        assert_eq!(short(&[0xab; 32]), "abababababab");
        assert_eq!(
            previous_path(Path::new("/home/ann/.local/bin/clusterd")),
            Path::new("/home/ann/.local/bin/clusterd.previous")
        );
        assert_eq!(
            staged_path(Path::new("/home/ann/.local/bin/clusterd")),
            Path::new("/home/ann/.local/bin/.clusterd.upgrade")
        );
        assert_eq!(reason("a\nb"), "a b");
        assert_eq!(reason(&"é".repeat(200)).len(), MAX_REASON_LEN);
    }

    #[test]
    fn an_executable_is_taken_only_if_it_says_it_will_do_here() {
        let dir = tempfile::tempdir().unwrap();
        let here = platform();
        let right = saying(dir.path(), "right", &identity());
        assert_eq!(check(&right, VERSION), Ok(()));
        // One that says more of itself than this version knows of.
        let later = saying(dir.path(), "later", &format!("{} and more", identity()));
        assert_eq!(check(&later, VERSION), Ok(()));

        let refusal =
            |name: &str, said: &str| check(&saying(dir.path(), name, said), VERSION).unwrap_err();
        let other_kind = refusal(
            "other-kind",
            &format!("clusterd {VERSION} plan9-mips protocol {PROTOCOL_VERSION}"),
        );
        assert!(
            other_kind.contains(&format!("plan9-mips machines, and this one is {here}")),
            "{other_kind}"
        );
        let other_protocol = refusal(
            "other-protocol",
            &format!("clusterd {VERSION} {here} protocol 99"),
        );
        assert!(other_protocol.contains("protocol 99"), "{other_protocol}");
        let other_version = refusal(
            "other-version",
            &format!("clusterd 9.9.9 {here} protocol {PROTOCOL_VERSION}"),
        );
        assert!(other_version.contains("9.9.9"), "{other_version}");
        let garbage = refusal("garbage", "hello");
        assert!(garbage.contains("does not say what it is"), "{garbage}");
        let impostor = refusal(
            "impostor",
            &format!("notclusterd {VERSION} {here} protocol {PROTOCOL_VERSION}"),
        );
        assert!(impostor.contains("something else"), "{impostor}");

        // One that fails, as an older clusterd does when asked.
        let failing = dir.path().join("failing");
        fs::write(
            &failing,
            "#!/bin/sh\necho 'unrecognized subcommand' >&2\nexit 2\n",
        )
        .unwrap();
        fs::set_permissions(&failing, Permissions::from_mode(0o755)).unwrap();
        let older = check(&failing, VERSION).unwrap_err();
        assert!(older.contains("unrecognized subcommand"), "{older}");
        // One that does not run at all.
        let not_a_program = dir.path().join("not-a-program");
        fs::write(&not_a_program, [0u8; 64]).unwrap();
        fs::set_permissions(&not_a_program, Permissions::from_mode(0o755)).unwrap();
        assert!(check(&not_a_program, VERSION).is_err());
    }

    #[test]
    fn an_executable_that_arrives_whole_and_will_do_takes_the_place_of_this_one() {
        let dir = tempfile::tempdir().unwrap();
        let me = own(dir.path());
        let old = fs::read(&me.path).unwrap();
        let new = format!("#!/bin/sh\necho '{}'\n", identity()).into_bytes();

        let mut receiving =
            Receiving::begin(&me, VERSION.to_string(), new.len() as u64, sha256(&new)).unwrap();
        // A piece that does not follow on is not taken.
        assert_eq!(receiving.piece(5, &new[5..]), Ok(0));
        assert_eq!(receiving.piece(0, &new[..10]), Ok(10));
        // The same piece again: not taken twice.
        assert_eq!(receiving.piece(0, &new[..10]), Ok(10));
        assert!(!receiving.complete());
        assert_eq!(receiving.piece(10, &new[10..]), Ok(new.len() as u64));
        assert!(receiving.complete());

        assert_eq!(receiving.finish(), Ok(me.path.clone()));
        drop(receiving);
        assert_eq!(fs::read(&me.path).unwrap(), new);
        assert_eq!(fs::read(previous_path(&me.path)).unwrap(), old);
        assert!(!staged_path(&me.path).exists());
        let mode = fs::metadata(&me.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
    }

    #[test]
    fn an_executable_that_is_not_what_was_offered_or_will_not_do_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let me = own(dir.path());
        let old = fs::read(&me.path).unwrap();
        let unchanged = || {
            assert_eq!(fs::read(&me.path).unwrap(), old);
            assert!(!previous_path(&me.path).exists());
            assert!(!staged_path(&me.path).exists());
        };

        // Not what was offered.
        let new = format!("#!/bin/sh\necho '{}'\n", identity()).into_bytes();
        let mut receiving =
            Receiving::begin(&me, VERSION.to_string(), new.len() as u64, [0; 32]).unwrap();
        receiving.piece(0, &new).unwrap();
        let why = receiving.finish().unwrap_err();
        assert!(why.contains("SHA-256 differs"), "{why}");
        drop(receiving);
        unchanged();

        // What was offered, but not of this protocol.
        let other = format!(
            "#!/bin/sh\necho 'clusterd {VERSION} {} protocol 99'\n",
            platform()
        )
        .into_bytes();
        let mut receiving =
            Receiving::begin(&me, VERSION.to_string(), other.len() as u64, sha256(&other)).unwrap();
        receiving.piece(0, &other).unwrap();
        assert!(receiving.finish().is_err());
        drop(receiving);
        unchanged();

        // More than was offered, or not all of it.
        let mut receiving = Receiving::begin(&me, VERSION.to_string(), 4, sha256(b"four")).unwrap();
        assert!(receiving.piece(0, b"fives").is_err());
        assert!(receiving.finish().is_err());
        drop(receiving);
        unchanged();

        // Nowhere to write it.
        let nowhere = Executable {
            path: dir.path().join("no-such-dir/clusterd"),
            build: Arc::default(),
        };
        let why = Receiving::begin(&nowhere, VERSION.to_string(), 4, [0; 32])
            .err()
            .unwrap();
        assert!(why.contains("cannot be written down"), "{why}");
    }

    #[test]
    fn the_head_puts_its_new_executable_in_place_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let me = own(dir.path());
        let old = fs::read(&me.path).unwrap();
        let release = tempfile::tempdir().unwrap();
        let new_path = saying(release.path(), "clusterd", &identity());
        let new = fs::read(&new_path).unwrap();
        let order = |sha256| Order {
            path: new_path.clone(),
            version: VERSION.to_string(),
            size: new.len() as u64,
            sha256,
        };

        // Changed since the command looked at it: refused, nothing left.
        let why = install_from(&order([1; 32]), &me).unwrap_err();
        assert!(why.contains("changed"), "{why}");
        assert_eq!(fs::read(&me.path).unwrap(), old);
        assert!(!staged_path(&me.path).exists());

        assert_eq!(install_from(&order(sha256(&new)), &me), Ok(me.path.clone()));
        assert_eq!(fs::read(&me.path).unwrap(), new);
        assert_eq!(fs::read(previous_path(&me.path)).unwrap(), old);
        // The release itself is left as it was.
        assert_eq!(fs::read(&new_path).unwrap(), new);

        // Run from where it already is: checked, and left in place.
        let in_place = Order {
            path: me.path.clone(),
            ..order(sha256(&new))
        };
        assert_eq!(install_from(&in_place, &me), Ok(me.path.clone()));
        assert_eq!(fs::read(&me.path).unwrap(), new);

        // The same one once more, from elsewhere: the one to go back to is
        // still the one that was another.
        assert_eq!(install_from(&order(sha256(&new)), &me), Ok(me.path.clone()));
        assert_eq!(fs::read(previous_path(&me.path)).unwrap(), old);

        // It cannot be copied: nothing changes, and nothing is left.
        let gone = Order {
            path: release.path().join("no-such-file"),
            ..order(sha256(&new))
        };
        assert!(install_from(&gone, &me).is_err());
        assert!(!staged_path(&me.path).exists());
        assert_eq!(fs::read(&me.path).unwrap(), new);
    }

    #[test]
    fn a_service_is_given_its_executable_the_same_way() {
        let release = tempfile::tempdir().unwrap();
        let first = saying(release.path(), "first", "one");
        let second = saying(release.path(), "second", "two");
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("clusterd");
        let holds = |path: &Path, other: &Path| {
            assert_eq!(fs::read(path).unwrap(), fs::read(other).unwrap());
        };
        // None there yet: nothing to keep.
        put_in_place(&first, &target).unwrap();
        holds(&target, &first);
        assert!(!previous_path(&target).exists());
        put_in_place(&second, &target).unwrap();
        holds(&target, &second);
        holds(&previous_path(&target), &first);
        // Installed again as it is, as after a change of the unit.
        put_in_place(&second, &target).unwrap();
        holds(&previous_path(&target), &first);
        assert!(put_in_place(&release.path().join("none"), &target).is_err());
        holds(&target, &second);
        assert!(!staged_path(&target).exists());
    }

    #[tokio::test]
    async fn an_executable_is_sent_a_window_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clusterd");
        let bytes: Vec<u8> = (0..1_500_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &bytes).unwrap();
        let order = Order {
            path: path.clone(),
            version: VERSION.to_string(),
            size: bytes.len() as u64,
            sha256: sha256(&bytes),
        };
        let (mut sending, offer) = Sending::open(&order).await.unwrap();
        assert_eq!(
            offer,
            Message::UpgradeOffer {
                version: VERSION.to_string(),
                size: order.size,
                sha256: order.sha256,
            }
        );

        /// Adds the pieces to what was received; returns how many.
        fn take(received: &mut Vec<u8>, pieces: Vec<Message>) -> usize {
            let count = pieces.len();
            for piece in pieces {
                let Message::UpgradePiece { offset, data } = piece else {
                    panic!("not a piece: {piece:?}")
                };
                assert_eq!(offset, received.len() as u64);
                received.extend_from_slice(&data);
            }
            count
        }
        let mut received = Vec::new();
        // Half a megabyte, then as much again as is acknowledged.
        let pieces = sending.pieces(0).await.unwrap();
        assert_eq!(take(&mut received, pieces), 16);
        let pieces = sending.pieces(0).await.unwrap();
        assert_eq!(take(&mut received, pieces), 0);
        let pieces = sending.pieces(32_768).await.unwrap();
        assert_eq!(take(&mut received, pieces), 1);
        // More than was sent is acknowledged: nothing sent was.
        let pieces = sending.pieces(10_000_000).await.unwrap();
        assert_eq!(take(&mut received, pieces), 0);
        while (received.len() as u64) < order.size {
            let pieces = sending.pieces(received.len() as u64).await.unwrap();
            assert!(take(&mut received, pieces) > 0);
        }
        assert_eq!(received, bytes);
        assert!(sending.pieces(order.size).await.unwrap().is_empty());

        // One that is not as long as the command said.
        let shorter = Order {
            size: order.size + 1,
            ..order
        };
        assert!(Sending::open(&shorter).await.is_err());
    }

    #[tokio::test]
    async fn the_head_follows_each_upgrade_it_was_asked_for() {
        let own_id = Uuid::now_v7();
        let upgrades = Arc::new(Upgrades::new(own_id, None));
        let worker = Uuid::now_v7();
        let ask = |node_id, order| upgrades.ask(node_id, "worker-1", order);
        let order = Order {
            path: PathBuf::from("/release/clusterd"),
            version: VERSION.to_string(),
            size: 1000,
            sha256: [3; 32],
        };

        // A machine that is not connected cannot be sent anything, and
        // this head cannot upgrade itself without knowing what it runs.
        assert!(ask(worker, order.clone()).await.is_err());
        assert!(ask(own_id, order.clone()).await.is_err());

        // Two machines may have the same name.
        let mut twin = upgrades.attach(Uuid::now_v7());
        let mut attached = upgrades.attach(worker);
        assert_eq!(ask(worker, order.clone()).await, Ok(None));
        assert!(twin.orders.try_recv().is_err());
        assert_eq!(attached.orders.recv().await, Some(order.clone()));
        let progress = upgrades.progress(worker).unwrap();
        assert_eq!((progress.state, progress.have), (State::Sending, 0));
        // Not twice at once.
        let twice = ask(worker, order.clone()).await.unwrap_err();
        assert!(twice.contains("already"), "{twice}");

        upgrades.acked(worker, 400);
        assert_eq!(upgrades.progress(worker).unwrap().have, 400);
        upgrades.acked(worker, 1000);
        assert_eq!(upgrades.progress(worker).unwrap().state, State::Checking);
        upgrades.done(worker, false, "it does not run here".to_string());
        assert_eq!(
            upgrades.progress(worker).unwrap().state,
            State::Failed("it does not run here".to_string())
        );

        // Asked again; the connection ends halfway: failed, saying so.
        assert_eq!(ask(worker, order.clone()).await, Ok(None));
        upgrades.acked(worker, 500);
        drop(attached);
        let State::Failed(why) = upgrades.progress(worker).unwrap().state else {
            panic!("not failed")
        };
        assert!(why.contains("connection ended"), "{why}");
        assert!(ask(worker, order.clone()).await.is_err());

        // Once the machine has all of it, the end of its connection is
        // its starting again, not a failure.
        let _attached = upgrades.attach(worker);
        let replaced = upgrades.attach(worker);
        assert_eq!(ask(worker, order).await, Ok(None));
        upgrades.acked(worker, 1000);
        upgrades.done(worker, true, String::new());
        drop(replaced);
        assert_eq!(upgrades.progress(worker).unwrap().state, State::Restarting);
    }

    #[tokio::test]
    async fn a_restart_asked_for_is_waited_for() {
        let upgrades = Arc::new(Upgrades::new(Uuid::now_v7(), None));
        let waiting = tokio::spawn({
            let upgrades = upgrades.clone();
            async move { upgrades.restart_requested().await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished());
        upgrades.restart(PathBuf::from("/usr/local/bin/clusterd"));
        assert_eq!(
            waiting.await.unwrap(),
            PathBuf::from("/usr/local/bin/clusterd")
        );
    }
}
