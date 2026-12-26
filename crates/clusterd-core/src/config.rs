use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Head,
    Worker,
}

/// A node's configuration. It holds no identity: the node's identifier
/// lives in its certificate (see [`crate::identity`]), which is the only
/// thing the head believes. A `node_id` line left in a `config.toml`
/// written by an earlier version is ignored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Display name. May be changed freely; the node's identity does not
    /// depend on it.
    pub node_name: String,
    pub role: Role,
    /// Head only: address the control-plane TLS listener binds to.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub listen_addr: Option<SocketAddr>,
    /// Worker only: head's control-plane address to dial, as `IP:PORT` or
    /// `HOST:PORT`. A host name is resolved again on every connection
    /// attempt, so the head may change address without this file changing.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub head_addr: Option<String>,
    /// How often this node heartbeats.
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    /// How long the other side may stay silent before it is given up on:
    /// on the head, how long without a heartbeat before a node is reported
    /// down; on a worker, how long without an answer from the head before
    /// the worker reconnects.
    #[serde(default = "default_heartbeat_timeout_secs")]
    pub heartbeat_timeout_secs: u64,
    /// Head only: how many days the certificates it issues and renews are
    /// valid. Absent means the default of 90. Nodes renew by themselves at
    /// a third of this, so the remaining two thirds are how long a node
    /// may stay switched off and still come back without help.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cert_validity_days: Option<u32>,
    /// Whether this machine runs jobs. Absent means that it does. Set to
    /// `false` to keep a machine in the pool — it is still listed by
    /// `status` — without the head ever giving it work: a head that
    /// should stay responsive, say.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub accept_jobs: Option<bool>,
}

fn default_heartbeat_interval_secs() -> u64 {
    crate::enroll::HEARTBEAT_INTERVAL_SECS
}

fn default_heartbeat_timeout_secs() -> u64 {
    crate::enroll::HEARTBEAT_TIMEOUT_SECS
}

impl Config {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = config_path(data_dir);
        let text = std::fs::read_to_string(&path).map_err(|source| Error::ReadConfig {
            path: path.clone(),
            source,
        })?;
        let config: Config =
            toml::from_str(&text).map_err(|source| Error::ParseConfig { path, source })?;
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        self.validate()?;
        let path = config_path(data_dir);
        let text = toml::to_string_pretty(self).map_err(Error::SerializeConfig)?;
        // All of it or nothing: a node whose configuration was cut short by
        // a full disk or a power cut would not start again.
        replace_file(&path, text.as_bytes()).map_err(|source| Error::WriteConfig { path, source })
    }

    /// Checks the configuration as a whole. Applied whenever a
    /// configuration is loaded or saved.
    pub fn validate(&self) -> Result<()> {
        validate_node_name(&self.node_name)?;
        match (self.role, &self.head_addr) {
            (Role::Head, _) if self.listen_addr.is_none() => {
                return Err(Error::HeadMissingListenAddr)
            }
            (Role::Worker, None) => return Err(Error::WorkerMissingHeadAddr),
            (Role::Worker, Some(head_addr)) => validate_head_addr(head_addr)?,
            _ => {}
        }
        // A zero interval would make the heartbeat timer panic, and a timeout
        // that isn't longer than the interval would report a healthy node
        // down between two of its heartbeats.
        if self.heartbeat_interval_secs == 0 {
            return Err(Error::InvalidHeartbeatInterval);
        }
        if self.heartbeat_timeout_secs <= self.heartbeat_interval_secs {
            return Err(Error::HeartbeatTimeoutTooShort {
                interval: self.heartbeat_interval_secs,
                timeout: self.heartbeat_timeout_secs,
            });
        }
        if self
            .cert_validity_days
            .is_some_and(|days| !(1..=3650).contains(&days))
        {
            return Err(Error::InvalidCertValidity);
        }
        Ok(())
    }

    /// Whether this machine runs jobs.
    pub fn accepts_jobs(&self) -> bool {
        self.accept_jobs.unwrap_or(true)
    }

    /// How long the certificates this head issues are valid.
    pub fn cert_lifetime(&self) -> Duration {
        match self.cert_validity_days {
            Some(days) => Duration::from_secs(u64::from(days) * 24 * 60 * 60),
            None => crate::identity::DEFAULT_CERT_LIFETIME,
        }
    }
}

/// Checks a node name against the rules of the wire protocol (see
/// [`clusterd_proto::validate_node_name`]), so that a name the head would
/// refuse is caught on the machine where it was typed.
pub fn validate_node_name(name: &str) -> Result<()> {
    clusterd_proto::validate_node_name(name).map_err(|reason| Error::InvalidNodeName {
        name: name.to_string(),
        reason,
    })
}

/// Checks that `addr` has the form `IP:PORT` (an IPv6 address in square
/// brackets) or `HOST:PORT`. Whether a host name resolves is only known
/// when connecting.
pub fn validate_head_addr(addr: &str) -> Result<()> {
    if addr.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }
    let invalid = || Error::InvalidHeadAddr {
        addr: addr.to_string(),
    };
    let (host, port) = addr.rsplit_once(':').ok_or_else(invalid)?;
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let port_ok = port.parse::<u16>().is_ok_and(|p| p != 0);
    if host_ok && port_ok {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Creates `dir` readable by its owner only, if it does not exist yet. An
/// existing directory keeps the permissions its owner gave it.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Has the file at `path` hold `contents`, in such a way that whoever reads
/// it, be it after a power cut, finds what was there before or all of this.
/// Where a file is there already, the new one gets its permissions, and
/// where that is a link, what it leads to is what is replaced.
pub(crate) fn replace_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    write_beside(&path, contents, |file, tmp| {
        file.sync_all()?;
        std::fs::rename(tmp, &path)
    })?;
    sync_dir_of(&path)
}

/// Has it on disk that the file at `path` goes by that name.
pub(crate) fn sync_dir_of(path: &Path) -> std::io::Result<()> {
    let path = std::fs::canonicalize(path)?;
    match path.parent() {
        Some(dir) => std::fs::File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

/// Whether [`replace_file`] would do, as far as that can be told without
/// waiting for the disk: whether there is room, and the filesystem takes
/// anything at all. What only the disk itself knows it does not find out.
pub(crate) fn could_replace_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    write_beside(&path, contents, |_, tmp| std::fs::remove_file(tmp))
}

/// Writes `contents` to the file from which the one at `path` is replaced,
/// and has `then` see to it. It is removed again if anything goes wrong.
fn write_beside(
    path: &Path,
    contents: &[u8],
    then: impl FnOnce(&std::fs::File, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;

    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let written = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        if let Ok(there) = std::fs::metadata(path) {
            file.set_permissions(there.permissions())?;
        }
        file.write_all(contents)?;
        then(&file, &tmp)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("config.toml")
}

pub fn ca_cert_path(data_dir: &Path) -> PathBuf {
    data_dir.join("ca.crt")
}

pub fn ca_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("ca.key")
}

pub fn node_cert_path(data_dir: &Path) -> PathBuf {
    data_dir.join("node.crt")
}

pub fn node_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("node.key")
}

pub fn uds_socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join("clusterd.sock")
}

/// Held locked by a running agent so that a second agent can't start on the
/// same data directory (see `agent::run`).
pub fn lock_path(data_dir: &Path) -> PathBuf {
    data_dir.join("clusterd.lock")
}

/// Written by an agent that starts again from a new executable, for the
/// agent it becomes: the processes it started that are still running —
/// the supervisors of jobs — which stay its children (see `clusterd agent
/// run`). Read and removed as the agent starts.
pub fn adopted_path(data_dir: &Path) -> PathBuf {
    data_dir.join("adopted")
}

/// Head only: the nodes that are refused whatever certificate they hold
/// (see `crate::revocation`).
pub fn revoked_path(data_dir: &Path) -> PathBuf {
    data_dir.join("revoked")
}

/// Head only: the record of every job (see `crate::jobs::store`).
pub fn state_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("state.db")
}

/// Head only: what jobs wrote, one file each.
pub fn job_logs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("job-logs")
}

/// Head only: the files that travel with jobs, one directory per job —
/// those to send with it until it has ended, those it left once it has —
/// and `incoming`, where `clusterd run` leaves the first for the head.
pub fn job_files_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("job-files")
}

/// The jobs this machine holds, one directory each (see
/// `crate::jobs::dir`).
pub fn jobs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("jobs")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head_config() -> Config {
        Config {
            node_name: "head-1".to_string(),
            role: Role::Head,
            listen_addr: Some("0.0.0.0:7700".parse().unwrap()),
            head_addr: None,
            heartbeat_interval_secs: 3,
            heartbeat_timeout_secs: 15,
            cert_validity_days: None,
            accept_jobs: None,
        }
    }

    fn worker_config(interval: u64, timeout: u64) -> Config {
        Config {
            node_name: "worker-1".to_string(),
            role: Role::Worker,
            listen_addr: None,
            head_addr: Some("127.0.0.1:7700".to_string()),
            heartbeat_interval_secs: interval,
            heartbeat_timeout_secs: timeout,
            cert_validity_days: None,
            accept_jobs: None,
        }
    }

    #[test]
    fn certificate_lifetime_defaults_to_ninety_days_and_is_bounded() {
        let mut config = head_config();
        assert_eq!(config.cert_lifetime(), Duration::from_secs(90 * 86_400));
        config.cert_validity_days = Some(365);
        assert!(config.validate().is_ok());
        assert_eq!(config.cert_lifetime(), Duration::from_secs(365 * 86_400));
        for bad in [0, 3651] {
            config.cert_validity_days = Some(bad);
            assert!(matches!(config.validate(), Err(Error::InvalidCertValidity)));
        }
    }

    #[test]
    fn a_machine_runs_jobs_unless_its_configuration_says_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = head_config();
        assert!(config.accepts_jobs());
        config.save(dir.path()).unwrap();
        let text = std::fs::read_to_string(config_path(dir.path())).unwrap();
        assert!(!text.contains("accept_jobs"), "not written unless set");
        assert!(Config::load(dir.path()).unwrap().accepts_jobs());

        config.accept_jobs = Some(false);
        config.save(dir.path()).unwrap();
        assert!(!Config::load(dir.path()).unwrap().accepts_jobs());
    }

    #[test]
    fn a_file_is_replaced_as_a_whole_or_stays_as_it_is() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        replace_file(&path, b"first").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // By way of a link to it, too, which stays one.
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        replace_file(&link, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "as whoever owns it had it");

        // It cannot be written: what was there is still there, and nothing
        // is left lying about.
        let tmp = dir.path().join("config.toml.tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert!(replace_file(&path, b"third").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        std::fs::remove_dir(&tmp).unwrap();
        // Nor if it fails only at the end: there is a directory in its place.
        let taken = dir.path().join("taken");
        std::fs::create_dir(&taken).unwrap();
        assert!(replace_file(&taken, b"third").is_err());
        could_replace_file(&taken, b"third").unwrap();
        std::fs::remove_dir(&taken).unwrap();
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["config.toml", "link.toml"]);
    }

    #[test]
    fn head_config_round_trips_through_toml() {
        let dir = tempfile::tempdir().unwrap();
        let config = head_config();
        config.save(dir.path()).unwrap();
        let loaded = Config::load(dir.path()).unwrap();
        assert_eq!(loaded.node_name, "head-1");
        assert_eq!(loaded.role, Role::Head);
        assert_eq!(loaded.listen_addr, config.listen_addr);
    }

    #[test]
    fn worker_config_round_trips_through_toml() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = worker_config(3, 15);
        config.head_addr = Some("head.local:7700".to_string());
        config.save(dir.path()).unwrap();
        let loaded = Config::load(dir.path()).unwrap();
        assert_eq!(loaded.role, Role::Worker);
        assert_eq!(loaded.head_addr.as_deref(), Some("head.local:7700"));
    }

    #[test]
    fn config_written_by_an_earlier_version_still_loads() {
        // Earlier versions stored a node_id here; it now lives in the
        // certificate, and the stale line must not prevent start-up.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            config_path(dir.path()),
            r#"node_id = "01a1b7cc-1e8a-7d92-9525-907b9c27ba73"
node_name = "worker-1"
role = "worker"
head_addr = "192.168.1.10:7700"
heartbeat_interval_secs = 3
heartbeat_timeout_secs = 15
"#,
        )
        .unwrap();
        let loaded = Config::load(dir.path()).unwrap();
        assert_eq!(loaded.head_addr.as_deref(), Some("192.168.1.10:7700"));
    }

    #[test]
    fn head_without_listen_addr_is_rejected() {
        let mut config = head_config();
        config.listen_addr = None;
        assert!(matches!(
            config.validate(),
            Err(Error::HeadMissingListenAddr)
        ));
    }

    #[test]
    fn worker_without_head_addr_is_rejected() {
        let mut config = worker_config(3, 15);
        config.head_addr = None;
        assert!(matches!(
            config.validate(),
            Err(Error::WorkerMissingHeadAddr)
        ));
    }

    #[test]
    fn head_addr_accepts_ip_and_host_names_with_a_port() {
        for good in [
            "192.168.1.10:7700",
            "[::1]:7700",
            "head:7700",
            "head-1.lab.example:7700",
            "pi.local:1",
        ] {
            assert!(validate_head_addr(good).is_ok(), "{good:?} should pass");
        }
        for bad in [
            "",
            "head",
            "head:",
            ":7700",
            "head:0",
            "head:70000",
            "head:port",
            "::1:7700",
            "he ad:7700",
            "head\n:7700",
        ] {
            assert!(
                matches!(validate_head_addr(bad), Err(Error::InvalidHeadAddr { .. })),
                "{bad:?} should fail"
            );
        }
    }

    #[test]
    fn node_name_is_checked_when_the_file_is_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = worker_config(3, 15);
        config.node_name = "worker one".to_string();
        assert!(matches!(
            config.save(dir.path()),
            Err(Error::InvalidNodeName { .. })
        ));
        let text = toml::to_string_pretty(&config).unwrap();
        std::fs::write(config_path(dir.path()), text).unwrap();
        assert!(matches!(
            Config::load(dir.path()),
            Err(Error::InvalidNodeName { .. })
        ));
    }

    #[test]
    fn zero_heartbeat_interval_is_rejected() {
        assert!(matches!(
            worker_config(0, 15).validate(),
            Err(Error::InvalidHeartbeatInterval)
        ));
    }

    #[test]
    fn timeout_not_longer_than_interval_is_rejected() {
        assert!(matches!(
            worker_config(3, 3).validate(),
            Err(Error::HeartbeatTimeoutTooShort {
                interval: 3,
                timeout: 3
            })
        ));
        assert!(worker_config(3, 4).validate().is_ok());
    }

    #[test]
    fn invalid_timing_in_file_is_rejected_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let text = toml::to_string_pretty(&worker_config(0, 15)).unwrap();
        std::fs::write(config_path(dir.path()), text).unwrap();
        assert!(matches!(
            Config::load(dir.path()),
            Err(Error::InvalidHeartbeatInterval)
        ));
    }

    #[test]
    fn load_missing_file_gives_read_config_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Config::load(dir.path()),
            Err(Error::ReadConfig { .. })
        ));
    }
}
