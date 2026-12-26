use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// The one error type for `clusterd-core`. Kept as a single flat enum rather
/// than per-module error types: at this crate's current size that's less
/// ceremony than wiring up `From` conversions between half a dozen tiny
/// error types, while still giving callers (the `clusterd` bin crate)
/// something they can match on instead of anyhow's opaque chains.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading config at {path}")]
    ReadConfig {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing config at {path}")]
    ParseConfig {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("writing config at {path}")]
    WriteConfig {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("serializing config")]
    SerializeConfig(#[source] toml::ser::Error),
    #[error("role = head requires listen_addr to be set")]
    HeadMissingListenAddr,
    #[error("role = worker requires head_addr to be set")]
    WorkerMissingHeadAddr,
    #[error("heartbeat_interval_secs must be at least 1")]
    InvalidHeartbeatInterval,
    #[error(
        "heartbeat_timeout_secs ({timeout}) must be greater than heartbeat_interval_secs ({interval})"
    )]
    HeartbeatTimeoutTooShort { interval: u64, timeout: u64 },
    #[error("invalid node name {name:?}: {reason}")]
    InvalidNodeName { name: String, reason: &'static str },
    #[error(
        "invalid head address {addr:?}: expected IP:PORT or HOST:PORT, e.g. 192.168.1.10:7700 \
         or head.local:7700"
    )]
    InvalidHeadAddr { addr: String },

    #[error("generating certificate")]
    CertGen(#[source] rcgen::Error),
    #[error("reading {what} at {path}")]
    ReadPem {
        what: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{what} at {path} is not valid PEM")]
    ParsePem {
        what: &'static str,
        path: PathBuf,
        #[source]
        source: rustls::pki_types::pem::Error,
    },
    #[error("no PEM-encoded certificate found in {path}")]
    NoCertInPem { path: PathBuf },
    #[error("no PEM-encoded private key found in {path}")]
    NoKeyInPem { path: PathBuf },
    #[error("writing private key to {path}")]
    WriteSecret {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("TLS configuration error")]
    Tls(#[from] rustls::Error),
    #[error("certificate could not be parsed: {0}")]
    ParseCert(String),
    #[error("the CA key does not belong to the CA certificate")]
    CaMismatch,
    #[error(
        "the cluster CA certificate expired on {date}; no node can connect any more. \
         The cluster has to be created again: `clusterd init` on a new data directory \
         for the head, then a new certificate for every worker"
    )]
    CaExpired { date: String },
    #[error("not a P-256 public key")]
    InvalidPublicKey,
    #[error("replacing this node's certificate: writing {path}")]
    InstallIdentity {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the certificate received from the head is not usable: {0}")]
    RenewedCertUnusable(String),
    #[error("reading the list of revoked nodes at {path}")]
    ReadRevoked {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("writing the list of revoked nodes at {path}")]
    WriteRevoked {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}, line {line}: expected a node id at the start of the line")]
    ParseRevoked { path: PathBuf, line: usize },
    #[error("cert_validity_days must be between 1 and 3650")]
    InvalidCertValidity,
    #[error("cannot join: {0}")]
    Enroll(String),
    #[error(
        "certificate at {path} carries no node id; it was issued by an older clusterd. \
         Issue a new one on the head with `clusterd cert issue` (with `--role head` if \
         this is the head's own certificate) and copy it here"
    )]
    OwnCertWithoutNodeId { path: PathBuf },
    #[error("the peer's certificate carries no node id")]
    PeerCertWithoutNodeId,

    #[error("io error")]
    Io(#[from] std::io::Error),
    #[error("protocol codec error")]
    Codec(#[from] clusterd_proto::CodecError),

    #[error(
        "connection closed before handshake completed (if the other side runs an older \
         clusterd, it cannot read this one's messages: install the same version on both)"
    )]
    HandshakeIncomplete,
    #[error("protocol version mismatch: local={local}, remote={remote}")]
    ProtocolMismatch { local: u32, remote: u32 },
    #[error("head rejected connection: {0}")]
    HandshakeRejected(String),
    #[error("it had not said who it is when there was no room left for another connection")]
    MadeRoom,
    #[error("refused node '{node_name}': {reason}")]
    NodeRefused { node_name: String, reason: String },
    #[error(
        "expected {expected}, got a kind of message this version does not know (the other \
         side runs a newer clusterd)"
    )]
    UnknownMessage { expected: &'static str },
    #[error("unexpected message: {0:?}")]
    UnexpectedMessage(Box<clusterd_proto::Message>),
    #[error("handshake not completed within {0:?}")]
    HandshakeTimeout(Duration),
    #[error("no message received for {0:?}")]
    IdleTimeout(Duration),
    #[error("the head has not answered for {0:?}")]
    HeadSilent(Duration),
    #[error(
        "the disk of this machine has not been done with one write for {0:?}; it is out of the \
         cluster until it is"
    )]
    DiskStuck(Duration),
    #[error("the peer did not take a message within {0:?}")]
    SendTimeout(Duration),
    #[error("the same node opened a newer connection")]
    Superseded,
    #[error("the node has been revoked")]
    Revoked,
    #[error("the node's certificate has expired")]
    PeerCertExpired,

    #[error("another clusterd agent is already running with data directory {path}")]
    AlreadyRunning { path: PathBuf },
    #[error("locking data directory via {path}")]
    LockDataDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "control socket path {path} is {len} bytes long, but Unix sockets allow at most {max} \
         on this platform; use a shorter --data-dir"
    )]
    SocketPathTooLong {
        path: PathBuf,
        len: usize,
        max: usize,
    },
    #[error("binding local control socket at {path}")]
    BindControlSocket {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "connecting to control socket at {path} (is `clusterd agent run` running on this host?)"
    )]
    UdsConnect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("local control-socket IPC error: {0}")]
    LocalIpc(String),
    /// It was there, and left before it had answered: it stopped, or is
    /// starting again, as a new version perhaps.
    #[error("the agent on this machine stopped before it had answered")]
    AgentGone,
    #[error(
        "the agent running on this machine is a different version of clusterd than this \
         command; restart the agent so that both come from the same binary"
    )]
    LocalVersionMismatch,
    #[error("the agent did not answer within {0:?}")]
    LocalTimeout(Duration),

    #[error("the record of jobs at {path} cannot be used")]
    StateDb {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error(
        "the record of jobs at {path} was written by a newer clusterd (its layout is version \
         {found}; this one knows version {known}). Run the newer clusterd on this head"
    )]
    StateDbVersion {
        path: PathBuf,
        found: i64,
        known: i64,
    },
    #[error("writing job output at {path}")]
    JobLog {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("keeping a job's files at {path}")]
    JobFiles {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("preparing the directory for jobs at {path}")]
    JobsDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the job was not accepted: {0}")]
    JobRefused(String),
    #[error("there is no job {0}")]
    NoSuchJob(u64),
    #[error("the agent has stopped taking requests about jobs")]
    JobsStopped,
    #[error("the head closed this connection")]
    LinkClosed,

    #[error("this agent is about to stop, or to go on in another role")]
    Stopping,

    #[error("background task `{task}` stopped unexpectedly: {reason}")]
    TaskFailed { task: &'static str, reason: String },

    #[error("starting a thread")]
    StartThread {
        #[source]
        source: std::io::Error,
    },

    #[error("reading the record of the cluster's heads at {path}")]
    ReadHeads {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the record of the cluster's heads at {path} cannot be read")]
    ParseHeads {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error(
        "the record of the cluster's heads at {path} is damaged: {why}. On a standby head, make \
         it one again with `clusterd join --standby`"
    )]
    HeadsDamaged { path: PathBuf, why: String },
    #[error("writing the record of the cluster's heads at {path}")]
    WriteHeads {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    NotActiveHead(String),
    #[error("what the head in charge sent cannot be applied: {0}")]
    Replica(String),
    #[error("the head is no longer in charge: {0}")]
    SteppedDown(String),

    #[error("connection closed by peer")]
    ConnectionClosed,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Displays this error followed by every underlying cause, e.g.
    /// "io error: invalid peer certificate: UnknownIssuer". Use this when
    /// logging: the plain `Display` of a wrapping variant such as `Io` is
    /// just "io error", which hides the cause that explains the failure.
    ///
    /// Put it in the log *message*, not in a field: `journalctl` shows
    /// only the message unless asked for more, so a cause carried as a
    /// field is invisible exactly where the logs are read.
    pub fn chain(&self) -> Chain<'_> {
        Chain(self)
    }
}

/// See [`Error::chain`].
pub struct Chain<'a>(&'a (dyn std::error::Error + 'static));

impl fmt::Display for Chain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(cause) = source {
            write!(f, ": {cause}")?;
            source = cause.source();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_includes_every_cause() {
        let err = Error::ReadPem {
            what: "certificate",
            path: PathBuf::from("/data/node.crt"),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"),
        };
        assert_eq!(
            err.chain().to_string(),
            "reading certificate at /data/node.crt: no such file"
        );
    }

    #[test]
    fn chain_shows_what_plain_display_hides() {
        let err = Error::Io(std::io::Error::other(
            "invalid peer certificate: UnknownIssuer",
        ));
        assert_eq!(err.to_string(), "io error");
        assert_eq!(
            err.chain().to_string(),
            "io error: invalid peer certificate: UnknownIssuer"
        );
    }

    #[test]
    fn chain_of_error_without_cause_is_its_display() {
        assert_eq!(
            Error::ConnectionClosed.chain().to_string(),
            "connection closed by peer"
        );
    }
}
