//! Enrolling a worker: the exchange behind `clusterd join`.
//!
//! `clusterd join user@host`, run on the head, turns a machine into a
//! worker of this cluster in one step. It does so over SSH, which this
//! module knows nothing about: it only defines what the two sides say to
//! each other once they have a channel, and what each does about it.
//!
//! ```text
//!   worker ([`begin`])                        head ([`issue`])
//!   generates a key pair
//!   ── request: its public key ──────────────▶
//!                                             issues a certificate for
//!                                             that key, for a node id
//!   ◀──────────── response: CA certificate, node certificate ──
//!   checks both, writes its files
//!   ([`Pending::complete`])
//! ```
//!
//! As with renewal, the worker's private key never leaves the worker: only
//! the public half travels. Nothing is written on the worker until the
//! certificate has arrived and been checked, so an enrolment that is
//! interrupted leaves the machine as it was.
//!
//! What the exchange does *not* do is authenticate the two sides to each
//! other — neither has anything to prove itself with yet. That is the
//! channel's job: the enrolment is exactly as trustworthy as the SSH
//! connection it runs over, which is why `join` uses the operator's own
//! `ssh`, with its host-key checking, rather than anything of its own.
//!
//! Enrolling a machine that already is a worker is allowed and keeps its
//! node id: that is how a machine whose certificate expired while it was
//! switched off is brought back, and how one is moved to another cluster.
//!
//! A standby head (`clusterd join --standby`) is enrolled the same way,
//! with more in the answer: a head's certificate, the head's settings, the
//! cluster CA's private key — which a head that may take over needs, to
//! enrol and renew others — and the list of heads it starts with. Of the
//! CA key there are then two copies, one on each head; it travels only
//! over the operator's SSH connection, as everything else here does.

use std::path::{Path, PathBuf};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use uuid::Uuid;

use crate::config::{self, Config, Role};
use crate::error::Error;
use crate::heads::{heads_path, HeadState};
use crate::identity::{self, CertRole, PemPair, Validity};
use crate::{revocation, tls};

/// First word of a request line, with the version of this exchange.
const REQUEST_TAG: &str = "clusterd-join-request-1";
/// First word of a standby head's request line.
const STANDBY_TAG: &str = "clusterd-standby-request-1";
/// First word of the line of a standby's answer that holds the head's
/// settings, and of the one that holds the head list.
const SETTINGS_TAG: &str = "clusterd-head-settings";
const HEADS_TAG: &str = "clusterd-heads";

/// The heartbeat settings a node is given unless it has others: a
/// heartbeat every second, and a machine taken for down after 15 s
/// without one. And those that versions before standby heads gave: a node
/// that still has those is given the new ones when it is enrolled again,
/// which tells the head of its machine's silence to within a second.
pub const HEARTBEAT_INTERVAL_SECS: u64 = 1;
pub const HEARTBEAT_TIMEOUT_SECS: u64 = 15;
pub const OLD_HEARTBEAT: (u64, u64) = (3, 15);

/// The heartbeat settings to keep for a machine that had `previous`.
pub fn heartbeat_settings(previous: Option<&Config>) -> (u64, u64) {
    match previous.map(|c| (c.heartbeat_interval_secs, c.heartbeat_timeout_secs)) {
        Some(settings) if settings != OLD_HEARTBEAT => settings,
        _ => (HEARTBEAT_INTERVAL_SECS, HEARTBEAT_TIMEOUT_SECS),
    }
}

fn refuse<T>(why: impl Into<String>) -> Result<T, Error> {
    Err(Error::Enroll(why.into()))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// A worker that has asked to be enrolled and is waiting for the answer.
/// It holds the new private key, which exists nowhere else yet.
pub struct Pending {
    data_dir: PathBuf,
    node_name: String,
    head_addr: String,
    key_pem: String,
    public_key: Vec<u8>,
    /// Whether the machine is to run jobs; `None` leaves that as it is, or
    /// at yes for a machine that is new.
    pub accept_jobs: Option<bool>,
}

/// The worker's first step: decides whether this machine may be enrolled,
/// generates a key pair, and returns the request to send to the head (one
/// line, without a line ending). Writes nothing.
pub fn begin(
    data_dir: &Path,
    node_name: &str,
    head_addr: &str,
) -> Result<(Pending, String), Error> {
    config::validate_node_name(node_name)?;
    config::validate_head_addr(head_addr)?;
    // A head holds the cluster's CA key. Turning it into a worker would
    // throw that away, and with it every worker's way back in.
    if config::ca_key_path(data_dir).exists() {
        return refuse(format!(
            "{} is the data directory of a head, which holds its cluster's CA key; a head \
             cannot be made a worker. To do that anyway, delete the directory first",
            data_dir.display()
        ));
    }

    // If this machine is a worker already, it stays the same node.
    let existing_node_id = tls::load_cert(&config::node_cert_path(data_dir))
        .ok()
        .and_then(|cert| identity::node_id_from_cert(&cert).ok().flatten());

    let (key_pem, public_key) = identity::generate_key()?;
    let request = format!(
        "{REQUEST_TAG} {} {}",
        to_hex(&public_key),
        existing_node_id.map_or("-".to_string(), |id| id.to_string())
    );
    Ok((
        Pending {
            data_dir: data_dir.to_path_buf(),
            node_name: node_name.to_string(),
            head_addr: head_addr.to_string(),
            key_pem,
            public_key,
            accept_jobs: None,
        },
        request,
    ))
}

/// What the head issued in answer to a request.
pub struct Issued {
    pub node_id: Uuid,
    pub validity: Validity,
    /// Whether the worker already was this node, as opposed to a new one.
    pub rejoined: bool,
    /// What to send back to the worker: the CA certificate followed by the
    /// node's certificate, in PEM.
    pub response: String,
}

/// The head's step: answers a worker's request with a certificate, signed
/// by the CA in `head_data_dir`, under the name `node_name`.
pub fn issue(head_data_dir: &Path, node_name: &str, request: &str) -> Result<Issued, Error> {
    config::validate_node_name(node_name)?;
    let head_config = Config::load(head_data_dir)?;
    if head_config.role != Role::Head {
        return refuse("only a head can enrol workers, and this machine is a worker");
    }

    let fields: Vec<&str> = request.split_whitespace().collect();
    let [tag, public_key, existing] = fields.as_slice() else {
        return refuse("the other machine sent a request that cannot be understood");
    };
    if *tag != REQUEST_TAG {
        return refuse(
            "the other machine runs a different version of clusterd than this one; install \
             the same version on both",
        );
    }
    let Some(public_key) = from_hex(public_key) else {
        return refuse("the other machine sent a malformed public key");
    };
    let (node_id, rejoined) = match *existing {
        "-" => (Uuid::now_v7(), false),
        id => match Uuid::try_parse(id) {
            Ok(id) => (id, true),
            Err(_) => return refuse("the other machine sent a malformed node id"),
        },
    };

    if tls::load_node_identity(head_data_dir)?.node_id == node_id {
        return refuse("the other machine holds this head's own identity");
    }
    let revoked = revocation::read(&config::revoked_path(head_data_dir))?;
    if revoked.iter().any(|entry| entry.node_id == node_id) {
        return refuse(format!(
            "that machine is node {node_id}, which has been revoked; if it is to come back, \
             run `clusterd node unrevoke {node_id}` first"
        ));
    }

    let read = |path: PathBuf, what: &'static str| {
        std::fs::read_to_string(&path).map_err(|source| Error::ReadPem { what, path, source })
    };
    let ca = PemPair {
        cert_pem: read(config::ca_cert_path(head_data_dir), "CA certificate")?,
        key_pem: read(config::ca_key_path(head_data_dir), "CA private key")?,
    };
    let validity = Validity::starting_now(head_config.cert_lifetime());
    let cert = identity::issue_node_cert_for_key(
        &ca,
        node_name,
        node_id,
        CertRole::Worker,
        validity,
        &public_key,
    )?;

    let mut response = ca.cert_pem;
    if !response.ends_with('\n') {
        response.push('\n');
    }
    response.push_str(&identity::cert_der_to_pem(&cert));
    Ok(Issued {
        node_id,
        validity,
        rejoined,
        response,
    })
}

/// A worker that has been enrolled.
#[derive(Debug)]
pub struct Enrolled {
    pub node_id: Uuid,
    pub validity: Validity,
}

impl Pending {
    /// The worker's second step: checks the head's response and, if all is
    /// well, writes this machine's files — the CA certificate, its own
    /// certificate and key, and its configuration.
    ///
    /// Everything is checked before anything is written, for the reason
    /// given in [`crate::agent`] for renewals: a machine that already was
    /// a worker must not swap an identity that works for one that does
    /// not.
    pub fn complete(self, response: &str) -> Result<Enrolled, Error> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(response.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|e| Error::Enroll(format!("the head's answer is not valid PEM: {e}")))?;
        let [ca_cert, node_cert] = certs.as_slice() else {
            return refuse(format!(
                "the head's answer holds {} certificates where two were expected",
                certs.len()
            ));
        };

        let info = identity::cert_info(node_cert)?;
        let Some(node_id) = info.node_id else {
            return refuse("the certificate from the head carries no node id");
        };
        if info.public_key != self.public_key {
            return refuse("the certificate from the head is not for this machine's key");
        }
        let ca_cert_pem = identity::cert_der_to_pem(ca_cert);
        tls::verify_worker_cert(tls::ca_root_store_from_pem(&ca_cert_pem)?, node_cert).map_err(
            |e| {
                Error::Enroll(format!(
                    "the certificate from the head is not acceptable: {}",
                    e.chain()
                ))
            },
        )?;
        let pair = PemPair {
            cert_pem: identity::cert_der_to_pem(node_cert),
            key_pem: self.key_pem,
        };
        // That rustls takes the pair as a client identity, which includes
        // that the key belongs to the certificate.
        tls::client_config(
            tls::identity_from_pem(&pair)?,
            tls::ca_root_store_from_pem(&ca_cert_pem)?,
        )?;

        // Keep the heartbeat settings of a machine that was a worker
        // already, unless they are the old defaults, and whether it runs
        // jobs; everything else is replaced.
        let previous = Config::load(&self.data_dir).ok();
        let (interval, timeout) = heartbeat_settings(previous.as_ref());
        let accept_jobs = self
            .accept_jobs
            .or(previous.and_then(|config| config.accept_jobs));
        let config = Config {
            node_name: self.node_name,
            role: Role::Worker,
            listen_addr: None,
            head_addr: Some(self.head_addr.clone()),
            heartbeat_interval_secs: interval,
            heartbeat_timeout_secs: timeout,
            cert_validity_days: None,
            accept_jobs,
        };
        config.validate()?;

        config::create_private_dir(&self.data_dir).map_err(|source| Error::WriteConfig {
            path: self.data_dir.clone(),
            source,
        })?;
        // What this machine knew of the heads of the cluster it was in
        // before is not true of this one; and in the same cluster, joining
        // again is what puts right a machine that holds something wrong.
        // Before the new identity is in place: with it, the machine would
        // take the old record for this cluster's.
        let heads = heads_path(&self.data_dir);
        match std::fs::remove_file(&heads) {
            Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::WriteHeads {
                    path: heads,
                    source,
                })
            }
            _ => {}
        }
        identity::write_whole(&config::ca_cert_path(&self.data_dir), &ca_cert_pem)?;
        identity::install_identity(&self.data_dir, &pair)?;
        config.save(&self.data_dir)?;

        Ok(Enrolled {
            node_id,
            validity: info.validity,
        })
    }
}

// ---------------------------------------------------------------------
// A standby head
// ---------------------------------------------------------------------

/// A machine that has asked to become the standby head, waiting for the
/// answer.
pub struct PendingStandby {
    data_dir: PathBuf,
    node_name: String,
    port: u16,
    key_pem: String,
    public_key: Vec<u8>,
    /// As [`Pending::accept_jobs`].
    pub accept_jobs: Option<bool>,
}

/// The standby's first step: generates a key pair and returns the request
/// to send to the head in charge. `port` is the one it is to listen on.
/// Writes nothing. A machine that is a head already says of which cluster,
/// so that the head of another is never taken over.
pub fn begin_standby(
    data_dir: &Path,
    node_name: &str,
    port: u16,
) -> Result<(PendingStandby, String), Error> {
    config::validate_node_name(node_name)?;
    if port == 0 {
        return refuse("a head cannot listen on port 0");
    }
    let existing_node_id = tls::load_cert(&config::node_cert_path(data_dir))
        .ok()
        .and_then(|cert| identity::node_id_from_cert(&cert).ok().flatten());
    let cluster = config::ca_key_path(data_dir)
        .exists()
        .then(|| tls::ca_fingerprint(data_dir))
        .flatten();
    let (key_pem, public_key) = identity::generate_key()?;
    let request = format!(
        "{STANDBY_TAG} {} {} {}",
        to_hex(&public_key),
        existing_node_id.map_or("-".to_string(), |id| id.to_string()),
        cluster.unwrap_or_else(|| "-".to_string())
    );
    Ok((
        PendingStandby {
            data_dir: data_dir.to_path_buf(),
            node_name: node_name.to_string(),
            port,
            key_pem,
            public_key,
            accept_jobs: None,
        },
        request,
    ))
}

/// The head's step for a standby: a head's certificate for the key it
/// sent, the head's settings and the CA, key and all. The head list is
/// added to the answer by the caller (see [`standby_answer`]), once the
/// standby is in it.
pub fn issue_standby(
    head_data_dir: &Path,
    node_name: &str,
    request: &str,
) -> Result<Issued, Error> {
    config::validate_node_name(node_name)?;
    let head_config = Config::load(head_data_dir)?;
    if head_config.role != Role::Head {
        return refuse("only a head can make another machine a standby head");
    }
    let fields: Vec<&str> = request.split_whitespace().collect();
    let [tag, public_key, existing, cluster] = fields.as_slice() else {
        return refuse("the other machine sent a request that cannot be understood");
    };
    if *tag != STANDBY_TAG {
        return refuse(
            "the other machine runs a different version of clusterd than this one; install \
             the same version on both",
        );
    }
    let Some(public_key) = from_hex(public_key) else {
        return refuse("the other machine sent a malformed public key");
    };
    if *cluster != "-" && Some(cluster.to_string()) != tls::ca_fingerprint(head_data_dir) {
        return refuse(
            "the other machine is the head of another cluster; making it this one's standby \
             would end that cluster. If that is what you want, delete its data directory first",
        );
    }
    let (node_id, rejoined) = match *existing {
        "-" => (Uuid::now_v7(), false),
        id => match Uuid::try_parse(id) {
            Ok(id) => (id, true),
            Err(_) => return refuse("the other machine sent a malformed node id"),
        },
    };
    if tls::load_node_identity(head_data_dir)?.node_id == node_id {
        return refuse("the other machine holds this head's own identity");
    }
    let revoked = revocation::read(&config::revoked_path(head_data_dir))?;
    if revoked.iter().any(|entry| entry.node_id == node_id) {
        return refuse(format!(
            "that machine is node {node_id}, which has been revoked; if it is to come back, \
             run `clusterd node unrevoke {node_id}` first"
        ));
    }
    let read = |path: PathBuf, what: &'static str| {
        std::fs::read_to_string(&path).map_err(|source| Error::ReadPem { what, path, source })
    };
    let ca = PemPair {
        cert_pem: read(config::ca_cert_path(head_data_dir), "CA certificate")?,
        key_pem: read(config::ca_key_path(head_data_dir), "CA private key")?,
    };
    let validity = Validity::starting_now(head_config.cert_lifetime());
    let cert = identity::issue_node_cert_for_key(
        &ca,
        node_name,
        node_id,
        CertRole::Head,
        validity,
        &public_key,
    )?;
    let mut response = String::new();
    for pem in [ca.cert_pem, identity::cert_der_to_pem(&cert), ca.key_pem] {
        response.push_str(&pem);
        if !response.ends_with('\n') {
            response.push('\n');
        }
    }
    response.push_str(&format!(
        "{SETTINGS_TAG} {} {} {}\n",
        head_config.heartbeat_interval_secs,
        head_config.heartbeat_timeout_secs,
        head_config.cert_validity_days.unwrap_or(0)
    ));
    Ok(Issued {
        node_id,
        validity,
        rejoined,
        response,
    })
}

/// The whole answer to a standby: what [`issue_standby`] issued, and the
/// head list it starts with.
pub fn standby_answer(issued: &Issued, list: clusterd_proto::HeadList) -> Result<String, Error> {
    let encoded = clusterd_proto::Message::HeadList(list).encode()?;
    Ok(format!(
        "{}{HEADS_TAG} {}\n",
        issued.response,
        to_hex(&encoded)
    ))
}

impl PendingStandby {
    /// The standby's second step: checks the answer and, if all is well,
    /// writes this machine's files as those of a head — certificate and
    /// key, the CA with its key, configuration, head list.
    pub fn complete(self, response: &str) -> Result<Enrolled, Error> {
        let bad = |why: &str| Error::Enroll(format!("the head's answer is not usable: {why}"));
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(response.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|e| bad(&format!("not valid PEM: {e}")))?;
        let [ca_cert, node_cert] = certs.as_slice() else {
            return Err(bad("it does not hold the two certificates expected"));
        };
        if !response.contains("-----BEGIN PRIVATE KEY-----") {
            return Err(bad("it holds no CA key"));
        }
        let ca = PemPair {
            cert_pem: identity::cert_der_to_pem(ca_cert),
            key_pem: pem_of_key(response),
        };
        identity::check_ca(&ca).map_err(|_| bad("its CA key is not the CA certificate's"))?;

        let info = identity::cert_info(node_cert)?;
        let Some(node_id) = info.node_id else {
            return Err(bad("the certificate carries no node id"));
        };
        if info.public_key != self.public_key {
            return Err(bad("the certificate is not for this machine's key"));
        }
        if !info.is_head {
            return Err(bad("the certificate is not a head's"));
        }
        tls::verify_worker_cert(tls::ca_root_store_from_pem(&ca.cert_pem)?, node_cert)
            .map_err(|e| bad(&e.chain().to_string()))?;

        let line = |tag: &str| {
            response
                .lines()
                .find_map(|line| line.trim().strip_prefix(tag))
                .map(str::trim)
        };
        let settings: Vec<u64> = line(SETTINGS_TAG)
            .ok_or_else(|| bad("it holds no settings"))?
            .split_whitespace()
            .map(|n| n.parse().map_err(|_| bad("its settings are not numbers")))
            .collect::<Result<_, _>>()?;
        let [interval, timeout, cert_days] = settings.as_slice() else {
            return Err(bad("its settings are not the three expected"));
        };
        let list = match from_hex(line(HEADS_TAG).ok_or_else(|| bad("it holds no head list"))?)
            .map(|bytes| clusterd_proto::Message::decode(&bytes))
        {
            Some(Ok(Some(clusterd_proto::Message::HeadList(list)))) => list,
            _ => return Err(bad("its head list cannot be read")),
        };
        if !list.is_head(node_id) || list.active == node_id {
            return Err(bad("its head list does not make this machine the standby"));
        }

        let pair = PemPair {
            cert_pem: identity::cert_der_to_pem(node_cert),
            key_pem: self.key_pem,
        };
        // That rustls takes the pair as a server identity, which includes
        // that the key belongs to the certificate.
        tls::server_config(
            tls::identity_from_pem(&pair)?,
            tls::ca_root_store_from_pem(&ca.cert_pem)?,
        )?;

        let previous = Config::load(&self.data_dir).ok();
        let config = Config {
            node_name: self.node_name,
            role: Role::Head,
            listen_addr: Some(std::net::SocketAddr::from(([0, 0, 0, 0], self.port))),
            head_addr: None,
            heartbeat_interval_secs: *interval,
            heartbeat_timeout_secs: *timeout,
            cert_validity_days: (*cert_days > 0).then(|| u32::try_from(*cert_days).unwrap_or(90)),
            accept_jobs: self
                .accept_jobs
                .or(previous.and_then(|config| config.accept_jobs)),
        };
        config.validate()?;

        config::create_private_dir(&self.data_dir).map_err(|source| Error::WriteConfig {
            path: self.data_dir.clone(),
            source,
        })?;
        identity::write_whole(&config::ca_cert_path(&self.data_dir), &ca.cert_pem)?;
        identity::write_secret(&config::ca_key_path(&self.data_dir), &ca.key_pem)?;
        identity::install_identity(&self.data_dir, &pair)?;
        // Whatever it knew of the heads before, this is what it knows now.
        HeadState {
            term: list.term,
            list: Some(list),
            ..Default::default()
        }
        .save(&self.data_dir)?;
        config.save(&self.data_dir)?;
        Ok(Enrolled {
            node_id,
            validity: info.validity,
        })
    }
}

/// The private key's PEM block in `text`, as it is written there.
fn pem_of_key(text: &str) -> String {
    let start = text.find("-----BEGIN PRIVATE KEY-----").unwrap_or(0);
    let end = text[start..]
        .find("-----END PRIVATE KEY-----")
        .map_or(text.len(), |at| {
            start + at + "-----END PRIVATE KEY-----".len()
        });
    format!("{}\n", &text[start..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A head's data directory, as `clusterd init` leaves it.
    fn head_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let ca = identity::generate_ca().unwrap();
        let validity = Validity::starting_now(identity::DEFAULT_CERT_LIFETIME);
        let own =
            identity::issue_node_cert(&ca, "head-1", Uuid::now_v7(), CertRole::Head, validity)
                .unwrap();
        std::fs::write(config::ca_cert_path(dir.path()), &ca.cert_pem).unwrap();
        std::fs::write(config::ca_key_path(dir.path()), &ca.key_pem).unwrap();
        std::fs::write(config::node_cert_path(dir.path()), &own.cert_pem).unwrap();
        std::fs::write(config::node_key_path(dir.path()), &own.key_pem).unwrap();
        Config {
            node_name: "head-1".to_string(),
            role: Role::Head,
            listen_addr: Some("127.0.0.1:7700".parse().unwrap()),
            head_addr: None,
            heartbeat_interval_secs: 3,
            heartbeat_timeout_secs: 15,
            cert_validity_days: Some(30),
            accept_jobs: None,
        }
        .save(dir.path())
        .unwrap();
        dir
    }

    /// The head's address as these workers are given it. Nothing in this
    /// module connects to it.
    const NOWHERE: &str = "127.0.0.1:1";

    fn files_in(dir: &Path) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Runs the whole exchange between `head` and a worker directory.
    fn enrol(head: &Path, worker: &Path, name: &str) -> Result<(Issued, Enrolled), Error> {
        let (pending, request) = begin(worker, name, NOWHERE)?;
        let issued = issue(head, name, &request)?;
        let enrolled = pending.complete(&issued.response)?;
        Ok((issued, enrolled))
    }

    #[test]
    fn new_machine_becomes_a_worker_that_can_authenticate_to_the_head() {
        let head = head_dir();
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("not-there-yet");

        let (issued, enrolled) = enrol(head.path(), &worker, "worker-1").unwrap();
        assert!(!issued.rejoined);
        assert_eq!(issued.node_id, enrolled.node_id);
        assert_eq!(
            files_in(&worker),
            ["ca.crt", "config.toml", "node.crt", "node.key"]
        );

        // What it wrote is a complete worker: a configuration, and an
        // identity that the head's own TLS configuration accepts.
        let config = Config::load(&worker).unwrap();
        assert_eq!(config.role, Role::Worker);
        assert_eq!(config.node_name, "worker-1");
        assert_eq!(config.head_addr.as_deref(), Some(NOWHERE));
        let identity = tls::load_node_identity(&worker).unwrap();
        assert_eq!(identity.node_id, issued.node_id);
        let head_roots = tls::load_ca_root_store(&config::ca_cert_path(head.path())).unwrap();
        tls::verify_worker_cert(head_roots, &identity.cert_chain[0]).unwrap();

        // Valid for as long as the head's configuration says (30 days
        // here), not for the default.
        assert_eq!(
            enrolled.validity.days_left(std::time::SystemTime::now()),
            29
        );
    }

    #[cfg(unix)]
    #[test]
    fn worker_files_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let head = head_dir();
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("worker");
        enrol(head.path(), &worker, "worker-1").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&worker), 0o700);
        assert_eq!(mode(&config::node_key_path(&worker)), 0o600);
    }

    #[test]
    fn private_key_is_not_part_of_what_travels() {
        let head = head_dir();
        let worker = tempfile::tempdir().unwrap();
        let (pending, request) = begin(worker.path(), "worker-1", NOWHERE).unwrap();
        let issued = issue(head.path(), "worker-1", &request).unwrap();
        for sent in [&request, &issued.response] {
            assert!(!sent.contains("PRIVATE KEY"), "{sent}");
        }
        pending.complete(&issued.response).unwrap();
        assert!(
            std::fs::read_to_string(config::node_key_path(worker.path()))
                .unwrap()
                .contains("PRIVATE KEY")
        );
    }

    #[test]
    fn enrolling_a_worker_again_keeps_its_identity_and_its_settings() {
        let head = head_dir();
        let worker = tempfile::tempdir().unwrap();
        let (first, _) = enrol(head.path(), worker.path(), "worker-1").unwrap();

        // Someone tuned the heartbeat on this machine.
        let mut config = Config::load(worker.path()).unwrap();
        config.heartbeat_interval_secs = 5;
        config.heartbeat_timeout_secs = 40;
        config.save(worker.path()).unwrap();
        let key_before = std::fs::read(config::node_key_path(worker.path())).unwrap();

        let (again, _) = enrol(head.path(), worker.path(), "renamed").unwrap();
        assert!(again.rejoined);
        assert_eq!(again.node_id, first.node_id, "the same node");
        let config = Config::load(worker.path()).unwrap();
        assert_eq!(config.node_name, "renamed");
        assert_eq!(
            (
                config.heartbeat_interval_secs,
                config.heartbeat_timeout_secs
            ),
            (5, 40)
        );
        assert_ne!(
            std::fs::read(config::node_key_path(worker.path())).unwrap(),
            key_before,
            "with a new key"
        );
    }

    #[test]
    fn a_head_cannot_be_enrolled_as_a_worker() {
        let head = head_dir();
        let other_head = head_dir();
        let before = files_in(other_head.path());
        match begin(other_head.path(), "worker-1", NOWHERE) {
            Err(Error::Enroll(why)) => assert!(why.contains("CA key"), "{why}"),
            other => panic!("expected a refusal, got {:?}", other.err()),
        }
        assert_eq!(files_in(other_head.path()), before);
        let _ = head;
    }

    #[test]
    fn a_worker_cannot_enrol_others() {
        let head = head_dir();
        let worker = tempfile::tempdir().unwrap();
        enrol(head.path(), worker.path(), "worker-1").unwrap();

        let third = tempfile::tempdir().unwrap();
        let (_, request) = begin(third.path(), "worker-2", NOWHERE).unwrap();
        match issue(worker.path(), "worker-2", &request) {
            Err(Error::Enroll(why)) => assert!(why.contains("only a head"), "{why}"),
            other => panic!("expected a refusal, got {:?}", other.err()),
        }
    }

    #[test]
    fn a_revoked_machine_is_not_let_back_in_by_joining_again() {
        let head = head_dir();
        let worker = tempfile::tempdir().unwrap();
        let (first, _) = enrol(head.path(), worker.path(), "worker-1").unwrap();
        let cert_before = std::fs::read(config::node_cert_path(worker.path())).unwrap();
        revocation::revoke(&config::revoked_path(head.path()), first.node_id, "").unwrap();

        match enrol(head.path(), worker.path(), "worker-1") {
            Err(Error::Enroll(why)) => {
                assert!(why.contains("revoked") && why.contains("unrevoke"), "{why}")
            }
            other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
        }
        assert_eq!(
            std::fs::read(config::node_cert_path(worker.path())).unwrap(),
            cert_before,
            "the worker's files are untouched"
        );
    }

    #[test]
    fn request_that_cannot_be_understood_is_refused() {
        let head = head_dir();
        let (_, good) = begin(tempfile::tempdir().unwrap().path(), "w", NOWHERE).unwrap();
        let key = good.split_whitespace().nth(1).unwrap();
        for bad in [
            String::new(),
            "hello".to_string(),
            format!("clusterd-join-request-9 {key} -"),
            format!("{REQUEST_TAG} zz -"),
            format!("{REQUEST_TAG} {key} not-a-node-id"),
            format!("{REQUEST_TAG} {} -", "04".repeat(65)),
            format!("{REQUEST_TAG} {key} - extra"),
        ] {
            assert!(issue(head.path(), "worker-1", &bad).is_err(), "{bad:?}");
        }
        assert!(issue(head.path(), "worker-1", &good).is_ok());
        assert!(issue(head.path(), "bad name", &good).is_err());
    }

    #[test]
    fn answer_that_does_not_match_the_request_writes_nothing() {
        let head = head_dir();
        let other_head = head_dir();
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("worker");

        // The right answer to someone else's request.
        let (_, other_request) = begin(&root.path().join("other"), "other", NOWHERE).unwrap();
        let for_another_key = issue(head.path(), "other", &other_request)
            .unwrap()
            .response;

        let (_, request) = begin(&worker, "worker-1", NOWHERE).unwrap();
        let good = issue(head.path(), "worker-1", &request).unwrap().response;
        let node_cert_only = good[good.rfind("-----BEGIN CERTIFICATE").unwrap()..].to_string();
        // The node certificate of one cluster under the CA of another.
        let other_ca = std::fs::read_to_string(config::ca_cert_path(other_head.path())).unwrap();
        let wrong_ca = format!("{other_ca}{node_cert_only}");

        for (what, response) in [
            ("an empty answer", String::new()),
            ("an answer that is not PEM", "nonsense".to_string()),
            ("one certificate", node_cert_only.clone()),
            ("a certificate for another key", for_another_key),
            ("a certificate not signed by the CA sent with it", wrong_ca),
        ] {
            let (pending, _) = begin(&worker, "worker-1", NOWHERE).unwrap();
            // Each `begin` makes a new key, so even the good answer is
            // only good for the request it answered.
            assert!(pending.complete(&response).is_err(), "{what}");
            assert!(files_in(&worker).is_empty(), "{what} wrote something");
        }
        let (pending, _) = begin(&worker, "worker-1", NOWHERE).unwrap();
        assert!(pending.complete(&good).is_err(), "a stale answer");
        assert!(files_in(&worker).is_empty());
    }

    // -- a standby head ------------------------------------------------

    /// The head list a head in charge would give the standby `node_id`.
    fn list_for(head: &Path, node_id: Uuid) -> clusterd_proto::HeadList {
        let own = tls::load_node_identity(head).unwrap().node_id;
        let entry = |node_id, name: &str| clusterd_proto::HeadEntry {
            node_id,
            name: name.to_string(),
            addrs: vec!["10.0.0.1:7700".to_string()],
            eligible: false,
        };
        clusterd_proto::HeadList {
            term: 1,
            version: 2,
            active: own,
            heads: vec![entry(own, "head-1"), entry(node_id, "head-2")],
            members: vec![],
        }
    }

    fn enrol_standby(head: &Path, standby: &Path) -> Result<(Issued, Enrolled), Error> {
        let (pending, request) = begin_standby(standby, "head-2", 7700)?;
        let issued = issue_standby(head, "head-2", &request)?;
        let answer = standby_answer(&issued, list_for(head, issued.node_id))?;
        let enrolled = pending.complete(&answer)?;
        Ok((issued, enrolled))
    }

    #[test]
    fn a_standby_becomes_a_head_of_the_same_cluster_with_its_ca_and_its_heads() {
        let head = head_dir();
        let root = tempfile::tempdir().unwrap();
        let standby = root.path().join("standby");
        let (issued, enrolled) = enrol_standby(head.path(), &standby).unwrap();
        assert_eq!(issued.node_id, enrolled.node_id);
        assert_eq!(
            files_in(&standby),
            [
                "ca.crt",
                "ca.key",
                "config.toml",
                "heads.toml",
                "node.crt",
                "node.key"
            ]
        );
        let config = Config::load(&standby).unwrap();
        assert_eq!(config.role, Role::Head);
        assert_eq!(config.listen_addr, Some("0.0.0.0:7700".parse().unwrap()));
        assert_eq!(config.cert_validity_days, Some(30), "the head's settings");
        let heads = HeadState::load(&standby).unwrap();
        assert!(heads.several_heads());
        assert!(!heads.is_active(issued.node_id));
        // The CA it was given is the one: it issues what the other head
        // accepts, and its certificate is a head's.
        let ca = PemPair {
            cert_pem: std::fs::read_to_string(config::ca_cert_path(&standby)).unwrap(),
            key_pem: std::fs::read_to_string(config::ca_key_path(&standby)).unwrap(),
        };
        identity::check_ca(&ca).unwrap();
        assert_eq!(
            ca.cert_pem,
            std::fs::read_to_string(config::ca_cert_path(head.path())).unwrap()
        );
        let own = tls::load_node_identity(&standby).unwrap();
        assert!(own.client_auth);
        let cert = identity::cert_info(&own.cert_chain[0]).unwrap();
        assert!(cert.is_head);
    }

    #[test]
    fn a_worker_made_the_standby_stays_the_same_node_and_a_head_of_another_cluster_is_refused() {
        let head = head_dir();
        let machine = tempfile::tempdir().unwrap();
        let (as_worker, _) = enrol(head.path(), machine.path(), "worker-1").unwrap();
        let (as_standby, _) = enrol_standby(head.path(), machine.path()).unwrap();
        assert!(as_standby.rejoined);
        assert_eq!(as_standby.node_id, as_worker.node_id);
        // And again: it is this cluster's standby already.
        enrol_standby(head.path(), machine.path()).unwrap();

        let other = head_dir();
        let before = files_in(other.path());
        let (_, request) = begin_standby(other.path(), "head-2", 7700).unwrap();
        match issue_standby(head.path(), "head-2", &request) {
            Err(Error::Enroll(why)) => assert!(why.contains("another cluster"), "{why}"),
            other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
        }
        assert_eq!(files_in(other.path()), before);
    }

    #[test]
    fn old_default_heartbeats_are_brought_up_to_date_and_others_kept() {
        assert_eq!(heartbeat_settings(None), (1, 15));
        let mut config = Config::load(head_dir().path()).unwrap();
        (
            config.heartbeat_interval_secs,
            config.heartbeat_timeout_secs,
        ) = OLD_HEARTBEAT;
        assert_eq!(heartbeat_settings(Some(&config)), (1, 15));
        (
            config.heartbeat_interval_secs,
            config.heartbeat_timeout_secs,
        ) = (2, 9);
        assert_eq!(heartbeat_settings(Some(&config)), (2, 9));
    }

    #[test]
    fn hex_round_trips_and_rejects_what_is_not_hex() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(from_hex(&to_hex(&bytes)), Some(bytes));
        for bad in ["0", "zz", "0g", "é0"] {
            assert_eq!(from_hex(bad), None, "{bad:?}");
        }
        assert_eq!(from_hex(""), Some(vec![]));
    }
}
