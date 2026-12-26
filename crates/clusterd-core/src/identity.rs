//! Cluster CA and per-node certificates: issuing them, reading them, and
//! replacing a node's certificate on disk.
//!
//! Trust in this cluster's control protocol is rooted entirely in a small
//! self-issued CA (see [`generate_ca`]) rather than a hand-rolled shared
//! secret: rustls does the actual crypto, we only decide who gets a
//! signed leaf cert, and what that cert says about its holder:
//!
//! - **Who it is.** Every leaf carries the node's identifier as a
//!   `urn:uuid:` URI in its subject alternative name. The head files a
//!   connection under the identifier found in the certificate the peer
//!   proved possession of, never under anything the peer merely says, so
//!   holding one node's certificate does not let anyone pose as another
//!   node.
//! - **What it may do.** A head's certificate is a TLS *server*
//!   certificate for the name [`HEAD_SAN`], and a client certificate too,
//!   so that a standby head can connect to the head in charge; a worker's
//!   is a TLS *client* certificate with no server name at all. A worker's
//!   certificate therefore cannot be used to impersonate a head, and a
//!   head that a head's certificate connects to knows it for a head.
//! - **Until when.** A leaf is valid for a limited time
//!   ([`DEFAULT_CERT_LIFETIME`] unless configured otherwise) and is
//!   replaced automatically well before it runs out (see
//!   [`Validity::renewal_due`]): a worker asks the head for a new one over
//!   its authenticated connection, and the head, which holds the CA key,
//!   reissues its own. A certificate that leaks is therefore of use for a
//!   bounded time, and nobody has to remember to renew anything.
//!
//! Delivering the *first* leaf cert to a brand-new node rides on Phase 3's
//! SSH-driven `join`, which already gives us an authenticated channel to
//! the machine — one trust mechanism bootstrapping the other.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    Ia5String, IsCa, KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SignatureAlgorithm,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use uuid::Uuid;
use x509_parser::extensions::GeneralName;

use crate::config::{self, validate_node_name};
use crate::error::Error;

/// The DNS name in the head's certificate, and the name every worker asks
/// for when it connects. It is a fixed label, not a real host name:
/// whether a peer is the head is decided by "does it hold the certificate
/// our CA issued for the head", not by DNS, which would be fragile on a
/// small local network and lets a worker reach the head by IP address.
/// Worker certificates do not carry this name.
pub const HEAD_SAN: &str = "clusterd-head";

/// Prefix of the URI that carries the node identifier in a certificate.
const NODE_ID_URI_PREFIX: &str = "urn:uuid:";

const CA_COMMON_NAME: &str = "clusterd cluster CA";

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a cluster CA is valid. Unlike node certificates, the CA
/// certificate is not renewed: every node holds a copy, so replacing it
/// means visiting every node. Ten years puts that beyond the life of the
/// machines; the head warns well ahead (see `agent`).
pub const CA_LIFETIME: Duration = Duration::from_secs(3650 * 24 * 60 * 60);

/// How long a node certificate is valid unless the head's configuration
/// says otherwise. With renewal at a third of the lifetime, a node may be
/// switched off for two months and still come back by itself.
pub const DEFAULT_CERT_LIFETIME: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// Certificates are dated this far into the past, so that a node whose
/// clock runs a little behind the issuer's does not see a brand-new
/// certificate as "not valid yet".
const BACKDATE: Duration = Duration::from_secs(60 * 60);

/// What a certificate entitles its holder to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertRole {
    /// Accept connections from workers as the head.
    Head,
    /// Connect to the head as a worker.
    Worker,
}

pub struct PemPair {
    pub cert_pem: String,
    pub key_pem: String,
}

/// The period during which a certificate is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub not_before: SystemTime,
    pub not_after: SystemTime,
}

impl Validity {
    /// Valid from now (see [`BACKDATE`]) for `lifetime`.
    pub fn starting_now(lifetime: Duration) -> Self {
        let now = SystemTime::now();
        Self {
            not_before: now - BACKDATE,
            not_after: now + lifetime,
        }
    }

    pub fn expired(&self, now: SystemTime) -> bool {
        now > self.not_after
    }

    /// Whether it is time to replace the certificate: once a third of its
    /// lifetime has passed. Renewing that early is what leaves room for
    /// things to go wrong — a node that is switched off, a head that is
    /// down — for two thirds of the lifetime before anything expires.
    ///
    /// Also while it is not valid yet, which is what a machine is left with
    /// whose clock was ahead when it renewed — one without a battery for
    /// its clock, say, before it had asked the network for the time.
    pub fn renewal_due(&self, now: SystemTime) -> bool {
        let lifetime = self
            .not_after
            .duration_since(self.not_before)
            .unwrap_or_default();
        now < self.not_before || now >= self.not_before + lifetime / 3
    }

    /// Whole days until expiry; negative once expired.
    pub fn days_left(&self, now: SystemTime) -> i64 {
        match self.not_after.duration_since(now) {
            Ok(left) => (left.as_secs() / DAY.as_secs()) as i64,
            Err(past) => -((past.duration().as_secs() / DAY.as_secs()) as i64) - 1,
        }
    }
}

/// What clusterd reads out of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// `None` for a certificate without one: the CA's, or a node
    /// certificate issued before identifiers were put in certificates.
    pub node_id: Option<Uuid>,
    pub validity: Validity,
    /// The subject's public key, as the raw elliptic-curve point.
    pub public_key: Vec<u8>,
    /// Whether it is a head's certificate: one that carries [`HEAD_SAN`].
    pub is_head: bool,
    /// Whether it may be used to connect to a head. A worker's always
    /// may; a head's may since standby heads, which connect to the head
    /// in charge (see [`leaf_params`]).
    pub client_auth: bool,
}

/// The CA's parameters apart from its validity. Used to create a CA and
/// again every time a certificate is issued (see [`Issuer`]), so the two
/// cannot drift apart.
fn ca_params() -> Result<CertificateParams, Error> {
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(Error::CertGen)?;
    // Path length 0: this CA signs node certificates directly and nothing
    // it signs may itself act as a CA.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name = common_name_dn(CA_COMMON_NAME);
    Ok(params)
}

pub fn generate_ca() -> Result<PemPair, Error> {
    generate_ca_valid(Validity::starting_now(CA_LIFETIME))
}

/// [`generate_ca`] with a chosen validity.
pub fn generate_ca_valid(validity: Validity) -> Result<PemPair, Error> {
    let mut params = ca_params()?;
    params.not_before = validity.not_before.into();
    params.not_after = validity.not_after.into();

    let key = KeyPair::generate().map_err(Error::CertGen)?;
    let cert = params.self_signed(&key).map_err(Error::CertGen)?;

    Ok(PemPair {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// The CA in the form `rcgen` signs with.
struct Issuer {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Issuer {
    /// `rcgen` signs with a `Certificate` object it has built itself and
    /// cannot load one from a file, so the CA certificate is built again
    /// from its key and the same parameters it was created with. What a
    /// certificate takes from its issuer is the issuer's name and key, so
    /// this stands in for the CA on disk exactly if those two are the
    /// same — which is checked, since a CA key that does not belong to the
    /// CA certificate would otherwise produce certificates nobody accepts.
    fn load(ca: &PemPair) -> Result<Self, Error> {
        let key = KeyPair::from_pem(&ca.key_pem).map_err(Error::CertGen)?;
        let cert = ca_params()?.self_signed(&key).map_err(Error::CertGen)?;

        let on_disk = CertificateDer::from_pem_slice(ca.cert_pem.as_bytes())
            .map_err(|e| Error::ParseCert(e.to_string()))?;
        let (_, on_disk) = x509_parser::parse_x509_certificate(&on_disk)
            .map_err(|e| Error::ParseCert(e.to_string()))?;
        let (_, rebuilt) = x509_parser::parse_x509_certificate(cert.der())
            .map_err(|e| Error::ParseCert(e.to_string()))?;
        if on_disk.subject().as_raw() != rebuilt.subject().as_raw()
            || on_disk.public_key().raw != rebuilt.public_key().raw
        {
            return Err(Error::CaMismatch);
        }
        Ok(Self { cert, key })
    }
}

/// A public key that arrived as bytes, in the form `rcgen` issues for.
struct SubjectKey<'a>(&'a [u8]);

impl PublicKeyData for SubjectKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

fn leaf_params(
    node_name: &str,
    node_id: Uuid,
    role: CertRole,
    validity: Validity,
) -> Result<CertificateParams, Error> {
    validate_node_name(node_name)?;

    let dns_names = match role {
        CertRole::Head => vec![HEAD_SAN.to_string()],
        CertRole::Worker => vec![],
    };
    let mut params = CertificateParams::new(dns_names).map_err(Error::CertGen)?;
    let node_id_uri = format!("{NODE_ID_URI_PREFIX}{}", node_id.as_hyphenated());
    params.subject_alt_names.push(SanType::URI(
        Ia5String::try_from(node_id_uri).map_err(Error::CertGen)?,
    ));
    params.distinguished_name = common_name_dn(node_name);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    // A head is also a client: a standby head connects to the head in
    // charge, and a head that starts asks the others who is in charge.
    // That gives a head's key nothing it did not have, since the CA key
    // that signs every certificate lies beside it.
    params.extended_key_usages = match role {
        CertRole::Head => vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
        CertRole::Worker => vec![ExtendedKeyUsagePurpose::ClientAuth],
    };
    params.not_before = validity.not_before.into();
    params.not_after = validity.not_after.into();
    Ok(params)
}

/// Checks that the CA key in `ca` belongs to the CA certificate in it: a
/// pair that does not would issue certificates that nobody accepts.
pub fn check_ca(ca: &PemPair) -> Result<(), Error> {
    Issuer::load(ca).map(drop)
}

/// Issues a certificate, with a new key, for the node `node_id`, signed by
/// the CA whose PEM-encoded cert and key are given. Used by `clusterd
/// init` (the head's own certificate), by `clusterd cert issue` (a
/// worker's first certificate, copied over by hand until Phase 3
/// automates that) and by the head when it renews its own.
///
/// `node_name` only becomes the certificate's common name, for a human
/// inspecting the file; nothing reads it back.
pub fn issue_node_cert(
    ca: &PemPair,
    node_name: &str,
    node_id: Uuid,
    role: CertRole,
    validity: Validity,
) -> Result<PemPair, Error> {
    let params = leaf_params(node_name, node_id, role, validity)?;
    let issuer = Issuer::load(ca)?;
    let key = KeyPair::generate().map_err(Error::CertGen)?;
    let cert = params
        .signed_by(&key, &issuer.cert, &issuer.key)
        .map_err(Error::CertGen)?;
    Ok(PemPair {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// Issues a certificate for a key pair that someone else holds, given its
/// public key as a raw P-256 point. This is how a worker's certificate is
/// renewed: the worker generates the new key and sends only the public
/// half, so its private key never leaves it.
pub fn issue_node_cert_for_key(
    ca: &PemPair,
    node_name: &str,
    node_id: Uuid,
    role: CertRole,
    validity: Validity,
    public_key: &[u8],
) -> Result<CertificateDer<'static>, Error> {
    check_public_key(public_key)?;
    let params = leaf_params(node_name, node_id, role, validity)?;
    let issuer = Issuer::load(ca)?;
    let cert = params
        .signed_by(&SubjectKey(public_key), &issuer.cert, &issuer.key)
        .map_err(Error::CertGen)?;
    Ok(cert.der().clone())
}

/// Checks that `public_key` is a point on the P-256 curve in uncompressed
/// form, which is the only kind of key clusterd issues certificates for.
pub fn check_public_key(public_key: &[u8]) -> Result<(), Error> {
    use aws_lc_rs::signature::{ParsedPublicKey, ECDSA_P256_SHA256_ASN1};

    if public_key.len() != 65 || public_key[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key)
        .map(|_| ())
        .map_err(|_| Error::InvalidPublicKey)
}

/// A fresh key pair for a certificate renewal: the private key in PEM, to
/// be kept, and the public key as a raw point, to be sent to the head.
pub fn generate_key() -> Result<(String, Vec<u8>), Error> {
    let key = KeyPair::generate().map_err(Error::CertGen)?;
    Ok((key.serialize_pem(), key.public_key_raw().to_vec()))
}

pub fn cert_der_to_pem(der: &[u8]) -> String {
    pem::encode_config(
        &pem::Pem::new("CERTIFICATE", der),
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    )
}

/// Reads what clusterd needs to know out of a DER-encoded certificate.
///
/// This only *reads* the certificate. Whether to believe it is decided by
/// the TLS handshake, which has already verified the signature chain by
/// the time the head calls this on a peer's certificate.
pub fn cert_info(der: &[u8]) -> Result<CertInfo, Error> {
    let parse_error = |e: &dyn std::fmt::Display| Error::ParseCert(e.to_string());
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| parse_error(&e))?;

    let node_id = cert
        .subject_alternative_name()
        .map_err(|e| parse_error(&e))?
        .and_then(|san| {
            san.value.general_names.iter().find_map(|name| match name {
                GeneralName::URI(uri) => uri
                    .strip_prefix(NODE_ID_URI_PREFIX)
                    .and_then(|id| Uuid::try_parse(id).ok()),
                _ => None,
            })
        });

    let time_of = |timestamp: i64| {
        let seconds = Duration::from_secs(timestamp.unsigned_abs());
        if timestamp >= 0 {
            SystemTime::UNIX_EPOCH.checked_add(seconds)
        } else {
            SystemTime::UNIX_EPOCH.checked_sub(seconds)
        }
        .ok_or_else(|| Error::ParseCert("validity date out of range".to_string()))
    };
    let validity = Validity {
        not_before: time_of(cert.validity().not_before.timestamp())?,
        not_after: time_of(cert.validity().not_after.timestamp())?,
    };

    let is_head = cert
        .subject_alternative_name()
        .map_err(|e| parse_error(&e))?
        .is_some_and(|san| {
            san.value
                .general_names
                .iter()
                .any(|name| matches!(name, GeneralName::DNSName(dns) if *dns == HEAD_SAN))
        });
    let client_auth = cert
        .extended_key_usage()
        .map_err(|e| parse_error(&e))?
        .is_some_and(|eku| eku.value.client_auth);

    Ok(CertInfo {
        node_id,
        validity,
        public_key: cert.public_key().subject_public_key.data.to_vec(),
        is_head,
        client_auth,
    })
}

/// A point in time as a calendar date (UTC), for messages.
pub fn date_of(time: SystemTime) -> String {
    time::OffsetDateTime::from(time).date().to_string()
}

/// The node identifier in a DER-encoded certificate, if it carries one.
pub fn node_id_from_cert(der: &[u8]) -> Result<Option<Uuid>, Error> {
    Ok(cert_info(der)?.node_id)
}

fn common_name_dn(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// To be held while the certificate and key in `data_dir` are replaced or
/// read. A role that ends does not wait for a renewal that is under way, and
/// the next one begins with reading them.
pub(crate) fn identity_files(data_dir: &Path) -> Arc<Mutex<()>> {
    static FILES: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());
    let mut files = FILES.lock().unwrap_or_else(PoisonError::into_inner);
    files.entry(data_dir.to_path_buf()).or_default().clone()
}

/// Replaces this node's certificate and key in `data_dir` with `pair`, in
/// such a way that a crash or power loss at any moment leaves either the
/// old pair or the new one — never the certificate of one with the key of
/// the other, which would stop the node from ever connecting again.
///
/// Two files cannot be replaced in one atomic step, so the replacement is
/// made *finishable* instead. Both new files are first written completely
/// under other names (the key before the certificate), then renamed into
/// place. If that is interrupted, [`recover_pending_identity`], which
/// runs before the files are next loaded, sees which step was reached and
/// either finishes the replacement or discards it.
pub fn install_identity(data_dir: &Path, pair: &PemPair) -> Result<(), Error> {
    let files = identity_files(data_dir);
    let _held = files.lock().unwrap_or_else(PoisonError::into_inner);
    let cert_next = with_suffix(&config::node_cert_path(data_dir), ".next");
    let key_next = with_suffix(&config::node_key_path(data_dir), ".next");
    // The key first: once the certificate is there under its pending name,
    // the key is known to be there too, completely.
    write_secret(&key_next, &pair.key_pem)?;
    write_whole(&cert_next, &pair.cert_pem)?;
    recover_pending_identity(data_dir)
}

/// Finishes or discards a replacement of this node's certificate and key
/// that [`install_identity`] did not get to complete. Does nothing if
/// there is none. Call it before loading the identity.
pub fn recover_pending_identity(data_dir: &Path) -> Result<(), Error> {
    let cert = config::node_cert_path(data_dir);
    let key = config::node_key_path(data_dir);
    let cert_next = with_suffix(&cert, ".next");
    let key_next = with_suffix(&key, ".next");
    let install_error = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::InstallIdentity { path, source }
    };
    // What a write that was cut short leaves behind; never complete, so
    // never of use.
    for unfinished in [&key_next, &cert_next] {
        let _ = std::fs::remove_file(with_suffix(unfinished, ".tmp"));
    }

    if cert_next.exists() {
        // The new pair was written completely: put it in place. The key
        // goes first, mirroring the order they were written in; if the key
        // is already in place, only the certificate is left to do.
        if key_next.exists() {
            std::fs::rename(&key_next, &key).map_err(install_error(&key))?;
        }
        std::fs::rename(&cert_next, &cert).map_err(install_error(&cert))?;
    } else if key_next.exists() {
        // The new certificate never arrived on disk, so the new key is of
        // no use and the old pair is untouched.
        std::fs::remove_file(&key_next).map_err(install_error(&key_next))?;
    }
    Ok(())
}

/// Writes `contents` to `path` so that the file either does not exist
/// under that name or is complete and on disk.
pub(crate) fn write_whole(path: &Path, contents: &str) -> Result<(), Error> {
    config::replace_file(path, contents.as_bytes()).map_err(|source| Error::InstallIdentity {
        path: path.to_path_buf(),
        source,
    })
}

/// Writes a private key so that it is never readable by anyone but the
/// owner, even for a moment, and even if a file with wider permissions
/// already exists at `path`.
///
/// Opening the existing file with mode `0600` would not be enough: that
/// mode only applies when a file is *created*, so an existing `0644` key
/// file would keep its permissions with the new key inside. Instead the key
/// goes into a brand-new `0600` file next to it, which is then renamed over
/// `path`. The rename also means that a process which already had the old
/// file open never sees the new key.
pub fn write_secret(path: &Path, contents: &str) -> Result<(), Error> {
    let wrap = |source| Error::WriteSecret {
        path: path.to_path_buf(),
        source,
    };

    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let tmp_path = with_suffix(path, ".tmp");
        // Left over if a previous write was interrupted.
        let _ = std::fs::remove_file(&tmp_path);

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(wrap)?;
        file.write_all(contents.as_bytes()).map_err(wrap)?;
        file.sync_all().map_err(wrap)?;
        std::fs::rename(&tmp_path, path).map_err(wrap)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents).map_err(wrap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_of(pair: &PemPair) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pair.cert_pem.as_bytes()).unwrap()
    }

    fn fresh() -> Validity {
        Validity::starting_now(DEFAULT_CERT_LIFETIME)
    }

    /// A validity that began `age` ago and lasts `lifetime` in all.
    fn aged(age: Duration, lifetime: Duration) -> Validity {
        let not_before = SystemTime::now() - age;
        Validity {
            not_before,
            not_after: not_before + lifetime,
        }
    }

    #[test]
    fn ca_cert_is_self_signed_pem() {
        let ca = generate_ca().unwrap();
        assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(ca.key_pem.contains("PRIVATE KEY"));
    }

    #[test]
    fn ca_may_only_sign_leaf_certificates() {
        let ca = generate_ca().unwrap();
        let der = der_of(&ca);
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let constraints = cert.basic_constraints().unwrap().unwrap().value;
        assert!(constraints.ca);
        assert_eq!(constraints.path_len_constraint, Some(0));
    }

    #[test]
    fn ca_is_valid_for_ten_years() {
        let ca = generate_ca().unwrap();
        let info = cert_info(&der_of(&ca)).unwrap();
        let days = info.validity.days_left(SystemTime::now());
        assert!((3648..=3650).contains(&days), "{days} days");
    }

    #[test]
    fn issued_cert_carries_the_node_id() {
        let ca = generate_ca().unwrap();
        for role in [CertRole::Head, CertRole::Worker] {
            let node_id = Uuid::now_v7();
            let leaf = issue_node_cert(&ca, "node-1", node_id, role, fresh()).unwrap();
            assert_eq!(node_id_from_cert(&der_of(&leaf)).unwrap(), Some(node_id));
        }
    }

    #[test]
    fn issued_cert_is_valid_for_the_time_asked_and_no_longer() {
        let ca = generate_ca().unwrap();
        let validity = Validity::starting_now(30 * DAY);
        let leaf =
            issue_node_cert(&ca, "node-1", Uuid::now_v7(), CertRole::Worker, validity).unwrap();
        let info = cert_info(&der_of(&leaf)).unwrap();
        // Certificates hold whole seconds.
        let close = |a: SystemTime, b: SystemTime| {
            a.duration_since(b)
                .or_else(|_| b.duration_since(a))
                .unwrap()
                < Duration::from_secs(2)
        };
        assert!(close(info.validity.not_before, validity.not_before));
        assert!(close(info.validity.not_after, validity.not_after));
        assert!(info.validity.not_before < SystemTime::now());
    }

    #[test]
    fn ca_cert_carries_no_node_id() {
        let ca = generate_ca().unwrap();
        assert_eq!(node_id_from_cert(&der_of(&ca)).unwrap(), None);
    }

    #[test]
    fn info_of_garbage_is_an_error_not_a_panic() {
        assert!(matches!(
            cert_info(b"not a certificate"),
            Err(Error::ParseCert(_))
        ));
        assert!(matches!(cert_info(&[]), Err(Error::ParseCert(_))));
    }

    #[test]
    fn only_the_head_certificate_carries_the_head_name() {
        let ca = generate_ca().unwrap();
        let dns_names = |role| {
            let leaf = issue_node_cert(&ca, "node-1", Uuid::now_v7(), role, fresh()).unwrap();
            let der = der_of(&leaf);
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            let san = cert.subject_alternative_name().unwrap().unwrap();
            san.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some(dns.to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(dns_names(CertRole::Head), vec![HEAD_SAN.to_string()]);
        assert!(dns_names(CertRole::Worker).is_empty());
    }

    #[test]
    fn leaf_certificates_are_not_cas_and_only_a_heads_may_serve() {
        let ca = generate_ca().unwrap();
        for (role, server, client) in [
            (CertRole::Head, true, true),
            (CertRole::Worker, false, true),
        ] {
            let leaf = issue_node_cert(&ca, "node-1", Uuid::now_v7(), role, fresh()).unwrap();
            let der = der_of(&leaf);
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            assert!(!cert.basic_constraints().unwrap().unwrap().value.ca);
            let usage = cert.extended_key_usage().unwrap().unwrap().value;
            assert_eq!(usage.server_auth, server, "{role:?}");
            assert_eq!(usage.client_auth, client, "{role:?}");
            assert!(!usage.any);
            // And that is how they read back.
            let info = cert_info(&der).unwrap();
            assert_eq!(info.is_head, role == CertRole::Head, "{role:?}");
            assert!(info.client_auth, "{role:?}");
        }
    }

    #[test]
    fn issuing_refuses_an_unprintable_name() {
        let ca = generate_ca().unwrap();
        assert!(matches!(
            issue_node_cert(&ca, "bad name\n", Uuid::now_v7(), CertRole::Worker, fresh()),
            Err(Error::InvalidNodeName { .. })
        ));
    }

    #[test]
    fn issuing_refuses_a_ca_key_that_is_not_the_ca_certificates() {
        let ca = generate_ca().unwrap();
        let other = generate_ca().unwrap();
        let mixed = PemPair {
            cert_pem: ca.cert_pem,
            key_pem: other.key_pem,
        };
        assert!(matches!(
            issue_node_cert(&mixed, "node-1", Uuid::now_v7(), CertRole::Worker, fresh()),
            Err(Error::CaMismatch)
        ));
    }

    #[test]
    fn certificate_for_a_key_held_elsewhere_carries_that_key() {
        let ca = generate_ca().unwrap();
        let node_id = Uuid::now_v7();
        let (_key_pem, public_key) = generate_key().unwrap();
        let der = issue_node_cert_for_key(
            &ca,
            "worker-1",
            node_id,
            CertRole::Worker,
            fresh(),
            &public_key,
        )
        .unwrap();
        let info = cert_info(&der).unwrap();
        assert_eq!(info.node_id, Some(node_id));
        assert_eq!(info.public_key, public_key);
        // And it survives the trip to a file and back.
        let pem = cert_der_to_pem(&der);
        assert_eq!(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap(), der);
    }

    #[test]
    fn only_a_real_p256_point_is_accepted_as_a_public_key() {
        let (_, good) = generate_key().unwrap();
        assert!(check_public_key(&good).is_ok());

        let mut off_curve = good.clone();
        off_curve[64] ^= 1;
        for bad in [
            &[][..],
            &[0x04; 65][..],
            &good[..64],
            &off_curve[..],
            b"-----BEGIN PUBLIC KEY-----",
        ] {
            assert!(
                matches!(check_public_key(bad), Err(Error::InvalidPublicKey)),
                "{bad:02x?} should be refused"
            );
        }
        let ca = generate_ca().unwrap();
        assert!(issue_node_cert_for_key(
            &ca,
            "worker-1",
            Uuid::now_v7(),
            CertRole::Worker,
            fresh(),
            &off_curve
        )
        .is_err());
    }

    #[test]
    fn two_ca_calls_produce_different_keys() {
        let ca1 = generate_ca().unwrap();
        let ca2 = generate_ca().unwrap();
        assert_ne!(ca1.key_pem, ca2.key_pem);
    }

    #[test]
    fn renewal_falls_due_after_a_third_of_the_lifetime() {
        let now = SystemTime::now();
        let ninety_days = 90 * DAY;
        // (Not of age zero: that would begin a moment after `now`.)
        assert!(!aged(Duration::from_secs(1), ninety_days).renewal_due(now));
        assert!(!aged(29 * DAY, ninety_days).renewal_due(now));
        assert!(aged(31 * DAY, ninety_days).renewal_due(now));
        assert!(aged(89 * DAY, ninety_days).renewal_due(now));
        // Expired is, of course, due too.
        let expired = aged(91 * DAY, ninety_days);
        assert!(expired.renewal_due(now) && expired.expired(now));
        assert!(!aged(89 * DAY, ninety_days).expired(now));
        // So is one that is not valid yet: made when this machine's clock
        // was ahead, no other would accept it for as long as it was.
        let early = Validity::starting_now(ninety_days);
        assert!(early.renewal_due(now - 400 * DAY));
    }

    #[test]
    fn a_fresh_certificate_is_not_due_however_short_its_life() {
        // The hour by which certificates are back-dated must not make a
        // short-lived one look a third used on the day it is issued.
        let now = SystemTime::now();
        assert!(!Validity::starting_now(DAY).renewal_due(now));
        assert!(!Validity::starting_now(DEFAULT_CERT_LIFETIME).renewal_due(now));
    }

    #[test]
    fn days_left_counts_down_and_goes_negative() {
        let now = SystemTime::now();
        let in_days = |d: u32| Validity {
            not_before: now - DAY,
            not_after: now + d * DAY + Duration::from_secs(60),
        };
        assert_eq!(in_days(89).days_left(now), 89);
        assert_eq!(in_days(0).days_left(now), 0);
        let past = Validity {
            not_before: now - 10 * DAY,
            not_after: now - Duration::from_secs(60),
        };
        assert_eq!(past.days_left(now), -1);
    }

    // -- replacing the identity on disk ------------------------------

    struct Dir {
        dir: tempfile::TempDir,
        old: PemPair,
        new: PemPair,
    }

    impl Dir {
        /// A data directory holding the pair `old`, and a pair `new` to
        /// replace it with.
        fn new() -> Self {
            let ca = generate_ca().unwrap();
            let node_id = Uuid::now_v7();
            let issue =
                || issue_node_cert(&ca, "node-1", node_id, CertRole::Worker, fresh()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let old = issue();
            std::fs::write(config::node_cert_path(dir.path()), &old.cert_pem).unwrap();
            std::fs::write(config::node_key_path(dir.path()), &old.key_pem).unwrap();
            Self {
                dir,
                old,
                new: issue(),
            }
        }

        fn path(&self) -> &Path {
            self.dir.path()
        }

        fn on_disk(&self) -> (String, String) {
            (
                std::fs::read_to_string(config::node_cert_path(self.path())).unwrap(),
                std::fs::read_to_string(config::node_key_path(self.path())).unwrap(),
            )
        }

        fn assert_holds(&self, pair: &PemPair, when: &str) {
            let (cert, key) = self.on_disk();
            assert!(
                cert == pair.cert_pem && key == pair.key_pem,
                "wrong or mixed pair on disk {when}"
            );
            let mut names: Vec<_> = std::fs::read_dir(self.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            assert_eq!(names, ["node.crt", "node.key"], "leftovers {when}");
        }

        fn pending(&self, name: &str) -> PathBuf {
            self.path().join(name)
        }
    }

    #[test]
    fn install_replaces_both_files_and_leaves_nothing_else() {
        let d = Dir::new();
        install_identity(d.path(), &d.new).unwrap();
        d.assert_holds(&d.new, "after a complete install");
    }

    #[cfg(unix)]
    #[test]
    fn installed_key_is_owner_only() {
        let d = Dir::new();
        install_identity(d.path(), &d.new).unwrap();
        assert_eq!(mode_of(&config::node_key_path(d.path())), 0o600);
    }

    #[test]
    fn recovery_without_anything_pending_changes_nothing() {
        let d = Dir::new();
        recover_pending_identity(d.path()).unwrap();
        d.assert_holds(&d.old, "after a recovery with nothing to do");
    }

    #[test]
    fn a_pair_can_be_loaded_while_another_is_put_in_its_place() {
        // Regression test: whoever loaded it finished what the other was in
        // the middle of, and one of the two failed.
        let d = Dir::new();
        std::thread::scope(|threads| {
            let installing = threads.spawn(|| {
                for _ in 0..100 {
                    install_identity(d.path(), &d.new).unwrap();
                    install_identity(d.path(), &d.old).unwrap();
                }
            });
            while !installing.is_finished() {
                crate::tls::load_node_identity(d.path()).unwrap();
            }
        });
        d.assert_holds(&d.old, "after the last of them");
    }

    /// Every point at which `install_identity` can be cut short, each
    /// followed by the recovery that the next start performs. The node
    /// must end up with one whole pair every time.
    #[test]
    fn interrupted_install_ends_with_one_whole_pair_at_every_step() {
        // Cut while the new key was being written: only its temporary
        // file exists. The old pair stays.
        let d = Dir::new();
        std::fs::write(d.pending("node.key.next.tmp"), "half a k").unwrap();
        recover_pending_identity(d.path()).unwrap();
        d.assert_holds(&d.old, "after a cut during the key write");

        // Cut after the new key was written, before the certificate was.
        let d = Dir::new();
        std::fs::write(d.pending("node.key.next"), &d.new.key_pem).unwrap();
        recover_pending_identity(d.path()).unwrap();
        d.assert_holds(&d.old, "after a cut between key and certificate");

        // Cut after both were written, before either was put in place.
        let d = Dir::new();
        std::fs::write(d.pending("node.key.next"), &d.new.key_pem).unwrap();
        std::fs::write(d.pending("node.crt.next"), &d.new.cert_pem).unwrap();
        recover_pending_identity(d.path()).unwrap();
        d.assert_holds(&d.new, "after a cut before the renames");

        // Cut after the key was put in place, before the certificate was:
        // the moment at which the disk holds a mixed pair.
        let d = Dir::new();
        std::fs::write(config::node_key_path(d.path()), &d.new.key_pem).unwrap();
        std::fs::write(d.pending("node.crt.next"), &d.new.cert_pem).unwrap();
        recover_pending_identity(d.path()).unwrap();
        d.assert_holds(&d.new, "after a cut between the two renames");
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_creates_owner_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        write_secret(&path, "secret").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "secret");
        assert_eq!(mode_of(&path), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_tightens_an_existing_world_readable_file() {
        // Regression test: overwriting an existing key file used to keep
        // its old, wider permissions.
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_secret(&path, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(mode_of(&path), 0o600);
        assert!(!dir.path().join("node.key.tmp").exists());
    }
}
