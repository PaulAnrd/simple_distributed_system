//! Builds rustls configs for mutual TLS between agents, trusting only the
//! cluster's own self-issued CA (see [`crate::identity`]) — not the system
//! trust store. Every node presents a cert and every node verifies the
//! peer's cert; there is no anonymous or server-only-auth mode.

use std::path::Path;
use std::sync::{Arc, OnceLock, PoisonError};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use uuid::Uuid;

use crate::config;
use crate::error::Error;
use crate::identity::{self, Validity, HEAD_SAN};

/// The crypto backend every TLS configuration here is built with:
/// aws-lc-rs, restricted to one key exchange, X25519MLKEM768. It is handed
/// to rustls explicitly, so nothing depends on a process-wide default
/// having been installed.
///
/// X25519MLKEM768 is a hybrid: the session key is derived from both a
/// classical exchange (X25519) and a post-quantum one (ML-KEM-768), so
/// traffic recorded today stays confidential unless *both* are broken —
/// including by a quantum computer built later. It is the only group
/// offered or accepted, on both sides, rather than merely the preferred
/// one: every node runs this same code, so there is nobody to stay
/// compatible with, and with no classical-only group on offer there is
/// nothing for an attacker to downgrade a connection to.
///
/// This protects confidentiality. Authentication still rests on classical
/// signatures (ECDSA P-256 certificates), which is the usual state of the
/// art: forging one requires a quantum computer at the time of the
/// connection, not one built afterwards.
fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
            Arc::new(provider)
        })
        .clone()
}

/// The name every worker requires the head's certificate to carry — see
/// [`crate::identity::HEAD_SAN`] for why this is a constant rather than a
/// real hostname.
pub fn head_server_name() -> ServerName<'static> {
    ServerName::try_from(HEAD_SAN)
        .expect("HEAD_SAN is a fixed valid DNS-label constant")
        .to_owned()
}

pub struct Identity {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    /// The node identifier this certificate was issued for.
    pub node_id: Uuid,
    /// When this certificate is valid. Loading does not check it: a node
    /// must be able to load an expired certificate in order to replace it.
    pub validity: Validity,
    /// Whether it may be used to connect to a head; see
    /// [`identity::CertInfo::client_auth`].
    pub client_auth: bool,
}

/// Loads the certificate and key in `data_dir`, after finishing any
/// replacement of them that was cut short (see
/// [`identity::install_identity`]).
pub fn load_node_identity(data_dir: &Path) -> Result<Identity, Error> {
    let files = identity::identity_files(data_dir);
    let _held = files.lock().unwrap_or_else(PoisonError::into_inner);
    identity::recover_pending_identity(data_dir)?;
    load_identity(
        &config::node_cert_path(data_dir),
        &config::node_key_path(data_dir),
    )
}

/// Loads a certificate and its key. Fails if the certificate carries no
/// node identifier, which is the case for certificates issued before
/// identifiers were put in certificates: such a node could not be told
/// apart from any other, so it must be given a new certificate.
pub fn load_identity(cert_path: &Path, key_path: &Path) -> Result<Identity, Error> {
    let cert_chain = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let info = identity::cert_info(&cert_chain[0])?;
    let node_id = info.node_id.ok_or_else(|| Error::OwnCertWithoutNodeId {
        path: cert_path.to_path_buf(),
    })?;
    Ok(Identity {
        cert_chain,
        key,
        node_id,
        validity: info.validity,
        client_auth: info.client_auth,
    })
}

/// A certificate and key held in memory, in the form the TLS configuration
/// takes. Fails if the certificate carries no node identifier.
pub fn identity_from_pem(pair: &identity::PemPair) -> Result<Identity, Error> {
    let unusable = |e: &dyn std::fmt::Display| Error::ParseCert(e.to_string());
    let cert =
        CertificateDer::from_pem_slice(pair.cert_pem.as_bytes()).map_err(|e| unusable(&e))?;
    let key = PrivateKeyDer::from_pem_slice(pair.key_pem.as_bytes()).map_err(|e| unusable(&e))?;
    let info = identity::cert_info(&cert)?;
    Ok(Identity {
        node_id: info
            .node_id
            .ok_or_else(|| unusable(&"it carries no node id"))?,
        validity: info.validity,
        client_auth: info.client_auth,
        cert_chain: vec![cert],
        key,
    })
}

/// A trust store holding the one CA certificate in `ca_cert_pem`.
pub fn ca_root_store_from_pem(ca_cert_pem: &str) -> Result<RootCertStore, Error> {
    let cert = CertificateDer::from_pem_slice(ca_cert_pem.as_bytes())
        .map_err(|e| Error::ParseCert(e.to_string()))?;
    let mut store = RootCertStore::empty();
    store.add(cert).map_err(Error::Tls)?;
    Ok(store)
}

/// Loads the first certificate of a PEM file, in DER.
pub fn load_cert(path: &Path) -> Result<CertificateDer<'static>, Error> {
    Ok(load_certs(path)?.swap_remove(0))
}

/// A short fingerprint of the CA certificate in `data_dir`, if there is
/// one: what tells one cluster from another.
pub fn ca_fingerprint(data_dir: &Path) -> Option<String> {
    let der = load_cert(&config::ca_cert_path(data_dir)).ok()?;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
    Some(
        digest.as_ref()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

pub fn load_ca_root_store(ca_cert_path: &Path) -> Result<RootCertStore, Error> {
    let mut store = RootCertStore::empty();
    for cert in load_certs(ca_cert_path)? {
        store.add(cert).map_err(Error::Tls)?;
    }
    Ok(store)
}

/// Server-side config for the head's control-plane listener: requires and
/// verifies a client cert signed by the cluster CA, and presents the head's
/// own leaf cert in return.
pub fn server_config(
    identity: Identity,
    ca_roots: RootCertStore,
) -> Result<Arc<ServerConfig>, Error> {
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(ca_roots), crypto_provider())
            .build()
            .map_err(|e| Error::Tls(rustls::Error::General(e.to_string())))?;
    let config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(Error::Tls)?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(identity.cert_chain, identity.key)
        .map_err(Error::Tls)?;
    Ok(Arc::new(config))
}

/// Client-side config for a worker dialing the head: verifies the head's
/// cert against the cluster CA, and presents the worker's own leaf cert for
/// the head's `WebPkiClientVerifier` to check in return.
pub fn client_config(
    identity: Identity,
    ca_roots: RootCertStore,
) -> Result<Arc<ClientConfig>, Error> {
    let config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(Error::Tls)?
        .with_root_certificates(ca_roots)
        .with_client_auth_cert(identity.cert_chain, identity.key)
        .map_err(Error::Tls)?;
    Ok(Arc::new(config))
}

/// Checks that the head of this cluster would accept `cert` from a worker
/// right now: signed by the cluster CA, within its validity, and a client
/// certificate. A worker runs this on a renewed certificate *before*
/// putting it in place of the one that works.
pub fn verify_worker_cert(ca_roots: RootCertStore, cert: &CertificateDer<'_>) -> Result<(), Error> {
    use rustls::pki_types::UnixTime;

    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(ca_roots), crypto_provider())
            .build()
            .map_err(|e| Error::Tls(rustls::Error::General(e.to_string())))?;
    verifier
        .verify_client_cert(cert, &[], UnixTime::now())
        .map(|_| ())
        .map_err(Error::Tls)
}

/// Turns a PEM error into ours: a failure to read the file keeps its I/O
/// cause, anything else is a malformed file.
fn pem_error(what: &'static str, path: &Path, source: pem::Error) -> Error {
    match source {
        pem::Error::Io(source) => Error::ReadPem {
            what,
            path: path.to_path_buf(),
            source,
        },
        source => Error::ParsePem {
            what,
            path: path.to_path_buf(),
            source,
        },
    }
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certs: Vec<_> = CertificateDer::pem_file_iter(path)
        .map_err(|e| pem_error("certificate", path, e))?
        .collect::<Result<_, _>>()
        .map_err(|e| pem_error("certificate", path, e))?;
    if certs.is_empty() {
        return Err(Error::NoCertInPem {
            path: path.to_path_buf(),
        });
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, Error> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| match e {
        pem::Error::NoItemsFound => Error::NoKeyInPem {
            path: path.to_path_buf(),
        },
        e => pem_error("private key", path, e),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{generate_ca, issue_node_cert, CertRole, PemPair, DEFAULT_CERT_LIFETIME};
    use rustls::NamedGroup;
    use std::io::Write;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn write_pem_pair(dir: &Path, name: &str, pair: &PemPair) -> (PathBuf, PathBuf) {
        let cert_path = dir.join(format!("{name}.crt"));
        let key_path = dir.join(format!("{name}.key"));
        std::fs::File::create(&cert_path)
            .unwrap()
            .write_all(pair.cert_pem.as_bytes())
            .unwrap();
        std::fs::File::create(&key_path)
            .unwrap()
            .write_all(pair.key_pem.as_bytes())
            .unwrap();
        (cert_path, key_path)
    }

    /// One CA with a head and a worker certificate, written to a
    /// directory, as a real cluster would have them.
    struct Cluster {
        dir: tempfile::TempDir,
        ca: PemPair,
    }

    impl Cluster {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let ca = generate_ca().unwrap();
            write_pem_pair(dir.path(), "ca", &ca);
            Self { dir, ca }
        }

        fn roots(&self) -> RootCertStore {
            load_ca_root_store(&self.dir.path().join("ca.crt")).unwrap()
        }

        fn identity(&self, name: &str, role: CertRole) -> Identity {
            self.identity_valid(name, role, Validity::starting_now(DEFAULT_CERT_LIFETIME))
        }

        fn identity_valid(&self, name: &str, role: CertRole, validity: Validity) -> Identity {
            let pair = issue_node_cert(&self.ca, name, Uuid::now_v7(), role, validity).unwrap();
            let (cert, key) = write_pem_pair(self.dir.path(), name, &pair);
            load_identity(&cert, &key).unwrap()
        }

        fn head(&self) -> Arc<ServerConfig> {
            server_config(self.identity("head", CertRole::Head), self.roots()).unwrap()
        }

        fn worker(&self) -> Arc<ClientConfig> {
            client_config(self.identity("worker-1", CertRole::Worker), self.roots()).unwrap()
        }
    }

    /// Runs a TLS handshake between the two configurations over an
    /// in-memory pipe, the client asking for the head's name as a worker
    /// does. Returns whether each side accepted the other.
    async fn handshake(server: Arc<ServerConfig>, client: Arc<ClientConfig>) -> (bool, bool) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_side = async {
            let Ok(mut stream) = TlsAcceptor::from(server).accept(server_io).await else {
                return false;
            };
            // Exchange a byte each way so that both sides have processed
            // the other's certificate before the verdict is taken.
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.is_ok() && stream.write_all(b"s").await.is_ok()
        };
        let client_side = async {
            let Ok(mut stream) = TlsConnector::from(client)
                .connect(head_server_name(), client_io)
                .await
            else {
                return false;
            };
            let mut byte = [0u8; 1];
            stream.write_all(b"c").await.is_ok() && stream.read_exact(&mut byte).await.is_ok()
        };
        tokio::join!(server_side, client_side)
    }

    #[tokio::test]
    async fn worker_and_head_accept_each_other() {
        let cluster = Cluster::new();
        let server = server_config(cluster.identity("head", CertRole::Head), cluster.roots());
        let client = client_config(
            cluster.identity("worker-1", CertRole::Worker),
            cluster.roots(),
        );
        assert_eq!(
            handshake(server.unwrap(), client.unwrap()).await,
            (true, true)
        );
    }

    #[tokio::test]
    async fn a_worker_certificate_cannot_pose_as_the_head() {
        // Before certificates were tied to a role, every node's certificate
        // carried the same name and no usage restriction, so anyone holding
        // a worker's key could impersonate the head to the other workers.
        let cluster = Cluster::new();
        let fake_head = server_config(
            cluster.identity("worker-2", CertRole::Worker),
            cluster.roots(),
        );
        let client = client_config(
            cluster.identity("worker-1", CertRole::Worker),
            cluster.roots(),
        );
        let (_, client_accepted) = handshake(fake_head.unwrap(), client.unwrap()).await;
        assert!(!client_accepted);
    }

    #[tokio::test]
    async fn one_head_may_connect_to_another() {
        // As a standby head does to the head in charge. What it may do
        // once connected is for the head to decide, which knows it for a
        // head by its certificate.
        let cluster = Cluster::new();
        let server = server_config(cluster.identity("head", CertRole::Head), cluster.roots());
        let client = client_config(cluster.identity("head-2", CertRole::Head), cluster.roots());
        assert_eq!(
            handshake(server.unwrap(), client.unwrap()).await,
            (true, true)
        );
    }

    #[tokio::test]
    async fn certificates_of_another_cluster_are_refused_both_ways() {
        let ours = Cluster::new();
        let theirs = Cluster::new();

        // Their worker dials our head.
        let server = server_config(ours.identity("head", CertRole::Head), ours.roots());
        let client = client_config(theirs.identity("worker-1", CertRole::Worker), ours.roots());
        let (server_accepted, _) = handshake(server.unwrap(), client.unwrap()).await;
        assert!(!server_accepted);

        // Our worker dials their head.
        let server = server_config(theirs.identity("head", CertRole::Head), theirs.roots());
        let client = client_config(ours.identity("worker-1", CertRole::Worker), ours.roots());
        let (_, client_accepted) = handshake(server.unwrap(), client.unwrap()).await;
        assert!(!client_accepted);
    }

    #[test]
    fn identity_exposes_the_node_id_of_its_certificate() {
        let cluster = Cluster::new();
        let node_id = Uuid::now_v7();
        let validity = Validity::starting_now(DEFAULT_CERT_LIFETIME);
        let pair =
            issue_node_cert(&cluster.ca, "worker-1", node_id, CertRole::Worker, validity).unwrap();
        let (cert, key) = write_pem_pair(cluster.dir.path(), "w", &pair);
        let identity = load_identity(&cert, &key).unwrap();
        assert_eq!(identity.node_id, node_id);
        assert_eq!(identity.validity.days_left(SystemTime::now()), 89);
    }

    #[test]
    fn certificate_without_a_node_id_is_refused_with_a_remedy() {
        // The CA certificate stands in for a node certificate issued by an
        // earlier version: valid PEM, valid X.509, no node identifier.
        let cluster = Cluster::new();
        let (cert, key) = write_pem_pair(cluster.dir.path(), "old", &cluster.ca);
        match load_identity(&cert, &key) {
            Err(e @ Error::OwnCertWithoutNodeId { .. }) => {
                assert!(e.to_string().contains("clusterd cert issue"))
            }
            other => panic!("expected OwnCertWithoutNodeId, got {:?}", other.err()),
        }
    }

    #[test]
    fn missing_cert_file_gives_readable_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.crt");
        match load_certs(&missing) {
            Err(Error::ReadPem { what, .. }) => assert_eq!(what, "certificate"),
            other => panic!("expected ReadPem error, got {other:?}"),
        }
    }

    #[test]
    fn missing_key_file_gives_readable_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.key");
        match load_private_key(&missing) {
            Err(Error::ReadPem { what, .. }) => assert_eq!(what, "private key"),
            other => panic!("expected ReadPem error, got {other:?}"),
        }
    }

    #[test]
    fn empty_pem_file_gives_no_cert_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.crt");
        std::fs::File::create(&path).unwrap();
        assert!(matches!(load_certs(&path), Err(Error::NoCertInPem { .. })));
    }

    #[test]
    fn empty_key_file_gives_no_key_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.key");
        std::fs::File::create(&path).unwrap();
        assert!(matches!(
            load_private_key(&path),
            Err(Error::NoKeyInPem { .. })
        ));
    }

    #[test]
    fn truncated_pem_file_is_reported_as_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cut.crt");
        std::fs::write(&path, "-----BEGIN CERTIFICATE-----\nAAAA\n").unwrap();
        assert!(matches!(load_certs(&path), Err(Error::ParsePem { .. })));
    }

    /// A validity window given as offsets from now, in days.
    fn window(from_days: i64, to_days: i64) -> Validity {
        let at = |days: i64| {
            let offset = Duration::from_secs(days.unsigned_abs() * 24 * 60 * 60);
            if days >= 0 {
                SystemTime::now() + offset
            } else {
                SystemTime::now() - offset
            }
        };
        Validity {
            not_before: at(from_days),
            not_after: at(to_days),
        }
    }

    #[tokio::test]
    async fn key_exchange_is_the_post_quantum_hybrid() {
        use tokio::io::AsyncWriteExt;

        let cluster = Cluster::new();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server, client) =
            tokio::join!(TlsAcceptor::from(cluster.head()).accept(server_io), async {
                let mut stream = TlsConnector::from(cluster.worker())
                    .connect(head_server_name(), client_io)
                    .await?;
                stream.flush().await?;
                Ok::<_, std::io::Error>(stream)
            });
        for group in [
            server.unwrap().get_ref().1.negotiated_key_exchange_group(),
            client.unwrap().get_ref().1.negotiated_key_exchange_group(),
        ] {
            assert_eq!(group.map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
        }
    }

    #[tokio::test]
    async fn a_peer_offering_only_classical_key_exchange_is_refused() {
        // What a downgrade would need: one side settling for a key
        // exchange without the post-quantum half. Neither side does,
        // whichever of the two is the one that asks.
        let cluster = Cluster::new();
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let classical = Arc::new(classical);

        let identity = cluster.identity("worker-2", CertRole::Worker);
        let classical_client = ClientConfig::builder_with_provider(classical.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(cluster.roots())
            .with_client_auth_cert(identity.cert_chain, identity.key)
            .unwrap();
        assert_eq!(
            handshake(cluster.head(), Arc::new(classical_client)).await,
            (false, false)
        );

        let identity = cluster.identity("head-2", CertRole::Head);
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(cluster.roots()),
            classical.clone(),
        )
        .build()
        .unwrap();
        let classical_server = ServerConfig::builder_with_provider(classical)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(identity.cert_chain, identity.key)
            .unwrap();
        assert_eq!(
            handshake(Arc::new(classical_server), cluster.worker()).await,
            (false, false)
        );
    }

    #[tokio::test]
    async fn an_expired_certificate_is_refused_whichever_side_presents_it() {
        let cluster = Cluster::new();
        let expired = window(-100, -10);

        let stale_worker = client_config(
            cluster.identity_valid("worker-2", CertRole::Worker, expired),
            cluster.roots(),
        );
        let (server_accepted, _) = handshake(cluster.head(), stale_worker.unwrap()).await;
        assert!(!server_accepted);

        let stale_head = server_config(
            cluster.identity_valid("head-2", CertRole::Head, expired),
            cluster.roots(),
        );
        let (_, client_accepted) = handshake(stale_head.unwrap(), cluster.worker()).await;
        assert!(!client_accepted);
    }

    #[tokio::test]
    async fn a_certificate_that_is_not_valid_yet_is_refused() {
        let cluster = Cluster::new();
        let future_worker = client_config(
            cluster.identity_valid("worker-2", CertRole::Worker, window(10, 100)),
            cluster.roots(),
        );
        let (server_accepted, _) = handshake(cluster.head(), future_worker.unwrap()).await;
        assert!(!server_accepted);
    }

    #[test]
    fn loading_from_a_data_directory_finishes_an_interrupted_replacement() {
        let cluster = Cluster::new();
        let dir = tempfile::tempdir().unwrap();
        let node_id = Uuid::now_v7();
        let issue = |validity| {
            issue_node_cert(&cluster.ca, "worker-1", node_id, CertRole::Worker, validity).unwrap()
        };
        let old = issue(window(-60, 30));
        let new = issue(window(0, 90));
        std::fs::write(config::node_cert_path(dir.path()), &old.cert_pem).unwrap();
        // As a power cut between the two renames leaves it: the new key in
        // place, the new certificate still under its pending name.
        std::fs::write(config::node_key_path(dir.path()), &new.key_pem).unwrap();
        std::fs::write(dir.path().join("node.crt.next"), &new.cert_pem).unwrap();

        let identity = load_node_identity(dir.path()).unwrap();
        assert!(identity.validity.days_left(SystemTime::now()) >= 89);
        // And the pair is usable, which a mixed one is not.
        assert!(client_config(identity, cluster.roots()).is_ok());
    }
}
