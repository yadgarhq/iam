//! B-N3 (ledger 925, ADR-0852): the broker hop over TLS, against a REAL
//! nats-server rather than a configuration inspected in-process.
//!
//! **THE TWIN OF `gateway`'s OWN `tests/nats_tls.rs` (gateway#105, bb3ce96).**
//! The `Authority`/`Dir`/`Server` fixtures below are copied from it rather
//! than re-derived — the measurements that got the docker invocation, the
//! readiness wait and the five refusal alerts right took that PR several
//! rounds, and a second derivation risks getting one of them wrong in a new
//! way. What differs is `broker()`, which goes through THIS service's own
//! wiring — `yadgar_iam::invalidate::transport::broker_tls` and
//! `Invalidator::connect`, never `Broker::from_lookup` — and the oracle each
//! case reads, `Invalidator::is_publishing()` rather than
//! `invalidate::start`.
//!
//! **WHY A CONTAINER, AND WHY THIS TEST STARTS IT.** The property under test
//! is what a TLS verifier DOES with the material this service hands it, and
//! only a handshake shows that. A certificate minted per run does not exist
//! before the first step, and nats-server reads its certificate once at
//! startup — so each case mints its own authority with rcgen, writes it to a
//! fresh directory, and starts `nats-server` with `docker create`, `docker cp
//! <dir>/. <name>:/certs` and `docker start` (no bind mount, so it also runs
//! where the container shim refuses host mounts; B-N0 measured `-v`). The image is the one the
//! platform chart vendors, pinned by digest (D61).
//!
//! **IT FAILS RATHER THAN SKIPS WITHOUT DOCKER.** A suite that turns green on
//! a machine that cannot run it is coverage that is not there.
//!
//! **EVERY CONTAINER IS REMOVED ON DROP**, including on a panic, and every
//! name is unique per run.
//!
//! **WHAT EACH CASE KILLS.** `require_tls` is killed only by the cleartext
//! broker case: against a TLS broker async-nats upgrades whenever the SERVER
//! asks, so every other case stays green without it. `add_root_certificates`
//! is killed by the accepting case (no root, no trust).
//! `add_client_certificate` is killed by the accepting case too, because the
//! server runs `--tlsverify`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use yadgar_iam::invalidate::{transport, Invalidator};
use yadgar_iam::upstream;

/// The image `yadgarhq/platform` vendors (`nats-2.14.6.tgz`), by index digest
/// — the SAME one `gateway`'s own suite pins.
const IMAGE: &str =
    "nats:2.14.6-alpine@sha256:ad7a43eb7e3337c3c38ce5d784d1461791f95f730f252d2b25eee699752a0ca3";

/// How long a container may take to print `Server is ready`.
const READY: Duration = Duration::from_secs(60);

static SEQUENCE: AtomicU32 = AtomicU32::new(0);

fn unique(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_nanos();
    format!(
        "iam-nats-tls-{label}-{}-{nanos}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

/// An authority, and the PEM of what it signs.
struct Authority {
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Authority {
    fn new(name: &str) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name.push(DnType::CommonName, name);
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().expect("a key"))
            .expect("a self-signed authority");
        Self { issuer }
    }

    fn pem(&self) -> String {
        self.issuer.pem()
    }

    /// The broker's serving leaf. `localhost` AND `127.0.0.1`, because the
    /// client dials `nats://localhost:<port>` and verifies that name.
    fn server_leaf(&self) -> (String, String) {
        let key = KeyPair::generate().expect("a key");
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        params
            .subject_alt_names
            .push(SanType::IpAddress([127, 0, 0, 1].into()));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.distinguished_name.push(DnType::CommonName, "nats");
        let cert = params.signed_by(&key, &self.issuer).expect("a server leaf");
        (cert.pem(), key.serialize_pem())
    }

    /// A client leaf, as cert-manager issues `iam-client-tls`.
    fn client_leaf(&self) -> (String, String) {
        let key = KeyPair::generate().expect("a key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.distinguished_name.push(DnType::CommonName, "iam");
        let cert = params.signed_by(&key, &self.issuer).expect("a client leaf");
        (cert.pem(), key.serialize_pem())
    }
}

/// A directory of PEM files, deleted on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(unique("certs"));
        std::fs::create_dir_all(&path).expect("the certificate directory");
        Self(path)
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, contents).expect("a PEM file");
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One `nats-server` in a container, removed on drop.
struct Server {
    name: String,
    port: u16,
}

impl Server {
    /// `tls: None` serves cleartext. `Some(dir)` serves TLS from
    /// `dir/server.pem`, `dir/server-key.pem`, and VERIFIES clients against
    /// `dir/ca.pem` (`--tlsverify`, as B-N5 will run the platform broker).
    fn start(tls: Option<&Dir>) -> Self {
        Self::start_at(tls, None)
    }

    /// `start`, on a host port the CALLER chose — so a client can be told the
    /// address before anything listens on it (ledger 1420's late broker).
    /// `None` lets docker pick, which is what every other case wants.
    fn start_at(tls: Option<&Dir>, host_port: Option<u16>) -> Self {
        let name = unique("server");
        let publish = match host_port {
            Some(port) => format!("127.0.0.1:{port}:4222"),
            None => "127.0.0.1::4222".to_string(),
        };
        // Constructed before any docker call, so a container that was created
        // and then failed to start is still removed on drop.
        let mut server = Self { name, port: 0 };
        // CREATE, COPY, START rather than `run -v`: the files are copied into
        // the container, so no host path is shared with it (the workstation
        // shim refuses bind mounts; same as `src/relay/tests.rs`, 93cba02).
        let mut create = vec![
            "create".to_string(),
            "--name".to_string(),
            server.name.clone(),
            "-p".to_string(),
            publish,
            IMAGE.to_string(),
            "-p".to_string(),
            "4222".to_string(),
        ];
        if tls.is_some() {
            create.extend(
                [
                    "--tlsverify",
                    "--tlscert=/certs/server.pem",
                    "--tlskey=/certs/server-key.pem",
                    "--tlscacert=/certs/ca.pem",
                ]
                .map(String::from),
            );
        }
        let mut steps = vec![create];
        if let Some(dir) = tls {
            steps.push(vec![
                "cp".to_string(),
                format!("{}/.", dir.0.display()),
                format!("{}:/certs", server.name),
            ]);
        }
        steps.push(vec!["start".to_string(), server.name.clone()]);
        for args in steps {
            let out = Command::new("docker")
                .args(&args)
                .output()
                .unwrap_or_else(|e| {
                    panic!(
                        "docker could not be run ({e}). This suite stands a real nats-server up \
                         and FAILS rather than skips without one; install docker or run it \
                         where docker is."
                    )
                });
            assert!(
                out.status.success(),
                "docker {} failed: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr)
            );
        }
        server.port = server.published_port();
        server.wait_until_ready();
        server
    }

    fn published_port(&self) -> u16 {
        let out = Command::new("docker")
            .args(["port", &self.name, "4222/tcp"])
            .output()
            .expect("docker port");
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text.lines().next().unwrap_or_default();
        line.rsplit(':')
            .next()
            .and_then(|p| p.trim().parse().ok())
            .unwrap_or_else(|| panic!("no published port in {text:?}"))
    }

    fn wait_until_ready(&self) {
        let deadline = Instant::now() + READY;
        loop {
            let out = Command::new("docker")
                .args(["logs", &self.name])
                .output()
                .expect("docker logs");
            let log = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if log.contains("Server is ready") {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "nats-server never became ready:\n{log}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn url(&self) -> String {
        format!("nats://localhost:{}", self.port)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

/// The broker's transport as `main` resolves it: through
/// `transport::broker_tls`, from the same `NATS_TLS_*` variables the chart
/// renders — NEVER a sentinel `UpstreamTls` built by hand, which would prove
/// only that this test's own idea of the configuration connects.
fn broker_tls(ca: &Path, identity: Option<(&Path, &Path)>) -> upstream::UpstreamTls {
    let mut vars = vec![
        ("NATS_TLS_ENABLED".to_string(), "1".to_string()),
        ("NATS_TLS_CA_FILE".to_string(), ca.display().to_string()),
    ];
    if let Some((cert, key)) = identity {
        vars.push((
            "NATS_TLS_CLIENT_CERT_FILE".to_string(),
            cert.display().to_string(),
        ));
        vars.push((
            "NATS_TLS_CLIENT_KEY_FILE".to_string(),
            key.display().to_string(),
        ));
    }
    let lookup = move |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    transport::broker_tls(&lookup)
        .expect("a complete TLS configuration")
        .expect("the flag is set")
}

/// The platform's authority, the broker's leaf and iam's own leaf, as
/// cert-manager issues all three from `yadgar-internal-ca`.
struct Estate {
    dir: Dir,
    ca: PathBuf,
    client: PathBuf,
    client_key: PathBuf,
}

fn estate() -> Estate {
    let authority = Authority::new("yadgar-iam nats test authority");
    let dir = Dir::new();
    let ca = dir.write("ca.pem", &authority.pem());
    let (server, server_key) = authority.server_leaf();
    dir.write("server.pem", &server);
    dir.write("server-key.pem", &server_key);
    let (client, client_key) = authority.client_leaf();
    let client = dir.write("client.pem", &client);
    let client_key = dir.write("client-key.pem", &client_key);
    Estate {
        dir,
        ca,
        client,
        client_key,
    }
}

#[tokio::test]
async fn a_verifying_broker_accepts_iams_leaf_and_iam_publishes() {
    let estate = estate();
    let server = Server::start(Some(&estate.dir));
    let tls = broker_tls(&estate.ca, Some((&estate.client, &estate.client_key)));

    // THE SAME CONFIGURATION THROUGH THE PRODUCTION PATH:
    // `Invalidator::connect` dials, and `is_publishing` answers whether this
    // replica holds a live connection.
    let invalidator = Invalidator::connect(Some(&server.url()), None, Some(tls)).await;
    assert!(
        invalidator.is_publishing(),
        "a TLS broker that verified iam's leaf must leave this replica publishing"
    );
}

#[tokio::test]
async fn a_verifying_broker_refuses_iam_presenting_no_leaf() {
    let estate = estate();
    let server = Server::start(Some(&estate.dir));
    let tls = broker_tls(&estate.ca, None);

    let invalidator = Invalidator::connect(Some(&server.url()), None, Some(tls)).await;
    assert!(
        !invalidator.is_publishing(),
        "--tlsverify refuses a client with no certificate"
    );
}

#[tokio::test]
async fn a_verifying_broker_refuses_a_leaf_from_a_foreign_authority() {
    // THE CI TWIN OF THE B-N5 PROBE: a leaf that is well-formed, unexpired
    // and carries ClientAuth, from an authority the broker does not trust.
    let estate = estate();
    let server = Server::start(Some(&estate.dir));
    let (foreign, foreign_key) = Authority::new("a foreign authority").client_leaf();
    let foreign = estate.dir.write("foreign.pem", &foreign);
    let foreign_key = estate.dir.write("foreign-key.pem", &foreign_key);
    let tls = broker_tls(&estate.ca, Some((&foreign, &foreign_key)));

    let invalidator = Invalidator::connect(Some(&server.url()), None, Some(tls)).await;
    assert!(
        !invalidator.is_publishing(),
        "a foreign leaf must be refused by the broker"
    );
}

#[tokio::test]
async fn a_broker_signed_by_another_authority_is_refused_by_iam() {
    // CLIENT-SIDE VERIFICATION, with a trust store of ONE file: the broker's
    // leaf chains to `ca.pem`, and iam is handed a different authority. No
    // platform or public root may rescue the handshake.
    let estate = estate();
    let server = Server::start(Some(&estate.dir));
    let wrong = estate
        .dir
        .write("wrong-ca.pem", &Authority::new("the wrong authority").pem());
    let tls = broker_tls(&wrong, Some((&estate.client, &estate.client_key)));

    let invalidator = Invalidator::connect(Some(&server.url()), None, Some(tls)).await;
    assert!(
        !invalidator.is_publishing(),
        "a broker iam cannot verify must be refused client-side"
    );
}

#[tokio::test]
async fn tls_on_against_a_cleartext_broker_is_refused_rather_than_downgraded() {
    // THE ONLY CASE THAT KILLS A DROPPED `require_tls`. A cleartext server
    // never asks for TLS, so without it async-nats would happily connect in
    // the clear while the configuration says otherwise.
    let estate = estate();
    let server = Server::start(None);
    let tls = broker_tls(&estate.ca, Some((&estate.client, &estate.client_key)));

    let invalidator = Invalidator::connect(Some(&server.url()), None, Some(tls)).await;
    assert!(
        !invalidator.is_publishing(),
        "NATS_TLS_ENABLED=1 must never dial a broker in cleartext"
    );
}

/// A port nothing listens on yet, for a broker started LATER (ledger 1420).
///
/// Bound and released: the client is told this address while it refuses
/// connections, which is what a broker mid-roll looks like from `iam`.
fn vacant_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("a free port")
        .port()
}

/// How long an invalidation may take to arrive once the late broker is up:
/// one redial interval, plus a dial, plus a wide margin for a loaded runner.
const RECOVERY: Duration = Duration::from_secs(30);

/// LEDGER 1420, THE PB-3 INCIDENT AS A TEST: `iam` boots while the broker is
/// down, the broker comes up, and an invalidation must then ARRIVE at a
/// subscriber on that broker — the outcome, never `is_publishing()`.
///
/// **PUBLISHED THROUGH A CLONE TAKEN BEFORE THE BROKER EXISTED**, because
/// that is what `Iam::new` holds: a recovery visible only to the instance
/// that dialled would pass a test that published through it and deliver
/// nothing in production.
///
/// **IT PUBLISHES UNTIL ONE ARRIVES**, because a publish made before the
/// redial lands is dropped by design (the D72 TTL is its backstop). So the
/// assertion is not "the first publish arrives" but "publishing resumes".
async fn an_invalidation_arrives_once_a_late_broker_is_up(
    url: String,
    iam_tls: Option<upstream::UpstreamTls>,
    start: impl FnOnce() -> Server,
    subscriber: async_nats::ConnectOptions,
) {
    use tokio_stream::StreamExt;
    use yadgar_iam::invalidate::subject::CREDENTIAL_REVOKED;

    let invalidator = Invalidator::connect(Some(&url), None, iam_tls).await;
    assert!(
        !invalidator.is_publishing(),
        "nothing listens on {url} yet, so the boot dial must have failed"
    );
    let held = invalidator.clone();

    let server = start();
    let client = subscriber
        .connect(server.url())
        .await
        .expect("the test's own subscriber connects to the late broker");
    let mut revoked = client
        .subscribe(CREDENTIAL_REVOKED)
        .await
        .expect("subscribe");
    client
        .flush()
        .await
        .expect("the subscription reached the broker");

    let deadline = Instant::now() + RECOVERY;
    loop {
        held.credential_revoked("yadgar:user:late").await;
        if let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(250), revoked.next()).await
        {
            assert_eq!(&message.payload[..], b"yadgar:user:late");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "iam booted while the broker was down and published NOTHING to it within {RECOVERY:?} \
             of the broker coming up — the PB-3 state, where a failed first dial left the \
             process without a publisher until it was rolled"
        );
    }
}

#[tokio::test]
async fn iam_publishes_to_a_broker_that_was_down_when_it_booted() {
    let port = vacant_port();
    an_invalidation_arrives_once_a_late_broker_is_up(
        format!("nats://localhost:{port}"),
        None,
        || Server::start_at(None, Some(port)),
        async_nats::ConnectOptions::new(),
    )
    .await;
}

#[tokio::test]
async fn iam_publishes_over_tls_to_a_broker_that_was_down_when_it_booted() {
    // THE SAME RECOVERY THROUGH THE B-N3 HOP: the redial must rebuild the
    // TLS options exactly as the boot dial did, or this broker (`--tlsverify`)
    // refuses every redial and the case above alone would stay green.
    let estate = estate();
    let port = vacant_port();
    let subscriber = async_nats::ConnectOptions::new()
        .require_tls(true)
        .add_root_certificates(estate.ca.clone())
        .add_client_certificate(estate.client.clone(), estate.client_key.clone());
    an_invalidation_arrives_once_a_late_broker_is_up(
        format!("nats://localhost:{port}"),
        Some(broker_tls(
            &estate.ca,
            Some((&estate.client, &estate.client_key)),
        )),
        || Server::start_at(Some(&estate.dir), Some(port)),
        subscriber,
    )
    .await;
}
