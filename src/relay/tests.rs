//! Tests for [`super`]: the relay against a REAL nats-server with TLS and
//! AU3's accounts, and a scripted [`Outbox`] (the plan's `DbStub`).
//!
//! **THE BROKER IS AU6's, VERBATIM** (`yadgarhq/audit` `tests/broker/mod.rs`):
//! the image `yadgarhq/platform` vendors, `verify: true`, user `audit`
//! subscribing to the subject with `allow_responses`, and user `iam`
//! publishing it and subscribing only to `_INBOX_iam.>`. So a reply reaches
//! the relay only through `audit`'s response permission, as in production,
//! and a relay whose inbox prefix were not `_INBOX_iam` would get none.
//!
//! **THE RELAY'S CONNECTION IS BUILT THE PRODUCTION WAY**: through
//! `Invalidator::connect` with the credential and the TLS hop `main` reads.
//! It FAILS rather than skips without a container runtime, and every
//! container is removed on drop, a panic included.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use tokio_stream::StreamExt as _;

use super::*;
use crate::invalidate::Credentials;
use crate::pb::yadgar::audit::v1::{AuthKind, AuthOutcome};
use crate::service::tests::{everything, warnings, warnings_from_here};

const IMAGE: &str =
    "nats:2.14.6-alpine@sha256:ad7a43eb7e3337c3c38ce5d784d1461791f95f730f252d2b25eee699752a0ca3";
const READY: Duration = Duration::from_secs(60);
const AUDIT_PASSWORD: &str = "audit-pass-@/#";
const IAM_PASSWORD: &str = "iam-pass";
/// A documentation address (RFC 5737), the one the plan's criteria name.
const ADDRESS: &str = "198.51.100.7";
/// Short, so a test that waits out a timeout stays quick. `Settings` refuses
/// it at boot; the relay itself takes any value.
const TEST_TIMEOUT: Duration = Duration::from_secs(2);

static SEQUENCE: AtomicU32 = AtomicU32::new(0);

fn unique(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "iam-au8-{label}-{}-{nanos}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

/// AU3's two accounts (`yadgarhq/platform` #844), with iam's two existing
/// invalidation subjects beside the audit subject.
const CONFIG: &str = r#"port: 4222
tls {
  cert_file: "/certs/server.pem"
  key_file: "/certs/server-key.pem"
  ca_file: "/certs/ca.pem"
  verify: true
}
authorization {
  users: [
    {
      user: audit
      password: "audit-pass-@/#"
      permissions: {
        publish: { deny: [">"] }
        subscribe: { allow: ["yadgar.audit.auth.record"] }
        allow_responses: true
      }
    }
    {
      user: iam
      password: "iam-pass"
      permissions: {
        publish: { allow: ["yadgar.iam.credential.revoked", "yadgar.iam.user.teams-changed", "yadgar.audit.auth.record"] }
        subscribe: { allow: ["_INBOX_iam.>"] }
      }
    }
  ]
}
"#;

/// One nats-server, its authority and its files; all removed on drop.
struct Broker {
    name: String,
    port: u16,
    dir: PathBuf,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Broker {
    fn start() -> Self {
        let dir = std::env::temp_dir().join(unique("certs"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "iam AU8 broker test authority");
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .subject_alt_names
            .push(SanType::IpAddress([127, 0, 0, 1].into()));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).unwrap();
        std::fs::write(dir.join("server.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("server-key.pem"), key.serialize_pem()).unwrap();
        std::fs::write(dir.join("ca.pem"), issuer.pem()).unwrap();
        std::fs::write(dir.join("nats.conf"), CONFIG).unwrap();
        std::fs::write(dir.join("iam-password"), IAM_PASSWORD).unwrap();
        let name = unique("nats");
        let mut broker = Self {
            name,
            port: 0,
            dir,
            issuer,
        };
        // CREATE, COPY, START rather than a bind mount: the files are copied
        // into the container, so no host path is shared with it.
        let certs = format!("{}/.", broker.dir.display());
        let target = format!("{}:/certs", broker.name);
        for args in [
            vec![
                "create",
                "--name",
                &broker.name,
                "-p",
                "127.0.0.1::4222",
                IMAGE,
                "-c",
                "/certs/nats.conf",
            ],
            vec!["cp", &certs, &target],
            vec!["start", &broker.name],
        ] {
            let out = Command::new("docker")
                .args(&args)
                .output()
                .unwrap_or_else(|e| {
                    panic!(
                        "docker could not be run ({e}). This suite stands a real nats-server up \
                     and FAILS rather than skips without one."
                    )
                });
            assert!(
                out.status.success(),
                "docker {} failed: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr)
            );
        }
        broker.port = broker.published_port();
        broker.wait_until_ready();
        broker
    }

    fn published_port(&self) -> u16 {
        let out = Command::new("docker")
            .args(["port", &self.name, "4222/tcp"])
            .output()
            .expect("docker port");
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .unwrap_or_else(|| panic!("no published port in {text:?}"))
    }

    fn log(&self) -> String {
        let out = Command::new("docker")
            .args(["logs", &self.name])
            .output()
            .expect("docker logs");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn wait_until_ready(&self) {
        let deadline = Instant::now() + READY;
        while !self.log().contains("Server is ready") {
            assert!(
                Instant::now() < deadline,
                "nats-server never became ready:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn url(&self) -> String {
        format!("nats://localhost:{}", self.port)
    }

    fn leaf(&self, name: &str) -> (PathBuf, PathBuf) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let (c, k) = (
            self.dir.join(format!("{name}.pem")),
            self.dir.join(format!("{name}-key.pem")),
        );
        std::fs::write(&c, cert.pem()).unwrap();
        std::fs::write(&k, key.serialize_pem()).unwrap();
        (c, k)
    }

    /// iam's broker hop, built exactly as `main` builds it: the credential,
    /// the TLS hop `invalidate::transport::broker_tls` reads, and
    /// `Invalidator::connect`.
    async fn iam(&self) -> Invalidator {
        let (cert, key) = self.leaf("iam");
        let vars = [
            ("NATS_TLS_ENABLED", "1".to_string()),
            (
                "NATS_TLS_CA_FILE",
                self.dir.join("ca.pem").display().to_string(),
            ),
            ("NATS_TLS_CLIENT_CERT_FILE", cert.display().to_string()),
            ("NATS_TLS_CLIENT_KEY_FILE", key.display().to_string()),
        ];
        let tls = crate::invalidate::transport::broker_tls(&|k: &str| {
            vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
        })
        .expect("the test hop is a valid configuration");
        let credentials = Credentials {
            user: "iam".into(),
            password: IAM_PASSWORD.into(),
            password_file: self.dir.join("iam-password"),
        };
        let invalidator = Invalidator::connect(Some(&self.url()), Some(credentials), tls).await;
        assert!(invalidator.broker().is_some(), "iam reached the broker");
        invalidator
    }

    /// The `audit` side: a connection as user `audit`.
    async fn audit(&self) -> async_nats::Client {
        let (cert, key) = self.leaf("audit");
        async_nats::ConnectOptions::with_user_and_password("audit".into(), AUDIT_PASSWORD.into())
            .require_tls(true)
            .add_root_certificates(self.dir.join("ca.pem"))
            .add_client_certificate(cert, key)
            .connect(self.url())
            .await
            .expect("audit connects")
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// How the test's `audit` responder answers the n-th request (from 0).
#[derive(Clone, Copy)]
enum Answer {
    /// Reply with the event's id.
    Echo,
    /// Never reply.
    Silent,
    /// Reply with another id.
    OtherId,
    /// Reply with the event's id after this long.
    After(Duration),
}

/// What the responder saw: each request's payload and reply subject.
#[derive(Default)]
struct Seen {
    payloads: Vec<AuthEvent>,
    replies: Vec<String>,
}

/// Serve the subject in queue group `audit`, answering request n with
/// `script(n)`.
async fn responder(
    broker: &Broker,
    script: impl Fn(usize) -> Answer + Send + 'static,
) -> Arc<Mutex<Seen>> {
    let client = broker.audit().await;
    let mut subscription = client
        .queue_subscribe(SUBJECT, "audit".into())
        .await
        .expect("audit subscribes");
    client.flush().await.expect("the subscription is in place");
    let seen = Arc::new(Mutex::new(Seen::default()));
    let log = seen.clone();
    tokio::spawn(async move {
        let mut n = 0;
        while let Some(message) = subscription.next().await {
            let event = AuthEvent::decode(message.payload.clone()).expect("a request decodes");
            let reply = message
                .reply
                .clone()
                .expect("a request has a reply subject");
            {
                let mut log = log.lock().unwrap();
                log.payloads.push(event.clone());
                log.replies.push(reply.to_string());
            }
            let id = match script(n) {
                Answer::Echo => Some(event.id),
                Answer::Silent => None,
                Answer::OtherId => Some(event_id(999)),
                Answer::After(wait) => {
                    tokio::time::sleep(wait).await;
                    Some(event.id)
                }
            };
            n += 1;
            if let Some(id) = id {
                let body = RecordAuthEventResponse { id }.encode_to_vec();
                client.publish(reply, body.into()).await.expect("reply");
                client.flush().await.expect("the reply is sent");
            }
        }
    });
    seen
}

/// Wait until `audit`'s responder answers on this iam connection.
///
/// **A RESPONDER STARTED AFTER THE IAM CONNECTION IS NOT AT ONCE VISIBLE TO
/// IT**: measured on a loaded host, the first request after [`responder`]
/// returned still got no responders now and then (in 3 of 4 full runs). The
/// probe is an empty event, so only an `Echo` responder fits.
async fn until_answered(invalidator: &Invalidator) {
    let client = invalidator.broker().expect("a connected broker");
    let deadline = Instant::now() + READY;
    while client
        .request(SUBJECT, AuthEvent::default().encode_to_vec().into())
        .await
        .is_err()
    {
        assert!(Instant::now() < deadline, "the responder never answered");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The scripted `iam-db` outbox. Every claim answers the same rows: nothing
/// is acked away in the stub. A [`Stub::scripted`] stub answers its queue
/// first, one entry a claim; [`Stub::failing_acks`] answers the next acks with
/// those codes.
#[derive(Default)]
struct Script {
    claim: Mutex<Option<db::ClaimAuthEventsResponse>>,
    queue: Mutex<VecDeque<Result<db::ClaimAuthEventsResponse, tonic::Code>>>,
    ack_fails: Mutex<VecDeque<tonic::Code>>,
    claimed: Mutex<Vec<(u32, Duration)>>,
    acks: Mutex<Vec<(String, Vec<String>)>>,
}

#[derive(Clone, Default)]
struct Stub(Arc<Script>);

impl Stub {
    fn claiming(claim: db::ClaimAuthEventsResponse) -> Self {
        let stub = Self::default();
        *stub.0.claim.lock().unwrap() = Some(claim);
        stub
    }

    fn scripted(
        queue: impl IntoIterator<Item = Result<db::ClaimAuthEventsResponse, tonic::Code>>,
    ) -> Self {
        let stub = Self::default();
        stub.0.queue.lock().unwrap().extend(queue);
        stub
    }

    fn failing_acks(self, codes: impl IntoIterator<Item = tonic::Code>) -> Self {
        self.0.ack_fails.lock().unwrap().extend(codes);
        self
    }

    fn claims(&self) -> usize {
        self.0.claimed.lock().unwrap().len()
    }

    fn acks(&self) -> Vec<(String, Vec<String>)> {
        self.0.acks.lock().unwrap().clone()
    }
}

impl Outbox for Stub {
    async fn claim(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<db::ClaimAuthEventsResponse, Status> {
        self.0.claimed.lock().unwrap().push((limit, lease));
        if let Some(next) = self.0.queue.lock().unwrap().pop_front() {
            return next.map_err(|code| Status::new(code, "scripted"));
        }
        Ok(self.0.claim.lock().unwrap().clone().unwrap_or_default())
    }

    async fn ack(&self, claim_id: String, ids: Vec<String>) -> Result<u32, Status> {
        let n = ids.len() as u32;
        self.0.acks.lock().unwrap().push((claim_id, ids));
        if let Some(code) = self.0.ack_fails.lock().unwrap().pop_front() {
            return Err(Status::new(code, "scripted"));
        }
        Ok(n)
    }
}

const CLAIM_ID: &str = "yadgar:auth-claim:01920000-0000-7000-8000-00000000c1a1";

fn event_id(n: u32) -> String {
    format!("yadgar:auth-event:01920000-0000-7000-8000-{n:012}")
}

fn event(n: u32, address: Option<&str>) -> AuthEvent {
    AuthEvent {
        id: event_id(n),
        occurred_at: Some(prost_types::Timestamp {
            seconds: 1_766_800_000 + i64::from(n),
            nanos: 0,
        }),
        kind: AuthKind::Login as i32,
        outcome: AuthOutcome::Failure as i32,
        self_asserted_user_id: None,
        source_addr: address.map(str::to_string),
    }
}

fn claim_of(events: Vec<AuthEvent>, pending: u64) -> db::ClaimAuthEventsResponse {
    db::ClaimAuthEventsResponse {
        claim_id: CLAIM_ID.into(),
        events,
        pending,
    }
}

/// One success with the address, one failure with none, one with an IPv6
/// address.
fn three() -> Vec<AuthEvent> {
    let mut success = event(1, Some(ADDRESS));
    success.outcome = AuthOutcome::Success as i32;
    success.self_asserted_user_id = Some("yadgar:user:1".into());
    vec![success, event(2, None), event(3, Some("2001:db8::1"))]
}

fn relay_of(stub: &Stub, invalidator: Invalidator) -> Relay<Stub> {
    Relay::new(stub.clone(), invalidator, TEST_TIMEOUT)
}

fn acked(ids: &[u32]) -> Vec<(String, Vec<String>)> {
    vec![(
        CLAIM_ID.to_string(),
        ids.iter().copied().map(event_id).collect(),
    )]
}

/// Each request carries its claimed event unchanged (an absent address stays
/// absent), and the ack names the claim and every answered id; when only two
/// answer, the ack holds only those two.
///
/// MUTATIONS THAT REDDEN: every claimed id acked whatever answered (the
/// second half); the address defaulted to `""`.
#[tokio::test]
async fn every_answered_event_is_acked_under_its_claim() {
    let broker = Broker::start();
    let seen = responder(&broker, |_| Answer::Echo).await;
    let stub = Stub::claiming(claim_of(three(), 3));
    let passed = relay_of(&stub, broker.iam().await)
        .pass()
        .await
        .expect("a pass");

    assert_eq!(passed.stop, Stop::Drained);
    assert_eq!(seen.lock().unwrap().payloads, three(), "unchanged");
    assert_eq!(seen.lock().unwrap().payloads[1].source_addr, None);
    assert_eq!(stub.acks(), acked(&[1, 2, 3]));
    assert_eq!(stub.0.claimed.lock().unwrap()[0], (CLAIM_LIMIT, LEASE));

    let broker = Broker::start();
    let _seen = responder(
        &broker,
        |n| if n < 2 { Answer::Echo } else { Answer::Silent },
    )
    .await;
    let stub = Stub::claiming(claim_of(three(), 3));
    relay_of(&stub, broker.iam().await).pass().await;
    assert_eq!(stub.acks(), acked(&[1, 2]));
}

/// With no responder the relay acks nothing, warns without any address, and
/// claims again on the next poll.
///
/// MUTATION THAT REDDENS: a row acked on a missing reply.
#[tokio::test]
async fn no_responder_acks_nothing_and_claims_again() {
    let broker = Broker::start();
    let invalidator = broker.iam().await;
    warnings_from_here();
    let stub = Stub::claiming(claim_of(three(), 3));
    let passed = relay_of(&stub, invalidator.clone()).pass().await;

    assert_eq!(passed.expect("a pass").stop, Stop::NoResponders);
    assert!(stub.acks().is_empty(), "no ack call at all");
    assert!(
        warnings()
            .iter()
            .any(|w| w.contains("stopped this pass early")),
        "a warning: {:?}",
        warnings()
    );
    for line in everything() {
        assert!(
            !line.contains(ADDRESS),
            "a log line carries the address: {line}"
        );
    }

    let stub = Stub::claiming(claim_of(three(), 3));
    let looping = tokio::spawn(relay_of(&stub, invalidator).run(Duration::from_secs(1)));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    looping.abort();
    assert!(stub.claims() >= 2, "claimed again: {}", stub.claims());
    assert!(stub.acks().is_empty());
}

/// A run of failing passes warns once, not on every poll; the first pass that
/// drains after it writes one INFO line (the review of #230).
///
/// MUTATION THAT REDDENS: the limiter removed, so every pass warns.
#[tokio::test]
async fn a_failing_run_warns_once_and_recovery_logs_once() {
    let broker = Broker::start();
    let invalidator = broker.iam().await;
    warnings_from_here();
    let stub = Stub::claiming(claim_of(three(), 3));
    let relay = relay_of(&stub, invalidator.clone());
    for _ in 0..5 {
        assert_eq!(relay.pass().await.expect("a pass").stop, Stop::NoResponders);
    }
    let early = |w: &String| w.contains("stopped this pass early");
    assert_eq!(
        warnings().iter().filter(|w| early(w)).count(),
        1,
        "{:?}",
        warnings()
    );
    let infos = |lines: Vec<String>| {
        lines
            .into_iter()
            .filter(|l| l.starts_with("INFO") && l.contains("drained its claim again"))
            .count()
    };
    assert_eq!(infos(everything()), 0);

    let _seen = responder(&broker, |_| Answer::Echo).await;
    until_answered(&invalidator).await;
    assert_eq!(relay.pass().await.expect("a pass").stop, Stop::Drained);
    assert_eq!(infos(everything()), 1, "{:?}", everything());
    assert_eq!(relay.pass().await.expect("a pass").stop, Stop::Drained);
    assert_eq!(infos(everything()), 1, "recovery logs once");
}

/// Lines at `level` whose text holds `needle`, in this thread since
/// [`warnings_from_here`].
fn lines_at(level: &str, needle: &str) -> usize {
    everything()
        .iter()
        .filter(|l| l.starts_with(level) && l.contains(needle))
        .count()
}

/// The limiter on its own clock: WARN at the first failure, quiet inside the
/// window, WARN with the pass count once the window has passed, and a fresh
/// run after a recovery. A recovery with no WARN before it is not one.
///
/// MUTATIONS THAT REDDEN: the count not reset on a WARN; a recovery that
/// reports a run it did not warn about.
#[test]
fn the_limiter_warns_once_a_window_and_counts_the_passes() {
    let t0 = Instant::now();
    let mut limiter = Limiter::default();
    assert!(!limiter.recovered(), "no run, so no recovery");
    assert!(matches!(limiter.failed_at(t0), Verdict::Warn(1)));
    assert!(matches!(
        limiter.failed_at(t0 + Duration::from_secs(1)),
        Verdict::Quiet
    ));
    assert!(matches!(
        limiter.failed_at(t0 + Duration::from_secs(2)),
        Verdict::Quiet
    ));
    assert!(matches!(
        limiter.failed_at(t0 + WARN_EVERY),
        Verdict::Warn(3)
    ));
    assert!(matches!(
        limiter.failed_at(t0 + WARN_EVERY + Duration::from_secs(1)),
        Verdict::Quiet
    ));
    assert!(limiter.recovered());
    assert!(!limiter.recovered(), "recovery logs once");
    assert!(matches!(
        limiter.failed_at(t0 + WARN_EVERY),
        Verdict::Warn(1)
    ));
    // A clock read before the last WARN does not panic and stays quiet.
    assert!(matches!(limiter.failed_at(t0), Verdict::Quiet));
}

/// An empty claim between failing passes is no recovery: the leased rows
/// only wait. Only a pass that drains a claim with rows in it ends the run.
///
/// MUTATION THAT REDDENS: an empty claim counted as a drained one.
#[tokio::test]
async fn an_empty_claim_does_not_end_a_failing_run() {
    let broker = Broker::start();
    let invalidator = broker.iam().await;
    warnings_from_here();
    let rows = || Ok(claim_of(three(), 3));
    let empty = || Ok(claim_of(vec![], 3));
    let stub = Stub::scripted([rows(), empty(), empty(), rows(), empty(), rows()]);
    let relay = relay_of(&stub, invalidator.clone());
    for _ in 0..5 {
        relay.pass().await;
    }
    assert_eq!(
        lines_at("WARN", "stopped this pass early"),
        1,
        "{:?}",
        warnings()
    );
    assert_eq!(
        lines_at("INFO", "drained its claim again"),
        0,
        "{:?}",
        warnings()
    );

    let _seen = responder(&broker, |_| Answer::Echo).await;
    until_answered(&invalidator).await;
    assert_eq!(relay.pass().await.expect("a pass").stop, Stop::Drained);
    assert_eq!(
        lines_at("INFO", "drained its claim again"),
        1,
        "{:?}",
        warnings()
    );
}

/// `iam-db` down: a failing `ClaimAuthEvents` warns once, not on every poll,
/// and the first claim that answers writes one INFO line.
///
/// MUTATION THAT REDDENS: the claim limiter removed, so every poll warns.
#[tokio::test]
async fn a_failing_claim_warns_once_and_recovery_logs_once() {
    let broker = Broker::start();
    let invalidator = broker.iam().await;
    warnings_from_here();
    let down = || Err(tonic::Code::Unavailable);
    let stub = Stub::scripted([down(), down(), down(), down(), down()]);
    let relay = relay_of(&stub, invalidator);
    for _ in 0..5 {
        assert_eq!(relay.pass().await, None);
    }
    assert_eq!(
        lines_at("WARN", "ClaimAuthEvents failed"),
        1,
        "{:?}",
        warnings()
    );
    assert_eq!(lines_at("INFO", "ClaimAuthEvents answers again"), 0);

    relay.pass().await;
    relay.pass().await;
    assert_eq!(stub.claims(), 7);
    assert_eq!(
        lines_at("INFO", "ClaimAuthEvents answers again"),
        1,
        "{:?}",
        warnings()
    );
}

/// A failing `AckAuthEvents` warns once over a run of passes, and the first
/// ack that answers writes one INFO line.
///
/// MUTATION THAT REDDENS: the ack limiter removed, so every pass warns.
#[tokio::test]
async fn a_failing_ack_warns_once_and_recovery_logs_once() {
    let broker = Broker::start();
    let invalidator = broker.iam().await;
    let _seen = responder(&broker, |_| Answer::Echo).await;
    until_answered(&invalidator).await;
    warnings_from_here();
    let stub = Stub::claiming(claim_of(three(), 3)).failing_acks([tonic::Code::Unavailable; 4]);
    let relay = relay_of(&stub, invalidator);
    for _ in 0..4 {
        assert_eq!(relay.pass().await.expect("a pass").stop, Stop::Drained);
    }
    assert_eq!(
        lines_at("WARN", "AckAuthEvents failed"),
        1,
        "{:?}",
        warnings()
    );
    assert_eq!(lines_at("INFO", "AckAuthEvents answers again"), 0);

    relay.pass().await;
    relay.pass().await;
    assert_eq!(
        lines_at("INFO", "AckAuthEvents answers again"),
        1,
        "{:?}",
        warnings()
    );
}

/// No broker connection: the first pass warns, the next ones log at debug.
///
/// MUTATION THAT REDDENS: the connection limiter removed.
#[tokio::test]
async fn an_unconnected_broker_warns_once() {
    let invalidator = Invalidator::connect(None, None, None).await;
    warnings_from_here();
    let stub = Stub::claiming(claim_of(three(), 3));
    let relay = relay_of(&stub, invalidator);
    for _ in 0..5 {
        assert_eq!(relay.pass().await, None);
    }
    assert_eq!(
        lines_at("WARN", "broker is not connected yet"),
        1,
        "{:?}",
        warnings()
    );
    assert_eq!(stub.claims(), 0, "no claim without a broker");
}

/// A reply naming another id does not ack the event.
#[tokio::test]
async fn a_reply_with_another_id_is_not_acked() {
    let broker = Broker::start();
    let _seen = responder(&broker, |_| Answer::OtherId).await;
    let stub = Stub::claiming(claim_of(three(), 3));
    let passed = relay_of(&stub, broker.iam().await).pass().await;
    assert_eq!(passed.expect("a pass").stop, Stop::WrongReply);
    assert!(stub.acks().is_empty());
}

/// The pass stops at the first event with no reply: the third is never sent,
/// and only the first is acked (the head of the outbox blocks).
///
/// MUTATIONS THAT REDDEN: a row acked on a timeout; a pass that skips the
/// silent event and sends the next.
#[tokio::test]
async fn the_pass_stops_at_the_first_event_with_no_reply() {
    let broker = Broker::start();
    let seen = responder(
        &broker,
        |n| if n == 0 { Answer::Echo } else { Answer::Silent },
    )
    .await;
    let stub = Stub::claiming(claim_of(three(), 3));
    let passed = relay_of(&stub, broker.iam().await).pass().await;

    assert_eq!(passed.expect("a pass").stop, Stop::TimedOut);
    assert_eq!(seen.lock().unwrap().payloads.len(), 2, "no third request");
    assert_eq!(stub.acks(), acked(&[1]));
}

/// Under a 4 s lease and a responder that takes 1 s each, the pass sends at
/// most two requests (half the lease) and acks those that answered.
#[tokio::test]
async fn the_pass_stops_at_half_the_lease() {
    let broker = Broker::start();
    let seen = responder(&broker, |_| Answer::After(Duration::from_secs(1))).await;
    let events: Vec<AuthEvent> = (1..=5).map(|n| event(n, None)).collect();
    let stub = Stub::claiming(claim_of(events, 5));
    let mut relay = relay_of(&stub, broker.iam().await);
    relay.lease = Duration::from_secs(4);
    let passed = relay.pass().await.expect("a pass");

    let sent = seen.lock().unwrap().payloads.len();
    assert!(sent <= 2, "{sent} requests in a 4 s lease");
    assert_eq!(passed.stop, Stop::HalfLease);
    let answered: Vec<u32> = (1..=sent as u32).collect();
    assert_eq!(stub.acks(), acked(&answered));
}

/// The gauge carries `pending` from the claim answer.
#[tokio::test]
async fn the_pending_gauge_carries_the_claims_count() {
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let broker = Broker::start();
    let stub = Stub::claiming(claim_of(vec![], 7));
    relay_of(&stub, broker.iam().await).pass().await;

    let gauge = recorder
        .snapshotter()
        .snapshot()
        .into_vec()
        .into_iter()
        .find_map(|(key, _, _, value)| {
            (key.key().name() == "yadgar_auth_outbox_pending").then_some(value)
        });
    assert_eq!(
        gauge,
        Some(metrics_util::debugging::DebugValue::Gauge(7.0.into()))
    );
}

/// The reply subject starts with `_INBOX_iam.`, the only inbox AU3 lets iam
/// read.
#[tokio::test]
async fn the_reply_subject_is_under_the_iam_inbox() {
    let broker = Broker::start();
    let seen = responder(&broker, |_| Answer::Echo).await;
    let stub = Stub::claiming(claim_of(vec![event(1, None)], 1));
    relay_of(&stub, broker.iam().await).pass().await;
    let replies = seen.lock().unwrap().replies.clone();
    assert_eq!(replies.len(), 1);
    assert!(replies[0].starts_with("_INBOX_iam."), "{}", replies[0]);
}

fn env_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
    }
}

/// Each setting absent, empty or out of range refuses the boot naming the
/// variable and the chart key.
#[test]
fn each_relay_setting_is_required_and_bounded() {
    let both = [(POLL_ENV, "2"), (TIMEOUT_ENV, "20")];
    assert_eq!(
        Settings::from_lookup(env_of(&both)),
        Ok(Settings {
            poll: Duration::from_secs(2),
            timeout: Duration::from_secs(20),
        })
    );
    for (env, key) in [(POLL_ENV, POLL_CHART_KEY), (TIMEOUT_ENV, TIMEOUT_CHART_KEY)] {
        let without: Vec<(&str, &str)> = both.iter().copied().filter(|(k, _)| *k != env).collect();
        let refused = Settings::from_lookup(env_of(&without)).expect_err("absent");
        assert!(refused.contains(env) && refused.contains(key), "{refused}");
        let empty: Vec<(&str, &str)> = without.iter().copied().chain([(env, "")]).collect();
        let refused = Settings::from_lookup(env_of(&empty)).expect_err("empty");
        assert!(refused.contains(env), "{refused}");
    }
    for (env, bad) in [
        (POLL_ENV, "0"),
        (POLL_ENV, "61"),
        (TIMEOUT_ENV, "14"),
        (TIMEOUT_ENV, "61"),
        (TIMEOUT_ENV, "x"),
    ] {
        let pairs: Vec<(&str, &str)> = both
            .iter()
            .copied()
            .map(|(k, v)| if k == env { (k, bad) } else { (k, v) })
            .collect();
        let refused = Settings::from_lookup(env_of(&pairs)).expect_err(bad);
        assert!(refused.contains(env), "{refused}");
    }
}

/// The chart schema's bounds are the binary's: every value the schema admits
/// boots, and the first value past each end refuses. Without this, a range
/// widened on one side would render a value that crash-loops iam.
#[test]
fn the_chart_bounds_are_the_binarys_bounds() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("chart/values.schema.json");
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("the schema")).expect("JSON");
    let block = &schema["properties"]["authEvents"]["properties"];
    for (key, env) in [
        ("relayPollSeconds", POLL_ENV),
        ("relayRequestTimeoutSeconds", TIMEOUT_ENV),
    ] {
        let min = block[key]["minimum"].as_u64().expect("a minimum");
        let max = block[key]["maximum"].as_u64().expect("a maximum");
        for (value, boots) in [(min, true), (max, true), (min - 1, false), (max + 1, false)] {
            let value = value.to_string();
            let pairs: Vec<(&str, &str)> = [(POLL_ENV, "2"), (TIMEOUT_ENV, "20")]
                .into_iter()
                .map(|(k, v)| {
                    if k == env {
                        (k, value.as_str())
                    } else {
                        (k, v)
                    }
                })
                .collect();
            assert_eq!(
                Settings::from_lookup(env_of(&pairs)).is_ok(),
                boots,
                "{key} = {value}"
            );
        }
    }
}
