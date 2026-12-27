//! The authentication-outbox relay (audit AU8; ADR-1697, ADR-1698): iam
//! claims rows from `iam-db`'s `iam_auth_outbox`, sends each one to `audit`
//! as a core NATS request, and acks only the ids `audit` answered.
//!
//! **A ROW IS DELETED ONLY AFTER A REPLY.** `audit` replies only after
//! `audit-db` has stored the event, and refuses with no reply at all. So a
//! timeout, no responders, a reply naming another id or a reply that does not
//! decode keeps the row. The relay never acks on a missing reply. A row it
//! did not ack returns after its lease and is sent again; `audit-db` takes a
//! repeated id as a replay, so delivery is at least once.
//!
//! **ONE PASS STOPS AT THE FIRST SEND WITH NO VALID REPLY**, and also once
//! half the lease has passed, then acks what answered. The rest of the claim
//! returns after the lease. Order holds within one pass only: the next pass
//! claims the next unleased rows while the leased ones wait. Without the first
//! stop a refused event would be skipped and the rows after it sent out of
//! order inside the pass. Without the second, 100
//! events at a 20 s timeout outlast the lease, every replica claims the same
//! rows again, and none ever acks.
//!
//! **THE BROKER CONNECTION IS THE INVALIDATOR'S** (ADR-0885, ADR-0893): one
//! connection, one credential, one redial policy. Its inbox prefix is
//! `_INBOX_iam` (`invalidate::transport`), the one AU3's grant lets iam
//! subscribe to. With no broker configured the relay does not start, and with
//! the broker not yet reached a pass claims nothing.
//!
//! **NO ADDRESS, NO USER AND NO PAYLOAD IN ANY LOG LINE** (D72, #1247). The
//! relay logs counts and reasons only.

use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use prost::Message as _;
use tonic::transport::Channel;
use tonic::{Request, Status};
use yadgar_dial::Deadline;

use crate::invalidate::Invalidator;
use crate::pb::yadgar::audit::v1::{AuthEvent, RecordAuthEventResponse};
use crate::pb::yadgar::iamdb::v1 as db;
use crate::pb::yadgar::iamdb::v1::iam_db_service_client::IamDbServiceClient;

/// The subject `audit` serves in queue group `audit` (AU3, AU6).
pub const SUBJECT: &str = "yadgar.audit.auth.record";

/// The rows in the outbox after the latest claim, as `iam-db` counted them.
pub const PENDING: &str = "yadgar_auth_outbox_pending";

/// How long a claim holds its rows. A contract constant of the relay, not a
/// deployment knob: the half-lease stop and the request timeout's range are
/// both argued against it.
pub const LEASE: Duration = Duration::from_secs(120); // ADR-0569-EXCEPTION(CB): the audit plan's claim lease, a contract constant of the relay.

/// How many rows one claim takes.
pub const CLAIM_LIMIT: u32 = 100; // ADR-0569-EXCEPTION(CB): the audit plan's claim size, a contract constant of the relay.

/// How often a failing run may WARN again after its first WARN. The passes in
/// between log at `debug`; the pending gauge is the continuous signal.
pub const WARN_EVERY: Duration = Duration::from_secs(300); // ADR-0569-EXCEPTION(CB): the relay warning window the review of #230 set, a contract constant of the relay.

/// `authEvents.relayPollSeconds`: how often the relay claims.
pub const POLL_ENV: &str = "AUTH_EVENTS_RELAY_POLL_SECONDS";
pub const POLL_CHART_KEY: &str = "authEvents.relayPollSeconds";
/// `authEvents.relayRequestTimeoutSeconds`: how long one request waits for
/// `audit`'s reply. It starts above `audit`'s own `audit-db` ceiling (14).
pub const TIMEOUT_ENV: &str = "AUTH_EVENTS_RELAY_REQUEST_TIMEOUT_SECONDS";
pub const TIMEOUT_CHART_KEY: &str = "authEvents.relayRequestTimeoutSeconds";

/// The relay's two settings, read at boot with no compiled-in default
/// (ADR-0569).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub poll: Duration,
    pub timeout: Duration,
}

impl Settings {
    /// Read both from `lookup`. An absent, empty, non-numeric or out-of-range
    /// value refuses the boot naming the variable and its chart key. The
    /// ranges are the chart schema's: poll 1 to 60, timeout 15 to 60.
    ///
    /// # Errors
    ///
    /// A sentence naming the variable and the chart key.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        Ok(Self {
            poll: seconds(&lookup, POLL_ENV, POLL_CHART_KEY, 1, 60)?,
            timeout: seconds(&lookup, TIMEOUT_ENV, TIMEOUT_CHART_KEY, 15, 60)?,
        })
    }
}

fn seconds(
    lookup: &impl Fn(&str) -> Option<String>,
    env: &str,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Duration, String> {
    let raw = match lookup(env) {
        None => {
            return Err(format!(
                "{env} is NOT SET. It has no compiled-in default (ADR-0569). Set the chart's \
                 {key}."
            ))
        }
        Some(raw) if raw.is_empty() => {
            return Err(format!(
                "{env} is set but EMPTY. It has no compiled-in default (ADR-0569). Set the \
                 chart's {key}."
            ))
        }
        Some(raw) => raw,
    };
    raw.parse::<u64>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .map(Duration::from_secs)
        .ok_or_else(|| {
            format!(
                "{env} is {raw:?}, and it must be a whole number of seconds from {min} to {max}. \
                 Set the chart's {key}."
            )
        })
}

/// Where the relay claims and acks: `iam-db`'s outbox RPCs, behind a seam so
/// the relay's tests can script them.
pub trait Outbox: Send + Sync + 'static {
    fn claim(
        &self,
        limit: u32,
        lease: Duration,
    ) -> impl Future<Output = Result<db::ClaimAuthEventsResponse, Status>> + Send;

    fn ack(
        &self,
        claim_id: String,
        ids: Vec<String>,
    ) -> impl Future<Output = Result<u32, Status>> + Send;
}

/// The production [`Outbox`]: `iam-db` over the channel `main` dialled, each
/// call stamped with the hop's ceiling (ADR-1019; no caller deadline exists
/// for a background loop).
pub struct IamDbOutbox {
    channel: Channel,
    ceiling: Duration,
}

impl IamDbOutbox {
    pub fn new(channel: Channel, ceiling: Duration) -> Self {
        Self { channel, ceiling }
    }
}

impl Outbox for IamDbOutbox {
    async fn claim(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<db::ClaimAuthEventsResponse, Status> {
        let client = IamDbServiceClient::new(self.channel.clone());
        let request = Request::new(db::ClaimAuthEventsRequest {
            limit,
            lease_seconds: u32::try_from(lease.as_secs()).unwrap_or(u32::MAX),
        });
        Deadline::none()
            .call(self.ceiling, request, |r| async move {
                let mut client = client;
                client.claim_auth_events(r).await
            })
            .await
            .map(tonic::Response::into_inner)
    }

    async fn ack(&self, claim_id: String, ids: Vec<String>) -> Result<u32, Status> {
        let client = IamDbServiceClient::new(self.channel.clone());
        let request = Request::new(db::AckAuthEventsRequest { claim_id, ids });
        Deadline::none()
            .call(self.ceiling, request, |r| async move {
                let mut client = client;
                client.ack_auth_events(r).await
            })
            .await
            .map(|answered| answered.into_inner().deleted)
    }
}

/// Why a pass sent no further request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Every claimed event was answered.
    Drained,
    /// `audit` did not answer within the request timeout.
    TimedOut,
    /// Nobody serves the subject.
    NoResponders,
    /// The reply named another id, or did not decode.
    WrongReply,
    /// The request could not be sent.
    Failed,
    /// Half the lease had passed.
    HalfLease,
}

impl Stop {
    fn reason(self) -> &'static str {
        match self {
            Self::Drained => "drained",
            Self::TimedOut => "audit did not answer in time",
            Self::NoResponders => "nobody serves the subject",
            Self::WrongReply => "the reply was not this event's",
            Self::Failed => "the request could not be sent",
            Self::HalfLease => "half the lease has passed",
        }
    }
}

/// What one pass did. For the tests and the log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    pub claimed: usize,
    pub acked: usize,
    pub stop: Stop,
}

/// WARN or `debug` by the limiter's [`Verdict`]; the WARN carries `passes`.
macro_rules! limited {
    ($verdict:expr, $($line:tt)+) => {
        match $verdict {
            Verdict::Warn(passes) => tracing::warn!(passes, $($line)+),
            Verdict::Quiet => tracing::debug!($($line)+),
        }
    };
}

/// What a failing pass does with its log line.
enum Verdict {
    /// WARN, with the passes since the last WARN (this one included).
    Warn(u32),
    /// `debug`: a WARN was written within [`WARN_EVERY`].
    Quiet,
}

/// Rate limit for one failure state: WARN on the first pass of a run, then at
/// most once per [`WARN_EVERY`].
#[derive(Default)]
struct Limiter {
    last_warn: Option<Instant>,
    since_warn: u32,
}

impl Limiter {
    fn failed(&mut self) -> Verdict {
        self.failed_at(Instant::now())
    }

    /// [`Self::failed`] on a given clock, so a test needs no sleep.
    fn failed_at(&mut self, now: Instant) -> Verdict {
        self.since_warn = self.since_warn.saturating_add(1);
        match self.last_warn {
            Some(at) if now.saturating_duration_since(at) < WARN_EVERY => Verdict::Quiet,
            _ => {
                self.last_warn = Some(now);
                Verdict::Warn(std::mem::take(&mut self.since_warn))
            }
        }
    }

    /// End the run. `true` when it had written a WARN, so one INFO is due.
    fn recovered(&mut self) -> bool {
        let warned = self.last_warn.take().is_some();
        self.since_warn = 0;
        warned
    }
}

/// [`Limiter::failed`] under its lock.
fn note_failure(limiter: &Mutex<Limiter>) -> Verdict {
    limiter.lock().expect("limiter").failed()
}

/// [`Limiter::recovered`] under its lock.
fn note_recovery(limiter: &Mutex<Limiter>) -> bool {
    limiter.lock().expect("limiter").recovered()
}

/// The relay loop: one per replica.
pub struct Relay<O> {
    outbox: O,
    invalidator: Invalidator,
    timeout: Duration,
    lease: Duration,
    /// Passes that stopped early.
    stopping: Mutex<Limiter>,
    /// Passes with no broker connection.
    unconnected: Mutex<Limiter>,
    /// Failed `ClaimAuthEvents` calls (iam-db down or too old).
    claiming: Mutex<Limiter>,
    /// Failed `AckAuthEvents` calls.
    acking: Mutex<Limiter>,
}

impl<O: Outbox> Relay<O> {
    pub fn new(outbox: O, invalidator: Invalidator, timeout: Duration) -> Self {
        Self {
            outbox,
            invalidator,
            timeout,
            lease: LEASE,
            stopping: Mutex::default(),
            unconnected: Mutex::default(),
            claiming: Mutex::default(),
            acking: Mutex::default(),
        }
    }

    /// Claim, send, ack, every `poll`, for the life of the process.
    pub async fn run(self, poll: Duration) {
        let mut tick = tokio::time::interval(poll);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.pass().await;
        }
    }

    /// One claim, its requests in outbox order, and one ack of the ids that
    /// answered. `None` when no broker is connected or the claim failed.
    ///
    /// **EACH FAILURE STATE HAS ITS OWN [`Limiter`]**: a run of failing polls
    /// WARNs once, then once per [`WARN_EVERY`], and its end logs one INFO.
    pub async fn pass(&self) -> Option<Passed> {
        let Some(client) = self.invalidator.broker() else {
            limited!(
                note_failure(&self.unconnected),
                "the broker is not connected yet: the authentication outbox is not relayed"
            );
            return None;
        };
        if note_recovery(&self.unconnected) {
            tracing::info!("the broker is connected: the authentication outbox is relayed again");
        }
        let claim = match self.outbox.claim(CLAIM_LIMIT, self.lease).await {
            Ok(claim) => claim,
            Err(failed) => {
                limited!(
                    note_failure(&self.claiming),
                    code = ?failed.code(),
                    "ClaimAuthEvents failed: the authentication outbox is not relayed"
                );
                return None;
            }
        };
        if note_recovery(&self.claiming) {
            tracing::info!("ClaimAuthEvents answers again: the authentication outbox is relayed");
        }
        metrics::gauge!(PENDING).set(claim.pending as f64);
        let claimed = claim.events.len();
        let (answered, stop) = self.send_in_order(&client, claim.events).await;
        let acked = answered.len();
        if !answered.is_empty() {
            match self.outbox.ack(claim.claim_id, answered).await {
                Ok(_) if note_recovery(&self.acking) => {
                    tracing::info!("AckAuthEvents answers again");
                }
                Ok(_) => {}
                Err(failed) => limited!(
                    note_failure(&self.acking),
                    code = ?failed.code(),
                    acked,
                    "AckAuthEvents failed: the answered rows return after the lease and are \
                     sent again; audit-db takes them as replays"
                ),
            }
        }
        self.note_stop(claimed, acked, stop);
        Some(Passed {
            claimed,
            acked,
            stop,
        })
    }

    /// Log how the pass ended. **AN EMPTY CLAIM ENDS NO RUN**: after a pass
    /// that stopped early, the leased rows only wait, so the next polls claim
    /// nothing while `audit` may still be down.
    fn note_stop(&self, claimed: usize, acked: usize, stop: Stop) {
        if stop != Stop::Drained {
            limited!(
                note_failure(&self.stopping),
                claimed,
                acked,
                reason = stop.reason(),
                "the relay stopped this pass early; the rest of the claim returns after the lease"
            );
        } else if claimed > 0 && note_recovery(&self.stopping) {
            tracing::info!(claimed, acked, "the relay drained its claim again");
        }
    }

    /// Send each event in order. Stop at the first one with no valid reply,
    /// or once half the lease has passed. Answer the ids that were answered.
    async fn send_in_order(
        &self,
        client: &async_nats::Client,
        events: Vec<AuthEvent>,
    ) -> (Vec<String>, Stop) {
        let started = Instant::now();
        let mut answered = Vec::with_capacity(events.len());
        for event in events {
            if started.elapsed() >= self.lease / 2 {
                return (answered, Stop::HalfLease);
            }
            match self.send(client, &event).await {
                Ok(()) => answered.push(event.id),
                Err(stop) => return (answered, stop),
            }
        }
        (answered, Stop::Drained)
    }

    async fn send(&self, client: &async_nats::Client, event: &AuthEvent) -> Result<(), Stop> {
        let request = async_nats::Request::new()
            .payload(event.encode_to_vec().into())
            .timeout(Some(self.timeout));
        let reply = client
            .send_request(SUBJECT, request)
            .await
            .map_err(|failed| match failed.kind() {
                async_nats::RequestErrorKind::TimedOut => Stop::TimedOut,
                async_nats::RequestErrorKind::NoResponders => Stop::NoResponders,
                _ => Stop::Failed,
            })?;
        match RecordAuthEventResponse::decode(reply.payload) {
            Ok(stored) if stored.id == event.id => Ok(()),
            _ => Err(Stop::WrongReply),
        }
    }
}

/// Start the relay for this process, or say why it does not run.
///
/// **OFF WITH NO BROKER CONFIGURED**, and loud about it: every sign-in still
/// writes an outbox row, so with no relay `iam_auth_outbox` grows (D25).
pub fn spawn(settings: Settings, channel: Channel, ceiling: Duration, invalidator: Invalidator) {
    if !invalidator.is_configured() {
        tracing::warn!(
            "no broker configured: the authentication outbox is NOT relayed to audit, and \
             iam_auth_outbox grows until NATS_URL is set (D25, ADR-1697)"
        );
        return;
    }
    tracing::info!(
        poll_secs = settings.poll.as_secs(),
        request_timeout_secs = settings.timeout.as_secs(),
        lease_secs = LEASE.as_secs(),
        "relaying the authentication outbox to audit"
    );
    let relay = Relay::new(
        IamDbOutbox::new(channel, ceiling),
        invalidator,
        settings.timeout,
    );
    tokio::spawn(relay.run(settings.poll));
}

#[cfg(test)]
mod tests;
