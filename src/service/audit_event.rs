//! The authentication event (audit AU8; D94, ADR-1697, ADR-1698): what iam
//! records of every `Login` and `RedeemEnrolment`, and where.
//!
//! **A SUCCESS IS RECORDED BY THE MINT, A FAILURE HERE.** The success row is
//! written by `iam-db` in the credential's own transaction, from the draft
//! [`drafted`] puts on `CreateCredentialRequest.auth_event`, so no credential
//! exists without its record. Every other answer, except an `iam-db` outage,
//! records one `FAILURE` through `RecordAuthFailure`, before the RPC returns.
//!
//! **INSIDE THE FLOOR.** [`Iam::login_inner`] and [`Iam::redeem_inner`] run
//! inside `hold_until_floor` (`caller.rs`), so the failure record is paid
//! within the same response-time window as the success arm's mint. A refused
//! caller never reaches them: the ADR-0972 gate runs first and records
//! nothing, because its address is not the gateway's attribution.
//!
//! **THE ADDRESS GOES TO THE OUTBOX AND NOWHERE ELSE** (D72). No log line,
//! metric label, span field or `Call` record here names it, and
//! `service/tests/telemetry_boundary.rs` walks this crate's `src/` for one that does.

use std::net::IpAddr;

use super::*;

/// Counts every attributed address that failed the `AuthEvent` rule and was
/// recorded as absent. The gateway sends only `IpAddr` display text, so this
/// moving is a gateway defect (audit plan, Behaviour (`iam`)).
pub const ADDR_DROPPED: &str = "yadgar_auth_event_addr_dropped_total";

/// Counts every authentication failure that has no row: `iam-db` was
/// unavailable, or `RecordAuthFailure` failed (AQ5, ADR-1698). D25: a hole in
/// the trail must be loud.
pub const UNRECORDED: &str = "yadgar_auth_event_unrecorded_total";

/// A request that carries the gateway's attributed address.
pub(super) trait Attributed {
    fn address(&mut self) -> &mut Option<String>;
}

impl Attributed for LoginRequest {
    fn address(&mut self) -> &mut Option<String> {
        &mut self.source_addr
    }
}

impl Attributed for RedeemEnrolmentRequest {
    fn address(&mut self) -> &mut Option<String> {
        &mut self.source_addr
    }
}

/// The `AuthEvent` rule (audit plan, "Fields and bounds"): an IPv4 or IPv6
/// address in Rust `IpAddr` display form, so parsing and rendering it again
/// yields the same text. `iam-db` refuses anything else with
/// `INVALID_ARGUMENT`, and that refusal would cost the row.
pub fn well_formed(text: &str) -> bool {
    text.parse::<IpAddr>()
        .is_ok_and(|parsed| parsed.to_string() == text)
}

/// The draft `iam-db` records: `kind`, and the address or none. Always `Some`,
/// because an unset draft on `CreateCredential` means "write no row".
pub(super) fn drafted(kind: AuthKind, address: &Option<String>) -> Option<db::AuthEventDraft> {
    Some(db::AuthEventDraft {
        kind: kind as i32,
        source_addr: address.clone(),
    })
}

/// Check the address before any `iam-db` call. A value that fails the rule is
/// set to absent, so every arm after this one treats it as absent and a
/// malformed address cannot tell a right password from a wrong one by status.
fn checked(request: &mut impl Attributed, rpc: &'static str) {
    let slot = request.address();
    if slot.as_deref().is_some_and(|text| !well_formed(text)) {
        *slot = None;
        metrics::counter!(ADDR_DROPPED, "rpc" => rpc).increment(1);
        tracing::error!(
            rpc,
            "the gateway sent an attributed address that is not in IpAddr display form; \
             the authentication event records no address. This is a gateway defect"
        );
    }
}

impl Iam {
    /// `Login`, with its authentication event recorded (audit AU8). The work
    /// is [`Self::login_work`].
    pub(super) async fn login_inner(
        &self,
        mut req: Request<LoginRequest>,
        call: Call,
    ) -> Result<Response<LoginResponse>, Status> {
        let deadline = Deadline::of(&req);
        checked(req.get_mut(), "Login");
        let (id, draft) = (
            request_id_of(&req),
            drafted(AuthKind::Login, &req.get_ref().source_addr),
        );
        let answered = self.login_work(req, call).await;
        self.record_failure(deadline, id, draft, answered.as_ref().err())
            .await;
        answered
    }

    /// `RedeemEnrolment`, with its authentication event recorded (audit
    /// AU8). The work is [`Self::redeem_work`].
    pub(super) async fn redeem_inner(
        &self,
        mut req: Request<RedeemEnrolmentRequest>,
        call: Call,
    ) -> Result<Response<RedeemEnrolmentResponse>, Status> {
        let deadline = Deadline::of(&req);
        checked(req.get_mut(), "RedeemEnrolment");
        let (id, draft) = (
            request_id_of(&req),
            drafted(AuthKind::Enrol, &req.get_ref().source_addr),
        );
        let answered = self.redeem_work(req, call).await;
        self.record_failure(deadline, id, draft, answered.as_ref().err())
            .await;
        answered
    }

    /// Record one `FAILURE` for `refused`, or nothing for a success.
    ///
    /// **AN `iam-db` OUTAGE RECORDS NOTHING AND COUNTS ONE.** iam answers
    /// `UNAVAILABLE` only by relaying it from `iam-db`, and a write to the same
    /// store would fail too. Every other code, the label refusal and a cut-off
    /// included, is answered without the store's failure and is recorded.
    ///
    /// **THE ANSWER NEVER CHANGES** (AQ5 = a, ADR-1698). A failed record logs
    /// its code and counts one; the refusal the caller gets is the one the
    /// work decided. Bounded by the caller's deadline, as every `iam-db` call
    /// is (ADR-1019), so a spent deadline fails the record and counts one.
    async fn record_failure(
        &self,
        deadline: Deadline,
        request_id: String,
        draft: Option<db::AuthEventDraft>,
        refused: Option<&Status>,
    ) {
        let Some(refused) = refused else {
            return;
        };
        if refused.code() == tonic::Code::Unavailable {
            unrecorded("iam-db is unavailable");
            return;
        }
        let mut record = Request::new(db::RecordAuthFailureRequest { draft });
        if let Ok(value) = request_id.parse() {
            record.metadata_mut().insert("x-yadgar-request-id", value);
        }
        let written = self
            .ask(deadline, record, |mut c, r| async move {
                c.record_auth_failure(r).await
            })
            .await;
        if let Err(failed) = written {
            tracing::error!(code = ?failed.code(), "RecordAuthFailure failed");
            unrecorded("RecordAuthFailure failed");
        }
    }
}

/// One authentication failure with no row: count it and say so (D25).
fn unrecorded(why: &'static str) {
    metrics::counter!(UNRECORDED).increment(1);
    tracing::error!(
        why,
        "an authentication failure is NOT in the audit trail; the answer is unchanged (D25, \
         ADR-1698)"
    );
}
