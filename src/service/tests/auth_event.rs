//! The authentication event (audit AU8, plan § AU8): the draft on the mint,
//! the failure record inside the floor, and the two counters.
//!
//! Driven through the `_as` seam with `Some(GATEWAY_CALLER)`, as every other
//! handler test in [`super`] is, against the fake twin (the plan's `DbStub`).
//!
//! **THE COUNTERS ARE READ FROM A LOCAL RECORDER** on a current-thread
//! runtime, the pattern `gate.rs` uses: a global recorder is process-wide and
//! this binary runs its tests in parallel. The series names are LITERALS
//! (ADR-0599).

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::MetricKind;

use super::*;
use crate::pb::yadgar::audit::v1::AuthKind;

const ADDR_DROPPED_SERIES: &str = "yadgar_auth_event_addr_dropped_total";
const UNRECORDED_SERIES: &str = "yadgar_auth_event_unrecorded_total";

/// A documentation address (RFC 5737), the one the plan's criteria name.
const ADDRESS: &str = "198.51.100.7";

fn login_from(username: &str, password: &str, address: Option<&str>) -> Request<LoginRequest> {
    let mut req = login(username, password);
    req.get_mut().source_addr = address.map(str::to_string);
    req
}

/// The same, with 5 s left on the caller's deadline.
fn login_with_five_seconds(
    username: &str,
    password: &str,
    address: Option<&str>,
) -> Request<LoginRequest> {
    let mut req = login_from(username, password, address);
    req.set_timeout(Duration::from_secs(5));
    req
}

fn draft(kind: AuthKind, address: Option<&str>) -> Option<db::AuthEventDraft> {
    Some(db::AuthEventDraft {
        kind: kind as i32,
        source_addr: address.map(str::to_string),
    })
}

/// The drafts every `RecordAuthFailure` carried, in call order.
fn failures(recorded: &Arc<Mutex<Recorded>>) -> Vec<Option<db::AuthEventDraft>> {
    recorded
        .lock()
        .expect("recorded")
        .record_auth_failure
        .iter()
        .map(|r| r.draft.clone())
        .collect()
}

/// The draft every `CreateCredential` carried, in call order.
fn minted(recorded: &Arc<Mutex<Recorded>>) -> Vec<Option<db::AuthEventDraft>> {
    recorded
        .lock()
        .expect("recorded")
        .create_credential
        .iter()
        .map(|r| r.auth_event.clone())
        .collect()
}

/// The value of a counter series summed over its labels, or `None` if it was
/// never registered.
fn counter(recorder: &DebuggingRecorder, series: &str) -> Option<u64> {
    let snapshot = recorder.snapshotter().snapshot().into_vec();
    let mut total = None;
    for (key, _, _, value) in snapshot {
        if key.kind() == MetricKind::Counter && key.key().name() == series {
            if let DebugValue::Counter(n) = value {
                total = Some(total.unwrap_or(0) + n);
            }
        }
    }
    total
}

/// An `Iam` whose `iam-db` channel points at a port nothing listens on.
async fn iam_with_no_store() -> Iam {
    let channel = Endpoint::from_shared(format!("http://{}", free_port()))
        .expect("endpoint")
        .connect_lazy();
    let iam = Iam::new(
        crate::crypto::tests::keys(),
        IamDb::new(channel, TEST_CEILING),
        Invalidator::connect(None, None, None).await,
        ResponseFloors {
            login: NOMINAL_FLOOR,
            redeem: NOMINAL_FLOOR,
        },
        enrolment_config(),
        test_lifetime(),
        false,
    );
    warnings_from_here();
    iam
}

/// **NAMED TEST A (iam).** A right password mints with the draft `{LOGIN,
/// address}`, and records no failure.
///
/// MUTATIONS THAT REDDEN: the draft left unset on the mint; the address
/// dropped from it; a failure recorded on success.
#[tokio::test]
async fn a_right_password_mints_with_the_login_draft_and_records_no_failure() {
    let password = fixture_password();
    let (iam, recorded, _inv) = iam_with(FakeDb {
        password: known_user(&password),
        ..Default::default()
    })
    .await;

    iam.login_as(
        Some(GATEWAY_CALLER),
        login_from("max", &password, Some(ADDRESS)),
    )
    .await
    .expect("a right password signs in");

    assert_eq!(
        minted(&recorded),
        vec![draft(AuthKind::Login, Some(ADDRESS))]
    );
    assert!(
        failures(&recorded).is_empty(),
        "a success records no failure"
    );
}

/// **NAMED TEST B (iam).** A wrong password with no address records one
/// `{LOGIN, absent}` failure, and the answer is the base's refusal.
#[tokio::test]
async fn a_wrong_password_records_one_failure_and_answers_the_base_refusal() {
    let (iam, recorded, _inv) = iam_with(FakeDb {
        password: known_user(&fixture_password()),
        ..Default::default()
    })
    .await;

    let err = iam
        .login_as(
            Some(GATEWAY_CALLER),
            login_from("max", &fixture_password(), None),
        )
        .await
        .expect_err("a wrong password is refused");

    assert_eq!(err.code(), refused().code());
    assert_eq!(err.message(), refused().message());
    assert_eq!(failures(&recorded), vec![draft(AuthKind::Login, None)]);
    assert!(minted(&recorded).is_empty());
}

/// An address not in `IpAddr` display form is recorded as absent on BOTH
/// arms, both arms answer as at the base, and the drop counter rises once per
/// request.
///
/// MUTATIONS THAT REDDEN: the address forwarded as sent (iam-db would refuse
/// the draft and the row would be lost); the check skipped on one arm; the
/// counter not raised.
#[tokio::test]
async fn an_address_not_in_display_form_is_recorded_as_absent_on_both_arms() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let password = fixture_password();
    let (iam, recorded, _inv) = iam_with(FakeDb {
        password: known_user(&password),
        ..Default::default()
    })
    .await;

    iam.login_as(
        Some(GATEWAY_CALLER),
        login_from("max", &password, Some("2001:DB8::1")),
    )
    .await
    .expect("a right password still signs in");
    let err = iam
        .login_as(
            Some(GATEWAY_CALLER),
            login_from("max", &fixture_password(), Some("2001:DB8::1")),
        )
        .await
        .expect_err("a wrong password is still refused");

    assert_eq!(err.message(), refused().message());
    assert_eq!(minted(&recorded), vec![draft(AuthKind::Login, None)]);
    assert_eq!(failures(&recorded), vec![draft(AuthKind::Login, None)]);
    assert_eq!(counter(&recorder, ADDR_DROPPED_SERIES), Some(2));
}

/// Every refusal decided at iam records exactly one failure: an unknown user,
/// a label over its bound, and a lookup cut off while the caller still has
/// time.
#[tokio::test]
async fn an_unknown_user_a_long_label_and_a_cut_off_lookup_each_record_one_failure() {
    let cases: [(&str, FakeDb, Request<LoginRequest>); 3] = [
        (
            "an unknown user",
            FakeDb::default(),
            login_from("nobody", &fixture_password(), Some(ADDRESS)),
        ),
        (
            "a label over its bound",
            FakeDb {
                password: known_user(&fixture_password()),
                ..Default::default()
            },
            {
                let mut req = login_from("max", &fixture_password(), Some(ADDRESS));
                req.get_mut().label = "l".repeat(256);
                req
            },
        ),
        (
            "a lookup answered DEADLINE_EXCEEDED",
            FakeDb {
                lookup_fails: Some((tonic::Code::DeadlineExceeded, "cut off")),
                ..Default::default()
            },
            login_with_five_seconds("max", &fixture_password(), Some(ADDRESS)),
        ),
    ];
    for (name, fake, req) in cases {
        let (iam, recorded, _inv) = iam_with(fake).await;
        iam.login_as(Some(GATEWAY_CALLER), req)
            .await
            .expect_err("refused");
        assert_eq!(
            failures(&recorded),
            vec![draft(AuthKind::Login, Some(ADDRESS))],
            "{name}: exactly one FAILURE"
        );
    }
}

/// With `iam-db` unreachable nothing is recorded, the answer is the base's,
/// and the hole is counted.
#[tokio::test]
async fn an_unreachable_store_records_nothing_and_counts_one_hole() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let iam = iam_with_no_store().await;

    let err = iam
        .login_as(
            Some(GATEWAY_CALLER),
            login_from("max", &fixture_password(), Some(ADDRESS)),
        )
        .await
        .expect_err("no store, no sign-in");

    assert_eq!(err.code(), tonic::Code::Unavailable, "as at the base");
    assert_eq!(err.message(), "storage unavailable", "as at the base");
    assert_eq!(counter(&recorder, UNRECORDED_SERIES), Some(1));
}

/// The same outage, seen where an attempt would be visible: a store that
/// answers the lookup `UNAVAILABLE` is never asked to record.
///
/// MUTATION THAT REDDENS: an outage treated as a refusal (a record attempt).
#[tokio::test]
async fn a_store_answering_unavailable_is_not_asked_to_record() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let (iam, recorded, _inv) = iam_with(FakeDb {
        lookup_fails: Some((tonic::Code::Unavailable, "down")),
        ..Default::default()
    })
    .await;

    let err = iam
        .login_as(
            Some(GATEWAY_CALLER),
            login_from("max", &fixture_password(), Some(ADDRESS)),
        )
        .await
        .expect_err("no store, no sign-in");

    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert!(failures(&recorded).is_empty(), "no record attempted");
    assert_eq!(counter(&recorder, UNRECORDED_SERIES), Some(1));
}

/// A verified password whose mint is refused (the epoch moved) or cut off
/// while the caller still has time records one failure AFTER the mint, and
/// answers as a wrong password.
#[tokio::test]
async fn a_refused_or_cut_off_mint_records_one_failure_after_the_mint() {
    for (name, code) in [
        ("the epoch moved", tonic::Code::FailedPrecondition),
        ("the mint was cut off", tonic::Code::DeadlineExceeded),
    ] {
        let password = fixture_password();
        let (iam, recorded, _inv) = iam_with(FakeDb {
            password: known_user(&password),
            create_credential_fails: Some((code, "scripted")),
            ..Default::default()
        })
        .await;

        let err = iam
            .login_as(
                Some(GATEWAY_CALLER),
                login_with_five_seconds("max", &password, Some(ADDRESS)),
            )
            .await
            .expect_err("refused");

        assert_eq!(err.message(), refused().message(), "{name}");
        assert_eq!(
            failures(&recorded),
            vec![draft(AuthKind::Login, Some(ADDRESS))],
            "{name}"
        );
        assert_eq!(
            recorded.lock().expect("recorded").sequence,
            vec!["lookup", "mint", "record"],
            "{name}: the record comes after the mint"
        );
    }
}

/// A caller the ADR-0972 gate refuses records nothing and mints nothing.
#[tokio::test]
async fn a_refused_caller_records_nothing() {
    let (iam, recorded, _inv) = iam_with(FakeDb {
        password: known_user(&fixture_password()),
        ..Default::default()
    })
    .await;

    let err = iam
        .login_as(
            Some("task-caller"),
            login_from("max", &fixture_password(), Some("203.0.113.9")),
        )
        .await
        .expect_err("refused at the gate");

    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert!(failures(&recorded).is_empty());
    assert!(minted(&recorded).is_empty());
    assert_eq!(recorded.lock().expect("recorded").calls, 0);
}

/// A right and a wrong password answer in the same window, each paying one
/// 100 ms write inside a 500 ms floor. The stored hash is cheap, so the
/// window measures the floor and the write, not an unoptimised Argon2.
#[tokio::test]
async fn a_right_and_a_wrong_password_answer_in_the_same_window() {
    const FLOOR: Duration = Duration::from_millis(500);
    let password = fixture_password();
    for (name, presented) in [("right", password.clone()), ("wrong", fixture_password())] {
        let (iam, recorded, _inv) = iam_with_floor(
            FakeDb {
                password: cheap_user(&password),
                mint_delay: Duration::from_millis(100),
                record_delay: Duration::from_millis(100),
                ..Default::default()
            },
            FLOOR,
        )
        .await;
        let started = Instant::now();
        let _ = iam
            .login_as(
                Some(GATEWAY_CALLER),
                login_from("max", &presented, Some(ADDRESS)),
            )
            .await;
        let took = started.elapsed();
        assert!(took >= FLOOR, "{name}: {took:?} is under the floor");
        assert!(
            took <= Duration::from_millis(600),
            "{name}: {took:?} is over the window"
        );
        let seen = recorded.lock().expect("recorded");
        assert_eq!(
            seen.create_credential.len() + seen.record_auth_failure.len(),
            1,
            "{name}: one write"
        );
    }
}

/// A redemption mints with `{ENROL, address}`; an unknown, spent or expired
/// secret records one `ENROL` failure.
#[tokio::test]
async fn a_redemption_mints_with_the_enrol_draft_and_a_refusal_records_one() {
    let password = fixture_password();
    let (iam, recorded, _inv) = iam_with(FakeDb {
        redeem: redeemed("Ada Lovelace"),
        password: known_user(&password),
        ..Default::default()
    })
    .await;
    let mut req = redeem(&fixture_secret(), &password, "attempt-1");
    req.get_mut().source_addr = Some(ADDRESS.into());
    iam.redeem_enrolment_as(Some(GATEWAY_CALLER), req)
        .await
        .expect("redeemed");
    assert_eq!(
        minted(&recorded),
        vec![draft(AuthKind::Enrol, Some(ADDRESS))]
    );
    assert!(failures(&recorded).is_empty());

    for outcome in [
        db::RedeemOutcome::NotFound,
        db::RedeemOutcome::Spent,
        db::RedeemOutcome::Expired,
    ] {
        let (iam, recorded, _inv) = iam_with(FakeDb {
            redeem: refusal(outcome),
            ..Default::default()
        })
        .await;
        let mut req = redeem(&fixture_secret(), &fixture_password(), "k1");
        req.get_mut().source_addr = Some(ADDRESS.into());
        iam.redeem_enrolment_as(Some(GATEWAY_CALLER), req)
            .await
            .expect_err("refused");
        assert_eq!(
            failures(&recorded),
            vec![draft(AuthKind::Enrol, Some(ADDRESS))],
            "{outcome:?}"
        );
    }
}

/// The failure record is written inside the floor: a 300 ms write under a
/// 500 ms floor has ENDED before the answer goes out. A 700 ms write, longer
/// than the floor, has ended too: the answer waits for it.
///
/// MUTATION THAT REDDENS: the record spawned and not awaited (the 700 ms
/// case: the spawned write has not ended when the answer goes out).
#[tokio::test]
async fn the_failure_record_ends_before_the_answer() {
    const FLOOR: Duration = Duration::from_millis(500);
    for delay in [300, 700] {
        let (iam, recorded, _inv) = iam_with_floor(
            FakeDb {
                password: cheap_user(&fixture_password()),
                record_delay: Duration::from_millis(delay),
                ..Default::default()
            },
            FLOOR,
        )
        .await;
        let started = Instant::now();
        iam.login_as(
            Some(GATEWAY_CALLER),
            login_from("max", &fixture_password(), Some(ADDRESS)),
        )
        .await
        .expect_err("refused");
        let answered = Instant::now();

        assert!(answered - started >= FLOOR, "{delay} ms");
        let ended = recorded.lock().expect("recorded").record_ended.clone();
        assert_eq!(
            ended.len(),
            1,
            "{delay} ms: one record, ended before the answer"
        );
        assert!(
            ended[0] <= answered,
            "{delay} ms: the record ended before the answer"
        );
    }
}

/// A failed record leaves the answer unchanged and counts one hole (AQ5 = a,
/// ADR-1698).
#[tokio::test]
async fn a_failed_record_leaves_the_answer_and_counts_one_hole() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let (iam, recorded, _inv) = iam_with(FakeDb {
        password: known_user(&fixture_password()),
        record_fails: Some((tonic::Code::Unavailable, "down")),
        ..Default::default()
    })
    .await;

    let err = iam
        .login_as(
            Some(GATEWAY_CALLER),
            login_from("max", &fixture_password(), Some(ADDRESS)),
        )
        .await
        .expect_err("refused");

    assert_eq!(err.code(), refused().code());
    assert_eq!(err.message(), refused().message());
    assert_eq!(failures(&recorded).len(), 1, "the record was attempted");
    assert_eq!(counter(&recorder, UNRECORDED_SERIES), Some(1));
}

/// The rule itself: display form only.
#[test]
fn the_address_rule_admits_display_form_only() {
    for good in ["198.51.100.7", "2001:db8::1", "::1", "0.0.0.0"] {
        assert!(super::super::audit_event::well_formed(good), "{good}");
    }
    for bad in [
        "2001:DB8::1",
        "10.0.0.256",
        "",
        " 1.2.3.4",
        "01.2.3.4",
        "host",
    ] {
        assert!(!super::super::audit_event::well_formed(bad), "{bad}");
    }
}
