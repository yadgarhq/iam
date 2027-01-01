//! The store's refusal reason, as `iam` reads it and as its caller never sees
//! it (yaadgaar 154, ruling (a)).
//!
//! `iam-db` attaches a `yadgar.store` ErrorInfo detail to a refusal. `iam`
//! reads it in [`upstream_failed`] and on the mint's epoch branch, for its log
//! and `yadgar_iam_store_refusal_total{reason}`, and answers its own caller with
//! the fixed sentence the code selects and no detail. The fake twin builds the
//! detail on ITS side of a loopback channel, so the detail really crosses the
//! wire before `iam` sees it.

use super::*;
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use yadgar_telemetry::grpc::store_refusal::refuse;
use yadgar_telemetry::pb::yadgar::common::v1::StoreRefusalReason;

const UPSTREAM: &str = "column blind_index of table iam_user rejected 'umber lynx 6060'";

const REASONS: &[StoreRefusalReason] = &[
    StoreRefusalReason::Unspecified,
    StoreRefusalReason::VersionMoved,
    StoreRefusalReason::NotFoundInScope,
    StoreRefusalReason::NotModifiable,
];

/// What a client of `iam` must never receive.
fn assert_carries_no_store_detail(status: &Status, what: &str) {
    assert!(
        status.details().is_empty(),
        "{what}: the response carries a status detail: {status:?}"
    );
    assert!(
        status
            .metadata()
            .get_bin("grpc-status-details-bin")
            .is_none(),
        "{what}: the response carries the status-details trailer: {status:?}"
    );
    assert!(
        !status.message().contains("umber lynx 6060"),
        "{what}: the store's words reached the caller: {status:?}"
    );
}

/// What [`upstream_failed`] answers for `status`, and every `reason` label the
/// counter was incremented under, with its count. Called directly: the counter
/// is emitted on the calling thread, where a local recorder applies.
fn passed(status: Status) -> (Status, Vec<(String, u64)>) {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let answered = metrics::with_local_recorder(&recorder, || upstream_failed(status));
    // ONE SNAPSHOT: `snapshot` drains the registry.
    let counted = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(key, ..)| key.key().name() == store::STORE_REFUSAL_TOTAL)
        .map(|(key, _, _, value)| {
            let label = key
                .key()
                .labels()
                .find(|l| l.key() == "reason")
                .map(|l| l.value().to_string())
                .unwrap_or_default();
            let DebugValue::Counter(n) = value else {
                panic!("the refusal counter is not a counter: {value:?}");
            };
            (label, n)
        })
        .collect();
    (answered, counted)
}

/// The reason is read: each one increments the counter under its OWN label,
/// and the caller's words are still the code's fixed sentence.
///
/// Catches: a counter labelled with a constant or with the code, or an
/// `upstream_failed` that reads no reason.
#[test]
fn passthrough_maps_by_reason() {
    for &reason in REASONS {
        for code in [
            tonic::Code::FailedPrecondition,
            tonic::Code::NotFound,
            tonic::Code::AlreadyExists,
        ] {
            let (answered, counted) = passed(refuse(code, reason, UPSTREAM));
            assert_eq!(
                counted,
                vec![(reason.as_str_name().to_string(), 1)],
                "{reason:?} {code:?}"
            );
            assert_eq!(answered.code(), code);
            assert_eq!(answered.message(), refusal_for(code), "{reason:?} {code:?}");
            assert_carries_no_store_detail(&answered, &format!("{reason:?} {code:?}"));
        }
    }
}

/// No detail, another domain's detail, or an unknown name: UNSPECIFIED, so the
/// label set stays closed (D67), and the answer is today's.
#[test]
fn a_missing_or_foreign_detail_counts_as_unspecified() {
    use tonic_types::StatusExt as _;
    let foreign = Status::with_error_details(
        tonic::Code::FailedPrecondition,
        UPSTREAM,
        tonic_types::ErrorDetails::with_error_info(
            "STORE_REFUSAL_REASON_VERSION_MOVED",
            "example.com",
            std::collections::HashMap::new(),
        ),
    );
    for status in [Status::failed_precondition(UPSTREAM), foreign] {
        let (answered, counted) = passed(status);
        assert_eq!(
            counted,
            vec![("STORE_REFUSAL_REASON_UNSPECIFIED".to_string(), 1)]
        );
        assert_eq!(
            answered.message(),
            refusal_for(tonic::Code::FailedPrecondition)
        );
        assert_carries_no_store_detail(&answered, "no reason");
    }
}

/// The counter counts REFUSALS, not a store that could not answer.
///
/// Catches: a counter incremented on every upstream failure.
#[test]
fn a_store_that_did_not_answer_is_not_a_refusal() {
    for code in [
        tonic::Code::Unavailable,
        tonic::Code::DeadlineExceeded,
        tonic::Code::Internal,
    ] {
        let (_, counted) = passed(Status::new(code, UPSTREAM));
        assert!(counted.is_empty(), "{code:?}: {counted:?}");
    }
}

/// Ruling (a), over the wire: whatever reason the twin attached, on the
/// handlers that relay an `iam-db` failure, the caller gets no detail.
///
/// Catches: a handler path that returns the twin's status, or copies its
/// details, instead of building its own.
#[tokio::test]
async fn response_carries_no_store_detail() {
    for &reason in REASONS {
        for code in [
            tonic::Code::FailedPrecondition,
            tonic::Code::AlreadyExists,
            tonic::Code::NotFound,
        ] {
            let (iam, _rec, _inv) = iam_with(FakeDb {
                create_user_fails: Some((code, UPSTREAM)),
                list_fails: Some((code, UPSTREAM)),
                store_reason: Some(reason),
                ..Default::default()
            })
            .await;
            let created = iam
                .create_user_as(
                    Some(GATEWAY_CALLER),
                    Request::new(CreateUserRequest::default()),
                )
                .await
                .expect_err("the twin refused");
            assert_eq!(created.code(), code);
            assert_carries_no_store_detail(&created, &format!("create {reason:?} {code:?}"));

            let listed = iam
                .list_credentials_as(
                    Some(GATEWAY_CALLER),
                    Request::new(ListCredentialsRequest {
                        user_id: "yadgar:user:listed".into(),
                        ..Default::default()
                    }),
                )
                .await
                .expect_err("the twin refused");
            assert_eq!(listed.code(), code);
            assert_carries_no_store_detail(&listed, &format!("list {reason:?} {code:?}"));
        }
    }
}

/// The mint's epoch branch: `iam-db` says VERSION_MOVED, and `Login` still
/// answers EXACTLY as a wrong password, with no detail. The reason reaches the
/// operator's log line and nothing else.
///
/// Catches: the epoch branch forwarding the twin's status, or logging no
/// reason.
#[tokio::test]
async fn a_stale_mint_logs_its_reason_and_answers_as_a_wrong_password() {
    let password = fixture_password();
    let (iam, _rec, _inv) = iam_with(FakeDb {
        password: known_user(&password),
        epoch: 3,
        create_credential_fails: Some((
            tonic::Code::FailedPrecondition,
            "the account changed since this credential was asked for",
        )),
        store_reason: Some(StoreRefusalReason::VersionMoved),
        ..Default::default()
    })
    .await;

    warnings_from_here();
    let stale = iam
        .login_as(Some(GATEWAY_CALLER), login("ada", &password))
        .await
        .expect_err("the epoch moved");
    let lines = everything();
    let wrong = iam
        .login_as(Some(GATEWAY_CALLER), login("ada", &fixture_password()))
        .await
        .expect_err("a wrong password");

    assert_eq!(stale.code(), wrong.code());
    assert_eq!(stale.message(), wrong.message());
    assert_carries_no_store_detail(&stale, "stale login");
    assert!(
        lines.iter().any(|l| l.contains("credential epoch race")
            && l.contains("reason=STORE_REFUSAL_REASON_VERSION_MOVED")),
        "the epoch branch does not log the reason: {lines:#?}"
    );
}

/// [`upstream_failed`]'s log line names the reason as its own field.
///
/// Catches: an `upstream_failed` that counts the reason and logs only the code.
#[tokio::test]
async fn the_upstream_log_line_names_the_store_reason() {
    let (iam, _rec, _inv) = iam_with(FakeDb {
        create_user_fails: Some((tonic::Code::FailedPrecondition, UPSTREAM)),
        store_reason: Some(StoreRefusalReason::NotModifiable),
        ..Default::default()
    })
    .await;

    warnings_from_here();
    let _ = iam
        .create_user_as(
            Some(GATEWAY_CALLER),
            Request::new(CreateUserRequest::default()),
        )
        .await;
    let lines = everything();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("upstream iam-db call failed")
                && l.contains("reason=STORE_REFUSAL_REASON_NOT_MODIFIABLE")),
        "the upstream line does not name the reason: {lines:#?}"
    );
}
