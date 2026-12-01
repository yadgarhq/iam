//! The LookupUser caller gate (ADR-0972 (1)): the gateway leaf only, and the
//! gate runs before any validation or store call.
//!
//! The refusals assert that the fake twin recorded ZERO calls. That is only an
//! oracle if the same request would reach the twin when admitted, so the first
//! test is the positive control: the gateway's name reaches the twin.

use super::*;

/// A real leaf name `platform` issues under the same internal authority. Not
/// the gateway's.
const NOT_THE_GATEWAY: &str = "task-caller";

fn lookup(external_id: &str) -> Request<LookupUserRequest> {
    Request::new(LookupUserRequest {
        external_id: external_id.into(),
        ..Default::default()
    })
}

fn twin_calls(rec: &Arc<Mutex<Recorded>>) -> usize {
    rec.lock().expect("recorded").calls
}

// AC4: positive control. The same request from the gateway's name reaches the
// twin, so the zero counts below come from the gate and not from validation.
#[tokio::test]
async fn gate_control_the_gateway_reaches_the_twin() {
    let (iam, rec, _inv) = iam_with(FakeDb::default()).await;

    let _ = iam
        .lookup_user_as(Some(GATEWAY_CALLER), lookup("alice"))
        .await;

    assert_eq!(twin_calls(&rec), 1);
}

// AC4: lookup_user_as(Some("task-caller"), external_id "alice") is refused.
#[tokio::test]
async fn gate_refuses_another_leaf_with_permission_denied() {
    let (iam, rec, _inv) = iam_with(FakeDb::default()).await;

    let status = iam
        .lookup_user_as(Some(NOT_THE_GATEWAY), lookup("alice"))
        .await
        .expect_err("another leaf is refused");

    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(twin_calls(&rec), 0);
}

// AC4 (triangulation): a different name and a different leaf are refused too.
#[tokio::test]
async fn gate_refuses_a_second_leaf_and_a_second_name() {
    let (iam, rec, _inv) = iam_with(FakeDb::default()).await;

    let status = iam
        .lookup_user_as(Some("seeder-caller"), lookup("bob-the-builder"))
        .await
        .expect_err("the seeder is not the gateway");

    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(twin_calls(&rec), 0);
}

// AC4: lookup_user_as(None, external_id "alice") is refused.
#[tokio::test]
async fn gate_refuses_no_caller_with_permission_denied() {
    let (iam, rec, _inv) = iam_with(FakeDb::default()).await;

    let status = iam
        .lookup_user_as(None, lookup("alice"))
        .await
        .expect_err("no caller name is refused");

    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(twin_calls(&rec), 0);
}

// AC4: the gate runs first. An empty external_id from another leaf is
// PERMISSION_DENIED, not INVALID_ARGUMENT.
#[tokio::test]
async fn gate_runs_before_validation_for_another_leaf() {
    let (iam, rec, _inv) = iam_with(FakeDb::default()).await;

    let status = iam
        .lookup_user_as(Some(NOT_THE_GATEWAY), lookup(""))
        .await
        .expect_err("refused before validation");

    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(twin_calls(&rec), 0);
}

// AC4 (triangulation): the gate also runs before the 484-byte bound, and with
// no caller name at all.
#[tokio::test]
async fn gate_runs_before_the_length_bound_with_no_caller() {
    let (iam, rec, _inv) = iam_with(FakeDb::default()).await;

    let status = iam
        .lookup_user_as(None, lookup(&"a".repeat(485)))
        .await
        .expect_err("refused before validation");

    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(twin_calls(&rec), 0);
}

// AC4: the trait method with a bare request (no peer chain) is refused.
#[tokio::test]
async fn gate_refuses_the_trait_method_without_a_peer_chain() {
    let (iam, rec, _inv) = iam_with(FakeDb::default()).await;

    let status = IamService::lookup_user(&iam, lookup("alice"))
        .await
        .expect_err("a bare request has no caller name");

    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(twin_calls(&rec), 0);
}

// AC4 (triangulation): the trait method refuses an empty name the same way.
#[tokio::test]
async fn gate_refuses_the_trait_method_before_validation() {
    let (iam, rec, _inv) = iam_with(FakeDb::default()).await;

    let status = IamService::lookup_user(&iam, lookup("   "))
        .await
        .expect_err("a bare request has no caller name");

    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(twin_calls(&rec), 0);
}
