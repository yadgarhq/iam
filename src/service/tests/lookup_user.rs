//! `LookupUser` (proto v1.29.1): a forward to `iam-db`'s `LookupUser`.
//!
//! This file holds the forwarding tests (AC1, prefix `forward_`). The refusals,
//! the store's failures, the caller gate and the `CallRecord` live in the four
//! child modules, one per criterion.

use super::*;

mod gate;
mod record;
mod refusals;
mod upstream;

const FOUND: &str = "yadgar:user:0190a0b0-0000-7000-8000-000000000001";
const REQUEST_ID: &str = "01a0fdd8-2b87-704e-b0b6-c3b9adada833";

fn found() -> FakeDb {
    FakeDb {
        lookup_user_answer: Some(FOUND.into()),
        ..Default::default()
    }
}

fn naming(external_id: &str, actor: Option<&str>) -> LookupUserRequest {
    LookupUserRequest {
        external_id: external_id.into(),
        unverified_actor: actor.map(|user_id| UnverifiedActor {
            user_id: user_id.into(),
        }),
    }
}

// AC1: the answer, the blind index, the actor and the call count.
#[tokio::test]
async fn forward_relays_the_answer_the_blind_index_and_the_actor() {
    let (iam, rec, _) = iam_with(found()).await;

    let answer = iam
        .lookup_user_as(
            Some(GATEWAY_CALLER),
            Request::new(naming("alice", Some("yadgar:user:admin"))),
        )
        .await
        .expect("an OK lookup")
        .into_inner();

    // AC1: OK with the store's user id.
    assert_eq!(answer.user_id, FOUND);
    let seen = rec.lock().expect("recorded");
    // AC1: one request reached the store, and nothing else did.
    assert_eq!(seen.lookup_user.len(), 1);
    assert_eq!(seen.calls, 1);
    let sent = &seen.lookup_user[0];
    // AC1: the blind index of the normalised name, 32 bytes.
    assert_eq!(
        sent.external_id_blind_index,
        crate::crypto::tests::keys().blind_index("alice")
    );
    assert_eq!(sent.external_id_blind_index.len(), 32);
    // AC1: the actor is relayed unchanged.
    assert_eq!(
        sent.unverified_actor,
        Some(UnverifiedActor {
            user_id: "yadgar:user:admin".into()
        })
    );
}

// AC1 triangulation: another name and another answer travel, so a constant fails.
#[tokio::test]
async fn forward_relays_another_name_and_another_answer() {
    let (iam, rec, _) = iam_with(FakeDb {
        lookup_user_answer: Some("yadgar:user:0190a0b0-0000-7000-8000-000000000002".into()),
        ..Default::default()
    })
    .await;

    let answer = iam
        .lookup_user_as(
            Some(GATEWAY_CALLER),
            Request::new(naming("bob", Some("yadgar:user:other"))),
        )
        .await
        .expect("an OK lookup")
        .into_inner();

    // AC1 (triangulation): the answer is the store's, not a constant.
    assert_eq!(
        answer.user_id,
        "yadgar:user:0190a0b0-0000-7000-8000-000000000002"
    );
    let seen = rec.lock().expect("recorded");
    // AC1 (triangulation): the blind index is of THIS name and differs from alice's.
    assert_eq!(
        seen.lookup_user[0].external_id_blind_index,
        crate::crypto::tests::keys().blind_index("bob")
    );
    assert_ne!(
        seen.lookup_user[0].external_id_blind_index,
        crate::crypto::tests::keys().blind_index("alice")
    );
    // AC1 (triangulation): this actor travels.
    assert_eq!(
        seen.lookup_user[0].unverified_actor,
        Some(UnverifiedActor {
            user_id: "yadgar:user:other".into()
        })
    );
}

// AC1 boundary: the name is trimmed and lower-cased before the blind index.
#[tokio::test]
async fn forward_blind_indexes_the_normalised_name() {
    let (iam, rec, _) = iam_with(found()).await;

    iam.lookup_user_as(
        Some(GATEWAY_CALLER),
        Request::new(naming("  Alice  ", None)),
    )
    .await
    .expect("an OK lookup");

    let seen = rec.lock().expect("recorded");
    // AC1: "  Alice  " indexes as "alice".
    assert_eq!(
        seen.lookup_user[0].external_id_blind_index,
        crate::crypto::tests::keys().blind_index("alice")
    );
}

// AC1 boundary: no actor in, no actor out.
#[tokio::test]
async fn forward_relays_an_absent_actor_as_absent() {
    let (iam, rec, _) = iam_with(found()).await;

    iam.lookup_user_as(Some(GATEWAY_CALLER), Request::new(naming("alice", None)))
        .await
        .expect("an OK lookup");

    let seen = rec.lock().expect("recorded");
    // AC1: the recorded unverified_actor is None.
    assert_eq!(seen.lookup_user.len(), 1);
    assert_eq!(seen.lookup_user[0].unverified_actor, None);
}

// AC1: the request id header reaches the store.
#[tokio::test]
async fn forward_carries_the_request_id_to_the_store() {
    let (iam, rec, _) = iam_with(found()).await;

    iam.lookup_user_as(
        Some(GATEWAY_CALLER),
        with_request_id(naming("alice", None), REQUEST_ID),
    )
    .await
    .expect("an OK lookup");

    // AC1: x-yadgar-request-id is forwarded.
    assert_eq!(
        rec.lock().expect("recorded").lookup_user_request_ids,
        vec![Some(REQUEST_ID.to_string())]
    );
}

// AC1 triangulation: a request with no id forwards none.
#[tokio::test]
async fn forward_carries_no_request_id_when_none_came() {
    let (iam, rec, _) = iam_with(found()).await;

    iam.lookup_user_as(Some(GATEWAY_CALLER), Request::new(naming("alice", None)))
        .await
        .expect("an OK lookup");

    // AC1 (triangulation): no inbound id, none invented as the forwarded header.
    assert_eq!(
        rec.lock().expect("recorded").lookup_user_request_ids,
        vec![None]
    );
}

// AC1: a read publishes no invalidation.
#[tokio::test]
async fn forward_publishes_no_invalidation() {
    let (iam, _, inv) = iam_with(found()).await;

    iam.lookup_user_as(Some(GATEWAY_CALLER), Request::new(naming("alice", None)))
        .await
        .expect("an OK lookup");

    // AC1: the invalidator published nothing.
    assert!(inv.published().is_empty(), "{:?}", inv.published());
}
