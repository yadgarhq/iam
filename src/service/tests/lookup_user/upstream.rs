//! `LookupUser` against a store that refuses or fails (AC3): the store's code is
//! kept, the words are this service's own, and an OK answer with an empty id
//! fails closed. The twin's recorded request count is read where a test says
//! the store WAS asked.

use super::*;

fn lookup(external_id: &str) -> Request<LookupUserRequest> {
    Request::new(LookupUserRequest {
        external_id: external_id.into(),
        ..Default::default()
    })
}

async fn refused_by(fake: FakeDb, external_id: &str) -> (tonic::Status, usize) {
    let (iam, rec, _inv) = iam_with(fake).await;
    let refused = iam
        .lookup_user_as(Some(GATEWAY_CALLER), lookup(external_id))
        .await
        .expect_err("the store refused, so the lookup is refused");
    let asked = rec.lock().expect("recorded").calls;
    (refused, asked)
}

// AC3: lookup_user_answer None (store NOT_FOUND "no live iam_user row")
#[tokio::test]
async fn a_name_with_no_live_row_is_not_found_in_this_services_words() {
    let (refused, _) = refused_by(FakeDb::default(), "nobody-here").await;

    assert_eq!(refused.code(), tonic::Code::NotFound);
    assert_eq!(refused.message(), "no such record");
    assert!(
        !refused.message().contains("iam_user"),
        "the store's table name must not leak: {}",
        refused.message()
    );
}

// AC3: triangulation, a different name and a different store sentence
#[tokio::test]
async fn a_not_found_with_other_store_words_is_still_no_such_record() {
    let (refused, _) = refused_by(
        FakeDb {
            lookup_user_fails: Some((tonic::Code::NotFound, "row 17 of iam_user is tombstoned")),
            ..Default::default()
        },
        "someone-else",
    )
    .await;

    assert_eq!(refused.code(), tonic::Code::NotFound);
    assert_eq!(refused.message(), "no such record");
}

// AC3: Unimplemented (an iam-db older than v0.15.57)
#[tokio::test]
async fn an_old_store_that_does_not_know_the_method_is_unimplemented_in_our_words() {
    let (refused, _) = refused_by(
        FakeDb {
            lookup_user_fails: Some((tonic::Code::Unimplemented, "unknown method LookupUser")),
            ..Default::default()
        },
        "nobody-here",
    )
    .await;

    assert_eq!(refused.code(), tonic::Code::Unimplemented);
    assert_eq!(refused.message(), "the iam-db call failed");
    assert!(
        !refused.message().contains("LookupUser"),
        "the store's words must not leak: {}",
        refused.message()
    );
}

// AC3: triangulation, a different name and a different store sentence
#[tokio::test]
async fn unimplemented_with_other_store_words_keeps_our_words() {
    let (refused, _) = refused_by(
        FakeDb {
            lookup_user_fails: Some((tonic::Code::Unimplemented, "method not found")),
            ..Default::default()
        },
        "Another Name",
    )
    .await;

    assert_eq!(refused.code(), tonic::Code::Unimplemented);
    assert_eq!(refused.message(), "the iam-db call failed");
}

// AC3: Unavailable
#[tokio::test]
async fn an_unavailable_store_is_unavailable_in_our_words() {
    let (refused, _) = refused_by(
        FakeDb {
            lookup_user_fails: Some((tonic::Code::Unavailable, "mariadb connection refused")),
            ..Default::default()
        },
        "nobody-here",
    )
    .await;

    assert_eq!(refused.code(), tonic::Code::Unavailable);
    assert_eq!(refused.message(), "storage unavailable");
    assert!(
        !refused.message().contains("mariadb"),
        "the store's words must not leak: {}",
        refused.message()
    );
}

// AC3: triangulation, a different name and a different store sentence
#[tokio::test]
async fn unavailable_with_other_store_words_keeps_our_words() {
    let (refused, _) = refused_by(
        FakeDb {
            lookup_user_fails: Some((tonic::Code::Unavailable, "pool exhausted")),
            ..Default::default()
        },
        "someone-else",
    )
    .await;

    assert_eq!(refused.code(), tonic::Code::Unavailable);
    assert_eq!(refused.message(), "storage unavailable");
}

// AC3: InvalidArgument
#[tokio::test]
async fn a_store_that_refuses_the_request_is_invalid_argument_in_our_words() {
    let (refused, _) = refused_by(
        FakeDb {
            lookup_user_fails: Some((tonic::Code::InvalidArgument, "blind index is not 32 bytes")),
            ..Default::default()
        },
        "nobody-here",
    )
    .await;

    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert_eq!(refused.message(), "the store refused the request");
    assert!(
        !refused.message().contains("blind index"),
        "the store's words must not leak: {}",
        refused.message()
    );
}

// AC3: triangulation, a different name and a different store sentence
#[tokio::test]
async fn invalid_argument_with_other_store_words_keeps_our_words() {
    let (refused, _) = refused_by(
        FakeDb {
            lookup_user_fails: Some((tonic::Code::InvalidArgument, "bad request shape")),
            ..Default::default()
        },
        "Another Name",
    )
    .await;

    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert_eq!(refused.message(), "the store refused the request");
}

// AC3: lookup_user_answer Some("") (OK with an empty id) fails closed
#[tokio::test]
async fn an_ok_with_an_empty_user_id_fails_closed_as_internal() {
    let (refused, asked) = refused_by(
        FakeDb {
            lookup_user_answer: Some(String::new()),
            ..Default::default()
        },
        "nobody-here",
    )
    .await;

    assert_eq!(refused.code(), tonic::Code::Internal);
    assert_eq!(asked, 1, "the store was asked once");
}

// AC3: triangulation, a different name; a non-empty id still answers OK
#[tokio::test]
async fn an_ok_with_an_id_is_not_failed_closed() {
    let (iam, rec, _inv) = iam_with(FakeDb {
        lookup_user_answer: Some("yadgar:user:present".into()),
        ..Default::default()
    })
    .await;

    let got = iam
        .lookup_user_as(Some(GATEWAY_CALLER), lookup("someone-else"))
        .await
        .expect("a non-empty id is an answer")
        .into_inner();

    assert_eq!(got.user_id, "yadgar:user:present");
    assert_eq!(rec.lock().expect("recorded").calls, 1);
}

/// Yaadgaar 711 item 4. An unknown name is an expected NOT_FOUND: it is not
/// logged at ERROR. A real store failure still is.
///
/// MUTATION THIS CATCHES: `upstream_failed` logging every code at ERROR.
#[tokio::test]
async fn an_expected_not_found_is_not_an_error_but_a_real_failure_is() {
    crate::service::tests::warnings_from_here();
    let (refused, _) = refused_by(FakeDb::default(), "nobody-here").await;
    assert_eq!(refused.code(), tonic::Code::NotFound);
    let errors = |w: Vec<String>| {
        w.into_iter()
            .filter(|l| l.starts_with("ERROR") && l.contains("upstream iam-db call failed"))
            .count()
    };
    assert_eq!(errors(crate::service::tests::warnings()), 0);

    crate::service::tests::warnings_from_here();
    let (refused, _) = refused_by(
        FakeDb {
            lookup_user_fails: Some((tonic::Code::Unavailable, "down")),
            ..Default::default()
        },
        "nobody-here",
    )
    .await;
    assert_eq!(refused.code(), tonic::Code::Unavailable);
    assert_eq!(errors(crate::service::tests::warnings()), 1);
}
