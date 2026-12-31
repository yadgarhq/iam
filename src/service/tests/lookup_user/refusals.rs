//! AC2: `LookupUser` refuses an empty or over-long username before any store
//! call. The raw 484-byte bound comes first, then the emptiness check after
//! `trim().to_lowercase()`. A refusal never reaches the twin and never echoes
//! the submitted name.

use super::super::*;

const FOUND: &str = "yadgar:user:found";

fn lookup(external_id: &str) -> Request<LookupUserRequest> {
    Request::new(LookupUserRequest {
        external_id: external_id.into(),
        ..Default::default()
    })
}

/// A twin that answers OK `FOUND` to any lookup it receives.
async fn found() -> (Iam, Arc<Mutex<Recorded>>) {
    let (iam, rec, _inv) = iam_with(FakeDb {
        lookup_user_answer: Some(FOUND.into()),
        ..Default::default()
    })
    .await;
    (iam, rec)
}

fn asked(rec: &Arc<Mutex<Recorded>>) -> (usize, usize) {
    let r = rec.lock().expect("recorded");
    (r.calls, r.lookup_user.len())
}

/// Assert the call is refused `INVALID_ARGUMENT` with no store call at all,
/// and that the message does not carry `name`.
async fn refused(name: &str) {
    let (iam, rec) = found().await;
    let status = iam
        .lookup_user_as(Some(GATEWAY_CALLER), lookup(name))
        .await
        .expect_err("a refused name");
    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{name:?}");
    assert_eq!(asked(&rec), (0, 0), "the store was asked for {name:?}");
    if !name.trim().is_empty() {
        assert!(
            !status.message().contains(name),
            "the refusal echoes the submitted name"
        );
    }
}

/// Assert the call reaches the twin exactly once and answers OK `want`.
async fn passes(name: &str, want: &str) {
    let (iam, rec, _inv) = iam_with(FakeDb {
        lookup_user_answer: Some(want.into()),
        ..Default::default()
    })
    .await;
    let answer = iam
        .lookup_user_as(Some(GATEWAY_CALLER), lookup(name))
        .await
        .expect("an admitted name")
        .into_inner();
    assert_eq!(answer.user_id, want);
    assert_eq!(asked(&rec), (1, 1), "the twin was not asked exactly once");
}

#[tokio::test]
async fn an_empty_name_is_refused_with_no_store_call() {
    // AC2: external_id "" gives INVALID_ARGUMENT, calls 0, lookup_user empty.
    refused("").await;
}

#[tokio::test]
async fn a_name_of_spaces_is_refused_with_no_store_call() {
    // AC2: external_id "   " (three spaces) gives INVALID_ARGUMENT, calls 0.
    refused("   ").await;
    // AC2: triangulation, one space and a long run of spaces are the same.
    refused(" ").await;
    refused(&" ".repeat(400)).await;
}

#[tokio::test]
async fn a_name_of_tabs_and_spaces_is_refused_with_no_store_call() {
    let tab = char::from(9u8).to_string();
    // AC2: external_id TAB + " " + TAB gives INVALID_ARGUMENT, calls 0.
    refused(&format!("{tab} {tab}")).await;
    // AC2: triangulation, newlines and carriage returns trim away as well.
    refused("\n \r\n").await;
}

#[tokio::test]
async fn a_name_of_485_bytes_is_refused_and_not_echoed() {
    // AC2: 485 "a" gives INVALID_ARGUMENT, calls 0, message omits the name.
    refused(&"a".repeat(485)).await;
    // AC2: triangulation, a different letter and a much longer name.
    refused(&"b".repeat(485)).await;
    refused(&"c".repeat(2000)).await;
}

#[tokio::test]
async fn the_bound_is_on_the_raw_bytes_before_trimming() {
    // AC2: " " + 484 "a" (485 raw bytes, 484 trimmed) is refused, calls 0.
    refused(&format!(" {}", "a".repeat(484))).await;
    // AC2: triangulation, trailing space and a tab instead of the leading space.
    refused(&format!("{} ", "b".repeat(484))).await;
    refused(&format!("{}{}", char::from(9u8), "c".repeat(484))).await;
}

#[tokio::test]
async fn a_name_of_484_bytes_reaches_the_store_once() {
    // AC2: 484 "a" reaches the twin once and answers OK "yadgar:user:found".
    passes(&"a".repeat(484), FOUND).await;
    // AC2: triangulation, another letter, a shorter name and another answer.
    passes(&"b".repeat(484), "yadgar:user:other").await;
    passes("alice", FOUND).await;
}

#[tokio::test]
async fn a_multibyte_name_is_bounded_by_raw_bytes_not_by_lowercased_bytes() {
    // AC2: 242 "İ" (U+0130, 484 bytes raw, longer after lowercasing) answers OK.
    passes(&"İ".repeat(242), FOUND).await;
    // AC2: triangulation, 242 two-byte "é" is 484 bytes raw and passes ...
    passes(&"é".repeat(242), "yadgar:user:other").await;
    // ... and 243 two-byte characters (486 raw bytes) are refused.
    refused(&"é".repeat(243)).await;
    refused(&"İ".repeat(243)).await;
}

/// Yaadgaar 711 item 3. The emptiness check and the blind index share ONE
/// normalisation, `crypto::normalise`: a name is refused as empty exactly when
/// it normalises to nothing, whatever the normalisation is.
///
/// MUTATION THIS CATCHES: `check_lookup_name` repeating `trim().to_lowercase()`
/// while `normalise` changes (here a zero-width space is also trimmed): the two
/// disagree on `"\u{200b}"`.
#[tokio::test]
async fn the_emptiness_check_agrees_with_the_shared_normalisation() {
    for name in [
        "", " ", "\t\n", "\u{a0}", "\u{3000}", "\u{200b}", "alice", " Alice ", "İ", "Ⱥ",
    ] {
        let (iam, _rec, _inv) = iam_with(FakeDb {
            lookup_user_answer: Some("yadgar:user:carol".into()),
            ..Default::default()
        })
        .await;
        let answered = iam
            .lookup_user_as(
                Some(GATEWAY_CALLER),
                Request::new(LookupUserRequest {
                    external_id: name.into(),
                    ..Default::default()
                }),
            )
            .await;
        let refused_as_empty =
            matches!(&answered, Err(s) if s.code() == tonic::Code::InvalidArgument);
        assert_eq!(
            refused_as_empty,
            crate::crypto::normalise(name).is_empty(),
            "{name:?}: refused-as-empty must equal normalise(name).is_empty()"
        );
    }
}
