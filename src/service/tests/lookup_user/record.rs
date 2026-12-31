//! AC5: `LookupUser` records exactly one `CallRecord`, and that record never
//! carries the username (D72). The `user_id` slot is `""` because the user is
//! not known before the answer; the plaintext name must never go there.

use super::*;

const FIRST_ID: &str = "01a0fdd8-2b87-704e-b0b6-c3b9adada834";

fn lookup(external_id: &str) -> LookupUserRequest {
    LookupUserRequest {
        external_id: external_id.into(),
        ..Default::default()
    }
}

/// AC5 main: an OK lookup records the tool, the outcome, an empty user id,
/// the read kind and the request id, and never the name.
#[tokio::test]
async fn an_ok_lookup_records_one_line_without_the_username() {
    let (iam, _rec, _inv) = iam_with(FakeDb {
        lookup_user_answer: Some("yadgar:user:carol".into()),
        ..Default::default()
    })
    .await;
    let record = the_call_record(iam.lookup_user_as(
        Some(GATEWAY_CALLER),
        with_request_id(lookup("carol-lookup-name"), FIRST_ID),
    ))
    .await;
    // AC5: tool name.
    assert!(record.contains(r#""tool":"LookupUser""#), "{record}");
    // AC5: outcome OK.
    assert!(record.contains(r#""outcome":"OK""#), "{record}");
    // AC5: the user_id slot is empty.
    assert!(record.contains(r#""user_id":"""#), "{record}");
    // AC5: KIND_READ = 1 serialises as a number.
    assert!(record.contains(r#""kind":1"#), "{record}");
    // AC5: the request id joins.
    assert!(carries(&record, FIRST_ID), "{record}");
    // AC5: the plaintext name is nowhere in the record.
    assert!(!record.contains("carol-lookup-name"), "{record}");
}

/// AC5 triangulation: another name and another id; a hardcoded record fails.
#[tokio::test]
async fn another_ok_lookup_records_its_own_request_id_and_no_name() {
    let other = "01a0fdd8-2b87-704e-b0b6-c3b9adada835";
    let (iam, _rec, _inv) = iam_with(FakeDb {
        lookup_user_answer: Some("yadgar:user:dave".into()),
        ..Default::default()
    })
    .await;
    let record = the_call_record(iam.lookup_user_as(
        Some(GATEWAY_CALLER),
        with_request_id(lookup("dave-other-name"), other),
    ))
    .await;
    // AC5: tool, outcome and the empty user id again.
    assert!(record.contains(r#""tool":"LookupUser""#), "{record}");
    assert!(record.contains(r#""outcome":"OK""#), "{record}");
    assert!(record.contains(r#""user_id":"""#), "{record}");
    // AC5: this call's request id, not the first one.
    assert!(carries(&record, other), "{record}");
    assert!(!carries(&record, FIRST_ID), "{record}");
    // AC5: no name, and not the answered id either.
    assert!(!record.contains("dave-other-name"), "{record}");
    assert!(!record.contains("yadgar:user:dave"), "{record}");
}

/// AC5 refusal: the store's NOT_FOUND is recorded, without the name.
#[tokio::test]
async fn a_not_found_lookup_records_the_outcome_without_the_username() {
    let (iam, _rec, _inv) = iam_with(FakeDb::default()).await;
    let record = the_call_record(iam.lookup_user_as(
        Some(GATEWAY_CALLER),
        with_request_id(lookup("carol-lookup-name"), FIRST_ID),
    ))
    .await;
    // AC5: outcome NOT_FOUND.
    assert!(record.contains(r#""outcome":"NOT_FOUND""#), "{record}");
    assert!(record.contains(r#""tool":"LookupUser""#), "{record}");
    // AC5: the name is not in the record.
    assert!(!record.contains("carol-lookup-name"), "{record}");
}

/// AC5 refusal: an empty-after-trim name is recorded as INVALID_ARGUMENT.
#[tokio::test]
async fn a_blank_lookup_records_invalid_argument() {
    let (iam, _rec, _inv) = iam_with(FakeDb::default()).await;
    let record = the_call_record(iam.lookup_user_as(
        Some(GATEWAY_CALLER),
        with_request_id(lookup("  "), FIRST_ID),
    ))
    .await;
    // AC5: outcome INVALID_ARGUMENT.
    assert!(
        record.contains(r#""outcome":"INVALID_ARGUMENT""#),
        "{record}"
    );
    assert!(record.contains(r#""tool":"LookupUser""#), "{record}");
}

/// Yaadgaar 711 item 2. The store answers OK with an empty `user_id`, which the
/// contract forbids: the call is refused as INTERNAL and RECORDED as INTERNAL,
/// with no rows, and the record names neither the name nor an id.
///
/// MUTATIONS THIS CATCHES: `call.fail("INTERNAL")` deleted (the record reads
/// UNRECORDED); the failure path reporting `rows: 1` as the success path does.
#[tokio::test]
async fn an_ok_with_an_empty_user_id_records_internal_and_no_rows() {
    let (iam, _rec, _inv) = iam_with(FakeDb {
        lookup_user_answer: Some(String::new()),
        ..Default::default()
    })
    .await;
    let record = the_call_record(iam.lookup_user_as(
        Some(GATEWAY_CALLER),
        with_request_id(lookup("carol-lookup-name"), FIRST_ID),
    ))
    .await;
    assert!(record.contains(r#""tool":"LookupUser""#), "{record}");
    assert!(record.contains(r#""outcome":"INTERNAL""#), "{record}");
    assert!(!record.contains(r#""rows_returned":1"#), "{record}");
    assert!(carries(&record, FIRST_ID), "{record}");
    assert!(!record.contains("carol-lookup-name"), "{record}");
}

/// Yaadgaar 711 item 2, the other half: an OK answer records the one row it
/// returned. MUTATION THIS CATCHES: `rows: 1` changed to `0` on the OK path.
#[tokio::test]
async fn an_ok_lookup_records_one_row() {
    let (iam, _rec, _inv) = iam_with(FakeDb {
        lookup_user_answer: Some("yadgar:user:carol".into()),
        ..Default::default()
    })
    .await;
    let record = the_call_record(iam.lookup_user_as(
        Some(GATEWAY_CALLER),
        with_request_id(lookup("carol-lookup-name"), FIRST_ID),
    ))
    .await;
    assert!(record.contains(r#""rows_returned":1"#), "{record}");
}
