//! The `iam rotate-keys` Job (ADR-0989), against the same scripted twin as
//! [`super`].
//!
//! Every refusal is asserted twice: the error the Job returns, and the
//! twin's record that `RotateKeyIdentity` was NOT called. A refusal that still
//! called the arm would leave a store the Job claims it did not touch.

use super::*;
use crate::crypto::tests::keys_of;
use crate::crypto::Keys;
use crate::key_identity::rotate::{
    prove_new, rewrap, rotate, Expected, Limits, RotateError, Rotated,
};

const OLD: ([u8; 32], [u8; 32]) = ([7u8; 32], [9u8; 32]);
const NEW: ([u8; 32], [u8; 32]) = ([11u8; 32], [13u8; 32]);
const OTHER: ([u8; 32], [u8; 32]) = ([21u8; 32], [23u8; 32]);

/// Small pages, so a five-row corpus takes three pages and the pager is
/// exercised rather than one call.
const SMALL: Limits = Limits {
    page_size: 2,
    max_pages: 100,
    recovery_reads: 3,
    recovery_interval: Duration::ZERO,
};

fn old() -> Keys {
    keys_of(OLD.0, OLD.1)
}

fn new() -> Keys {
    keys_of(NEW.0, NEW.1)
}

fn other() -> Keys {
    keys_of(OTHER.0, OTHER.1)
}

fn external_id(n: usize) -> String {
    format!("Operator-{n}@Example.org")
}

fn display_name(n: usize) -> String {
    format!("Operator {n}")
}

/// One stored row, encrypted and indexed under `keys` exactly as
/// `CreateUser` writes it (`service/admin.rs`).
fn row(keys: &Keys, n: usize) -> db::KeyIdentityEvidence {
    db::KeyIdentityEvidence {
        user_id: format!("yadgar:user:{n:04}"),
        external_id_ciphertext: keys.encrypt(&external_id(n)).expect("encrypt"),
        display_name_ciphertext: keys.encrypt(&display_name(n)).expect("encrypt"),
        external_id_blind_index: keys.blind_index(&external_id(n)),
    }
}

fn rows(keys: &Keys, n: usize) -> Vec<db::KeyIdentityEvidence> {
    (0..n).map(|i| row(keys, i)).collect()
}

fn fingerprint(keys: &Keys) -> Vec<u8> {
    keys.key_identity_fingerprint(DOMAIN)
}

fn marker(keys: &Keys) -> db::KeyIdentityMarker {
    db::KeyIdentityMarker {
        derivation_version: DERIVATION_VERSION,
        key_fingerprint: fingerprint(keys),
    }
}

fn outcome(o: db::KeyIdentityOutcome) -> Answer {
    Answer::Outcome(o as i32)
}

/// A store whose marker names the OLD key set, holding `evidence`, whose
/// rotate arm behaves as the contract says.
fn stored(evidence: Vec<db::KeyIdentityEvidence>) -> Script {
    Script {
        get: vec![outcome(db::KeyIdentityOutcome::Match)],
        evidence,
        rotate_echo: true,
        ..Default::default()
    }
}

async fn run_with(
    script: Script,
    old: &Keys,
    new: &Keys,
    limits: Limits,
) -> (Result<Rotated, RotateError>, Asked) {
    let (mut client, asked) = twin(script).await;
    let result = rotate(&mut client, TEST_CEILING, old, new, limits).await;
    let asked = std::mem::take(&mut *asked.lock().expect("asked"));
    (result, asked)
}

async fn run(script: Script) -> (Result<Rotated, RotateError>, Asked) {
    run_with(script, &old(), &new(), SMALL).await
}

/// The one request sent, checked against the corpus it was built from: every
/// row once, its CAS the bytes read, its replacement under the NEW keys.
fn assert_rewrites(sent: &db::RotateKeyIdentityRequest, corpus: &[db::KeyIdentityEvidence]) {
    let new = new();
    assert_eq!(sent.new_marker, Some(marker(&new)), "new_marker");
    assert_eq!(sent.rows.len(), corpus.len(), "every row once");
    for (n, (sent, read)) in sent.rows.iter().zip(corpus).enumerate() {
        assert_eq!(sent.user_id, read.user_id);
        assert_eq!(
            sent.expect_external_id_ciphertext,
            read.external_id_ciphertext
        );
        assert_eq!(
            sent.expect_display_name_ciphertext,
            read.display_name_ciphertext
        );
        assert_eq!(
            sent.expect_external_id_blind_index,
            read.external_id_blind_index
        );
        assert_eq!(
            new.decrypt(&sent.external_id_ciphertext)
                .expect("new external_id"),
            external_id(n)
        );
        assert_eq!(
            new.decrypt(&sent.display_name_ciphertext)
                .expect("new display_name"),
            display_name(n)
        );
        assert_eq!(
            sent.external_id_blind_index,
            new.blind_index(&external_id(n))
        );
        assert!(
            old().decrypt(&sent.external_id_ciphertext).is_err(),
            "the replacement is not under the old key"
        );
    }
}

// ---------------------------------------------------------------------------
// THE ROTATION THAT SUCCEEDS
// ---------------------------------------------------------------------------

/// A store whose marker names the old keys: one call, `expect_stored` the old
/// marker, every row rewritten under the new keys.
///
/// MUTATION THAT REDDENS: `expect_stored` built from the NEW keys.
#[tokio::test]
async fn a_stored_marker_rotates_every_row_in_one_call() {
    let corpus = rows(&old(), 5);
    let (result, asked) = run(stored(corpus.clone())).await;

    let rotated = result.expect("the rotation succeeds");
    assert_eq!(rotated.rows_read, 5);
    assert_eq!(rotated.rows_rewritten, Some(5));
    assert_eq!(rotated.expected, Expected::Stored);
    assert_eq!(rotated.old_fingerprint, fingerprint(&old()));
    assert_eq!(rotated.new_fingerprint, fingerprint(&new()));

    assert_eq!(asked.get.len(), 1, "one read of the marker");
    assert_eq!(asked.get[0].key_fingerprint, fingerprint(&old()));
    assert_eq!(asked.list.len(), 3, "five rows in pages of two");
    assert_eq!(asked.rotate_key_identity.len(), 1, "exactly one call");
    let sent = &asked.rotate_key_identity[0];
    assert_eq!(
        sent.expect_marker,
        Some(db::rotate_key_identity_request::ExpectMarker::ExpectStored(
            marker(&old())
        ))
    );
    assert!(
        !sent
            .idempotency
            .as_ref()
            .expect("idempotency")
            .key
            .is_empty(),
        "D9 key"
    );
    assert_rewrites(sent, &corpus);
}

/// A populated store with no marker (the ledger 1155 case) rotates under
/// `expect_absent`.
#[tokio::test]
async fn an_absent_marker_over_rows_rotates_under_expect_absent() {
    let corpus = rows(&old(), 3);
    let script = Script {
        get: vec![outcome(db::KeyIdentityOutcome::Absent)],
        ..stored(corpus.clone())
    };
    let (result, asked) = run(script).await;

    let rotated = result.expect("the rotation succeeds");
    assert_eq!(rotated.expected, Expected::Absent);
    assert_eq!(asked.rotate_key_identity.len(), 1);
    let sent = &asked.rotate_key_identity[0];
    assert_eq!(
        sent.expect_marker,
        Some(db::rotate_key_identity_request::ExpectMarker::ExpectAbsent(
            db::NoKeyIdentityMarker {}
        ))
    );
    assert_rewrites(sent, &corpus);
}

/// An empty store that holds a marker rotates it with no rows (yaadgaar 675).
///
/// MUTATION THAT REDDENS: refusing every empty corpus.
#[tokio::test]
async fn an_empty_store_with_a_marker_rotates_with_no_rows() {
    let (result, asked) = run(stored(Vec::new())).await;

    let rotated = result.expect("an empty store with a marker rotates");
    assert_eq!(rotated.rows_read, 0);
    assert_eq!(rotated.rows_rewritten, Some(0));
    assert_eq!(asked.rotate_key_identity.len(), 1);
    assert!(asked.rotate_key_identity[0].rows.is_empty());
    assert_eq!(
        asked.rotate_key_identity[0].new_marker,
        Some(marker(&new()))
    );
}

// ---------------------------------------------------------------------------
// REFUSALS BEFORE THE CALL: NOTHING IS SENT
// ---------------------------------------------------------------------------

/// An empty store with no marker: the contract refuses empty rows under
/// `expect_absent`, so the Job refuses before it calls.
///
/// MUTATION THAT REDDENS: letting zero rows under ABSENT reach the call.
#[tokio::test]
async fn an_empty_store_with_no_marker_is_refused_with_no_call() {
    let script = Script {
        get: vec![outcome(db::KeyIdentityOutcome::Absent)],
        ..stored(Vec::new())
    };
    let (result, asked) = run(script).await;

    assert_eq!(result, Err(RotateError::NothingToRotate));
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

/// A row that does not decrypt under the old encryption key aborts the Job.
///
/// MUTATION THAT REDDENS: skipping the old-key decrypt of `external_id`.
#[tokio::test]
async fn a_row_that_fails_the_old_decrypt_aborts_with_no_call() {
    let mut corpus = rows(&old(), 4);
    corpus[2] = row(&other(), 2);
    let (result, asked) = run(stored(corpus)).await;

    assert_eq!(
        result,
        Err(RotateError::OldProof {
            user_id: "yadgar:user:0002".into(),
            check: "external_id_ciphertext does not decrypt under the old key",
        })
    );
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

/// A row whose display name alone was written under another key aborts.
#[tokio::test]
async fn a_display_name_that_fails_the_old_decrypt_aborts_with_no_call() {
    let mut corpus = rows(&old(), 2);
    corpus[1].display_name_ciphertext = other().encrypt(&display_name(1)).expect("encrypt");
    let (result, asked) = run(stored(corpus)).await;

    assert_eq!(
        result,
        Err(RotateError::OldProof {
            user_id: "yadgar:user:0001".into(),
            check: "display_name_ciphertext does not decrypt under the old key",
        })
    );
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

/// A row that decrypts but whose blind index is not the old blind-index
/// key's: the second key in the fingerprint is proved too.
///
/// MUTATION THAT REDDENS: skipping the old blind-index compare.
#[tokio::test]
async fn a_blind_index_that_fails_under_the_old_key_aborts_with_no_call() {
    let mut corpus = rows(&old(), 3);
    corpus[0].external_id_blind_index = other().blind_index(&external_id(0));
    let (result, asked) = run(stored(corpus)).await;

    assert_eq!(
        result,
        Err(RotateError::OldProof {
            user_id: "yadgar:user:0000".into(),
            check: "external_id_blind_index does not match under the old blind-index key",
        })
    );
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

/// The same key set passed as old and new is an operator error, refused
/// before anything is read.
#[tokio::test]
async fn the_same_keys_as_old_and_new_are_refused_before_any_read() {
    let (result, asked) = run_with(stored(rows(&old(), 2)), &old(), &old(), SMALL).await;

    assert_eq!(result, Err(RotateError::SameKeys));
    assert!(asked.get.is_empty() && asked.list.is_empty());
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

/// A marker that does not name the old keys: they are not the keys the store
/// is under, so nothing is read or written.
#[tokio::test]
async fn a_marker_that_does_not_name_the_old_keys_aborts_with_no_call() {
    let script = Script {
        get: vec![outcome(db::KeyIdentityOutcome::Mismatch)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    assert_eq!(result, Err(RotateError::OldKeysNotStored("MISMATCH")));
    assert_eq!(
        asked.get.len(),
        2,
        "the new keys were asked too, and MISMATCH"
    );
    assert!(asked.list.is_empty());
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

/// More pages than the cap: the read fails closed, never a partial corpus.
///
/// MUTATION THAT REDDENS: dropping the page cap (the loop then reads all ten
/// rows and calls).
#[tokio::test]
async fn more_pages_than_the_cap_fail_closed_with_no_call() {
    let limits = Limits {
        page_size: 2,
        max_pages: 3,
        ..SMALL
    };
    let (result, asked) = run_with(stored(rows(&old(), 10)), &old(), &new(), limits).await;

    assert_eq!(result, Err(RotateError::PageCap { pages: 3 }));
    assert_eq!(asked.list.len(), 3, "stops at the cap");
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

/// Exactly the cap's worth of pages is a whole corpus, not a refusal.
#[tokio::test]
async fn a_corpus_that_ends_on_the_last_allowed_page_rotates() {
    let limits = Limits {
        page_size: 2,
        max_pages: 5,
        ..SMALL
    };
    let corpus = rows(&old(), 10);
    let (result, asked) = run_with(stored(corpus.clone()), &old(), &new(), limits).await;

    assert_eq!(result.expect("rotates").rows_read, 10);
    assert_eq!(asked.list.len(), 5);
    assert_rewrites(&asked.rotate_key_identity[0], &corpus);
}

/// A peer that serves a row twice, here across a page boundary: coverage
/// would be wrong, so the Job fails closed.
#[tokio::test]
async fn a_row_served_twice_fails_closed_with_no_call() {
    let mut corpus = rows(&old(), 5);
    corpus[3] = corpus[2].clone();
    let (result, asked) = run(stored(corpus)).await;

    assert_eq!(
        result,
        Err(RotateError::DuplicateRow {
            user_id: "yadgar:user:0002".into()
        })
    );
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

// ---------------------------------------------------------------------------
// THE NEW-KEY PROOF: OVER THE BYTES THAT ARE SENT
// ---------------------------------------------------------------------------

/// What `rewrap` builds passes the new-key proof.
#[test]
fn rewrapped_rows_pass_the_new_key_proof() {
    let corpus = rows(&old(), 3);
    let built = rewrap(&old(), &new(), &corpus).expect("rewrap");
    assert_eq!(prove_new(&old(), &new(), &corpus, &built), Ok(()));
}

/// THE MUTANT THE CONTRACT NAMES: the new marker with the OLD bytes. The
/// replacement bytes are the bytes read, so they do not decrypt under the new
/// key, and the proof refuses them.
#[test]
fn old_bytes_under_the_new_marker_fail_the_new_key_proof() {
    let corpus = rows(&old(), 3);
    let mut built = rewrap(&old(), &new(), &corpus).expect("rewrap");
    for r in &mut built {
        r.external_id_ciphertext = r.expect_external_id_ciphertext.clone();
        r.display_name_ciphertext = r.expect_display_name_ciphertext.clone();
        r.external_id_blind_index = r.expect_external_id_blind_index.clone();
    }
    assert_eq!(
        prove_new(&old(), &new(), &corpus, &built),
        Err(RotateError::NewProof {
            user_id: "yadgar:user:0000".into(),
            check: "the new external_id_ciphertext does not decrypt under the new key",
        })
    );
}

/// A new blind index alone left under the old key is refused.
#[test]
fn an_old_blind_index_beside_new_ciphertext_fails_the_new_key_proof() {
    let corpus = rows(&old(), 2);
    let mut built = rewrap(&old(), &new(), &corpus).expect("rewrap");
    built[1].external_id_blind_index = built[1].expect_external_id_blind_index.clone();
    assert_eq!(
        prove_new(&old(), &new(), &corpus, &built),
        Err(RotateError::NewProof {
            user_id: "yadgar:user:0001".into(),
            check: "the new external_id_blind_index does not match under the new blind-index key",
        })
    );
}

/// New ciphertext that decrypts, but to another row's plaintext, is refused:
/// the round trip compares plaintexts, not only that GCM opened.
#[test]
fn a_swapped_plaintext_fails_the_new_key_proof() {
    let corpus = rows(&old(), 2);
    let mut built = rewrap(&old(), &new(), &corpus).expect("rewrap");
    built[0].display_name_ciphertext = built[1].display_name_ciphertext.clone();
    assert_eq!(
        prove_new(&old(), &new(), &corpus, &built),
        Err(RotateError::NewProof {
            user_id: "yadgar:user:0000".into(),
            check: "the new display_name_ciphertext does not round-trip to the old plaintext",
        })
    );
}

/// A CAS that is not the bytes read is refused: the old proof is over the
/// bytes read, and the CAS is what binds that proof to the write.
#[test]
fn a_cas_that_is_not_the_bytes_read_fails_the_new_key_proof() {
    let corpus = rows(&old(), 2);
    let mut built = rewrap(&old(), &new(), &corpus).expect("rewrap");
    built[1].expect_display_name_ciphertext = built[0].expect_display_name_ciphertext.clone();
    assert_eq!(
        prove_new(&old(), &new(), &corpus, &built),
        Err(RotateError::NewProof {
            user_id: "yadgar:user:0001".into(),
            check: "the compare-and-swap bytes are not the bytes read",
        })
    );
}

/// A dropped row is refused: coverage is the Job's to state.
#[test]
fn a_dropped_row_fails_the_new_key_proof() {
    let corpus = rows(&old(), 3);
    let mut built = rewrap(&old(), &new(), &corpus).expect("rewrap");
    built.pop();
    assert_eq!(
        prove_new(&old(), &new(), &corpus, &built),
        Err(RotateError::Coverage { read: 3, sent: 2 })
    );
}

// ---------------------------------------------------------------------------
// THE ANSWER
// ---------------------------------------------------------------------------

/// `rows_rewritten` that is not the rows read fails the Job.
///
/// MUTATION THAT REDDENS: dropping the `rows_rewritten` compare.
#[tokio::test]
async fn a_rows_rewritten_mismatch_fails() {
    let script = Script {
        rotate: vec![Answer::Outcome(4)],
        ..stored(rows(&old(), 5))
    };
    let (result, asked) = run(script).await;

    assert_eq!(
        result,
        Err(RotateError::CountMismatch {
            read: 5,
            rewritten: 4
        })
    );
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
}

/// FAILED_PRECONDITION is the marker CAS and is not retried.
#[tokio::test]
async fn a_marker_cas_failure_is_reported_and_not_retried() {
    let script = Script {
        rotate: vec![Answer::Failed(tonic::Code::FailedPrecondition)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    assert_eq!(result, Err(RotateError::MarkerChanged));
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
}

/// ABORTED is the rows changing after the read and is not retried.
#[tokio::test]
async fn a_row_cas_failure_is_reported_and_not_retried() {
    let script = Script {
        rotate: vec![Answer::Failed(tonic::Code::Aborted)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    assert_eq!(result, Err(RotateError::RowsChanged));
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
}

/// A lost response: the contract's recovery is a read with the NEW keys, and
/// MATCH means the rotation committed. Still one rotate call.
#[tokio::test]
async fn a_lost_response_confirmed_by_the_new_marker_is_a_commit() {
    let script = Script {
        get: vec![
            outcome(db::KeyIdentityOutcome::Match),
            outcome(db::KeyIdentityOutcome::Match),
        ],
        rotate: vec![Answer::Failed(tonic::Code::Unavailable)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    let rotated = result.expect("MATCH under the new keys is a commit");
    assert_eq!(rotated.rows_rewritten, None, "the count was never seen");
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
    assert_eq!(asked.get.len(), 2);
    assert_eq!(asked.get[1].key_fingerprint, fingerprint(&new()));
}

/// A lost response the new marker does not confirm is a failure naming the
/// idempotency key, so the operator can replay it.
#[tokio::test]
async fn a_lost_response_not_confirmed_fails_naming_the_key() {
    let script = Script {
        get: vec![
            outcome(db::KeyIdentityOutcome::Match),
            outcome(db::KeyIdentityOutcome::Mismatch),
        ],
        rotate: vec![Answer::Failed(tonic::Code::DeadlineExceeded)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    let key = asked.rotate_key_identity[0]
        .idempotency
        .as_ref()
        .expect("idempotency")
        .key
        .clone();
    assert_eq!(
        result,
        Err(RotateError::ResponseLost {
            code: tonic::Code::DeadlineExceeded,
            idempotency_key: key,
        })
    );
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
}

/// No error message carries key material, plaintext or ciphertext.
#[test]
fn errors_carry_ids_and_check_names_only() {
    let message = RotateError::OldProof {
        user_id: "yadgar:user:0002".into(),
        check: "external_id_ciphertext does not decrypt under the old key",
    }
    .to_string();
    assert!(message.contains("yadgar:user:0002"));
    assert!(!message.contains("Operator"));
}

// ---------------------------------------------------------------------------
// REVIEW FOLLOW-UPS (iam#265): every code that may follow a commit is
// recovered; a re-run after a commit is success
// ---------------------------------------------------------------------------

/// INTERNAL can follow a commit (a proxy's RST_STREAM, a response that failed
/// to decode), so it takes the recovery read, and MATCH is a commit.
///
/// MUTATION THAT REDDENS: INTERNAL added to the definite-refusal codes.
#[tokio::test]
async fn internal_confirmed_by_the_new_marker_is_a_commit() {
    let script = Script {
        get: vec![
            outcome(db::KeyIdentityOutcome::Match),
            outcome(db::KeyIdentityOutcome::Match),
        ],
        rotate: vec![Answer::Failed(tonic::Code::Internal)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    let rotated = result.expect("MATCH under the new keys is a commit");
    assert_eq!(rotated.rows_rewritten, None);
    assert!(!rotated.already_rotated);
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
    assert_eq!(asked.get.len(), 2);
    assert_eq!(asked.get[1].key_fingerprint, fingerprint(&new()));
}

/// INTERNAL the new marker does not confirm is a lost response, never a
/// "nothing was written" refusal.
#[tokio::test]
async fn internal_not_confirmed_is_a_lost_response() {
    let script = Script {
        get: vec![
            outcome(db::KeyIdentityOutcome::Match),
            outcome(db::KeyIdentityOutcome::Mismatch),
        ],
        rotate: vec![Answer::Failed(tonic::Code::Internal)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    match result {
        Err(RotateError::ResponseLost { code, .. }) => assert_eq!(code, tonic::Code::Internal),
        other => panic!("expected ResponseLost, got {other:?}"),
    }
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
}

/// INVALID_ARGUMENT guarantees nothing committed: a refusal, with no recovery
/// read.
///
/// MUTATION THAT REDDENS: INVALID_ARGUMENT dropped from the definite-refusal
/// codes (it then takes the recovery read).
#[tokio::test]
async fn invalid_argument_is_a_definite_refusal_with_no_recovery_read() {
    let script = Script {
        rotate: vec![Answer::Failed(tonic::Code::InvalidArgument)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    assert_eq!(
        result,
        Err(RotateError::Refused {
            code: tonic::Code::InvalidArgument
        })
    );
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
    assert_eq!(asked.get.len(), 1, "no recovery read");
}

/// A re-run after an earlier run committed: the old keys read MISMATCH and
/// the new keys MATCH. That is success, with nothing read and no call.
///
/// MUTATION THAT REDDENS: MISMATCH under the old keys failing without the
/// read under the new keys.
#[tokio::test]
async fn a_store_already_rotated_to_the_new_keys_is_success_with_no_call() {
    let script = Script {
        get: vec![
            outcome(db::KeyIdentityOutcome::Mismatch),
            outcome(db::KeyIdentityOutcome::Match),
        ],
        ..stored(rows(&new(), 2))
    };
    let (result, asked) = run(script).await;

    let rotated = result.expect("already rotated is success");
    assert!(rotated.already_rotated);
    assert_eq!(rotated.rows_read, 0);
    assert_eq!(rotated.rows_rewritten, None);
    assert_eq!(asked.get.len(), 2);
    assert_eq!(asked.get[1].key_fingerprint, fingerprint(&new()));
    assert!(asked.list.is_empty(), "nothing read");
    assert!(asked.rotate_key_identity.is_empty(), "no call");
}

/// The lost-response message tells the operator to re-run, never to replay
/// a key no flag accepts; the key stays for log correlation.
#[test]
fn a_lost_response_says_re_run_not_replay() {
    let message = RotateError::ResponseLost {
        code: tonic::Code::Internal,
        idempotency_key: "iam:rotate-keys:v1:k".into(),
    }
    .to_string();
    assert!(message.contains("re-run the Job"), "{message}");
    assert!(!message.contains("replay"), "{message}");
    assert!(message.contains("iam:rotate-keys:v1:k"), "{message}");
}

/// INTERNAL is never reported as "nothing was written".
#[test]
fn only_definite_refusals_say_nothing_was_written() {
    let refused = RotateError::Refused {
        code: tonic::Code::InvalidArgument,
    }
    .to_string();
    assert!(refused.contains("Nothing was written"));
    let lost = RotateError::ResponseLost {
        code: tonic::Code::Internal,
        idempotency_key: String::new(),
    }
    .to_string();
    assert!(!lost.contains("Nothing was written"), "{lost}");
}

// ---------------------------------------------------------------------------
// F4 (iam#265 review): the recovery read POLLS, so a commit still in flight
// when the call's deadline passed is seen
// ---------------------------------------------------------------------------

/// DEADLINE_EXCEEDED while the transaction is still running: the first
/// recovery reads see the old marker, a later one sees the new. That is a
/// commit.
///
/// MUTATION THAT REDDENS: one recovery read only (`recovery_reads` ignored).
#[tokio::test]
async fn a_commit_still_in_flight_is_seen_by_a_later_recovery_read() {
    let script = Script {
        get: vec![
            outcome(db::KeyIdentityOutcome::Match),
            outcome(db::KeyIdentityOutcome::Mismatch),
            outcome(db::KeyIdentityOutcome::Mismatch),
            outcome(db::KeyIdentityOutcome::Match),
        ],
        rotate: vec![Answer::Failed(tonic::Code::DeadlineExceeded)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = run(script).await;

    let rotated = result.expect("the third recovery read sees the commit");
    assert_eq!(rotated.rows_rewritten, None);
    assert_eq!(asked.rotate_key_identity.len(), 1, "one call, no retry");
    assert_eq!(
        asked.get.len(),
        4,
        "one marker read, then three recovery reads"
    );
    assert!(asked.get[1..]
        .iter()
        .all(|g| g.key_fingerprint == fingerprint(&new())));
}

/// The polling is bounded: after `recovery_reads` reads that never see the new
/// marker, the response is lost.
///
/// MUTATION THAT REDDENS: an unbounded poll (the test then never ends; the
/// timeout below fails it).
#[tokio::test]
async fn the_recovery_poll_is_bounded() {
    let script = Script {
        get: vec![
            outcome(db::KeyIdentityOutcome::Match),
            outcome(db::KeyIdentityOutcome::Mismatch),
        ],
        rotate: vec![Answer::Failed(tonic::Code::DeadlineExceeded)],
        ..stored(rows(&old(), 2))
    };
    let (result, asked) = tokio::time::timeout(Duration::from_secs(20), run(script))
        .await
        .expect("the poll ends");

    assert!(matches!(result, Err(RotateError::ResponseLost { .. })));
    assert_eq!(asked.get.len(), 1 + SMALL.recovery_reads);
}

/// The production limits poll for at least two minutes, the window a large
/// corpus's transaction may outlive the call's deadline by.
#[test]
fn the_standard_recovery_window_is_at_least_two_minutes() {
    let standard = Limits::STANDARD;
    let window =
        standard.recovery_interval * u32::try_from(standard.recovery_reads).expect("small");
    assert!(window >= Duration::from_secs(120), "{window:?}");
    assert!(standard.recovery_reads > 1);
}
