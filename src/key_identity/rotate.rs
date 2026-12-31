//! The `iam rotate-keys` Job (ADR-0989): re-encrypt every `iam_user` row and
//! replace the key-identity marker, in ONE `RotateKeyIdentity` call.
//!
//! ADR-0989's offline procedure: stop every `iam` replica, back the store up,
//! run this Job with the OLD key set and the NEW key set mounted, then start
//! `iam` on the new keys. `iam-db` holds no key (D72) and checks neither
//! proof, so both proofs are this module's:
//!
//! 1. **The old key set.** `GetKeyIdentity` under the old fingerprint answers
//!    MATCH (or ABSENT, a populated store that never recorded a marker). Every
//!    row of EVERY page of `ListKeyIdentityEvidence` decrypts under the old
//!    encryption key, both ciphertexts, and its blind index recomputes under
//!    the old blind-index key.
//! 2. **The new key set, over the bytes that are SENT.** The request rows are
//!    built first; then each row's replacement ciphertexts are decrypted under
//!    the new key and compared with the old-key plaintext, and its replacement
//!    blind index is recomputed under the new blind-index key. `new_marker`
//!    is derived from the same key object. After the commit `iam`'s boot check
//!    compares fingerprints only, so this round trip is the only guard against
//!    a marker that names keys the rows are not under.
//!
//! Only then is the arm called, ONCE. Nothing here retries it: with `iam`
//! stopped nothing should change, so a refusal is something the operator must
//! find. A lost response is checked the way the contract says, by reading the
//! marker under the NEW keys.
//!
//! **NOTHING SECRET IS LOGGED OR RETURNED.** No plaintext, no key, no
//! ciphertext: counts, user ids, check names and fingerprints (the stored
//! fingerprint is not secret; the contract says so). Never `{:?}` a
//! `KeyIdentityEvidence`, a `KeyRotationRow` or a request: prost's `Debug`
//! prints the bytes.

use std::collections::HashSet;
use std::time::Duration;

use tonic::transport::Channel;
use tonic::Request;
use yadgar_dial::Deadline;

use super::{DERIVATION_VERSION, DOMAIN};
use crate::crypto::Keys;
use crate::pb::yadgar::common::v1::Idempotency;
use crate::pb::yadgar::iamdb::v1 as db;
use crate::pb::yadgar::iamdb::v1::iam_db_service_client::IamDbServiceClient;
use db::rotate_key_identity_request::ExpectMarker;

mod proof;
pub use proof::{prove_new, rewrap};

/// The directory holding the OLD `encryption.key` and `blind-index.key`.
pub const OLD_KEYS_DIR: &str = "ROTATE_KEYS_OLD_DIR";
/// The directory holding the NEW `encryption.key` and `blind-index.key`.
pub const NEW_KEYS_DIR: &str = "ROTATE_KEYS_NEW_DIR";

/// How the corpus is paged, and the hard cap that makes the read fail
/// closed.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Asked of `ListKeyIdentityEvidence`; the server caps a larger one.
    pub page_size: i32,
    /// The most pages read. A corpus that still has a page after this many is
    /// refused, never rotated in part.
    pub max_pages: usize,
    /// How many `GetKeyIdentity` reads under the NEW keys the recovery makes
    /// after a call whose outcome is unknown, at least one.
    pub recovery_reads: usize,
    /// The wait before each recovery read after the first.
    pub recovery_interval: Duration,
}

impl Limits {
    /// 500 rows a page, 1000 pages. The request carrying the corpus hits
    /// gRPC's message limit at several thousand rows (iamdb contract), long
    /// before this cap; the cap exists so a peer that never stops handing out
    /// tokens cannot spin the Job.
    pub const STANDARD: Self = Self {
        page_size: 500,
        max_pages: 1000,
        recovery_reads: 25,
        recovery_interval: Duration::from_secs(5),
    };
}

/// Which `expect_marker` member the call carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expected {
    /// The store's marker named the old key set.
    Stored,
    /// The store held no marker (a populated pre-marker store).
    Absent,
}

/// A rotation that committed, now or on an earlier run.
#[derive(Debug, PartialEq, Eq)]
pub struct Rotated {
    /// The store's marker already named the NEW key set: an earlier run
    /// committed, and this run read and wrote nothing (`rows_read` 0,
    /// `rows_rewritten` `None`).
    pub already_rotated: bool,
    pub rows_read: usize,
    /// `None` only when the response was lost and the commit was confirmed
    /// by reading the marker under the new keys.
    pub rows_rewritten: Option<u32>,
    pub expected: Expected,
    pub old_fingerprint: Vec<u8>,
    pub new_fingerprint: Vec<u8>,
}

/// Why the Job stopped. Every variant before [`RotateError::MarkerChanged`]
/// is raised BEFORE `RotateKeyIdentity` is called, so the store is untouched.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RotateError {
    #[error(
        "the old and new key sets have the same fingerprint: the new keys are the old keys. \
         Nothing was read or written"
    )]
    SameKeys,
    #[error(
        "GetKeyIdentity under the OLD keys answered {0}: the old key set is not the one the \
         store's marker names. Nothing was written"
    )]
    OldKeysNotStored(&'static str),
    #[error("{arm} failed with {code:?}. Nothing was written")]
    Read {
        arm: &'static str,
        code: tonic::Code,
    },
    #[error(
        "ListKeyIdentityEvidence served an empty page with a continuation token: the corpus \
         cannot be read whole. Nothing was written"
    )]
    EmptyPage,
    #[error(
        "ListKeyIdentityEvidence still had rows after {pages} pages, the cap: the corpus cannot \
         be read whole. Nothing was written"
    )]
    PageCap { pages: usize },
    #[error(
        "ListKeyIdentityEvidence served {user_id} twice: the corpus cannot be read whole. \
         Nothing was written"
    )]
    DuplicateRow { user_id: String },
    #[error(
        "the store holds no row and no marker: there is nothing to rotate, and the contract \
         refuses empty rows under expect_absent. Nothing was written"
    )]
    NothingToRotate,
    #[error("the old-key proof failed for {user_id}: {check}. Nothing was written")]
    OldProof {
        user_id: String,
        check: &'static str,
    },
    #[error("the new-key proof failed for {user_id}: {check}. Nothing was written")]
    NewProof {
        user_id: String,
        check: &'static str,
    },
    #[error("the request covers {sent} rows but {read} were read. Nothing was written")]
    Coverage { read: usize, sent: usize },
    #[error(
        "RotateKeyIdentity answered FAILED_PRECONDITION: the stored marker is not the one \
         expected (another key set, or a rotation that already committed). Nothing was \
         written; not retried"
    )]
    MarkerChanged,
    #[error(
        "RotateKeyIdentity answered ABORTED: the rows changed after they were read. Is every iam \
         replica stopped? Nothing was written; not retried"
    )]
    RowsChanged,
    #[error(
        "RotateKeyIdentity refused with {code:?}, a code iam-db answers only before its \
         transaction commits (a request fault, or a message refused at the transport). Nothing \
         was written; not retried"
    )]
    Refused { code: tonic::Code },
    #[error(
        "RotateKeyIdentity COMMITTED but reports {rewritten} rows rewritten against {read} read. \
         The store now names the new key set; verify it against the backup before starting iam"
    )]
    CountMismatch { read: usize, rewritten: u32 },
    #[error(
        "RotateKeyIdentity's response was lost ({code:?}) and GetKeyIdentity under the NEW keys \
         does not answer MATCH. The rotation may or may not have committed: check the marker, then \
         re-run the Job (it reports a store already rotated and exits 0), or restore from the \
         backup. Idempotency key, for correlating iam-db's logs: {idempotency_key}"
    )]
    ResponseLost {
        code: tonic::Code,
        idempotency_key: String,
    },
}

/// `main`'s dispatch: `iam rotate-keys` runs [`job`], anything else awaits
/// `serve`, the service's own boot. `serve` is a future and does nothing until
/// awaited, so the Job path never touches the listener or the broker.
pub async fn dispatch(
    mut args: impl Iterator<Item = String>,
    serve: impl std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>,
) -> Result<(), Box<dyn std::error::Error>> {
    match args.nth(1).as_deref() {
        Some("rotate-keys") => job().await,
        _ => serve.await,
    }
}

/// The `rotate-keys` Job, run with every `iam` replica stopped and the store
/// backed up. Shares the `iam-db` dial and the logging with the service, and
/// nothing else; it serves nothing. Logs counts and fingerprints only.
pub async fn job() -> Result<(), Box<dyn std::error::Error>> {
    crate::boot::logging();
    let old = Keys::from_dir(&crate::boot::env_required(OLD_KEYS_DIR)?)?;
    let new = Keys::from_dir(&crate::boot::env_required(NEW_KEYS_DIR)?)?;
    let (db, ceiling, _db_tls) = crate::boot::iam_db().await?;
    let mut client = IamDbServiceClient::new(db);
    let rotated = rotate(&mut client, ceiling, &old, &new, Limits::STANDARD).await?;
    let (old_fingerprint, new_fingerprint) =
        (hex(&rotated.old_fingerprint), hex(&rotated.new_fingerprint));
    match rotated.rows_rewritten {
        None if rotated.already_rotated => tracing::info!(
            %old_fingerprint,
            %new_fingerprint,
            "ALREADY ROTATED: the store's marker names the new key set, so an earlier run \
             committed. Nothing was read or written. Start iam with the new keys (ADR-0989)"
        ),
        Some(rows_rewritten) => tracing::info!(
            rows_read = rotated.rows_read,
            rows_rewritten,
            %old_fingerprint,
            %new_fingerprint,
            "rotation COMMITTED: every row is under the new key set and the marker names it. \
             Start iam with the new keys (ADR-0989)"
        ),
        None => tracing::warn!(
            rows_read = rotated.rows_read,
            %old_fingerprint,
            %new_fingerprint,
            "rotation COMMITTED: the response was lost, and GetKeyIdentity under the new keys \
             answers MATCH. rows_rewritten was not seen. Start iam with the new keys (ADR-0989)"
        ),
    }
    Ok(())
}

/// Run the rotation. See the module doc for the order of the proofs.
pub async fn rotate(
    client: &mut IamDbServiceClient<Channel>,
    ceiling: Duration,
    old: &Keys,
    new: &Keys,
    limits: Limits,
) -> Result<Rotated, RotateError> {
    let old_fingerprint = old.key_identity_fingerprint(DOMAIN);
    let new_fingerprint = new.key_identity_fingerprint(DOMAIN);
    if old_fingerprint == new_fingerprint {
        return Err(RotateError::SameKeys);
    }

    let expected = match read_marker(client, ceiling, &old_fingerprint).await? {
        db::KeyIdentityOutcome::Match => Expected::Stored,
        db::KeyIdentityOutcome::Absent => Expected::Absent,
        // A RE-RUN AFTER A COMMIT reads MISMATCH under the old keys, because
        // the marker names the new ones. That is success, not a fault: say so
        // and make no call.
        db::KeyIdentityOutcome::Mismatch => {
            return match read_marker(client, ceiling, &new_fingerprint).await {
                Ok(db::KeyIdentityOutcome::Match) => Ok(Rotated {
                    already_rotated: true,
                    rows_read: 0,
                    rows_rewritten: None,
                    expected: Expected::Stored,
                    old_fingerprint,
                    new_fingerprint,
                }),
                _ => Err(RotateError::OldKeysNotStored("MISMATCH")),
            }
        }
        other => return Err(RotateError::OldKeysNotStored(short_name(other))),
    };

    let read = read_all(client, ceiling, limits).await?;
    if read.is_empty() && expected == Expected::Absent {
        return Err(RotateError::NothingToRotate);
    }
    tracing::info!(
        rows = read.len(),
        old_fingerprint = %hex(&old_fingerprint),
        new_fingerprint = %hex(&new_fingerprint),
        "read every row of iam_user; proving the old key set and re-encrypting (ADR-0989)"
    );

    let rows = rewrap(old, new, &read)?;
    prove_new(old, new, &read, &rows)?;
    tracing::info!(
        rows = rows.len(),
        "both proofs passed over every row; calling RotateKeyIdentity once (ADR-0989)"
    );

    let idempotency_key = format!(
        "iam:rotate-keys:v{DERIVATION_VERSION}:{}",
        uuid::Uuid::now_v7()
    );
    let request = db::RotateKeyIdentityRequest {
        idempotency: Some(Idempotency {
            key: idempotency_key.clone(),
        }),
        expect_marker: Some(match expected {
            Expected::Stored => ExpectMarker::ExpectStored(marker(old_fingerprint.clone())),
            Expected::Absent => ExpectMarker::ExpectAbsent(db::NoKeyIdentityMarker {}),
        }),
        new_marker: Some(marker(new_fingerprint.clone())),
        rows,
    };
    let answered = Deadline::none()
        .call(ceiling, Request::new(request), |r| {
            client.rotate_key_identity(r)
        })
        .await;

    let rows_rewritten = match answered {
        Ok(response) => {
            let rewritten = response.into_inner().rows_rewritten;
            if usize::try_from(rewritten).ok() != Some(read.len()) {
                return Err(RotateError::CountMismatch {
                    read: read.len(),
                    rewritten,
                });
            }
            Some(rewritten)
        }
        Err(status) => match status.code() {
            tonic::Code::FailedPrecondition => return Err(RotateError::MarkerChanged),
            tonic::Code::Aborted => return Err(RotateError::RowsChanged),
            code if definitely_refused(code) => return Err(RotateError::Refused { code }),
            code => {
                // EVERY OTHER CODE MAY FOLLOW A COMMIT: INTERNAL from a proxy's
                // RST_STREAM or a response that failed to decode, as much as
                // UNAVAILABLE or DEADLINE_EXCEEDED. THE CONTRACT'S RECOVERY:
                // MATCH under the NEW keys means the rotation committed.
                // Anything else, a read failure included, is the operator's.
                match committed(client, ceiling, &new_fingerprint, limits).await {
                    true => None,
                    false => {
                        return Err(RotateError::ResponseLost {
                            code,
                            idempotency_key,
                        })
                    }
                }
            }
        },
    };

    Ok(Rotated {
        already_rotated: false,
        rows_read: read.len(),
        rows_rewritten,
        expected,
        old_fingerprint,
        new_fingerprint,
    })
}

/// Whether the store's marker names the NEW key set, read up to
/// `limits.recovery_reads` times, `limits.recovery_interval` apart.
///
/// POLLED, NOT READ ONCE (iam#265 review F4). A call that ended on
/// DEADLINE_EXCEEDED can leave iam-db's transaction still running: a large
/// corpus can outlive the iam-db request timeout, which `yadgar_dial` caps at
/// 59 seconds. A single read made at once sees the old marker and reports a
/// lost response for a rotation that commits a moment later. Bounded, so the
/// Job always ends.
async fn committed(
    client: &mut IamDbServiceClient<Channel>,
    ceiling: Duration,
    new_fingerprint: &[u8],
    limits: Limits,
) -> bool {
    for read in 0..limits.recovery_reads.max(1) {
        if read > 0 {
            tokio::time::sleep(limits.recovery_interval).await;
        }
        if let Ok(db::KeyIdentityOutcome::Match) =
            read_marker(client, ceiling, new_fingerprint).await
        {
            return true;
        }
        tracing::info!(
            read = read + 1,
            of = limits.recovery_reads.max(1),
            "the marker does not name the new key set yet; a commit may still be in flight"
        );
    }
    false
}

/// A code that GUARANTEES nothing committed, beside FAILED_PRECONDITION and
/// ABORTED, which have their own variants.
///
/// - INVALID_ARGUMENT: iam-db raises it from request checks before its
///   transaction, or inside the transaction before the commit (a D9 key
///   under another payload, a UNIQUE collision), and the dropped
///   transaction rolls back (iam-db `service/key_identity/rotate.rs`).
/// - OUT_OF_RANGE and RESOURCE_EXHAUSTED: a message over gRPC's size limit,
///   refused at the transport before any handler runs (iamdb contract,
///   RotateKeyIdentityRequest). iam-db's handler never answers either.
///
/// Every other code may arrive after a commit, so it takes the recovery read.
fn definitely_refused(code: tonic::Code) -> bool {
    matches!(
        code,
        tonic::Code::InvalidArgument | tonic::Code::OutOfRange | tonic::Code::ResourceExhausted
    )
}

fn marker(key_fingerprint: Vec<u8>) -> db::KeyIdentityMarker {
    db::KeyIdentityMarker {
        derivation_version: DERIVATION_VERSION,
        key_fingerprint,
    }
}

/// The member's name without the enum prefix, as the contract writes it.
fn short_name(outcome: db::KeyIdentityOutcome) -> &'static str {
    let full = outcome.as_str_name();
    full.strip_prefix("KEY_IDENTITY_OUTCOME_").unwrap_or(full)
}

/// `GetKeyIdentity` for `fingerprint`, as its outcome. Writes nothing.
async fn read_marker(
    client: &mut IamDbServiceClient<Channel>,
    ceiling: Duration,
    fingerprint: &[u8],
) -> Result<db::KeyIdentityOutcome, RotateError> {
    let ask = Request::new(db::GetKeyIdentityRequest {
        key_fingerprint: fingerprint.to_vec(),
        derivation_version: DERIVATION_VERSION,
    });
    let raw = Deadline::none()
        .call(ceiling, ask, |r| client.get_key_identity(r))
        .await
        .map_err(|status| RotateError::Read {
            arm: "GetKeyIdentity",
            code: status.code(),
        })?
        .into_inner()
        .outcome;
    // An unknown member is not a MATCH and not ABSENT, so it refuses.
    Ok(db::KeyIdentityOutcome::try_from(raw).unwrap_or(db::KeyIdentityOutcome::Unspecified))
}

/// EVERY row, every page, in the order served. Fails closed on the page cap,
/// an empty page that still has a token, and a row served twice.
async fn read_all(
    client: &mut IamDbServiceClient<Channel>,
    ceiling: Duration,
    limits: Limits,
) -> Result<Vec<db::KeyIdentityEvidence>, RotateError> {
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let mut page_token = String::new();
    for _ in 0..limits.max_pages {
        let ask = Request::new(db::ListKeyIdentityEvidenceRequest {
            page_size: limits.page_size,
            page_token,
        });
        let page = Deadline::none()
            .call(ceiling, ask, |r| client.list_key_identity_evidence(r))
            .await
            .map_err(|status| RotateError::Read {
                arm: "ListKeyIdentityEvidence",
                code: status.code(),
            })?
            .into_inner();
        if page.evidence.is_empty() && !page.next_page_token.is_empty() {
            return Err(RotateError::EmptyPage);
        }
        for row in page.evidence {
            if !seen.insert(row.user_id.clone()) {
                return Err(RotateError::DuplicateRow {
                    user_id: row.user_id,
                });
            }
            rows.push(row);
        }
        if page.next_page_token.is_empty() {
            return Ok(rows);
        }
        page_token = page.next_page_token;
    }
    Err(RotateError::PageCap {
        pages: limits.max_pages,
    })
}

/// Lowercase hex, for fingerprints in logs.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
