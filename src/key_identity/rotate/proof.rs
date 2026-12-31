//! Both proofs of the `rotate-keys` Job (ADR-0989): the OLD key set over the
//! bytes read, and the NEW key set over the bytes that will be SENT. See
//! [`super`] for why both are `iam`'s and never `iam-db`'s.

use zeroize::Zeroizing;

use super::RotateError;
use crate::crypto::Keys;
use crate::pb::yadgar::iamdb::v1 as db;

type Plaintexts = (Zeroizing<String>, Zeroizing<String>);

/// One row's plaintexts under the OLD keys, with both old-key checks.
fn open_old(old: &Keys, row: &db::KeyIdentityEvidence) -> Result<Plaintexts, RotateError> {
    let fail = |check| RotateError::OldProof {
        user_id: row.user_id.clone(),
        check,
    };
    let external_id = Zeroizing::new(
        old.decrypt(&row.external_id_ciphertext)
            .map_err(|_| fail("external_id_ciphertext does not decrypt under the old key"))?,
    );
    let display_name = Zeroizing::new(
        old.decrypt(&row.display_name_ciphertext)
            .map_err(|_| fail("display_name_ciphertext does not decrypt under the old key"))?,
    );
    if old.blind_index(&external_id) != row.external_id_blind_index {
        return Err(fail(
            "external_id_blind_index does not match under the old blind-index key",
        ));
    }
    Ok((external_id, display_name))
}

/// The OLD-key proof over every row, and the request rows under the NEW keys.
/// Each row's compare-and-swap is the bytes read, exactly.
pub fn rewrap(
    old: &Keys,
    new: &Keys,
    read: &[db::KeyIdentityEvidence],
) -> Result<Vec<db::KeyRotationRow>, RotateError> {
    read.iter()
        .map(|row| {
            let (external_id, display_name) = open_old(old, row)?;
            let fail = |check| RotateError::NewProof {
                user_id: row.user_id.clone(),
                check,
            };
            Ok(db::KeyRotationRow {
                user_id: row.user_id.clone(),
                expect_external_id_ciphertext: row.external_id_ciphertext.clone(),
                expect_display_name_ciphertext: row.display_name_ciphertext.clone(),
                expect_external_id_blind_index: row.external_id_blind_index.clone(),
                external_id_ciphertext: new
                    .encrypt(&external_id)
                    .map_err(|_| fail("external_id does not encrypt under the new key"))?,
                display_name_ciphertext: new
                    .encrypt(&display_name)
                    .map_err(|_| fail("display_name does not encrypt under the new key"))?,
                external_id_blind_index: new.blind_index(&external_id),
            })
        })
        .collect()
}

/// The NEW-key proof, over the rows exactly as they will be SENT: the same
/// ids in the order read, each CAS the bytes read, each replacement
/// ciphertext decrypting under the new key to the old-key plaintext, and each
/// replacement blind index the new blind-index key's.
pub fn prove_new(
    old: &Keys,
    new: &Keys,
    read: &[db::KeyIdentityEvidence],
    sent: &[db::KeyRotationRow],
) -> Result<(), RotateError> {
    if read.len() != sent.len() {
        return Err(RotateError::Coverage {
            read: read.len(),
            sent: sent.len(),
        });
    }
    for (was, row) in read.iter().zip(sent) {
        let fail = |check| RotateError::NewProof {
            user_id: was.user_id.clone(),
            check,
        };
        if row.user_id != was.user_id
            || row.expect_external_id_ciphertext != was.external_id_ciphertext
            || row.expect_display_name_ciphertext != was.display_name_ciphertext
            || row.expect_external_id_blind_index != was.external_id_blind_index
        {
            return Err(fail("the compare-and-swap bytes are not the bytes read"));
        }
        let (external_id, display_name) = open_old(old, was)?;
        let new_external_id =
            Zeroizing::new(new.decrypt(&row.external_id_ciphertext).map_err(|_| {
                fail("the new external_id_ciphertext does not decrypt under the new key")
            })?);
        let new_display_name =
            Zeroizing::new(new.decrypt(&row.display_name_ciphertext).map_err(|_| {
                fail("the new display_name_ciphertext does not decrypt under the new key")
            })?);
        if *new_external_id != *external_id {
            return Err(fail(
                "the new external_id_ciphertext does not round-trip to the old plaintext",
            ));
        }
        if *new_display_name != *display_name {
            return Err(fail(
                "the new display_name_ciphertext does not round-trip to the old plaintext",
            ));
        }
        if new.blind_index(&new_external_id) != row.external_id_blind_index {
            return Err(fail(
                "the new external_id_blind_index does not match under the new blind-index key",
            ));
        }
    }
    Ok(())
}
