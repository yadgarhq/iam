//! `iam rotate-keys` (ADR-0989) as an operator runs it: the binary, not the
//! library. The library's proofs are tested against a fake `iam-db` in
//! `src/key_identity/tests/rotate.rs`; these hold the dispatch and the
//! refusals that come before any round trip.

mod support;

use std::process::Command;

use support::{cleartext_env, fresh_keys_dir, BIN};

/// Run `iam rotate-keys` with exactly `vars`, and return the `Error: ` line.
fn refusal(vars: &[(&str, String)]) -> String {
    let out = Command::new(BIN)
        .arg("rotate-keys")
        .env_clear()
        .envs(vars.iter().map(|(k, v)| (*k, v.as_str())))
        .output()
        .expect("the test rig could not start the binary");
    assert!(!out.status.success(), "a refusal exits non-zero");
    let stderr = String::from_utf8_lossy(&out.stderr);
    stderr
        .lines()
        .rfind(|l| l.starts_with("Error: "))
        .unwrap_or_else(|| panic!("no `Error: ` line on stderr: {stderr}"))
        .to_string()
}

/// The subcommand takes the rotation path, not the serve path: an empty
/// environment refuses on the OLD key directory, not on `LISTEN_*`.
///
/// MUTATION THAT REDDENS: `main` ignoring its first argument (the serve path
/// refuses on the listener first).
#[test]
fn rotate_keys_refuses_naming_the_old_keys_dir() {
    let line = refusal(&[]);
    assert!(line.contains("ROTATE_KEYS_OLD_DIR"), "{line}");
    assert!(!line.contains("LISTEN"), "{line}");
}

/// With the old keys given, the new key directory is required next.
#[test]
fn rotate_keys_refuses_naming_the_new_keys_dir() {
    let keys = fresh_keys_dir();
    let line = refusal(&[("ROTATE_KEYS_OLD_DIR", keys.display().to_string())]);
    assert!(line.contains("ROTATE_KEYS_NEW_DIR"), "{line}");
}

/// The same key set as old and new is refused before any round trip, as its
/// sentence: the whole wiring, environment to `rotate`, reached.
#[test]
fn rotate_keys_refuses_the_same_keys_as_old_and_new() {
    let keys = fresh_keys_dir();
    let mut vars = cleartext_env(&keys);
    vars.push(("ROTATE_KEYS_OLD_DIR", keys.display().to_string()));
    vars.push(("ROTATE_KEYS_NEW_DIR", keys.display().to_string()));
    let line = refusal(&vars);
    assert!(line.contains("same fingerprint"), "{line}");
}
