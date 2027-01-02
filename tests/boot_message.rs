//! What an operator reads when the boot refuses (ledger 1258).
//!
//! `main` used to return `Result<(), Box<dyn Error>>`, and Rust prints a `main`
//! that returns `Err` with DEBUG. A bare `?` on a typed error — `Keys::from_env`
//! is the first one `run` can reach — arrived as its variant name,
//! `Unconfigured`; a refusal already converted to its sentence arrived as a
//! quoted, escaped string: `Error: "LISTEN is not a host:port address: …"`,
//! every inner quote a `\"`. `main` now calls `run()` and prints `Error: {e}`
//! with Display. The unit tests in `src/` prove the sentences exist; only
//! running the BINARY proves they reach the operator as written.
//!
//! **The exit code is not what these tests discriminate.** An `Err` from
//! `main` exits 1 and so does `ExitCode::FAILURE`, so reverting to
//! `-> Result` turns the Display assertion red and leaves the exit code alone.

mod support;

use std::process::Command;

use support::{
    cleartext_env, fresh_keys_dir, mountinfo, run_to_exit, run_to_exit_with_document, BIN,
};

/// The `Error: ` line from a refused boot, held to plain Display.
fn refusal_line(status: std::process::ExitStatus, stderr: &str) -> String {
    assert!(
        !status.success(),
        "a refused boot must exit non-zero: {status:?}"
    );
    let line = stderr
        .lines()
        .rfind(|l| l.starts_with("Error: "))
        .unwrap_or_else(|| panic!("no `Error: ` line on stderr: {stderr}"))
        .to_string();
    assert!(
        !line.starts_with("Error: \"") && !line.contains("\\\""),
        "the refusal was printed as a Debug string: {line}"
    );
    line
}

/// Run the binary directly, for refusals that come before `shared.yaml` is
/// read and so need no mount namespace.
fn refusal_without_mounts(vars: &[(&str, String)]) -> String {
    let out = Command::new(BIN)
        .env_clear()
        .envs(vars.iter().map(|(k, v)| (*k, v.as_str())))
        .output()
        .expect("the test rig could not start the binary");
    refusal_line(out.status, &String::from_utf8_lossy(&out.stderr))
}

/// The five listener limits (ADR-1006), at the chart's defaults. The listener
/// reads them beside its transport, so every case that must get PAST the
/// listener states them.
fn limits_env() -> Vec<(&'static str, String)> {
    vec![
        ("LISTEN_MAX_CONCURRENT_STREAMS", "256".to_string()),
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", "30".to_string()),
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", "10".to_string()),
        ("LISTEN_MAX_HEADER_LIST_BYTES", "16384".to_string()),
        ("LISTEN_MAX_CONNECTION_AGE_SECS", "1800".to_string()),
    ]
}

/// A TYPED error: `KeyError::Unconfigured`, reached by a bare `?` — `run`'s
/// first typed refusal once `boot::listener` is past. Debug of the error
/// would print `Unconfigured`, the bare variant name with nothing an
/// operator can act on.
///
/// `LISTEN_TLS_ENABLED` IS STATED EXPLICITLY, "0" (ADR-0845): `boot::listener`
/// runs BEFORE the keys are read and now refuses an absent value rather than
/// treating it as cleartext, so an empty environment would stop at that
/// refusal before ever reaching the one this test is about.
///
/// `LISTEN_TLS_CLIENT_AUTH` is stated as `off` for the same reason (ADR-0854,
/// B-U5): it is read beside the switch and refuses when absent.
#[test]
fn a_typed_refusal_is_printed_as_its_sentence() {
    let mut vars = limits_env();
    vars.push(("LISTEN_TLS_ENABLED", "0".to_string()));
    vars.push(("LISTEN_TLS_CLIENT_AUTH", "off".to_string()));
    let line = refusal_without_mounts(&vars);
    assert!(
        line.contains("YADGAR_KEYS_DIR is not set"),
        "the refusal must name the variable: {line}"
    );
    assert!(
        !line.contains("Unconfigured"),
        "the operator got the Debug variant name, not the sentence: {line}"
    );
}

/// THE BINARY REFUSES AN ABSENT `LISTEN_TLS_CLIENT_AUTH` (ADR-0854, B-U5),
/// before it reads anything else, naming the variable and the chart key. The
/// cases in `tests/serve_tls.rs` prove the sentence; only the binary proves
/// `boot::listener` reads it, with TLS off included.
#[test]
fn an_absent_client_auth_refuses_the_boot_naming_it() {
    let line = refusal_without_mounts(&[("LISTEN_TLS_ENABLED", "0".to_string())]);
    assert!(
        line.contains("LISTEN_TLS_CLIENT_AUTH"),
        "the boot refusal must name LISTEN_TLS_CLIENT_AUTH"
    );
    assert!(
        line.contains("`tls.clientAuth`"),
        "the boot refusal must name the chart key tls.clientAuth"
    );
}

/// THE LISTENER'S BUILDER REFUSAL REACHES THE OPERATOR WITH ITS REASON (B-U5).
/// lifecycle's `ServeTlsError::Unusable` keeps the reason as a `source()` hop
/// below tonic's `transport error`; `boot::listener` walks it with
/// `boot::refusal`. A certificate paired with a key from another pair is the
/// refusal whose reason only that walk prints.
///
/// MUTATION: `boot::listener`'s builder `map_err` reverted to `e.to_string()`
/// turns this red.
#[test]
fn a_mismatched_serving_pair_names_the_reason() {
    let dir = std::env::temp_dir().join(format!(
        "yadgar-iam-boot-message-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let leaf = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let other = rcgen::KeyPair::generate().unwrap();
    let cert = dir.join("tls.pem");
    let key = dir.join("tls-key.pem");
    std::fs::write(&cert, leaf.cert.pem()).unwrap();
    std::fs::write(&key, other.serialize_pem()).unwrap();

    let mut vars = limits_env();
    vars.extend([
        ("LISTEN_TLS_ENABLED", "1".to_string()),
        ("LISTEN_TLS_CLIENT_AUTH", "off".to_string()),
        ("LISTEN_TLS_CERT_FILE", cert.display().to_string()),
        ("LISTEN_TLS_KEY_FILE", key.display().to_string()),
    ]);
    let line = refusal_without_mounts(&vars);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        line.contains("keys may not be consistent"),
        "the boot refusal must carry the reason under tonic's transport error"
    );
}

/// ADR-1006: EACH OF THE FIVE LISTENER LIMITS IS REQUIRED. The binary has no
/// default for any of them, so an absent key refuses the boot naming the
/// variable AND the chart value that renders it. Read in `boot::listener`,
/// before `shared.yaml`, so no mount namespace.
///
/// MUTATION: `boot::listener` taking a compiled-in default for any one key
/// turns that key's case red.
#[test]
fn an_absent_listener_limit_refuses_the_boot_naming_the_variable_and_the_chart_value() {
    for (var, leaf) in [
        ("LISTEN_MAX_CONCURRENT_STREAMS", "maxConcurrentStreams"),
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", "keepaliveIntervalSeconds"),
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", "keepaliveTimeoutSeconds"),
        ("LISTEN_MAX_HEADER_LIST_BYTES", "maxHeaderListBytes"),
        ("LISTEN_MAX_CONNECTION_AGE_SECS", "maxConnectionAgeSeconds"),
    ] {
        let keys_dir = fresh_keys_dir();
        let mut vars = cleartext_env(&keys_dir);
        vars.retain(|(k, _)| *k != var);
        let line = refusal_without_mounts(&vars);
        assert!(
            line.contains(var),
            "{var}: the refusal must name the variable: {line}"
        );
        assert!(
            line.contains(&format!("server.limits.{leaf}")),
            "{var}: the refusal must name the chart value server.limits.{leaf}: {line}"
        );
    }
}

/// A bare parse, named on the way out: `IAM_DB_PORT` is read before the shared
/// document, so this also needs no mount namespace.
#[test]
fn an_unparsable_db_port_names_the_variable() {
    let keys_dir = fresh_keys_dir();
    let mut vars = cleartext_env(&keys_dir);
    vars.retain(|(k, _)| *k != "IAM_DB_PORT");
    vars.push(("IAM_DB_PORT", "abc".to_string()));
    let line = refusal_without_mounts(&vars);
    assert!(
        line.contains("IAM_DB_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );
}

/// `LISTEN` is parsed after the shared document is read and the rotation
/// schedule is resolved, so this boot needs the document mounted to get that
/// far.
#[test]
fn an_unparsable_listen_names_the_variable() {
    let keys_dir = fresh_keys_dir();
    let mut vars = cleartext_env(&keys_dir);
    vars.retain(|(k, _)| *k != "LISTEN");
    vars.push(("LISTEN", "notanaddr".to_string()));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("LISTEN is not a host:port address"),
        "the refusal must name the variable: {line}"
    );
    assert!(
        !line.contains("AddrParseError"),
        "the operator got the Debug of the parse error: {line}"
    );
}

/// `METRICS_LISTEN` is parsed in `boot::metrics`, after the shared document is
/// read, so this also needs the document mounted.
#[test]
fn an_unparsable_metrics_listen_names_the_variable() {
    let keys_dir = fresh_keys_dir();
    let mut vars = cleartext_env(&keys_dir);
    vars.retain(|(k, _)| *k != "METRICS_LISTEN");
    vars.push(("METRICS_LISTEN", "notanaddr".to_string()));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("METRICS_LISTEN is not a host:port address"),
        "the refusal must name the variable: {line}"
    );
}

/// Both response floors are parsed in `boot::response_floors`, later still —
/// after the mounted document, the dial and the broker credential decision —
/// so each needs the document mounted too.
#[test]
fn an_unparsable_response_floor_names_the_variable() {
    for key in ["LOGIN_RESPONSE_FLOOR_MS", "REDEEM_RESPONSE_FLOOR_MS"] {
        let keys_dir = fresh_keys_dir();
        let mut vars = cleartext_env(&keys_dir);
        vars.retain(|(k, _)| *k != key);
        vars.push((key, "soon".to_string()));
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(&format!("{key} is not a number of milliseconds")),
            "the refusal must name the variable: {line}"
        );
    }
}

/// ADR-0925 Q-C1: `IAM_DB_REQUEST_TIMEOUT_SECONDS` has no compiled-in default, so
/// each of these four values refuses the boot, naming the variable AND the
/// chart key that renders it. Read before `shared.yaml`, so no mount namespace.
#[test]
fn a_missing_or_out_of_range_request_timeout_names_the_variable_and_the_chart_key() {
    for bad in [None, Some("0"), Some("13"), Some("60")] {
        let keys_dir = fresh_keys_dir();
        let mut vars = cleartext_env(&keys_dir);
        vars.retain(|(k, _)| *k != "IAM_DB_REQUEST_TIMEOUT_SECONDS");
        if let Some(value) = bad {
            vars.push(("IAM_DB_REQUEST_TIMEOUT_SECONDS", value.to_string()));
        }
        let line = refusal_without_mounts(&vars);
        assert!(
            line.contains("IAM_DB_REQUEST_TIMEOUT_SECONDS"),
            "{bad:?}: the refusal must name the variable: {line}"
        );
        assert!(
            line.contains("iamDb.requestTimeoutSeconds"),
            "{bad:?}: the refusal must name the chart key: {line}"
        );
    }
}

/// ADR-0972 (3): `CREDENTIAL_LIFETIME_SECONDS` has no compiled-in default and
/// no "never" value. Read after the response floors, so the document is
/// mounted. Absent, zero and above `IssueCredential`'s ten-year bound each
/// refuse the boot, naming the variable.
fn credential_lifetime_refusal(value: Option<&str>) -> String {
    let keys_dir = fresh_keys_dir();
    let mut vars = cleartext_env(&keys_dir);
    vars.retain(|(k, _)| *k != "CREDENTIAL_LIFETIME_SECONDS");
    if let Some(value) = value {
        vars.push(("CREDENTIAL_LIFETIME_SECONDS", value.to_string()));
    }
    let (status, stderr) = run_to_exit(&vars);
    refusal_line(status, &stderr)
}

#[test]
fn an_absent_credential_lifetime_refuses_to_boot() {
    let line = credential_lifetime_refusal(None);
    assert!(
        line.contains("CREDENTIAL_LIFETIME_SECONDS is NOT SET")
            && line.contains("credential.lifetimeSeconds"),
        "the refusal must name the variable and the chart key: {line}"
    );
}

#[test]
fn an_empty_credential_lifetime_refuses_to_boot() {
    let line = credential_lifetime_refusal(Some(""));
    assert!(
        line.contains("CREDENTIAL_LIFETIME_SECONDS is set but EMPTY")
            && line.contains("credential.lifetimeSeconds"),
        "the refusal must name the variable and the chart key: {line}"
    );
}

#[test]
fn a_zero_credential_lifetime_refuses_to_boot() {
    let line = credential_lifetime_refusal(Some("0"));
    assert!(
        line.contains("CREDENTIAL_LIFETIME_SECONDS") && line.contains("credential.lifetimeSeconds"),
        "the refusal must name the variable and the chart key: {line}"
    );
}

#[test]
fn a_lifetime_above_ten_years_refuses_to_boot() {
    let line = credential_lifetime_refusal(Some("315360001"));
    assert!(
        line.contains("CREDENTIAL_LIFETIME_SECONDS") && line.contains("credential.lifetimeSeconds"),
        "the refusal must name the variable and the chart key: {line}"
    );
}

/// Team access stage 3: `IAM_ADMIN_FROM_TEAM` has no compiled-in default
/// (ADR-0569) and is exactly `true` or `false`. Read after the credential
/// lifetime, so the document is mounted. Absent, empty and any other spelling
/// each refuse the boot, naming the variable and the chart key.
#[test]
fn an_absent_or_misspelt_admin_from_team_refuses_to_boot() {
    for bad in [None, Some(""), Some("yes"), Some("True")] {
        let keys_dir = fresh_keys_dir();
        let mut vars = cleartext_env(&keys_dir);
        vars.retain(|(k, _)| *k != "IAM_ADMIN_FROM_TEAM");
        if let Some(value) = bad {
            vars.push(("IAM_ADMIN_FROM_TEAM", value.to_string()));
        }
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains("IAM_ADMIN_FROM_TEAM") && line.contains("adminFromTeam"),
            "{bad:?}: the refusal must name the variable and the chart key: {line}"
        );
    }
}

/// ADR-1085: `KEY_IDENTITY_ADOPT` has no compiled-in default (ADR-0569), the
/// chart defaults to `observe` (ADR-1091), and the value is exactly `observe`
/// or `adopt`. Absent, empty
/// and any other spelling each refuse the boot, naming the variable and the
/// chart key.
#[test]
fn an_absent_or_misspelt_key_identity_adopt_refuses_to_boot() {
    for bad in [None, Some(""), Some("Observe"), Some("true")] {
        let keys_dir = fresh_keys_dir();
        let mut vars = cleartext_env(&keys_dir);
        vars.retain(|(k, _)| *k != "KEY_IDENTITY_ADOPT");
        if let Some(value) = bad {
            vars.push(("KEY_IDENTITY_ADOPT", value.to_string()));
        }
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains("KEY_IDENTITY_ADOPT") && line.contains("keyIdentity.adopt"),
            "{bad:?}: the refusal must name the variable and the chart key: {line}"
        );
    }
}

/// Audit AU8: the outbox relay's two settings have no compiled-in default
/// (ADR-0569). Absent, empty and out of range each refuse the boot, naming the
/// variable and the chart key.
#[test]
fn an_absent_or_out_of_range_relay_setting_refuses_to_boot() {
    for (variable, key, bad) in [
        (
            "AUTH_EVENTS_RELAY_POLL_SECONDS",
            "authEvents.relayPollSeconds",
            None,
        ),
        (
            "AUTH_EVENTS_RELAY_POLL_SECONDS",
            "authEvents.relayPollSeconds",
            Some(""),
        ),
        (
            "AUTH_EVENTS_RELAY_POLL_SECONDS",
            "authEvents.relayPollSeconds",
            Some("0"),
        ),
        (
            "AUTH_EVENTS_RELAY_REQUEST_TIMEOUT_SECONDS",
            "authEvents.relayRequestTimeoutSeconds",
            None,
        ),
        (
            "AUTH_EVENTS_RELAY_REQUEST_TIMEOUT_SECONDS",
            "authEvents.relayRequestTimeoutSeconds",
            Some("14"),
        ),
    ] {
        let keys_dir = fresh_keys_dir();
        let mut vars = cleartext_env(&keys_dir);
        vars.retain(|(k, _)| *k != variable);
        if let Some(value) = bad {
            vars.push((variable, value.to_string()));
        }
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(variable) && line.contains(key),
            "{variable}={bad:?}: the refusal must name the variable and the chart key: {line}"
        );
    }
}

/// yaadgaar #1486 (ledger 590, 733): the rotation schedule's refusal keeps its cause
/// out of `Display` (it is the `source`), so the binary must walk the chain. A
/// poll interval of `60s` is refused naming the knob AND the parse reason,
/// which prints exactly once.
#[test]
fn an_unparsable_rotation_interval_prints_its_parse_reason_once() {
    let (status, stderr) = run_to_exit_with_document(
        &cleartext_env(&fresh_keys_dir()),
        "tlsRotation:\n  pollSeconds: 60s\n  splayMaxSeconds: 300\n",
    );
    assert!(
        !status.success(),
        "a refused boot must exit non-zero: {stderr}"
    );
    assert!(
        stderr.contains("pollSeconds"),
        "the knob is not named: {stderr}"
    );
    assert_eq!(
        stderr.matches("invalid digit found in string").count(),
        1,
        "the parse reason must print exactly once: {stderr}"
    );
}

/// THE EXIT OF A BOOT MUST NOT WAIT ON THE HOST'S DISK (yaadgaar 1556, found in
/// recall by 1549). The overlay the rig mounts over `/etc` is flushed to its
/// upper layer's filesystem when the namespace dies, unless it is `volatile`.
/// On a busy CI runner that flush outlasted `BOOT_DEADLINE` and refusing boots
/// failed after printing their `Error: ` line. The flush has no deterministic
/// trigger here, so this holds the mount option that removes it.
#[test]
fn the_rigs_overlay_is_volatile_so_its_teardown_does_not_flush_the_host_disk() {
    let table = mountinfo();
    // The host may itself be an overlay (a container runner): take the mount
    // on `/etc`, the fifth field, which is the rig's.
    let line = table
        .lines()
        .rfind(|l| l.split(' ').nth(4) == Some("/etc") && l.contains(" - overlay overlay "))
        .unwrap_or_else(|| panic!("no overlay mount on /etc in:\n{table}"));
    // Older kernels show the flag as `volatile`, newer ones as `fsync=volatile`.
    let super_options = line.rsplit(" - overlay overlay ").next().unwrap();
    assert!(
        super_options
            .split(',')
            .any(|o| o == "volatile" || o == "fsync=volatile"),
        "the overlay must be mounted `volatile`: {super_options}"
    );
}
