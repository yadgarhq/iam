//! The telemetry boundary (audit plan, "Telemetry boundary"; D72): no log
//! line, span field or `Call` record in iam carries an address.
//!
//! **THE BEHAVIOURAL TEST IS THE GATE.** It drives every sign-in path with
//! `198.51.100.7`, captures every tracing event and span field at every level
//! (TRACE included, through the one global tap in [`super`]) and every `Call`
//! record, and finds that string in none of them.
//!
//! **THE SOURCE WALK IS A TRIPWIRE, AND IT IS NOT VACUOUS.** It walks `src/`
//! and fails when one macro invocation, taken from its opening token to its
//! matching close bracket, names the address field or `attributed()`. It
//! proves its matcher on a multi-line fixture and that it walked a file.

use std::path::{Path, PathBuf};

use super::*;

const ADDRESS: &str = "198.51.100.7";

/// The tokens that open a telemetry-bearing invocation.
const OPENERS: [&str; 9] = [
    "tracing::",
    "info!",
    "warn!",
    "error!",
    "debug!",
    "trace!",
    "tel(",
    "Call::",
    "Outcome {",
];

/// The names that must never reach one. Built at run time so this file's own
/// text does not match itself.
fn forbidden() -> [String; 2] {
    [["source", "_addr"].concat(), ["attributed", "()"].concat()]
}

/// Every invocation in `text` that opens with an [`OPENERS`] token and names
/// a [`forbidden`] word before its matching close bracket.
fn leaks(text: &str) -> Vec<String> {
    let text: String = text
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let mut found = Vec::new();
    for opener in OPENERS {
        let mut from = 0;
        while let Some(at) = text[from..].find(opener) {
            let start = from + at;
            from = start + opener.len();
            if let Some(span) = invocation(&text[start..]) {
                if forbidden().iter().any(|word| span.contains(word.as_str())) {
                    found.push(span.to_string());
                }
            }
        }
    }
    found
}

/// The text from the start of `text` to the bracket that closes the first
/// one opened, or `None` when a `;` comes before any bracket (a `use` line).
fn invocation(text: &str) -> Option<&str> {
    let open = text.find(['(', '{', '['])?;
    if text[..open].contains(';') {
        return None;
    }
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[..open + i + 1]);
                }
            }
            _ => {}
        }
    }
    Some(text)
}

fn rust_files(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_files(&path, into);
        } else if path.extension().is_some_and(|e| e == "rs") {
            into.push(path);
        }
    }
}

#[test]
fn the_matcher_finds_a_multi_line_leak() {
    let fixture = format!(
        "tracing::warn!(\n    {} = %a,\n    \"x\"\n)",
        forbidden()[0]
    );
    assert!(!leaks(&fixture).is_empty(), "the fixture must be caught");
    assert!(leaks("tracing::warn!(\n    rpc,\n    \"x\"\n)").is_empty());
}

#[test]
fn no_telemetry_invocation_in_src_names_the_address() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let this = Path::new(file!())
        .file_name()
        .expect("this file's name")
        .to_owned();
    files.retain(|f| f.file_name() != Some(this.as_os_str()));
    assert!(files.len() > 1, "the walk found no source file");
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read a source file");
        for leak in leaks(&text) {
            found.push(format!("{}: {leak}", file.display()));
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n---\n"));
}

/// Every sign-in path, driven with the address, leaves it in no tracing event,
/// no span field and no `Call` record.
#[tokio::test]
async fn a_sign_in_leaves_the_address_in_no_event_and_no_record() {
    let records = RecordCapture::default();
    let _sink = yadgar_telemetry::record::set_sink(Arc::new(records.clone()));
    let password = fixture_password();
    let attributed = |mut req: Request<LoginRequest>, address: &str| {
        req.get_mut().source_addr = Some(address.to_string());
        req
    };

    let mut events = Vec::new();
    let fakes = [
        FakeDb {
            password: known_user(&password),
            ..Default::default()
        },
        FakeDb {
            password: known_user(&password),
            record_fails: Some((tonic::Code::Unavailable, "down")),
            ..Default::default()
        },
        FakeDb {
            password: known_user(&password),
            create_credential_fails: Some((tonic::Code::FailedPrecondition, "moved")),
            ..Default::default()
        },
    ];
    for fake in fakes {
        let (iam, _recorded, _inv) = iam_with(fake).await;
        for (presented, address) in [
            (password.clone(), ADDRESS.to_string()),
            (fixture_password(), ADDRESS.to_string()),
            (password.clone(), format!(" {ADDRESS}")),
        ] {
            let _ = iam
                .login_as(
                    Some(GATEWAY_CALLER),
                    attributed(login("max", &presented), &address),
                )
                .await;
        }
        events.extend(everything());
    }

    for fake in [
        FakeDb {
            redeem: redeemed("Ada Lovelace"),
            password: known_user(&password),
            ..Default::default()
        },
        FakeDb {
            redeem: refusal(db::RedeemOutcome::Spent),
            ..Default::default()
        },
    ] {
        let (iam, _recorded, _inv) = iam_with(fake).await;
        let mut req = redeem(&fixture_secret(), &password, "attempt-1");
        req.get_mut().source_addr = Some(ADDRESS.into());
        let _ = iam.redeem_enrolment_as(Some(GATEWAY_CALLER), req).await;
        events.extend(everything());
    }

    assert!(
        !events.is_empty(),
        "the capture saw nothing: it is not wired"
    );
    let lines = records.0.lock().expect("the capture").clone();
    assert!(
        lines.len() >= 11,
        "every call left a record: {}",
        lines.len()
    );
    for event in &events {
        assert!(
            !event.contains(ADDRESS),
            "an event carries the address: {event}"
        );
    }
    for line in &lines {
        assert!(
            !line.contains(ADDRESS),
            "a Call record carries the address: {line}"
        );
    }
}
