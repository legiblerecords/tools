//! The spec's intent vectors (vectors/intents.json): signatures, bodies and
//! logs.

use legible_records::bundle::SignatureStatus;
use legible_records::intent::{
    check_body, check_intent_signature, sign_intent, signed_line, LogOutcome, LogReader,
};
use legible_records::keys::{parse_pin, Trust};
use legible_records::sign::{from_b64url, Alg, SigningKey};
use serde_json::{json, Value};

fn vectors() -> Value {
    let path = format!("{}/tests/vectors/intents.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).expect("vectors are JSON")
}

fn trust(publisher: &str, id: &str, alg: &str, public_key: &str) -> Trust {
    Trust {
        pins: vec![parse_pin(publisher, id, alg, public_key).unwrap()],
        ..Trust::default()
    }
}

#[test]
fn signature_vectors() {
    let cases = vectors()["signatures"].as_array().unwrap().clone();
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let intent = &case["intent"];
        let line = String::from_utf8(signed_line(intent)).unwrap();
        // The signed line the vector gives is of the intent as it should have
        // been signed; the cases that tamper with it change the intent.
        if case["expect"] == "valid" && line != case["signed_line"].as_str().unwrap() {
            failures.push(format!(
                "{name}: signed line\n  expected {}\n  got      {line}",
                case["signed_line"]
            ));
        }
        // The key the case's sig names, of the case's alg.
        let trust = trust(
            "acme.example",
            intent["sig"]["key"].as_str().unwrap_or("2026-11"),
            case["alg"].as_str().unwrap(),
            case["public_key"].as_str().unwrap(),
        );
        let got = match check_intent_signature(intent, &trust) {
            Ok(SignatureStatus::Verified { .. }) => "valid".to_owned(),
            Ok(SignatureStatus::Unverified) => "unverified".to_owned(),
            Err(code) => code.as_str().to_owned(),
        };
        if got != case["expect"].as_str().unwrap() {
            failures.push(format!("{name}: expected {}, got {got}", case["expect"]));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

#[test]
fn body_vectors() {
    let cases = vectors()["bodies"].as_array().unwrap().clone();
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        // body_b64 is standard base64; from_b64url reads the URL-safe alphabet
        // without padding.
        let b64: String = case["body_b64"]
            .as_str()
            .unwrap()
            .chars()
            .filter(|c| *c != '=')
            .map(|c| match c {
                '+' => '-',
                '/' => '_',
                c => c,
            })
            .collect();
        let body = from_b64url(&b64).unwrap();
        let got = match check_body(&case["op"], &body) {
            Ok(()) => "valid",
            Err(code) => code.as_str(),
        };
        if got != case["expect"].as_str().unwrap() {
            failures.push(format!("{name}: expected {}, got {got}", case["expect"]));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

#[test]
fn log_vectors() {
    let cases = vectors()["logs"].as_array().unwrap().clone();
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let mut reader = LogReader::new(case["held"].as_array().unwrap());
        let got: Vec<Value> = case["incoming"]
            .as_array()
            .unwrap()
            .iter()
            .map(|intent| match reader.read(intent) {
                LogOutcome::Accepted { lost } if lost.is_empty() => json!({"outcome": "accepted"}),
                LogOutcome::Accepted { lost } => json!({"outcome": "accepted", "lost": lost}),
                LogOutcome::Gap { missing } => json!({"outcome": "log_gap", "missing": missing}),
                LogOutcome::Rewrite => json!({"outcome": "log_rewrite"}),
            })
            .collect();
        if Value::Array(got.clone()) != case["expect"] {
            failures.push(format!(
                "{name}: expected {}, got {}",
                case["expect"],
                Value::Array(got)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// A test-only seed. Never use it for anything real.
const TEST_SEED: [u8; 32] = [7; 32];

#[test]
fn sign_then_check() {
    let key = SigningKey::from_seed(Alg::MlDsa65, "acme.example", "2026-11", TEST_SEED).unwrap();
    let public = legible_records::sign::b64url(&key.public().key);
    let trust = trust("acme.example", "2026-11", "ml-dsa-65", &public);
    let intent = json!({
        "$type": "org.legiblerecords.intent", "version": 1, "id": "01je4m7x2q9v8k3t6r5b0n1c2d",
        "name": "roster.save", "at": "2026-12-01T15:04:05.000Z",
        "actor": {"person": {"name": "Ana Lima", "emails": ["ana@acme.example"]}},
        "ops": [{"op": "put", "record": {"type": "tech.monorail.people.roster", "key": "current", "sha256": "db77a9736ed390e15658b13b2e2dc45a4cdca8406530eb6018daa532a3a0103f"}}]
    });
    let signed = sign_intent(&intent, &key).unwrap();
    assert!(matches!(
        check_intent_signature(&signed, &trust),
        Ok(SignatureStatus::Verified { .. })
    ));
    // A body added to an op leaves the signature valid; a changed op doesn't.
    let mut with_body = signed.clone();
    with_body["ops"][0]["body"] = json!({"path": "files/x"});
    assert!(matches!(
        check_intent_signature(&with_body, &trust),
        Ok(SignatureStatus::Verified { .. })
    ));
    let mut changed = signed.clone();
    changed["ops"][0]["record"]["key"] = json!("other");
    assert_eq!(
        check_intent_signature(&changed, &trust)
            .unwrap_err()
            .as_str(),
        "bad_signature"
    );
    // No sig: unverified.
    assert_eq!(
        check_intent_signature(&intent, &trust),
        Ok(SignatureStatus::Unverified)
    );
}
