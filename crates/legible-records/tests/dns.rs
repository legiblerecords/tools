//! Key sets in DNS: the spec's `dns` vectors.

use legible_records::code::Code;
use legible_records::dns::{decide_key_set, key_set_url, parse_records};
use legible_records::keys::{parse_pin, KeySet, KeySetDecision, Pin};
use legible_records::time;
use serde_json::Value;

const DEFAULT_NOW: &str = "2026-12-01T00:00:00Z";

fn pins(value: &Value) -> Vec<Pin> {
    value
        .as_array()
        .expect("pins")
        .iter()
        .map(|p| {
            let field = |name: &str| p[name].as_str().unwrap();
            parse_pin(
                field("publisher"),
                field("id"),
                field("alg"),
                field("public_key"),
            )
            .unwrap()
        })
        .collect()
}

fn outcome(result: Result<KeySetDecision, Code>) -> &'static str {
    match result {
        Ok(KeySetDecision::Accepted) => "accepted",
        Ok(KeySetDecision::NeedsApproval) => "needs_approval",
        Err(code) => code.as_str(),
    }
}

#[test]
fn dns_vectors() {
    let dir = format!("{}/tests/vectors/dns", env!("CARGO_MANIFEST_DIR"));
    let (mut count, mut failures) = (0, Vec::new());
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let case: Value =
            serde_json::from_slice(&std::fs::read(path.join("case.json")).unwrap()).unwrap();
        let name = case["name"].as_str().unwrap();
        let domain = case["domain"].as_str().unwrap();
        let txt: Vec<Vec<Vec<u8>>> = case["txt"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                r.as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().as_bytes().to_vec())
                    .collect()
            })
            .collect();
        let mut got = serde_json::Map::new();
        match parse_records(&txt) {
            Err(code) => {
                got.insert("record".into(), code.as_str().into());
            }
            Ok(record) => {
                got.insert(
                    "record".into(),
                    if record.is_some() { "found" } else { "none" }.into(),
                );
                got.insert(
                    "location".into(),
                    key_set_url(domain, record.as_ref()).into(),
                );
                let keys_bytes = std::fs::read(path.join("keys.json")).unwrap();
                let sig = std::fs::read(path.join("keys.sig")).ok();
                let now = time::parse(case["now"].as_str().unwrap_or(DEFAULT_NOW)).unwrap();
                let previous = (!case["previous"].is_null()).then(|| {
                    KeySet::parse(&serde_json::to_vec(&case["previous"]).unwrap())
                        .expect("previous")
                });
                let verdict = decide_key_set(
                    previous.as_ref(),
                    &pins(&case["pins"]),
                    &keys_bytes,
                    sig.as_deref(),
                    now,
                    domain,
                    record.as_ref(),
                );
                got.insert("key_set".into(), outcome(verdict.outcome).into());
            }
        }
        let got = Value::Object(got);
        if got != case["expect"] {
            failures.push(format!("{name}: expected {}, got {got}", case["expect"]));
        }
        count += 1;
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(count >= 29, "only {count} dns vectors");
}
