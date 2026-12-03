//! Signature vectors and unit tests for contexts, keys, time and publishers.

use legible_records::code::Code;
use legible_records::sign::{
    b64url, from_b64url, is_publisher, sign, verify, Alg, Context, PublicKey, SignatureFile,
    SigningKey,
};
use legible_records::time;
use serde_json::Value;

/// A test-only seed. Never use it for anything real.
const TEST_SEED: [u8; 32] = [7; 32];

fn context(name: &str) -> Context {
    match name {
        "manifest" => Context::Manifest,
        "feed" => Context::Feed,
        "keys" => Context::Keys,
        "intent" => Context::Intent,
        other => panic!("unknown context {other}"),
    }
}

/// Vectors this reader doesn't pass yet; each must still fail, so the list
/// only shrinks.
const PENDING: &[&str] = &[];

#[test]
fn signature_vectors() {
    let path = format!(
        "{}/tests/vectors/signatures.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let file: Value = serde_json::from_str(&text).expect("vectors are JSON");
    let cases = file["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let key_bytes = from_b64url(case["public_key"].as_str().unwrap()).unwrap();
        let alg = Alg::parse(case["alg"].as_str().unwrap()).expect("a key of a known alg");
        assert_eq!(key_bytes.len(), alg.public_key_len(), "{name}");
        let signature_file = &case["signature_file"];
        let key = PublicKey {
            publisher: signature_file["publisher"].as_str().unwrap().to_owned(),
            id: signature_file["key"].as_str().unwrap().to_owned(),
            alg,
            key: key_bytes,
        };
        let message = from_b64url(case["message_b64"].as_str().unwrap()).unwrap();
        let ctx = context(case["context"].as_str().unwrap());
        let bytes = serde_json::to_vec(signature_file).unwrap();
        let result = SignatureFile::parse(&bytes).and_then(|sig| verify(&key, ctx, &message, &sig));
        let expect = match case["expect"].as_str().unwrap() {
            "valid" => Ok(()),
            code => Err(Code::parse(code).expect(code)),
        };
        match (result == expect, PENDING.contains(&name)) {
            (false, false) => failures.push(format!("{name}: expected {expect:?}, got {result:?}")),
            (true, true) => failures.push(format!("{name}: passes; take it off PENDING")),
            _ => {}
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn prefixes_are_exact() {
    assert_eq!(Context::Manifest.prefix(), b"legible-records/v1 manifest\n");
    assert_eq!(Context::Feed.prefix(), b"legible-records/v1 feed\n");
    assert_eq!(Context::Keys.prefix(), b"legible-records/v1 keys\n");
}

#[test]
fn round_trips_secret_key_json() {
    for (alg, text, len) in [
        (Alg::MlDsa65, "ml-dsa-65", 1952),
        (Alg::Ed25519, "ed25519", 32),
    ] {
        let key = SigningKey::from_seed(alg, "acme.example", "2026-11", TEST_SEED).unwrap();
        let again = SigningKey::from_json(&key.to_json()).unwrap();
        assert_eq!(again.publisher, "acme.example");
        assert_eq!(again.id, "2026-11");
        assert_eq!(again.alg(), alg);
        assert_eq!(again.public(), key.public());
        assert_eq!(key.public().key.len(), len);
        let json: Value = serde_json::from_slice(&key.to_json()).unwrap();
        assert_eq!(json["$type"], "legible-secret-key");
        assert_eq!(json["alg"], text);
        // The private key is the 32-byte seed, whatever the alg.
        assert_eq!(
            from_b64url(json["seed"].as_str().unwrap()).unwrap(),
            TEST_SEED
        );
    }
    assert!(SigningKey::from_json(b"{}").is_err());
    assert!(SigningKey::from_seed(Alg::MlDsa65, "Acme", "x", TEST_SEED).is_err());
    let other_alg = String::from_utf8(
        SigningKey::from_seed(Alg::MlDsa65, "acme.example", "k", TEST_SEED)
            .unwrap()
            .to_json()
            .to_vec(),
    )
    .unwrap()
    .replace("ml-dsa-65", "ml-dsa-44");
    assert!(SigningKey::from_json(other_alg.as_bytes()).is_err());
}

#[test]
fn generates_ml_dsa_keys() {
    let key = SigningKey::generate("acme.example", "k1").unwrap();
    assert_eq!(key.alg(), Alg::MlDsa65);
    assert_eq!(key.public().key.len(), 1952);
    let sig = sign(&key, Context::Manifest, b"hello").unwrap();
    assert_eq!(sig.alg, Alg::MlDsa65);
    assert_eq!(sig.signature.len(), 3309);
}

#[test]
fn ml_dsa_signing_is_hedged() {
    // FIPS 204's hedged signing: two signatures over one message differ,
    // and both verify.
    let key = SigningKey::from_seed(Alg::MlDsa65, "acme.example", "k1", TEST_SEED).unwrap();
    let one = sign(&key, Context::Manifest, b"hello").unwrap();
    let two = sign(&key, Context::Manifest, b"hello").unwrap();
    assert_ne!(one.signature, two.signature);
    for sig in [&one, &two] {
        assert_eq!(
            verify(&key.public(), Context::Manifest, b"hello", sig),
            Ok(())
        );
    }
}

#[test]
fn a_signature_verifies_only_with_a_key_of_its_alg() {
    let ml = SigningKey::from_seed(Alg::MlDsa65, "acme.example", "k1", TEST_SEED).unwrap();
    let ed = SigningKey::from_seed(Alg::Ed25519, "acme.example", "k1", TEST_SEED).unwrap();
    let by_ed = sign(&ed, Context::Feed, b"hello").unwrap();
    assert_eq!(
        verify(&ed.public(), Context::Feed, b"hello", &by_ed),
        Ok(())
    );
    assert_eq!(
        verify(&ml.public(), Context::Feed, b"hello", &by_ed),
        Err(Code::BadSignature)
    );
    let by_ml = sign(&ml, Context::Feed, b"hello").unwrap();
    assert_eq!(
        verify(&ed.public(), Context::Feed, b"hello", &by_ml),
        Err(Code::BadSignature)
    );
}

#[test]
fn signs_and_verifies() {
    let key = SigningKey::generate("acme.example", "k1").unwrap();
    let sig = sign(&key, Context::Feed, b"hello").unwrap();
    assert_eq!(verify(&key.public(), Context::Feed, b"hello", &sig), Ok(()));
    assert_eq!(
        verify(&key.public(), Context::Manifest, b"hello", &sig),
        Err(Code::BadSignature)
    );
    let reparsed = SignatureFile::parse(&sig.to_bytes()).unwrap();
    assert_eq!(
        verify(&key.public(), Context::Feed, b"hello", &reparsed),
        Ok(())
    );
    let mut other = key.public();
    other.publisher = "other.example".into();
    assert_eq!(
        verify(&other, Context::Feed, b"hello", &sig),
        Err(Code::PublisherMismatch)
    );
    let mut other = key.public();
    other.id = "k2".into();
    assert_eq!(
        verify(&other, Context::Feed, b"hello", &sig),
        Err(Code::UnknownKey)
    );
}

#[test]
fn signature_file_checks_alg_before_the_signature_length() {
    let sig = b64url(&[0u8; 100]);
    let file = format!(r#"{{"alg":"rsa","publisher":"a.example","key":"k","signature":"{sig}"}}"#);
    assert_eq!(
        SignatureFile::parse(file.as_bytes()).unwrap_err(),
        Code::UnknownAlg
    );
    let file = file.replace("rsa", "ed25519");
    assert_eq!(
        SignatureFile::parse(file.as_bytes()).unwrap_err(),
        Code::BadSignatureFile
    );
    // Each alg has its own length.
    for (alg, len) in [("ml-dsa-65", 3309), ("ed25519", 64)] {
        for (n, ok) in [(len, true), (len - 1, false), (len + 1, false)] {
            let file = format!(
                r#"{{"alg":"{alg}","publisher":"a.example","key":"k","signature":"{}"}}"#,
                b64url(&vec![0u8; n])
            );
            assert_eq!(
                SignatureFile::parse(file.as_bytes()).is_ok(),
                ok,
                "{alg} {n}"
            );
        }
    }
}

#[test]
fn signature_file_shape() {
    let bad = |s: &str| SignatureFile::parse(s.as_bytes()).unwrap_err();
    assert_eq!(bad("not json"), Code::BadSignatureFile);
    assert_eq!(bad("[]"), Code::BadSignatureFile);
    assert_eq!(
        bad(r#"{"alg":"ed25519","publisher":"a.example","key":"k"}"#),
        Code::BadSignatureFile
    );
    let sig = b64url(&[0u8; 64]);
    assert_eq!(
        bad(&format!(
            r#"{{"alg":"ed25519","publisher":"a.example","key":"k","signature":"{sig}","extra":1}}"#
        )),
        Code::BadSignatureFile
    );
    assert_eq!(
        bad(&format!(
            r#"{{"alg":"ed25519","publisher":"a.example","key":"k","signature":"{}"}}"#,
            b64url(&[0u8; 63])
        )),
        Code::BadSignatureFile
    );
}

#[test]
fn rejects_non_domain_publishers() {
    for bad in [
        "Acme.example",
        "acme",
        "https://acme.example",
        "acme.example:443",
        "acme.example/x",
        "-a.example",
        "a-.example",
        "a..example",
        ".a.example",
        "a.example.",
        "",
        "a.example\n",
    ] {
        assert!(!is_publisher(bad), "{bad:?}");
    }
    // An IP address is not a publisher: the last label can't be all digits.
    for ip in ["10.0.0.1", "127.0.0.1", "a.123"] {
        assert!(!is_publisher(ip), "{ip}");
    }
    assert!(is_publisher("1.2-3"));
    assert!(is_publisher("123.example"));
    assert!(is_publisher("acme.example"));
    assert!(is_publisher("a-b.co.uk"));
    let long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(long.len(), 253);
    assert!(is_publisher(&long));
    assert!(!is_publisher(&format!("{long}x")));
}

#[test]
fn base64url_has_no_padding() {
    assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    assert_eq!(from_b64url("-_8").unwrap(), vec![0xfb, 0xff]);
    assert!(from_b64url("-_8=").is_err());
    assert!(from_b64url("not base64!").is_err());
}

#[test]
fn time_orders_across_offsets() {
    assert_eq!(
        time::parse("2026-11-24T11:00:00+01:00").unwrap(),
        time::parse("2026-11-24T10:00:00Z").unwrap()
    );
    assert!(
        time::parse("2026-11-24T10:00:01Z").unwrap() > time::parse("2026-11-24T10:00:00Z").unwrap()
    );
    assert!(time::parse("yesterday").is_err());
    assert!(time::parse("2026-11-24").is_err());
}

#[test]
fn time_formats_utc_milliseconds() {
    let t = time::parse("2026-11-24T11:00:00+01:00").unwrap();
    assert_eq!(time::format(t), "2026-11-24T10:00:00.000Z");
    let t = time::parse("2026-11-24T10:00:00.1234Z").unwrap();
    assert_eq!(time::format(t), "2026-11-24T10:00:00.123Z");
}

#[test]
fn codes_round_trip() {
    for code in Code::ALL {
        assert_eq!(Code::parse(code.as_str()), Some(*code));
    }
    assert_eq!(Code::ALL.len(), 20);
    assert_eq!(
        Code::UnsignedFromPinnedPublisher.as_str(),
        "unsigned_from_pinned_publisher"
    );
    assert_eq!(Code::KeySetRollback.as_str(), "key_set_rollback");
    assert_eq!(Code::parse("nope"), None);
}

#[test]
fn malformed_seed_is_not_echoed() {
    let seed = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    for bad in [
        seed,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
        "secret seed!",
    ] {
        let json = format!(
            r#"{{"$type":"legible-secret-key","publisher":"acme.example","id":"k","alg":"ed25519","seed":"{bad}"}}"#
        );
        let err = SigningKey::from_json(json.as_bytes())
            .err()
            .expect("refused");
        assert!(!err.contains(bad), "{err}");
    }
    assert!(!from_b64url("secret seed!").unwrap_err().contains("secret"));
}

#[test]
fn malleated_signature_is_refused() {
    // The group order L, little-endian. Adding it to S gives a second
    // encoding of the same signature that verify_strict must refuse.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let key = SigningKey::from_seed(Alg::Ed25519, "acme.example", "k", TEST_SEED).unwrap();
    let sig = sign(&key, Context::Manifest, b"message").unwrap();
    assert_eq!(
        verify(&key.public(), Context::Manifest, b"message", &sig),
        Ok(())
    );
    let mut bad = sig.clone();
    let mut carry = 0u16;
    for (i, l) in L.iter().enumerate() {
        let sum = u16::from(bad.signature[32 + i]) + u16::from(*l) + carry;
        bad.signature[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        verify(&key.public(), Context::Manifest, b"message", &bad),
        Err(Code::BadSignature)
    );
}
