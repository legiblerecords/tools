//! Key sets in DNS (`spec/records.md` § Key sets in DNS): reading a
//! publisher's `_legible-records` TXT record, and deciding about its key set
//! with the record's check.
//!
//! Looking the record up is the caller's: any DNS transport will do (the
//! system's resolver, or DNS over HTTPS). `lookup` (feature `net`) has both.

use crate::code::Code;
use crate::keys::{check_rollback, decide_key_set_with, endorse, KeySet, KeySetVerdict, Pin};
use crate::sign::{b64url, from_b64url, verify, Alg, Context, PublicKey, SignatureFile};
use crate::time::Instant;
use sha2::{Digest, Sha256};

/// The name the record is at, under the publisher's domain.
pub const LABEL: &str = "_legible-records";

/// A publisher's record, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    /// Each `fp`: `sha256:` and the base64url SHA-256 of an `ml-dsa-65`
    /// public key.
    pub fingerprints: Vec<String>,
    /// The `keys` location, when the record gives one.
    pub keys: Option<String>,
}

/// The name to look the record up at for `publisher`.
pub fn record_name(publisher: &str) -> String {
    format!("{LABEL}.{publisher}")
}

/// The record's fingerprint of a public key: `sha256:` and its SHA-256, in
/// canonical base64url.
pub fn fingerprint(public_key: &[u8]) -> String {
    format!("sha256:{}", b64url(&Sha256::digest(public_key)))
}

/// Reads the record from a domain's TXT records at `_legible-records`, each
/// given as its strings. `Ok(None)` when none has `v=lr1` as its first pair;
/// `bad_dns_record` when more than one does, or the one that does doesn't
/// parse.
pub fn parse_records(txt: &[Vec<Vec<u8>>]) -> Result<Option<DnsRecord>, Code> {
    let mut found: Vec<Vec<String>> = Vec::new();
    for strings in txt {
        let joined: Vec<u8> = strings.concat();
        let text = String::from_utf8_lossy(&joined);
        let mut pairs: Vec<String> = text.split(';').map(|p| p.trim().to_owned()).collect();
        if pairs.last().is_some_and(String::is_empty) {
            pairs.pop();
        }
        let is_lr1 = pairs.first().is_some_and(|first| {
            first
                .split_once('=')
                .is_some_and(|(name, value)| name.trim() == "v" && value.trim() == "lr1")
        });
        if is_lr1 {
            found.push(pairs[1..].to_vec());
        }
    }
    let pairs = match found.as_slice() {
        [] => return Ok(None),
        [one] => one,
        _ => return Err(Code::BadDnsRecord),
    };
    let (mut fingerprints, mut keys) = (Vec::new(), Vec::new());
    for pair in pairs {
        let (name, value) = pair.split_once('=').ok_or(Code::BadDnsRecord)?;
        let (name, value) = (name.trim(), value.trim());
        match name {
            "fp" => {
                let digest = value.strip_prefix("sha256:").ok_or(Code::BadDnsRecord)?;
                let canonical =
                    digest.len() == 43 && from_b64url(digest).is_ok_and(|bytes| bytes.len() == 32);
                if !canonical {
                    return Err(Code::BadDnsRecord);
                }
                fingerprints.push(value.to_owned());
            }
            "keys" => keys.push(value.to_owned()),
            _ => {}
        }
    }
    if fingerprints.is_empty() || keys.len() > 1 {
        return Err(Code::BadDnsRecord);
    }
    let keys = keys.pop();
    if let Some(url) = &keys {
        if !is_keys_location(url) {
            return Err(Code::BadDnsRecord);
        }
    }
    Ok(Some(DnsRecord { fingerprints, keys }))
}

/// Whether `url` is a `keys` location: `https`, no userinfo, its path ending
/// in `/keys.json`.
fn is_keys_location(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = path.split(['?', '#']).next().unwrap_or("");
    !authority.is_empty() && !authority.contains('@') && format!("/{path}").ends_with("/keys.json")
}

/// Where `publisher`'s key set is fetched: the record's `keys`, or
/// `/.well-known/legible-records/keys.json` on its own domain.
pub fn key_set_url(publisher: &str, record: Option<&DnsRecord>) -> String {
    record
        .and_then(|r| r.keys.clone())
        .unwrap_or_else(|| format!("https://{publisher}/.well-known/legible-records/keys.json"))
}

/// Where the endorsement of the key set at `keys_url` is: the same URL
/// with `keys.json` replaced by `keys.sig`.
pub fn signature_url(keys_url: &str) -> String {
    let (base, rest) = keys_url
        .split_once(['?', '#'])
        .map_or((keys_url, ""), |(base, _)| (base, &keys_url[base.len()..]));
    format!("{}keys.sig{rest}", &base[..base.len() - "keys.json".len()])
}

/// Step 3 of § Key sets in DNS: the set's `keys.sig` names its publisher and
/// is by a key the set lists, `ml-dsa-65`, not revoked in it, whose
/// fingerprint the record gives, and verifies over the set's bytes.
/// Otherwise `dns_mismatch`.
pub fn check_record(record: &DnsRecord, new: &KeySet, sig: Option<&[u8]>) -> Result<(), Code> {
    let file = sig
        .and_then(|sig| SignatureFile::parse(sig).ok())
        .ok_or(Code::DnsMismatch)?;
    let entry = new.get(&file.key).ok_or(Code::DnsMismatch)?;
    let ml_dsa = Some(Alg::MlDsa65);
    if file.publisher != new.publisher
        || Alg::parse(&entry.alg) != ml_dsa
        || Some(file.alg) != ml_dsa
        || entry.revoked_at.is_some()
        || !record
            .fingerprints
            .contains(&fingerprint(&entry.public_key))
    {
        return Err(Code::DnsMismatch);
    }
    let key = PublicKey {
        publisher: new.publisher.clone(),
        id: entry.id.clone(),
        alg: Alg::MlDsa65,
        key: entry.public_key.clone(),
    };
    verify(&key, Context::Keys, &new.bytes, &file).map_err(|_| Code::DnsMismatch)
}

/// The keys of `new` that `record` fingerprints, as pins: a reader's anchors
/// at first contact (step 4 of § Key sets in DNS).
pub fn fingerprinted(record: &DnsRecord, new: &KeySet) -> Vec<Pin> {
    new.keys
        .iter()
        .filter(|k| {
            Alg::parse(&k.alg) == Some(Alg::MlDsa65)
                && record.fingerprints.contains(&fingerprint(&k.public_key))
        })
        .map(|k| Pin {
            publisher: new.publisher.clone(),
            id: k.id.clone(),
            alg: k.alg.clone(),
            public_key: k.public_key.clone(),
        })
        .collect()
}

/// [`crate::keys::decide_key_set`] for a publisher whose DNS record was
/// looked up: with `record`, the record's check runs after rollback and
/// before endorsement, and at first contact (no held set, no anchor for the
/// publisher) its fingerprinted keys are anchors. Without one, the set is
/// decided as before. The set is taken as fetched for `publisher`.
pub fn decide_key_set(
    previous: Option<&KeySet>,
    anchors: &[Pin],
    keys_json: &[u8],
    keys_sig: Option<&[u8]>,
    now: Instant,
    publisher: &str,
    record: Option<&DnsRecord>,
) -> KeySetVerdict {
    decide_key_set_with(previous, keys_json, now, Some(publisher), |set| {
        check_rollback(previous, set)?;
        let mut used = anchors.to_vec();
        if let Some(record) = record {
            check_record(record, set, keys_sig)?;
            let first_contact =
                previous.is_none() && !anchors.iter().any(|a| a.publisher == set.publisher);
            if first_contact {
                used.extend(fingerprinted(record, set));
            }
        }
        endorse(previous, &used, set, keys_sig).map(|d| (d, used))
    })
}

#[cfg(feature = "net")]
pub mod lookup;
