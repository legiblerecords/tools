//! Key sets (`spec/records.md` § Key sets): parsing, the rules for accepting a
//! new one, and what a reader trusts.

use crate::code::Code;
use crate::sign::{
    from_b64url, is_key_id, is_publisher, verify, Alg, Context, PublicKey, SignatureFile,
};
use crate::time::{self, Instant};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The `$type` of a key set.
const KEYS_TYPE: &str = "org.legiblerecords.keys";

/// Where a key is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Active,
    /// Ordinary rotation: what it signed still verifies.
    Retired,
    /// Compromised: nothing it signed verifies.
    Revoked,
}

/// One key of a key set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub id: String,
    /// The `alg` as the set writes it: one this reader doesn't know is
    /// kept, and a signature naming the key is `unknown_alg`.
    pub alg: String,
    /// The key's bytes, decoded from canonical base64url: of its `alg`'s
    /// length when the reader knows the `alg`, of any length otherwise.
    /// Keys are compared by these bytes, never by their text.
    pub public_key: Vec<u8>,
    /// The public key exactly as the set writes it.
    pub public_key_text: String,
    pub created_at: String,
    pub retired_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl KeyEntry {
    /// A key with both dates is revoked.
    pub fn state(&self) -> KeyState {
        if self.revoked_at.is_some() {
            KeyState::Revoked
        } else if self.retired_at.is_some() {
            KeyState::Retired
        } else {
            KeyState::Active
        }
    }
}

/// The recipient type of a post-quantum age recipient (`age1pq1...`).
pub const AGE_PQ: &str = "age-pq";

/// One recipient of a key set (`records.md` § Recipient keys): a key others
/// encrypt to for this publisher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientEntry {
    pub id: String,
    /// The `type` as the set writes it: one this reader doesn't know is
    /// kept, and a writer skips it.
    pub kind: String,
    pub recipient: String,
    pub created_at: String,
    pub retired_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl RecipientEntry {
    /// A recipient with both dates is revoked.
    pub fn state(&self) -> KeyState {
        if self.revoked_at.is_some() {
            KeyState::Revoked
        } else if self.retired_at.is_some() {
            KeyState::Retired
        } else {
            KeyState::Active
        }
    }

    /// Whether a writer encrypts to it: neither retired nor revoked.
    pub fn is_current(&self) -> bool {
        self.state() == KeyState::Active
    }
}

/// A publisher's key set, with the bytes it was served as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySet {
    pub publisher: String,
    pub updated_at: String,
    pub keys: Vec<KeyEntry>,
    /// Its recipients, in the order listed; none when it lists none.
    pub recipients: Vec<RecipientEntry>,
    pub bytes: Vec<u8>,
    updated: Instant,
}

/// Whether `id` is a recipient id as the type allows: a lowercase letter or
/// digit, then up to 63 lowercase letters, digits, dots and hyphens.
fn is_recipient_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
}

/// Whether `text` is an `age-pq` recipient as § Key sets step 1 reads one:
/// `age1pq1` followed by lowercase letters and digits.
fn is_age_pq_recipient(text: &str) -> bool {
    text.strip_prefix("age1pq1").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    })
}

fn parse_recipients(
    object: &serde_json::Map<String, Value>,
    strict: bool,
) -> Result<Vec<RecipientEntry>, Code> {
    let listed = match object.get("recipients") {
        None => return Ok(Vec::new()),
        Some(Value::Array(listed)) => listed,
        Some(_) => return Err(Code::BadKeySet),
    };
    let (mut ids, mut values) = (BTreeSet::new(), BTreeSet::new());
    let mut recipients = Vec::with_capacity(listed.len());
    for entry in listed {
        let entry = entry.as_object().ok_or(Code::BadKeySet)?;
        let id = text(entry, "id")?;
        let kind = text(entry, "type")?;
        let recipient = text(entry, "recipient")?;
        if !is_recipient_id(&id) {
            return Err(Code::BadKeySet);
        }
        if strict {
            if !ids.insert(id.clone()) || !values.insert(recipient.clone()) {
                return Err(Code::BadKeySet);
            }
            if kind == AGE_PQ && !is_age_pq_recipient(&recipient) {
                return Err(Code::BadKeySet);
            }
        }
        let created_at = text(entry, "created_at")?;
        time::parse(&created_at).map_err(|_| Code::BadKeySet)?;
        recipients.push(RecipientEntry {
            id,
            kind,
            recipient,
            created_at,
            retired_at: optional_instant(entry, "retired_at")?,
            revoked_at: optional_instant(entry, "revoked_at")?,
        });
    }
    Ok(recipients)
}

fn text(object: &serde_json::Map<String, Value>, name: &str) -> Result<String, Code> {
    object
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(Code::BadKeySet)
}

fn optional_instant(
    object: &serde_json::Map<String, Value>,
    name: &str,
) -> Result<Option<String>, Code> {
    match object.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => time::parse(s)
            .map(|_| Some(s.clone()))
            .map_err(|_| Code::BadKeySet),
        Some(_) => Err(Code::BadKeySet),
    }
}

/// How strictly [`KeySet::parse`] reads: as a valid record of its type
/// only, or with every rule of § Key sets step 1.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Strictness {
    Record,
    Rules,
}

fn parse_set(bytes: &[u8], strictness: Strictness) -> Result<KeySet, Code> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| Code::BadKeySet)?;
    let object = value.as_object().ok_or(Code::BadKeySet)?;
    if text(object, "$type")? != KEYS_TYPE || object.get("version") != Some(&Value::from(1)) {
        return Err(Code::BadKeySet);
    }
    let publisher = text(object, "publisher")?;
    if !is_publisher(&publisher) {
        return Err(Code::BadKeySet);
    }
    let updated_at = text(object, "updated_at")?;
    let updated = time::parse(&updated_at).map_err(|_| Code::BadKeySet)?;
    let listed = object
        .get("keys")
        .and_then(Value::as_array)
        .filter(|keys| !keys.is_empty())
        .ok_or(Code::BadKeySet)?;
    let strict = strictness == Strictness::Rules;
    let mut keys = Vec::with_capacity(listed.len());
    // Repeats are refused as the entries are read, before anything looks a
    // key up by id or by its bytes.
    let (mut ids, mut publics) = (BTreeSet::new(), BTreeSet::new());
    for entry in listed {
        let entry = entry.as_object().ok_or(Code::BadKeySet)?;
        let id = text(entry, "id")?;
        if !is_key_id(&id) {
            return Err(Code::BadKeySet);
        }
        let alg = text(entry, "alg")?;
        let public_key_text = text(entry, "public_key")?;
        // The schema's pattern: one or more characters of the base64url
        // alphabet. The length is the alg's (records.md § Algorithms), which
        // a schema can't say.
        let shaped = !public_key_text.is_empty()
            && public_key_text
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
        if !shaped {
            return Err(Code::BadKeySet);
        }
        // Canonical: the unused low bits of the last character are zero. Of
        // its alg's length when the alg is one this reader knows; a key of
        // an alg it doesn't know is kept, and never verifies anything.
        let decoded = from_b64url(&public_key_text).ok().filter(|b| {
            !b.is_empty() && Alg::parse(&alg).is_none_or(|alg| b.len() == alg.public_key_len())
        });
        let public_key = match decoded {
            Some(key) => key,
            None if strict => return Err(Code::BadKeySet),
            None => Vec::new(),
        };
        if strict && (!ids.insert(id.clone()) || !publics.insert(public_key.clone())) {
            return Err(Code::BadKeySet);
        }
        let created_at = text(entry, "created_at")?;
        time::parse(&created_at).map_err(|_| Code::BadKeySet)?;
        keys.push(KeyEntry {
            id,
            alg,
            public_key,
            public_key_text,
            created_at,
            retired_at: optional_instant(entry, "retired_at")?,
            revoked_at: optional_instant(entry, "revoked_at")?,
        });
    }
    let recipients = parse_recipients(object, strict)?;
    Ok(KeySet {
        publisher,
        updated_at,
        keys,
        recipients,
        bytes: bytes.to_vec(),
        updated,
    })
}

/// How far ahead of the reader's clock a timestamp may be: 24 hours, for
/// clocks that differ.
pub const MAX_SKEW_MILLIS: i64 = 24 * 60 * 60 * 1000;

/// Whether `at` is more than 24 hours after the reader's clock `now`.
pub fn too_far_ahead(at: Instant, now: Instant) -> bool {
    at > now.plus_millis(MAX_SKEW_MILLIS)
}

/// Whether `bytes` are a valid `org.legiblerecords.keys` record, whatever
/// else is wrong with them as a key set. A publisher that serves one shows
/// it signs, so a reader trusts it for the unsigned rule (feeds.md § Trust)
/// even when it refuses the set.
pub fn is_key_set_record(bytes: &[u8]) -> bool {
    parse_set(bytes, Strictness::Record).is_ok()
}

impl KeySet {
    /// Reads a key set (§ Key sets, step 1). One that isn't JSON or isn't a
    /// valid record of its type, lists a key `id` twice, lists one public key
    /// under two ids, or has a `public_key` that isn't canonical base64url
    /// (of its `alg`'s length, for an `alg` this reader knows), is
    /// `bad_key_set`. The checks that need the reader's clock
    /// and the domain the set was fetched from are [`KeySet::check_served`].
    pub fn parse(bytes: &[u8]) -> Result<KeySet, Code> {
        parse_set(bytes, Strictness::Rules)
    }

    /// The rest of step 1 for a set as served: its `updated_at` may be no
    /// more than 24 hours after `now`, and its `publisher` must be the
    /// domain it was fetched from, when that is known (`bad_key_set`).
    pub fn check_served(&self, now: Instant, fetched_from: Option<&str>) -> Result<(), Code> {
        if too_far_ahead(self.updated, now) {
            return Err(Code::BadKeySet);
        }
        if fetched_from.is_some_and(|domain| domain != self.publisher) {
            return Err(Code::BadKeySet);
        }
        Ok(())
    }

    /// The key with this id.
    pub fn get(&self, id: &str) -> Option<&KeyEntry> {
        self.keys.iter().find(|key| key.id == id)
    }

    /// Whether this set revokes the key `id`, or the public key `bytes`
    /// under any id.
    pub fn revokes(&self, id: &str, bytes: Option<&[u8]>) -> bool {
        self.keys.iter().any(|k| {
            k.revoked_at.is_some() && (k.id == id || Some(k.public_key.as_slice()) == bytes)
        })
    }

    /// The recipient with this id.
    pub fn recipient(&self, id: &str) -> Option<&RecipientEntry> {
        self.recipients.iter().find(|r| r.id == id)
    }

    /// The recipients a writer encrypts to: current ones of a type this
    /// reader knows (`age-pq`), in the order listed.
    pub fn current_recipients(&self) -> Vec<&RecipientEntry> {
        self.recipients
            .iter()
            .filter(|r| r.is_current() && r.kind == AGE_PQ)
            .collect()
    }

    fn has_repeated_id(&self) -> bool {
        let mut seen = BTreeSet::new();
        self.keys.iter().any(|key| !seen.insert(key.id.as_str()))
    }
}

/// A key a reader holds from its configuration (a pin), or that a person
/// approved: a publisher, a key id, an `alg` and a public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub publisher: String,
    pub id: String,
    /// The `alg`: a pin is a key to verify with, so always one this reader
    /// knows ([`parse_pin`]), though a pending key a set adds may not be.
    pub alg: String,
    pub public_key: Vec<u8>,
}

/// Reads a pin from its four fields, as a connection file, a reader state's
/// `approved`, the command line and the npm package all give them: a
/// publisher (a lowercase domain), a key id, an `alg` this reader can
/// verify with (`ml-dsa-65` or `ed25519`) and a public key in canonical
/// base64url of that `alg`'s length. The error says which field is wrong,
/// without echoing the key.
pub fn parse_pin(publisher: &str, id: &str, alg: &str, public_key: &str) -> Result<Pin, String> {
    if !is_publisher(publisher) {
        return Err(format!(
            "publisher {publisher:?} is not a domain: use a lowercase domain such as acme.example, with no scheme, port or path"
        ));
    }
    if !is_key_id(id) {
        return Err(format!(
            "id {id:?} is not a key id: use lowercase letters, digits, dots and hyphens, up to 64, such as 2026-11"
        ));
    }
    let alg =
        Alg::parse(alg).ok_or_else(|| format!("alg {alg:?} is neither ml-dsa-65 nor ed25519"))?;
    let public_key = from_b64url(public_key)
        .ok()
        .filter(|b| b.len() == alg.public_key_len())
        .ok_or_else(|| {
            format!(
                "public_key is not {} bytes of canonical base64url without padding, as {alg} keys are",
                alg.public_key_len()
            )
        })?;
    Ok(Pin {
        publisher: publisher.to_owned(),
        id: id.to_owned(),
        alg: alg.as_str().to_owned(),
        public_key,
    })
}

/// Reads a pin written `<publisher>/<id>=<public_key>`, as `--pin` and
/// `--approve` take it. Its `alg` is the one whose keys have the decoded
/// key's length: 1,952 bytes is `ml-dsa-65`, 32 is `ed25519` (records.md
/// § Algorithms).
pub fn parse_pin_text(text: &str) -> Result<Pin, String> {
    let shape = "expected <publisher>/<id>=<public_key>, such as acme.example/2026-11=<base64url>";
    let (name, key) = text.split_once('=').ok_or(shape)?;
    let (publisher, id) = name.split_once('/').ok_or(shape)?;
    parse_pin_any_alg(publisher, id, None, key).map_err(|e| format!("{e}; {shape}"))
}

/// [`parse_pin`] with the `alg` optional: without one, it is the `alg`
/// whose keys have the decoded key's length (1,952 bytes is `ml-dsa-65`,
/// 32 is `ed25519`; records.md § Algorithms). The lengths differ, so a key
/// names its `alg`.
pub fn parse_pin_any_alg(
    publisher: &str,
    id: &str,
    alg: Option<&str>,
    public_key: &str,
) -> Result<Pin, String> {
    let alg = match alg {
        Some(alg) => alg,
        None => from_b64url(public_key)
            .ok()
            .and_then(|b| Alg::for_public_key_len(b.len()))
            .ok_or("public_key is not canonical base64url of an ml-dsa-65 key (1952 bytes) or an ed25519 key (32 bytes)")?
            .as_str(),
    };
    parse_pin(publisher, id, alg, public_key)
}

/// What a reader does with a key set that broke no rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySetDecision {
    Accepted,
    /// It adds a key with no valid endorsement: a person decides.
    NeedsApproval,
}

/// Every `(alg, public key)` the reader's anchors give for `publisher`'s key
/// `id`: its pins and approved keys (`anchors`), and the held set's entry.
fn sources(
    held: Option<&KeySet>,
    anchors: &[Pin],
    publisher: &str,
    id: &str,
) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = Vec::new();
    let from_anchors = anchors
        .iter()
        .filter(|a| a.publisher == publisher && a.id == id)
        .map(|a| (a.alg.clone(), a.public_key.clone()));
    let from_held = held
        .filter(|set| set.publisher == publisher)
        .and_then(|set| set.get(id))
        .map(|k| (k.alg.clone(), k.public_key.clone()));
    for source in from_anchors.chain(from_held) {
        if !found.contains(&source) {
            found.push(source);
        }
    }
    found
}

/// The keys `new` adds: those no anchor has with the same id, `alg` and
/// public key. A key whose public key or `alg` changed under a held id is
/// new. `anchors` are the reader's pins and approved keys; `previous` the
/// set it holds.
pub fn new_keys<'a>(
    previous: Option<&KeySet>,
    anchors: &[Pin],
    new: &'a KeySet,
) -> Vec<&'a KeyEntry> {
    new.keys
        .iter()
        .filter(|k| {
            !sources(previous, anchors, &new.publisher, &k.id)
                .contains(&(k.alg.clone(), k.public_key.clone()))
        })
        .collect()
}

/// The recipients `new` adds: those the held set `previous` has no
/// recipient with the same id, `type` and `recipient`. A reader with no held
/// set finds every recipient new.
pub fn new_recipients<'a>(previous: Option<&KeySet>, new: &'a KeySet) -> Vec<&'a RecipientEntry> {
    new.recipients
        .iter()
        .filter(|r| {
            !previous
                .filter(|held| held.publisher == new.publisher)
                .and_then(|held| held.recipient(&r.id))
                .is_some_and(|h| h.kind == r.kind && h.recipient == r.recipient)
        })
        .collect()
}

/// Who a `keys.sig` names, if it is the signature file of § Signed bundles:
/// JSON with the four string members, an `alg` of § Algorithms and a
/// canonical signature of that `alg`'s length. Every failure is
/// `bad_endorsement`.
fn endorsement_file(sig: &[u8]) -> Result<SignatureFile, Code> {
    SignatureFile::parse(sig).map_err(|_| Code::BadEndorsement)
}

/// Decides about `new`, served with `sig` (the bytes of `keys.sig`) if it
/// came with one, following § Key sets in order: rollback, then
/// endorsement, then whether it adds a key.
///
/// `previous` is the last key set the reader accepted, or `None`; `anchors`
/// are its pinned and approved keys (a stateless reader passes its pins and
/// `None`). A `keys.sig` by a key that is no anchor, an alias, one the anchors
/// disagree about, or an `ed25519` key, is no endorsement rather than a bad
/// one. So a stateless reader takes an endorsement only from a pinned
/// `ml-dsa-65` key.
///
/// Step 1's checks that need the reader's clock or where the set came from
/// are [`KeySet::check_served`]; [`decide_key_set`] runs them all.
pub fn accept_key_set(
    previous: Option<&KeySet>,
    anchors: &[Pin],
    new: &KeySet,
    sig: Option<&[u8]>,
) -> Result<KeySetDecision, Code> {
    check_rollback(previous, new)?;
    endorse(previous, anchors, new, sig)
}

/// § Key sets steps 1 (the rules that compare entries) and 2 (rollback):
/// what must hold before anything looks at an endorsement. [`accept_key_set`]
/// runs it first; a reader with a DNS record runs the record's check after
/// it (`dns`).
pub fn check_rollback(previous: Option<&KeySet>, new: &KeySet) -> Result<(), Code> {
    // 1. Parse: a repeated id is refused before any lookup by id, whichever
    // set it is in.
    if new.has_repeated_id() || previous.is_some_and(KeySet::has_repeated_id) {
        return Err(Code::BadKeySet);
    }
    let publisher = new.publisher.as_str();
    // 2. Rollback, before any endorsement is looked at.
    if let Some(previous) = previous {
        if previous.publisher != publisher {
            return Err(Code::BadEndorsement);
        }
        if new.updated < previous.updated {
            return Err(Code::KeySetRollback);
        }
        for old in &previous.keys {
            let now = new.get(&old.id).ok_or(Code::KeySetRollback)?;
            if (old.retired_at.is_some() && now.retired_at.is_none())
                || (old.revoked_at.is_some() && now.revoked_at.is_none())
            {
                return Err(Code::KeySetRollback);
            }
        }
        // A compromised key can't come back under a fresh id.
        let revived = previous
            .keys
            .iter()
            .filter(|old| old.revoked_at.is_some())
            .any(|old| {
                new.keys
                    .iter()
                    .any(|k| k.public_key == old.public_key && k.id != old.id)
            });
        if revived {
            return Err(Code::KeySetRollback);
        }
        // The same for recipients: none left out, none whose end is cleared,
        // and none the held set revokes listed again under another id.
        for old in &previous.recipients {
            let now = new.recipient(&old.id).ok_or(Code::KeySetRollback)?;
            if (old.retired_at.is_some() && now.retired_at.is_none())
                || (old.revoked_at.is_some() && now.revoked_at.is_none())
            {
                return Err(Code::KeySetRollback);
            }
        }
        let revived = previous
            .recipients
            .iter()
            .filter(|old| old.revoked_at.is_some())
            .any(|old| {
                new.recipients
                    .iter()
                    .any(|r| r.recipient == old.recipient && r.id != old.id)
            });
        if revived {
            return Err(Code::KeySetRollback);
        }
    }
    Ok(())
}

/// § Key sets steps 3 to 5, for a set that passed [`check_rollback`]: its
/// endorsement by one of the reader's anchors (the held set's keys, and
/// `anchors`), or else whether it adds a key or a recipient.
pub fn endorse(
    previous: Option<&KeySet>,
    anchors: &[Pin],
    new: &KeySet,
    sig: Option<&[u8]>,
) -> Result<KeySetDecision, Code> {
    let publisher = new.publisher.as_str();
    let held = previous;
    let adds_key =
        !new_keys(held, anchors, new).is_empty() || !new_recipients(held, new).is_empty();
    let unendorsed = if adds_key {
        KeySetDecision::NeedsApproval
    } else {
        KeySetDecision::Accepted
    };
    let Some(sig) = sig else {
        return Ok(unendorsed);
    };
    // 3. Endorsement: every failure is bad_endorsement.
    let file = endorsement_file(sig)?;
    if file.publisher != publisher {
        return Err(Code::BadEndorsement);
    }
    let found = sources(held, anchors, publisher, &file.key);
    let [(alg, endorser)] = found.as_slice() else {
        // No anchor, or anchors that disagree: no endorsement.
        return Ok(unendorsed);
    };
    // An ed25519 anchor vouches for no key (records.md § Algorithms):
    // whoever could forge its signature could add a key of their own. The
    // set goes on as if it were unsigned, so a new key waits for a pin or a
    // person.
    if Alg::parse(alg) == Some(Alg::Ed25519) {
        return Ok(unendorsed);
    }
    // An anchor that may not endorse: retired or revoked in the held set,
    // revoked (by id or bytes) there, or revoked by the new set itself.
    if held
        .and_then(|set| set.get(&file.key))
        .is_some_and(|k| k.retired_at.is_some() || k.revoked_at.is_some())
    {
        return Err(Code::BadEndorsement);
    }
    if held.is_some_and(|set| set.revokes(&file.key, Some(endorser))) {
        return Err(Code::BadEndorsement);
    }
    if new.revokes(&file.key, Some(endorser)) {
        return Err(Code::BadEndorsement);
    }
    // An anchor whose public key the held set or this new set lists under
    // another id is no anchor (one key, one name): no endorsement.
    let aliased = |set: &KeySet| {
        set.keys
            .iter()
            .any(|k| k.id != file.key && &k.public_key == endorser)
    };
    if held.is_some_and(aliased) || aliased(new) {
        return Ok(unendorsed);
    }
    // An anchor of an alg this reader doesn't know can't verify, and one
    // whose alg isn't keys.sig's can't have made it.
    let Some(alg) = Alg::parse(alg) else {
        return Err(Code::BadEndorsement);
    };
    let key = PublicKey {
        publisher: publisher.to_owned(),
        id: file.key.clone(),
        alg,
        key: endorser.clone(),
    };
    verify(&key, Context::Keys, &new.bytes, &file).map_err(|_| Code::BadEndorsement)?;
    // 4. A valid endorsement accepts the set, new keys included.
    Ok(KeySetDecision::Accepted)
}

/// What a reader decided about a key set as served.
#[derive(Clone, Debug)]
pub struct KeySetVerdict {
    /// The decision, or the code the set is refused with.
    pub outcome: Result<KeySetDecision, Code>,
    /// The set, when it passed § Key sets step 1 (it parses, isn't too far
    /// ahead of the reader's clock, and names the domain it came from). Its
    /// revocations count whatever the outcome; it is held only if accepted.
    pub set: Option<KeySet>,
    /// The keys it adds without a valid endorsement, when it waits for
    /// approval.
    pub pending: Vec<Pin>,
    /// The recipients it adds without a valid endorsement, when it waits
    /// for approval.
    pub pending_recipients: Vec<RecipientEntry>,
}

/// Decides about a key set as served (`keys_json` and, if there is one,
/// `keys_sig`), running every step of § Key sets: step 1 with the reader's
/// clock `now` and the domain the set was `fetched_from` (when known), then
/// [`accept_key_set`] against the held set `previous` and the reader's
/// pinned and approved keys `anchors`.
pub fn decide_key_set(
    previous: Option<&KeySet>,
    anchors: &[Pin],
    keys_json: &[u8],
    keys_sig: Option<&[u8]>,
    now: Instant,
    fetched_from: Option<&str>,
) -> KeySetVerdict {
    decide_key_set_with(previous, keys_json, now, fetched_from, |set| {
        accept_key_set(previous, anchors, set, keys_sig).map(|d| (d, anchors.to_vec()))
    })
}

/// [`decide_key_set`], with `accept` in place of [`accept_key_set`]: it
/// decides about the parsed set and returns the anchors it decided with, for
/// the pending keys.
pub(crate) fn decide_key_set_with(
    previous: Option<&KeySet>,
    keys_json: &[u8],
    now: Instant,
    fetched_from: Option<&str>,
    accept: impl FnOnce(&KeySet) -> Result<(KeySetDecision, Vec<Pin>), Code>,
) -> KeySetVerdict {
    let refused = |code| KeySetVerdict {
        outcome: Err(code),
        set: None,
        pending: Vec::new(),
        pending_recipients: Vec::new(),
    };
    let set = match KeySet::parse(keys_json) {
        Ok(set) => set,
        Err(code) => return refused(code),
    };
    if let Err(code) = set.check_served(now, fetched_from) {
        return refused(code);
    }
    let (outcome, used) = match accept(&set) {
        Ok((decision, used)) => (Ok(decision), used),
        Err(code) => (Err(code), Vec::new()),
    };
    let pending = match outcome {
        Ok(KeySetDecision::NeedsApproval) => new_keys(previous, &used, &set)
            .into_iter()
            .map(|k| Pin {
                publisher: set.publisher.clone(),
                id: k.id.clone(),
                alg: k.alg.clone(),
                public_key: k.public_key.clone(),
            })
            .collect(),
        _ => Vec::new(),
    };
    let pending_recipients = match outcome {
        Ok(KeySetDecision::NeedsApproval) => new_recipients(previous, &set)
            .into_iter()
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    KeySetVerdict {
        outcome,
        set: Some(set),
        pending,
        pending_recipients,
    }
}

/// What a reader finds for a publisher and key id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Found(PublicKey, KeyState),
    /// Revoked, and of an `alg` this reader doesn't know, so there is no
    /// key to give: `revoked_key` all the same, which comes first. A
    /// revoked key of a known `alg` is `Found` with [`KeyState::Revoked`].
    Revoked,
    /// The key's `alg` isn't one this reader knows: `unknown_alg`.
    UnknownAlg,
    /// No trusted key has that id, or the reader's sources disagree about
    /// it: `unknown_key`.
    Unknown,
}

/// A key a key set marks revoked, as a poll reports it to a stateless
/// reader's destination (feeds.md § Trust).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub publisher: String,
    /// The key's id in the set that revokes it.
    pub id: String,
    /// Its public key: a signer recorded under another id with these bytes
    /// is revoked too. A stateless reader's destination matches a revocation
    /// to the signers it holds by publisher and these bytes, not by id.
    pub public_key: Vec<u8>,
    pub revoked_at: String,
    /// Whether the set that revokes it is held (one accepted on this poll
    /// included). Only a held revocation clears what the key signed; one
    /// from a set the reader doesn't hold (waiting for approval, or refused
    /// as `bad_endorsement` or `key_set_rollback`) refuses what the key
    /// signed on this poll and changes nothing the destination keeps.
    pub held: bool,
}

/// The keys a reader trusts (feeds.md § Trust).
#[derive(Clone, Debug, Default)]
pub struct Trust {
    /// Keys from the reader's configuration.
    pub pins: Vec<Pin>,
    /// The key set held for each publisher: the last one accepted,
    /// including one accepted on this poll.
    pub key_sets: BTreeMap<String, KeySet>,
    /// Keys a person approved, trusted like pins.
    pub approved: Vec<Pin>,
    /// Key sets served on this poll that aren't held (waiting for approval,
    /// or refused after step 1). Their revocations refuse signatures on this
    /// poll, in [`Trust::lookup`], and do nothing else: they never clear
    /// what a key signed ([`Trust::held_revokes`]).
    pub revoking: Vec<KeySet>,
    /// Publishers that served a valid key set record on this poll, whatever
    /// became of it: a reader trusts them for the unsigned rule.
    pub served: BTreeSet<String>,
}

impl Trust {
    fn anchors(&self) -> Vec<Pin> {
        self.pins.iter().chain(&self.approved).cloned().collect()
    }

    /// Whether a held or revoking set for `publisher` revokes the key `id`,
    /// or the public key `bytes` under any id.
    fn revokes(&self, publisher: &str, id: &str, bytes: Option<&[u8]>) -> bool {
        self.key_sets
            .get(publisher)
            .into_iter()
            .chain(self.revoking.iter().filter(|s| s.publisher == publisher))
            .any(|set| set.revokes(id, bytes))
    }

    /// Whether `id` is pinned or approved for `publisher` and a held or
    /// revoking set for it lists the public key `bytes` under another id.
    fn aliased(&self, publisher: &str, id: &str, bytes: &[u8]) -> bool {
        let anchored = self
            .pins
            .iter()
            .chain(&self.approved)
            .any(|a| a.publisher == publisher && a.id == id);
        anchored
            && self
                .key_sets
                .get(publisher)
                .into_iter()
                .chain(self.revoking.iter().filter(|s| s.publisher == publisher))
                .flat_map(|set| &set.keys)
                .any(|k| k.id != id && k.public_key == bytes)
    }

    /// The key a publisher's id names, as § Trust defines it: the held set's
    /// entry, a pin and an approved key must agree on its `alg` and bytes,
    /// or the id names no trusted key; a key a held or revoking set revokes,
    /// by id or by its bytes under another id, is `Revoked` even if pinned;
    /// a pinned or approved key whose bytes a held or revoking set lists
    /// under another id names no trusted key (one key, one name: the pin is
    /// out of date or wrong); a key whose `alg` this reader doesn't know is
    /// `UnknownAlg`.
    pub fn lookup(&self, publisher: &str, id: &str) -> Lookup {
        let held = self.key_sets.get(publisher);
        let found = sources(held, &self.anchors(), publisher, id);
        let [(alg, key)] = found.as_slice() else {
            return Lookup::Unknown;
        };
        // Revoked comes before the alias and alg checks: a revoked key is
        // revoked_key whatever else is wrong with it.
        let revoked = self.revokes(publisher, id, Some(key));
        if !revoked && self.aliased(publisher, id, key) {
            return Lookup::Unknown;
        }
        let Some(alg) = Alg::parse(alg) else {
            // A revoked key is revoked_key, whatever its alg.
            return if revoked {
                Lookup::Revoked
            } else {
                Lookup::UnknownAlg
            };
        };
        let public = PublicKey {
            publisher: publisher.to_owned(),
            id: id.to_owned(),
            alg,
            key: key.clone(),
        };
        if revoked {
            return Lookup::Found(public, KeyState::Revoked);
        }
        let state = held
            .and_then(|set| set.get(id))
            .map_or(KeyState::Active, KeyEntry::state);
        Lookup::Found(public, state)
    }

    /// Whether the key `publisher` / `id`, which signed something the reader
    /// accepted before, has been revoked since by the held set: by id, or by
    /// its bytes under another id. Only this clears what a key signed; a
    /// revoking set that isn't held never does (feeds.md § Trust), since
    /// anyone who controls the server can serve one with no key.
    pub fn held_revokes(&self, publisher: &str, id: &str) -> bool {
        let Some(held) = self.key_sets.get(publisher) else {
            return false;
        };
        let found = sources(Some(held), &self.anchors(), publisher, id);
        if found.is_empty() {
            return held.revokes(id, None);
        }
        found.iter().any(|(_, key)| held.revokes(id, Some(key)))
    }

    /// Every key the held set or a revoking set for `publisher` revokes,
    /// marked by whether its set is held. A key both revoke is listed once,
    /// as held.
    pub fn revocations(&self, publisher: &str) -> Vec<Revocation> {
        let mut found: Vec<Revocation> = Vec::new();
        let held = self.key_sets.get(publisher).into_iter().map(|s| (s, true));
        let unheld = self
            .revoking
            .iter()
            .filter(|s| s.publisher == publisher)
            .map(|s| (s, false));
        for (set, is_held) in held.chain(unheld) {
            for key in &set.keys {
                let Some(revoked_at) = &key.revoked_at else {
                    continue;
                };
                if found
                    .iter()
                    .any(|r| r.id == key.id && r.public_key == key.public_key)
                {
                    continue;
                }
                found.push(Revocation {
                    publisher: set.publisher.clone(),
                    id: key.id.clone(),
                    public_key: key.public_key.clone(),
                    revoked_at: revoked_at.clone(),
                    held: is_held,
                });
            }
        }
        found
    }

    /// Whether the reader holds a pinned (or approved) key for this publisher.
    pub fn pins_publisher(&self, publisher: &str) -> bool {
        self.pins
            .iter()
            .chain(&self.approved)
            .any(|pin| pin.publisher == publisher)
    }

    /// Whether the reader trusts this publisher (§ Trust): it has a pinned
    /// or approved key for it, holds its key set, or was served a valid key
    /// set record by it on this poll. A reader that does refuses this
    /// publisher's unsigned bundles and feed indexes.
    pub fn trusts_publisher(&self, publisher: &str) -> bool {
        self.pins_publisher(publisher)
            || self.key_sets.contains_key(publisher)
            || self.served.contains(publisher)
    }
}
