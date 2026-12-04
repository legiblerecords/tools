//! Intents (spec/intents.md): one action that changed records, signed by its
//! producer. This module checks an intent's signature, an op's body against
//! its hash, and a producer's log as a reader follows it.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::bundle::{check_signed, SignatureStatus};
use crate::code::Code;
use crate::keys::Trust;
use crate::record::content_sha256;
use crate::record_set::canonical_line;
use crate::sign::{sign, Context, SigningKey};

/// The `$type` of an intent.
pub const INTENT_TYPE: &str = "org.legiblerecords.intent";

/// The outcome codes of intents.md § Outcomes. Signature outcomes are
/// [`Code`]s, as for a manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentCode {
    BadIntentBody,
    LogGap,
    LogRewrite,
}

impl IntentCode {
    pub const ALL: &'static [IntentCode] = &[
        IntentCode::BadIntentBody,
        IntentCode::LogGap,
        IntentCode::LogRewrite,
    ];

    /// The code as the spec and the vectors write it.
    pub fn as_str(self) -> &'static str {
        match self {
            IntentCode::BadIntentBody => "bad_intent_body",
            IntentCode::LogGap => "log_gap",
            IntentCode::LogRewrite => "log_rewrite",
        }
    }
}

impl std::fmt::Display for IntentCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The intent's signed line (intents.md § Signing): its canonical line with
/// `sig` removed and `body` removed from every op, without the final `\n`.
/// Unlike a content line, it keeps `produced_by` and `source`.
pub fn signed_line(intent: &Value) -> Vec<u8> {
    let mut intent = intent.clone();
    if let Some(object) = intent.as_object_mut() {
        object.remove("sig");
        if let Some(Value::Array(ops)) = object.get_mut("ops") {
            for op in ops {
                if let Some(op) = op.as_object_mut() {
                    op.remove("body");
                }
            }
        }
    }
    let mut line = canonical_line(&intent);
    line.pop();
    line
}

/// Signs `intent` with `key`, returning it with `sig` set (replacing any).
pub fn sign_intent(intent: &Value, key: &SigningKey) -> Result<Value, String> {
    if !intent.is_object() {
        return Err("an intent must be a JSON object".to_owned());
    }
    let file = sign(key, Context::Intent, &signed_line(intent))?;
    let sig: Value = serde_json::from_slice(&file.to_bytes()).expect("a signature file is JSON");
    let mut signed = intent.clone();
    signed["sig"] = sig;
    Ok(signed)
}

/// Checks an intent's `sig` against what the reader trusts, in the order of
/// records.md § Reading a signed bundle. An intent without `sig` is
/// [`SignatureStatus::Unverified`]. A `sig` that isn't an object with the
/// four members is `bad_signature_file`.
pub fn check_intent_signature(intent: &Value, trust: &Trust) -> Result<SignatureStatus, Code> {
    let sig = match intent.get("sig") {
        None => None,
        Some(sig @ Value::Object(_)) => {
            Some(serde_json::to_vec(sig).expect("JSON values serialize"))
        }
        Some(_) => return Err(Code::BadSignatureFile),
    };
    check_signed(
        sig.as_deref(),
        Context::Intent,
        &signed_line(intent),
        trust,
        None,
    )
}

/// Checks an op's body (intents.md § Ops): the bytes must parse as a record
/// whose content hash is the op's `record.sha256`. Anything else is
/// `bad_intent_body`.
pub fn check_body(op: &Value, body: &[u8]) -> Result<(), IntentCode> {
    let expected = op
        .get("record")
        .and_then(|record| record.get("sha256"))
        .and_then(Value::as_str)
        .ok_or(IntentCode::BadIntentBody)?;
    let record = crate::record::parse(body).map_err(|_| IntentCode::BadIntentBody)?;
    if content_sha256(&record) == expected {
        Ok(())
    } else {
        Err(IntentCode::BadIntentBody)
    }
}

/// An intent's place in its producer's log (intents.md § The log).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPlace {
    pub seq: u64,
    pub prev: Option<String>,
    pub generation: Option<String>,
}

impl LogPlace {
    /// The intent's `log`, or `None` when it has none.
    pub fn of(intent: &Value) -> Option<LogPlace> {
        let log = intent.get("log")?;
        Some(LogPlace {
            seq: log.get("seq")?.as_u64()?,
            prev: log.get("prev").and_then(Value::as_str).map(str::to_owned),
            generation: log
                .get("generation")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}

/// What a reader that follows a log makes of the next intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogOutcome {
    /// The next intent. In a new generation, `lost` names the held intents
    /// after the restore point, which the producer lost.
    Accepted { lost: Vec<u64> },
    /// Accepted, but the log skipped these numbers.
    Gap { missing: Vec<u64> },
    /// Refused: the log was rewritten. The reader keeps its last intent.
    Rewrite,
}

impl LogOutcome {
    pub fn code(&self) -> Option<IntentCode> {
        match self {
            LogOutcome::Accepted { .. } => None,
            LogOutcome::Gap { .. } => Some(IntentCode::LogGap),
            LogOutcome::Rewrite => Some(IntentCode::LogRewrite),
        }
    }
}

/// A reader following one producer's log: the intents it holds, oldest first.
#[derive(Clone, Debug, Default)]
pub struct LogReader {
    held: Vec<(LogPlace, String)>,
    lost: BTreeSet<(Option<String>, u64)>,
}

impl LogReader {
    /// A reader holding `held`, oldest first. Intents without a `log` are
    /// skipped.
    pub fn new(held: &[Value]) -> LogReader {
        let mut reader = LogReader::default();
        for intent in held {
            if let Some(place) = LogPlace::of(intent) {
                reader.held.push((place, log_hash(intent)));
            }
        }
        reader
    }

    /// The seqs of held intents marked lost, by generation.
    pub fn lost(&self) -> &BTreeSet<(Option<String>, u64)> {
        &self.lost
    }

    /// Reads the next intent (intents.md § The log). An intent without a
    /// `log` is accepted and changes nothing.
    pub fn read(&mut self, intent: &Value) -> LogOutcome {
        let Some(place) = LogPlace::of(intent) else {
            return LogOutcome::Accepted { lost: Vec::new() };
        };
        let hash = log_hash(intent);
        let Some((last, last_hash)) = self.held.last() else {
            // Nothing held: nothing to have missed.
            self.held.push((place, hash));
            return LogOutcome::Accepted { lost: Vec::new() };
        };
        if place.generation == last.generation {
            if place.seq == last.seq + 1 {
                if place.prev.as_deref() != Some(last_hash.as_str()) {
                    return LogOutcome::Rewrite;
                }
                self.held.push((place, hash));
                return LogOutcome::Accepted { lost: Vec::new() };
            }
            if place.seq > last.seq + 1 {
                let missing = (last.seq + 1..place.seq).collect();
                self.held.push((place, hash));
                return LogOutcome::Gap { missing };
            }
            return LogOutcome::Rewrite;
        }
        // A new generation: the restore point is the held intent whose hash
        // is this one's prev; the held intents after it were lost.
        let Some(point) = place
            .prev
            .as_deref()
            .and_then(|prev| self.held.iter().rposition(|(_, h)| h == prev))
        else {
            return LogOutcome::Rewrite;
        };
        let lost: Vec<u64> = self.held[point + 1..].iter().map(|(p, _)| p.seq).collect();
        for (p, _) in &self.held[point + 1..] {
            self.lost.insert((p.generation.clone(), p.seq));
        }
        self.held.truncate(point + 1);
        self.held.push((place, hash));
        LogOutcome::Accepted { lost }
    }
}

/// The hash a log's `prev` names (intents.md § The log): the intent's
/// content hash taken with `body` removed from every op, as the signed line
/// is, so a copy that adds or leaves out bodies keeps its place in the log.
pub fn log_hash(intent: &Value) -> String {
    let mut bare = intent.clone();
    if let Some(Value::Array(ops)) = bare.get_mut("ops") {
        for op in ops {
            if let Some(op) = op.as_object_mut() {
                op.remove("body");
            }
        }
    }
    content_sha256(&bare)
}

/// What [`check_intents`] found about one op's body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyCheck {
    /// The body's bytes have the op's content hash.
    Valid,
    /// `bad_intent_body`.
    Bad,
    /// The attachment the body names isn't there: a copy without bodies.
    Missing,
}

/// One op of an intent, as [`check_intents`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpReport {
    pub op: String,
    /// `<type>:<key>`.
    pub record: String,
    /// For an op with a body.
    pub body: Option<BodyCheck>,
    /// For a redact: how many versions, and why.
    pub redacted: Option<(usize, String)>,
}

/// What [`check_intents`] found about one intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentReport {
    pub id: String,
    pub name: String,
    pub signature: Result<SignatureStatus, Code>,
    pub ops: Vec<OpReport>,
    /// Its place in its producer's log, read in order: `None` for an intent
    /// without a `log`.
    pub log: Option<LogOutcome>,
}

impl IntentReport {
    /// Whether anything is wrong: a signature that didn't verify, a bad body,
    /// or a log that was rewritten or skipped numbers. An unsigned intent and
    /// a missing body are not problems.
    pub fn ok(&self) -> bool {
        self.signature.is_ok()
            && self.ops.iter().all(|op| op.body != Some(BodyCheck::Bad))
            && !matches!(self.log, Some(LogOutcome::Rewrite | LogOutcome::Gap { .. }))
    }
}

/// Checks intents as a reader holding them would (intents.md): each one's
/// signature against `trust`; each op's body, read from the attachment
/// `file(sha256)` names, against the op's hash; and each producer's log,
/// read in order of `at`, then `log.seq`. A producer is an intent's signing
/// publisher and `produced_by.app`. Reports come back in the order given.
pub fn check_intents(
    intents: &[Value],
    trust: &Trust,
    file: impl Fn(&str) -> Option<Vec<u8>>,
) -> Vec<IntentReport> {
    let text = |value: Option<&Value>| value.and_then(Value::as_str).unwrap_or("").to_owned();
    let mut reports: Vec<IntentReport> = intents
        .iter()
        .map(|intent| IntentReport {
            id: text(intent.get("id")),
            name: text(intent.get("name")),
            signature: check_intent_signature(intent, trust),
            ops: intent
                .get("ops")
                .and_then(Value::as_array)
                .map(|ops| ops.iter().map(|op| op_report(op, &file)).collect())
                .unwrap_or_default(),
            log: None,
        })
        .collect();
    // Each producer's log, in the order a reader applies it.
    let mut producers: std::collections::BTreeMap<(String, String), Vec<usize>> =
        std::collections::BTreeMap::new();
    for (index, intent) in intents.iter().enumerate() {
        if LogPlace::of(intent).is_none() {
            continue;
        }
        let publisher = text(intent.get("sig").and_then(|sig| sig.get("publisher")));
        let app = text(intent.get("produced_by").and_then(|p| p.get("app")));
        producers.entry((publisher, app)).or_default().push(index);
    }
    for indexes in producers.values_mut() {
        indexes.sort_by_key(|&i| {
            let at = text(intents[i].get("at"));
            let seq = LogPlace::of(&intents[i]).map(|p| p.seq).unwrap_or(0);
            (at, seq)
        });
        let mut reader = LogReader::default();
        for &i in indexes.iter() {
            reports[i].log = Some(reader.read(&intents[i]));
        }
    }
    reports
}

fn op_report(op: &Value, file: &impl Fn(&str) -> Option<Vec<u8>>) -> OpReport {
    let text = |value: Option<&Value>| value.and_then(Value::as_str).unwrap_or("").to_owned();
    let record = op.get("record");
    let body = op.get("body").map(|body| {
        let Some(sha256) = body.get("sha256").and_then(Value::as_str) else {
            return BodyCheck::Bad;
        };
        match file(sha256) {
            None => BodyCheck::Missing,
            Some(bytes) if crate::bundle::sha256_hex(&bytes) != sha256 => BodyCheck::Bad,
            Some(bytes) => match check_body(op, &bytes) {
                Ok(()) => BodyCheck::Valid,
                Err(_) => BodyCheck::Bad,
            },
        }
    });
    let redacted = (text(op.get("op")) == "redact").then(|| {
        let count = op
            .get("hashes")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        (count, text(op.get("reason")))
    });
    OpReport {
        op: text(op.get("op")),
        record: format!(
            "{}:{}",
            text(record.and_then(|r| r.get("type"))),
            text(record.and_then(|r| r.get("key")))
        ),
        body,
        redacted,
    }
}
