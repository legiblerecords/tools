//! Selections (spec/filters.md § Named filters and selections): a filter's
//! run kept as a record of type `org.legiblerecords.selection`, and verified
//! later against the records it was made from.
//!
//! - [`make`] writes a selection from a filter or a named filter, without
//!   its stamped `at` and `by`, which the caller fills;
//! - [`verify`] evaluates a selection's filter again, as of its own day and
//!   zone, and reports each difference as a [`Finding`].
//!
//! Neither reads a clock or the network.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::filter::{read_day, Filter, Outcome, Zone};
use crate::record::content_sha256;

/// The type identifier of a selection.
pub const SELECTION_TYPE: &str = "org.legiblerecords.selection";
/// The type identifier of a named filter.
pub const NAMED_FILTER_TYPE: &str = "org.legiblerecords.filter";

/// Where a selection's filter comes from.
pub enum Source<'a> {
    /// A filter (`common.filter`).
    Filter(&'a Value),
    /// A named filter, an `org.legiblerecords.filter` record: its `filter`
    /// runs, and the selection names it in `filter_from`.
    Named(&'a Value),
}

/// Makes a selection (spec/filters.md § Making a selection) by running a
/// filter over `records`, by `kind:key`, as of `as_of` in `zone`. Members
/// carry their content hash when `pin`. The selection has no `at` or `by`:
/// they are stamped, so the caller fills them.
pub fn make(
    source: Source<'_>,
    records: &BTreeMap<String, Value>,
    as_of: time::Date,
    zone: &Zone,
    id: &str,
    pin: bool,
) -> Result<Value, String> {
    let (filter_json, named) = match source {
        Source::Filter(filter) => (filter, None),
        Source::Named(named) => {
            if named.get("$type").and_then(Value::as_str) != Some(NAMED_FILTER_TYPE) {
                return Err(format!("a named filter is an {NAMED_FILTER_TYPE} record"));
            }
            let filter = named
                .get("filter")
                .ok_or("a named filter without a filter")?;
            (filter, Some(named))
        }
    };
    let filter = Filter::from_json(filter_json)?;
    let mut selection = Map::new();
    selection.insert("$type".to_owned(), json!(SELECTION_TYPE));
    selection.insert("version".to_owned(), json!(1));
    selection.insert("id".to_owned(), json!(id));
    selection.insert("type".to_owned(), json!(filter.type_));
    selection.insert("filter".to_owned(), filter_json.clone());
    if let Some(named) = named {
        let key = named
            .get("id")
            .and_then(Value::as_str)
            .ok_or("a named filter without an id")?;
        selection.insert(
            "filter_from".to_owned(),
            json!({"type": NAMED_FILTER_TYPE, "key": key, "sha256": content_sha256(named)}),
        );
    }
    selection.insert(
        "as_of".to_owned(),
        json!({"day": as_of.to_string(), "zone": zone.name()}),
    );
    let mut members = Vec::new();
    let mut unknown = Vec::new();
    for decision in filter.evaluate(records, as_of, zone) {
        let key = key_of(&decision.record);
        match decision.outcome {
            Outcome::In => {
                let mut member = json!({"key": key});
                if pin {
                    member["sha256"] = json!(content_sha256(&records[&decision.record]));
                }
                members.push(member);
            }
            Outcome::Unknown => {
                let condition = decision.condition.map(|i| filter.conditions[i].0.clone());
                unknown.push(json!({"key": key, "condition": condition}));
            }
            Outcome::Out => {}
        }
    }
    selection.insert("members".to_owned(), Value::Array(members));
    if !unknown.is_empty() {
        selection.insert("unknown".to_owned(), Value::Array(unknown));
    }
    Ok(Value::Object(selection))
}

/// One difference verifying finds: a record's key, and what changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub key: String,
    pub message: String,
}

/// Verifies a selection (spec/filters.md § Verifying a selection): runs its
/// filter again, as of its own day and zone, over `records`, by `kind:key`. The
/// findings are in key order. The error is for a selection that can't be
/// verified: one whose filter, day or zone can't be read.
pub fn verify(
    selection: &Value,
    records: &BTreeMap<String, Value>,
) -> Result<Vec<Finding>, String> {
    let type_ = selection
        .get("type")
        .and_then(Value::as_str)
        .ok_or("a selection without a type")?;
    let entries = |field: &str| -> Vec<&Map<String, Value>> {
        selection
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .collect()
    };
    let text = |entry: &Map<String, Value>, field: &str| {
        entry.get(field).and_then(Value::as_str).map(str::to_owned)
    };
    // Before: what the selection kept, by key.
    let mut before: BTreeMap<String, (Outcome, Option<String>)> = BTreeMap::new();
    let mut pins = BTreeMap::new();
    for member in entries("members") {
        let Some(key) = text(member, "key") else {
            continue;
        };
        if let Some(sha256) = text(member, "sha256") {
            pins.insert(key.clone(), sha256);
        }
        before.insert(key, (Outcome::In, None));
    }
    for entry in entries("unknown") {
        if let Some(key) = text(entry, "key") {
            before.insert(key, (Outcome::Unknown, text(entry, "condition")));
        }
    }
    let present: BTreeMap<String, &Value> = records
        .iter()
        .filter(|(_, record)| record.get("$type").and_then(Value::as_str) == Some(type_))
        .map(|(reference, record)| (key_of(reference), record))
        .collect();
    // Now: the filter's results, by key, with the deciding condition's text.
    let mut now = BTreeMap::new();
    if let Some(filter_json) = selection.get("filter") {
        let filter = Filter::from_json(filter_json)?;
        let as_of = selection
            .get("as_of")
            .ok_or("a selection with a filter needs as_of")?;
        let day = as_of
            .get("day")
            .and_then(Value::as_str)
            .and_then(read_day)
            .ok_or("as_of.day isn't a date")?;
        let zone = Zone::named(as_of.get("zone").and_then(Value::as_str).unwrap_or(""))?;
        for decision in filter.evaluate(records, day, &zone) {
            let condition = decision.condition.map(|i| filter.conditions[i].0.clone());
            now.insert(key_of(&decision.record), (decision.outcome, condition));
        }
    }
    let keys: BTreeSet<&String> = before.keys().chain(present.keys()).collect();
    let mut findings = Vec::new();
    let mut find = |key: &str, message: String| {
        findings.push(Finding {
            key: key.to_owned(),
            message,
        });
    };
    for key in keys {
        let Some(record) = present.get(key) else {
            find(key, "no record".to_owned());
            continue;
        };
        if pins
            .get(key)
            .is_some_and(|pin| *pin != content_sha256(record))
        {
            find(key, "changed since it was selected".to_owned());
        }
        let Some((result, condition)) = now.get(key) else {
            continue;
        };
        match before.get(key) {
            None if *result == Outcome::Out => {}
            None => find(key, format!("wasn't selected, is {}", result.as_str())),
            Some((was, _)) if was != result => {
                find(key, format!("was {}, is {}", was.as_str(), result.as_str()));
            }
            Some((Outcome::Unknown, was_condition)) if was_condition != condition => {
                let condition = condition.as_deref().unwrap_or_default();
                find(key, format!("unknown at another condition: {condition}"));
            }
            Some(_) => {}
        }
    }
    Ok(findings)
}

/// The key of a `kind:key` reference.
fn key_of(reference: &str) -> String {
    reference
        .split_once(':')
        .map_or(reference, |(_, key)| key)
        .to_owned()
}
