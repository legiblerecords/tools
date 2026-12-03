//! Checks (spec/filters.md § Checks): one judgement over records, as of a
//! day, kept as a record of type `org.legiblerecords.check`.
//!
//! - [`run`] judges records by conditions: what a scope of filters, named
//!   filters and selections picks, and whether each record picked meets the
//!   `expects` filters. It writes the check without its stamped `at` and
//!   `by`, which the caller fills;
//! - [`verify`] judges a check made from conditions again, as of its own day
//!   and zone, over the records given, and reports each difference as a
//!   [`Finding`];
//! - [`add_up`] lists where a check's counts, outcome and `changes_on`
//!   don't follow from its rows (§ What must add up), for any check,
//!   whoever judged it.
//!
//! None reads a clock or the network.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::filter::{read_day, Filter, Outcome, Zone};
use crate::record::content_sha256;
use crate::selection::{NAMED_FILTER_TYPE, SELECTION_TYPE};

/// The type identifier of a check.
pub const CHECK_TYPE: &str = "org.legiblerecords.check";

/// The names in a check's `counts`, in the order problems are listed.
pub const COUNTS: [&str; 7] = [
    "in",
    "out",
    "unknown",
    "met",
    "not_met",
    "met_unknown",
    "excepted",
];

/// One entry of what a check looks at.
pub enum Entry<'a> {
    /// A filter (`common.filter`).
    Filter(&'a Value),
    /// A named filter, an `org.legiblerecords.filter` record: its `filter`
    /// runs, and the entry names it in `filter_from`.
    Named(&'a Value),
    /// A selection record: its members are in, its unknown are unknown,
    /// and the entry pins it by content hash.
    Selection(&'a Value),
}

/// What [`run`] judges: the scope, the filters records must meet, and the
/// day and zone.
pub struct Judgement<'a> {
    pub scope: Vec<Entry<'a>>,
    /// The `expects` filters. Each goes to every scope entry of its type.
    pub expects: &'a [Value],
    pub as_of: time::Date,
    pub zone: &'a Zone,
    /// The check's id.
    pub id: &'a str,
    /// The record it is a check of, such as a control.
    pub of: Option<&'a Value>,
    /// List the records that are out too.
    pub records_out: bool,
}

/// Runs a check (spec/filters.md § Running a check) over `records`, by
/// `kind:key`. The check has no `at` or `by`: they are stamped, so the
/// caller fills them. The error is for a judgement no check is written
/// from, such as an `expects` filter whose type no scope entry has.
pub fn run(judgement: &Judgement<'_>, records: &BTreeMap<String, Value>) -> Result<Value, String> {
    let mut scope = Vec::new();
    let mut selections = Selections::new();
    for entry in &judgement.scope {
        scope.push(match entry {
            Entry::Filter(filter) => json!({"filter": filter}),
            Entry::Named(named) => {
                if type_of(named) != Some(NAMED_FILTER_TYPE) {
                    return Err(format!("a named filter is an {NAMED_FILTER_TYPE} record"));
                }
                let filter = named
                    .get("filter")
                    .ok_or("a named filter without a filter")?;
                json!({"filter": filter, "filter_from": pin(named)?})
            }
            Entry::Selection(selection) => {
                if type_of(selection) != Some(SELECTION_TYPE) {
                    return Err(format!("a selection is an {SELECTION_TYPE} record"));
                }
                let pinned = pin(selection)?;
                selections.insert(
                    (
                        SELECTION_TYPE.to_owned(),
                        pinned["key"].as_str().unwrap_or_default().to_owned(),
                    ),
                    (*selection).clone(),
                );
                json!({"selection": pinned})
            }
        });
    }
    let types = scope
        .iter()
        .map(|entry| entry_type(entry, &selections))
        .collect::<Result<Vec<_>, _>>()?;
    for filter in judgement.expects {
        let type_ = filter
            .get("type")
            .and_then(Value::as_str)
            .ok_or("an expects filter needs type")?;
        if !types.iter().any(|t| t == type_) {
            return Err(format!("no scope entry is of {type_}"));
        }
        for (entry, entry_type) in scope.iter_mut().zip(&types) {
            if entry_type == type_ {
                let expects = entry
                    .as_object_mut()
                    .expect("a scope entry is an object")
                    .entry("expects")
                    .or_insert_with(|| json!([]));
                expects
                    .as_array_mut()
                    .expect("expects is a list")
                    .push(filter.clone());
            }
        }
    }
    let rows = judge(
        &scope,
        records,
        judgement.as_of,
        judgement.zone,
        &selections,
    )?;
    let out = rows.values().filter(|r| r.applies == Outcome::Out).count();
    let listed: Vec<Value> = rows
        .values()
        .filter(|r| r.applies != Outcome::Out || judgement.records_out)
        .map(Row::to_json)
        .collect();
    let mut check = Map::new();
    check.insert("$type".to_owned(), json!(CHECK_TYPE));
    check.insert("version".to_owned(), json!(1));
    check.insert("id".to_owned(), json!(judgement.id));
    if let Some(of) = judgement.of {
        check.insert("of".to_owned(), pin(of)?);
    }
    check.insert(
        "as_of".to_owned(),
        json!({"day": judgement.as_of.to_string(), "zone": judgement.zone.name()}),
    );
    check.insert("scope".to_owned(), Value::Array(scope));
    check.insert("judged_by".to_owned(), json!({"conditions": true}));
    let mut counts = counts_of(&listed);
    counts["out"] = json!(out);
    let outcome = outcome_of(&listed, &[]);
    check.insert("records".to_owned(), Value::Array(listed));
    check.insert("counts".to_owned(), counts);
    check.insert("outcome".to_owned(), json!(outcome));
    if judgement.records_out {
        check.insert("records_out".to_owned(), json!(true));
    }
    Ok(Value::Object(check))
}

/// One difference verifying finds: the record's `kind:key`, none for the
/// whole check, and what changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub record: Option<String>,
    pub message: String,
}

/// Verifies a check judged by conditions (spec/filters.md § Verifying a
/// check): runs its scope and expects, as of its own day and zone, over
/// `records`, by `kind:key`. The error is for a check that can't be verified:
/// one judged by a program or a producer, one whose scope can't be read, or
/// one whose selection isn't among the records as it pinned it.
pub fn verify(check: &Value, records: &BTreeMap<String, Value>) -> Result<Vec<Finding>, String> {
    let by_conditions = check
        .pointer("/judged_by/conditions")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !by_conditions {
        return Err(
            "a check judged by a program or a producer can't be verified by conditions".to_owned(),
        );
    }
    let scope = check
        .get("scope")
        .and_then(Value::as_array)
        .ok_or("a check without a scope")?;
    let mut selections = Selections::new();
    for entry in scope {
        let Some(pinned) = entry.get("selection") else {
            continue;
        };
        let (type_, key) = (text(pinned, "type"), text(pinned, "key"));
        let found = records
            .values()
            .find(|r| type_of(r) == type_ && r.get("id").and_then(Value::as_str) == key);
        match found {
            Some(record) if Some(content_sha256(record).as_str()) == text(pinned, "sha256") => {
                selections.insert(
                    (
                        type_.unwrap_or_default().to_owned(),
                        key.unwrap_or_default().to_owned(),
                    ),
                    record.clone(),
                );
            }
            _ => {
                return Err(format!(
                    "selection {} isn't among the records as the check pinned it",
                    key.unwrap_or_default()
                ))
            }
        }
    }
    let as_of = check.get("as_of").ok_or("a check without as_of")?;
    let day = as_of
        .get("day")
        .and_then(Value::as_str)
        .and_then(read_day)
        .ok_or("as_of.day isn't a date")?;
    let zone = Zone::named(text(as_of, "zone").unwrap_or_default())?;
    let now = judge(scope, records, day, &zone, &selections)?;
    let before: BTreeMap<&str, &Value> = check
        .get("records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| Some((text(row, "record")?, row)))
        .collect();
    let refs: BTreeSet<&str> = before
        .keys()
        .copied()
        .chain(
            now.iter()
                .filter(|(_, row)| row.applies != Outcome::Out)
                .map(|(r, _)| r.as_str()),
        )
        .collect();
    let mut findings = Vec::new();
    let mut rows = Vec::new();
    let mut find = |record: &str, message: String| {
        findings.push(Finding {
            record: Some(record.to_owned()),
            message,
        });
    };
    for reference in refs {
        let Some(row) = now.get(reference) else {
            find(reference, "no record".to_owned());
            continue;
        };
        let was = before.get(reference);
        let mut row_json = row.to_json();
        if let Some(excepted_by) = was.and_then(|w| w.get("excepted_by")) {
            if row.met == Some(Outcome::Out) {
                row_json["excepted_by"] = excepted_by.clone();
            }
        }
        rows.push(row_json);
        let was_applies = was.and_then(|w| text(w, "applies")).unwrap_or("out");
        let was_met = was.and_then(|w| text(w, "met"));
        let met = row.met.map(met_word);
        let was_condition = was
            .and_then(|w| w.pointer("/reason/condition"))
            .and_then(Value::as_str);
        if was_applies != row.applies.as_str() {
            find(
                reference,
                format!("was {was_applies}, is {}", row.applies.as_str()),
            );
        } else if was_met != met {
            find(
                reference,
                format!(
                    "met was {}, is {}",
                    was_met.unwrap_or_default(),
                    met.unwrap_or_default()
                ),
            );
        } else if was.is_some() && met != Some("yes") && was_condition != row.condition.as_deref() {
            let condition = row.condition.as_deref().unwrap_or_default();
            find(reference, format!("at another condition: {condition}"));
        }
    }
    let kept_findings: Vec<Value> = check
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let outcome = outcome_of(&rows, &kept_findings);
    let was = text(check, "outcome").unwrap_or_default();
    if was != outcome {
        findings.push(Finding {
            record: None,
            message: format!("outcome was {was}, is {outcome}"),
        });
    }
    Ok(findings)
}

/// Where a check's counts, outcome and `changes_on` don't follow from its
/// rows and findings (spec/filters.md § What must add up), as the spec's
/// messages, in its table's order. Empty when the check adds up.
pub fn add_up(check: &Value) -> Vec<String> {
    let rows: Vec<Value> = check
        .get("records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let findings: Vec<Value> = check
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let scope: &[Value] = check
        .get("scope")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice);
    let listing_out = check.get("records_out") == Some(&Value::Bool(true));
    let mut problems = Vec::new();
    let refs: Vec<&str> = rows.iter().filter_map(|r| text(r, "record")).collect();
    if refs.windows(2).any(|pair| pair[0] >= pair[1]) {
        problems.push("records aren't in kind:key order".to_owned());
    }
    for row in &rows {
        if text(row, "applies") == Some("out") && !listing_out {
            problems.push(format!(
                "{} is out, and records_out isn't set",
                text(row, "record").unwrap_or_default()
            ));
        }
    }
    for row in &rows {
        if let Some(index) = row.get("scope").and_then(Value::as_u64) {
            if index >= scope.len() as u64 {
                problems.push(format!(
                    "{}: scope {index} is past the last entry",
                    text(row, "record").unwrap_or_default()
                ));
            }
        }
    }
    for (i, entry) in scope.iter().enumerate() {
        let Some(type_) = entry.pointer("/filter/type").and_then(Value::as_str) else {
            continue;
        };
        let expects = entry.get("expects").and_then(Value::as_array);
        for (j, filter) in expects.into_iter().flatten().enumerate() {
            let other = text(filter, "type").unwrap_or_default();
            if other != type_ {
                problems.push(format!(
                    "scope {i}: expects {j} is a filter of {other}, not {type_}"
                ));
            }
        }
    }
    let mut want = counts_of(&rows);
    want["out"] = json!(rows
        .iter()
        .filter(|r| text(r, "applies") == Some("out"))
        .count());
    for name in COUNTS {
        if name == "out" && !listing_out {
            continue;
        }
        let got = check
            .pointer(&format!("/counts/{name}"))
            .cloned()
            .unwrap_or(Value::Null);
        if got != want[name] {
            problems.push(format!(
                "counts.{name} is {got}, the records give {}",
                want[name]
            ));
        }
    }
    let outcome = outcome_of(&rows, &findings);
    let given = text(check, "outcome").unwrap_or_default();
    if given != outcome {
        problems.push(format!("outcome is {given}, the records give {outcome}"));
    }
    let first = rows
        .iter()
        .chain(&findings)
        .filter_map(|r| text(r, "changes_on").and_then(read_day))
        .min();
    let given = text(check, "changes_on");
    if given.and_then(read_day) != first {
        problems.push(format!(
            "changes_on is {}, the records give {}",
            given.unwrap_or("none"),
            first.map_or("none".to_owned(), |d| d.to_string())
        ));
    }
    problems
}

// ---------- Judging ----------

/// Selections a scope names, by their `$type` and key.
type Selections = BTreeMap<(String, String), Value>;

/// One record's row, as § Running a check writes it.
struct Row {
    record: String,
    applies: Outcome,
    /// For a record that is in: whether it met what was expected.
    met: Option<Outcome>,
    scope: Option<usize>,
    condition: Option<String>,
}

impl Row {
    fn to_json(&self) -> Value {
        let mut row = json!({"record": self.record, "applies": self.applies.as_str()});
        if let Some(met) = self.met {
            row["met"] = json!(met_word(met));
        }
        if let Some(scope) = self.scope {
            row["scope"] = json!(scope);
        }
        if let Some(condition) = &self.condition {
            row["reason"] = json!({"condition": condition});
        }
        row
    }
}

fn met_word(met: Outcome) -> &'static str {
    match met {
        Outcome::In => "yes",
        Outcome::Out => "no",
        Outcome::Unknown => "unknown",
    }
}

/// Each record of one entry's type, by `kind:key`: its result, and the
/// condition that decided it.
type Results = BTreeMap<String, (Outcome, Option<String>)>;

fn filter_results(
    filter_json: &Value,
    records: &BTreeMap<String, Value>,
    day: time::Date,
    zone: &Zone,
) -> Result<Results, String> {
    let filter = Filter::from_json(filter_json)?;
    Ok(filter
        .evaluate(records, day, zone)
        .into_iter()
        .map(|d| {
            let condition = d.condition.map(|i| filter.conditions[i].0.clone());
            (d.record, (d.outcome, condition))
        })
        .collect())
}

fn the_selection<'s>(entry: &Value, selections: &'s Selections) -> Result<&'s Value, String> {
    let pinned = entry
        .get("selection")
        .ok_or("a scope entry needs filter or selection")?;
    let key = (
        text(pinned, "type").unwrap_or_default().to_owned(),
        text(pinned, "key").unwrap_or_default().to_owned(),
    );
    selections
        .get(&key)
        .ok_or_else(|| format!("selection {} isn't among the records", key.1))
}

fn entry_type(entry: &Value, selections: &Selections) -> Result<String, String> {
    let type_ = match entry.get("filter") {
        Some(filter) => text(filter, "type"),
        None => text(the_selection(entry, selections)?, "type"),
    };
    type_
        .map(str::to_owned)
        .ok_or_else(|| "a scope entry without a type".to_owned())
}

fn entry_results(
    entry: &Value,
    records: &BTreeMap<String, Value>,
    day: time::Date,
    zone: &Zone,
    selections: &Selections,
) -> Result<Results, String> {
    if let Some(filter) = entry.get("filter") {
        return filter_results(filter, records, day, zone);
    }
    let selection = the_selection(entry, selections)?;
    let list = |field: &str| -> Vec<&Value> {
        selection
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .collect()
    };
    let members: BTreeSet<&str> = list("members")
        .iter()
        .filter_map(|m| text(m, "key"))
        .collect();
    let unknown: BTreeMap<&str, &str> = list("unknown")
        .iter()
        .filter_map(|u| Some((text(u, "key")?, text(u, "condition").unwrap_or_default())))
        .collect();
    let type_ = text(selection, "type");
    Ok(records
        .iter()
        .filter(|(_, record)| type_of(record) == type_)
        .map(|(reference, _)| {
            let key = reference
                .split_once(':')
                .map_or(reference.as_str(), |(_, k)| k);
            let result = if members.contains(key) {
                (Outcome::In, None)
            } else if let Some(condition) = unknown.get(key) {
                (Outcome::Unknown, Some((*condition).to_owned()))
            } else {
                (Outcome::Out, None)
            };
            (reference.clone(), result)
        })
        .collect())
}

/// Each record of the scope's types, by `kind:key`, judged.
fn judge(
    scope: &[Value],
    records: &BTreeMap<String, Value>,
    day: time::Date,
    zone: &Zone,
    selections: &Selections,
) -> Result<BTreeMap<String, Row>, String> {
    let applies = scope
        .iter()
        .map(|entry| entry_results(entry, records, day, zone, selections))
        .collect::<Result<Vec<_>, _>>()?;
    let mut expects = Vec::new();
    for entry in scope {
        let filters = entry.get("expects").and_then(Value::as_array);
        expects.push(
            filters
                .into_iter()
                .flatten()
                .map(|filter| filter_results(filter, records, day, zone))
                .collect::<Result<Vec<_>, _>>()?,
        );
    }
    let refs: BTreeSet<&String> = applies.iter().flat_map(BTreeMap::keys).collect();
    let mut rows = BTreeMap::new();
    for reference in refs {
        let here: Vec<(usize, &(Outcome, Option<String>))> = applies
            .iter()
            .enumerate()
            .filter_map(|(i, results)| Some((i, results.get(reference)?)))
            .collect();
        let mut row = Row {
            record: reference.clone(),
            applies: Outcome::Out,
            met: None,
            scope: None,
            condition: None,
        };
        let ins: Vec<usize> = here
            .iter()
            .filter(|(_, (r, _))| *r == Outcome::In)
            .map(|(i, _)| *i)
            .collect();
        if !ins.is_empty() {
            row.applies = Outcome::In;
            let judged: Vec<(usize, &(Outcome, Option<String>))> = ins
                .iter()
                .flat_map(|&i| {
                    expects[i]
                        .iter()
                        .filter_map(move |r| Some((i, r.get(reference)?)))
                })
                .collect();
            let met = if judged.iter().any(|(_, (r, _))| *r == Outcome::Out) {
                Outcome::Out
            } else if judged.iter().any(|(_, (r, _))| *r == Outcome::Unknown) {
                Outcome::Unknown
            } else {
                Outcome::In
            };
            row.met = Some(met);
            if met != Outcome::In {
                let (i, (_, condition)) = judged
                    .iter()
                    .find(|(_, (r, _))| *r == met)
                    .expect("a result decided met");
                row.scope = Some(*i);
                row.condition.clone_from(condition);
            }
        } else if let Some((i, (_, condition))) =
            here.iter().find(|(_, (r, _))| *r == Outcome::Unknown)
        {
            row.applies = Outcome::Unknown;
            row.scope = Some(*i);
            row.condition.clone_from(condition);
        } else if let Some((i, (_, condition))) = here.first() {
            row.scope = Some(*i);
            row.condition.clone_from(condition);
        }
        rows.insert(reference.clone(), row);
    }
    Ok(rows)
}

/// The outcome rule (spec/filters.md § The outcome), over rows and findings
/// as JSON.
fn outcome_of(rows: &[Value], findings: &[Value]) -> &'static str {
    let judged: Vec<&Value> = rows
        .iter()
        .filter(|r| text(r, "applies") == Some("in"))
        .chain(findings)
        .collect();
    if judged
        .iter()
        .any(|j| text(j, "met") == Some("no") && j.get("excepted_by").is_none())
    {
        "not_met"
    } else if rows.iter().any(|r| text(r, "applies") == Some("unknown"))
        || judged.iter().any(|j| text(j, "met") == Some("unknown"))
    {
        "unknown"
    } else {
        "met"
    }
}

/// The counts the rows give; `out` counts the rows that are out.
fn counts_of(rows: &[Value]) -> Value {
    let count = |field: &str, value: &str| {
        rows.iter()
            .filter(|r| text(r, field) == Some(value))
            .count()
    };
    json!({
        "in": count("applies", "in"),
        "out": count("applies", "out"),
        "unknown": count("applies", "unknown"),
        "met": count("met", "yes"),
        "not_met": count("met", "no"),
        "met_unknown": count("met", "unknown"),
        "excepted": rows.iter().filter(|r| r.get("excepted_by").is_some()).count(),
    })
}

/// A record as an `externalRef`: its `$type`, its `id` as key, and its
/// content hash.
fn pin(record: &Value) -> Result<Value, String> {
    let type_ = type_of(record).ok_or("a record without $type")?;
    let key = text(record, "id").ok_or_else(|| format!("an {type_} record without an id"))?;
    Ok(json!({"type": type_, "key": key, "sha256": content_sha256(record)}))
}

fn type_of(record: &Value) -> Option<&str> {
    text(record, "$type")
}

fn text<'v>(value: &'v Value, field: &str) -> Option<&'v str> {
    value.get(field).and_then(Value::as_str)
}
