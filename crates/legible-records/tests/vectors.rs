//! Runs the spec's test vectors (copied into tests/vectors from
//! legiblerecords/spec; see tests/vectors/SOURCE).

use legible_records::short_form::{expand, generate, Options};
use legible_records::validate::Schemas;
use legible_records::yaml::parse_restricted;
use serde_json::{json, Value};

fn load(name: &str) -> Vec<Value> {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let file: Value = serde_json::from_str(&text).expect("vectors are JSON");
    file["cases"].as_array().expect("cases").clone()
}

fn options(case: &Value) -> Options {
    let mut options = Options::default();
    if let Some(given) = case.get("options") {
        if let Some(common) = given.get("common").and_then(Value::as_str) {
            options.common = common.to_owned();
        }
        if let Some(location) = given.get("location").and_then(Value::as_str) {
            options.location = location.to_owned();
        }
        if let Some(base) = given.get("base").and_then(Value::as_str) {
            options.base = Some(base.to_owned());
        }
    }
    options
}

fn run_schema_language(file: &str) {
    let mut failures = Vec::new();
    let cases = load(file);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let schema = case["schema"].as_str().unwrap();
        let options = options(case);
        let expect = &case["expect"];
        if let Some(short) = case.get("short").and_then(Value::as_str) {
            let got = match expand(short, schema, &options) {
                Ok(body) => json!({"body": body}),
                Err(problems) => json!({"problems": problems
                    .iter()
                    .map(|p| json!({"line": p.line, "path": p.path, "message": p.message}))
                    .collect::<Vec<_>>()}),
            };
            if &got != expect {
                failures.push(format!("{name}:\n  expected {expect}\n  got      {got}"));
            }
        } else {
            let body = &case["body"];
            match generate(body, schema, &options) {
                Ok(short) if Some(short.as_str()) == expect["short"].as_str() => {}
                Ok(short) => failures.push(format!(
                    "{name}:\n  expected {:?}\n  got      {short:?}",
                    expect["short"].as_str().unwrap_or_default()
                )),
                Err(error) => failures.push(format!("{name}: {error}")),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases in {file} failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

#[test]
fn schema_language() {
    run_schema_language("schema-language.json");
}

#[test]
fn schema_language_published() {
    run_schema_language("schema-language-published.json");
}

#[test]
fn restricted_yaml() {
    let mut failures = Vec::new();
    for case in load("restricted-yaml.json") {
        let name = case["name"].as_str().unwrap();
        let got = match parse_restricted(case["yaml"].as_str().unwrap()) {
            Ok(value) => json!({"value": value}),
            Err(error) => json!({"error": error.reason}),
        };
        if got != case["expect"] {
            failures.push(format!("{name}: expected {} got {got}", case["expect"]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn generation_round_trips() {
    // Every expected body generates a short form that expands back to the
    // same normal form.
    for file in ["schema-language.json", "schema-language-published.json"] {
        for case in load(file) {
            let Some(body) = case["expect"].get("body") else {
                continue;
            };
            let schema = case["schema"].as_str().unwrap();
            let options = options(&case);
            let short = generate(body, schema, &options).unwrap();
            let back = expand(&short, schema, &options)
                .unwrap_or_else(|p| panic!("{}: {short}\n{p:?}", case["name"]));
            assert_eq!(
                legible_records::short_form::normalize(&back),
                legible_records::short_form::normalize(body),
                "{}: {short}",
                case["name"]
            );
        }
    }
}

/// `schema` without its rule members: each `allOf` entry with `x-rule`
/// taken out, and an `allOf` that empties dropped.
fn without_rules(schema: &Value) -> Value {
    match schema {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, value) in map {
                if key == "allOf" {
                    if let Value::Array(entries) = value {
                        let kept: Vec<Value> = entries
                            .iter()
                            .filter(|e| e.get("x-rule").is_none())
                            .map(without_rules)
                            .collect();
                        if !kept.is_empty() {
                            out.insert(key.clone(), Value::Array(kept));
                        }
                        continue;
                    }
                }
                out.insert(key.clone(), without_rules(value));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(without_rules).collect()),
        other => other.clone(),
    }
}

#[test]
fn rules_vectors() {
    // Each record's failures are the type's own, then exactly the rule
    // failures the vector lists, in order.
    let mut failures = Vec::new();
    let cases = load("rules.json");
    let mut records = 0;
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let options = options(case);
        let mut schema = expand(case["short"].as_str().unwrap(), "t", &options)
            .unwrap_or_else(|p| panic!("{name}: {p:?}"));
        if schema.get("$id").is_none() {
            schema["$id"] = json!("https://example.org/t.json");
        }
        let schemas = Schemas::default();
        let own_schema = without_rules(&schema);
        let standard = standard_messages(&schema);
        for (n, entry) in case["records"].as_array().unwrap().iter().enumerate() {
            records += 1;
            let record = &entry["record"];
            let own = schemas.validate(&own_schema, record).unwrap();
            let got = schemas
                .validate(&schema, record)
                .unwrap_or_else(|e| panic!("{name} record {n}: {e}"));
            let mut want: Vec<Value> = own
                .iter()
                .map(|f| json!({"pointer": f.pointer, "message": f.message}))
                .collect();
            want.extend(entry["failures"].as_array().unwrap().iter().cloned());
            let got: Vec<Value> = got
                .iter()
                .map(|f| json!({"pointer": f.pointer, "message": f.message}))
                .collect();
            // A plain JSON Schema validator, given the expanded schema with
            // its rule members, agrees: valid exactly when the type's own
            // keywords pass and no standard shape fails. (Own shapes have no
            // keywords, so it can't see them.)
            let plain = plain_valid(&schema, record);
            let none = own.is_empty()
                && !entry["failures"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| standard.iter().any(|m| m == f["message"].as_str().unwrap()));
            if plain != none {
                failures.push(format!(
                    "{name} record {n}: plain jsonschema says valid = {plain}, the vector and the type's own say {none}"
                ));
            }
            if got != want {
                failures.push(format!(
                    "{name} record {n}:\n  expected {}\n  got      {}",
                    Value::from(want),
                    Value::from(got)
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {records} records in rules.json failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Resolves only org.legiblerecords.common version 1, as bundled.
struct CommonOnly;

impl jsonschema::Retrieve for CommonOnly {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let key = uri.as_str();
        if key.split('#').next() == Some(legible_records::COMMON_V1_ID) {
            Ok(serde_json::from_str(legible_records::COMMON_V1)?)
        } else {
            Err(format!("{key} isn't common v1").into())
        }
    }
}

/// Whether `record` is valid against `schema`, rule members and all, by a
/// plain JSON Schema validator.
fn plain_valid(schema: &Value, record: &Value) -> bool {
    jsonschema::options()
        .should_validate_formats(true)
        .with_retriever(CommonOnly)
        .build(schema)
        .expect("the expanded schema compiles")
        .is_valid(record)
}

/// The messages of the standard shapes among a schema's rule members.
fn standard_messages(schema: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match schema {
        Value::Object(map) => {
            if let Some(Value::String(text)) = map.get("x-rule") {
                let rule = legible_records::rules::parse(text).unwrap();
                if rule.is_standard() {
                    out.push(legible_records::rules::message(&rule));
                }
            }
            map.values().for_each(|v| out.extend(standard_messages(v)));
        }
        Value::Array(items) => items.iter().for_each(|v| out.extend(standard_messages(v))),
        _ => {}
    }
    out
}

#[test]
fn filters() {
    use legible_records::filter::{check, read_day, Filter, Zone};
    use std::collections::BTreeMap;

    let mut failures = Vec::new();
    for case in load("filters.json") {
        let name = case["name"].as_str().unwrap();
        let got = if let Some(schemas) = case.get("schemas") {
            let schemas = schemas.as_array().unwrap();
            let taxonomies = case
                .get("taxonomies")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let report = check(&case["filter"], schemas, &taxonomies);
            let list = |items: &[legible_records::filter::Problem]| {
                items
                    .iter()
                    .map(|p| json!({"condition": p.condition, "message": p.message}))
                    .collect::<Vec<_>>()
            };
            json!({"problems": list(&report.problems), "warnings": list(&report.warnings)})
        } else {
            let filter =
                Filter::from_json(&case["filter"]).unwrap_or_else(|e| panic!("{name}: {e}"));
            let day = read_day(case["as_of"]["day"].as_str().unwrap()).unwrap();
            let zone = Zone::named(case["as_of"]["zone"].as_str().unwrap()).unwrap();
            let records: BTreeMap<String, Value> = case["records"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            Value::Array(
                filter
                    .evaluate(&records, day, &zone)
                    .into_iter()
                    .map(|d| {
                        let mut out = json!({"record": d.record, "result": d.outcome.as_str()});
                        if let Some(condition) = d.condition {
                            out["condition"] = json!(condition);
                        }
                        out
                    })
                    .collect(),
            )
        };
        if got != case["expect"] {
            failures.push(format!(
                "{name}:\n  expected {}\n  got      {got}",
                case["expect"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn selections() {
    use legible_records::filter::{read_day, Zone};
    use legible_records::selection::{make, verify, Source};
    use std::collections::BTreeMap;

    let mut failures = Vec::new();
    for case in load("selections.json") {
        let name = case["name"].as_str().unwrap();
        let records: BTreeMap<String, Value> = case["records"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let got = if let Some(selection) = case.get("selection") {
            match verify(selection, &records) {
                Ok(findings) => Value::Array(
                    findings
                        .iter()
                        .map(|f| json!({"key": f.key, "message": f.message}))
                        .collect(),
                ),
                Err(e) => json!(format!("refused: {e}")),
            }
        } else {
            let source = match case.get("named_filter") {
                Some(named) => Source::Named(named),
                None => Source::Filter(&case["filter"]),
            };
            let day = read_day(case["as_of"]["day"].as_str().unwrap()).unwrap();
            let zone = Zone::named(case["as_of"]["zone"].as_str().unwrap()).unwrap();
            let id = case["id"].as_str().unwrap();
            let pin = case["pin"].as_bool().unwrap();
            make(source, &records, day, &zone, id, pin)
                .unwrap_or_else(|e| json!(format!("refused: {e}")))
        };
        if got != case["expect"] {
            failures.push(format!(
                "{name}:\n  expected {}\n  got      {got}",
                case["expect"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn checks() {
    use legible_records::check::{add_up, run, verify, Entry, Judgement};
    use legible_records::filter::{read_day, Zone};
    use std::collections::BTreeMap;

    let mut failures = Vec::new();
    for case in load("checks.json") {
        let name = case["name"].as_str().unwrap();
        let records = |field: &str| -> BTreeMap<String, Value> {
            case[field]
                .as_object()
                .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default()
        };
        let got = if let Some(scope) = case.get("scope").and_then(Value::as_array) {
            let scope = scope
                .iter()
                .map(|entry| {
                    if let Some(filter) = entry.get("filter") {
                        Entry::Filter(filter)
                    } else if let Some(named) = entry.get("named_filter") {
                        Entry::Named(named)
                    } else {
                        Entry::Selection(&entry["selection"])
                    }
                })
                .collect();
            let zone = Zone::named(case["as_of"]["zone"].as_str().unwrap()).unwrap();
            let judgement = Judgement {
                scope,
                expects: case["expects"].as_array().unwrap(),
                as_of: read_day(case["as_of"]["day"].as_str().unwrap()).unwrap(),
                zone: &zone,
                id: case["id"].as_str().unwrap(),
                of: case.get("of"),
                records_out: case.get("records_out") == Some(&Value::Bool(true)),
            };
            run(&judgement, &records("records")).unwrap_or_else(|e| json!({"error": e}))
        } else if case.get("records").is_some() {
            match verify(&case["check"], &records("records")) {
                Ok(findings) => Value::Array(
                    findings
                        .iter()
                        .map(|f| match &f.record {
                            Some(record) => json!({"record": record, "message": f.message}),
                            None => json!({"message": f.message}),
                        })
                        .collect(),
                ),
                Err(e) => json!({"error": e}),
            }
        } else {
            json!(add_up(&case["check"]))
        };
        if got != case["expect"] {
            failures.push(format!(
                "{name}:\n  expected {}\n  got      {got}",
                case["expect"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
