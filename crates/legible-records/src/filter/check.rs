//! Checking a filter against its type's schema (spec/filters.md § Checking a
//! filter). Each problem and warning names the condition it is about, by
//! position in `where`, and a message the spec's vectors fix.

use serde_json::{json, Map, Value};

use super::{parse, read_day, read_moment, Compare, Condition, Offset, Operand, Path, Test};
use crate::schema_path::{self, Miss, Resolved};

/// A problem or a warning: the condition it is about (`None` for the whole
/// filter), and what is wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub condition: Option<usize>,
    pub message: String,
}

/// What checking a filter found. A filter with problems is refused; one with
/// only warnings runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub problems: Vec<Problem>,
    pub warnings: Vec<Problem>,
}

/// Checks `filter` (`{"type", "where"}`) against `schemas`, the expanded
/// schemas of its type and of the types its `->` conditions reach, and
/// `taxonomies`, from `<id>@<version>` to a taxonomy, for its `under`
/// conditions.
#[cfg(feature = "validate")]
pub fn check(filter: &Value, schemas: &[Value], taxonomies: &Map<String, Value>) -> Report {
    check_with(filter, schemas, taxonomies, &|schema, value| {
        jsonschema::validator_for(schema).map_or(true, |v| v.is_valid(value))
    })
}

/// [`check`], with `holds` deciding whether a value of `=` or `in` is one its
/// field can hold. `holds` is given `{"allOf": [...]}`, each entry the
/// `type`, `enum`, `const` and `pattern` of one schema in the field's chain,
/// and the value; it answers true when it can't tell. For a host without
/// the `validate` feature, such as the WebAssembly build, which checks
/// patterns with the host's own regular expressions.
pub fn check_with(
    filter: &Value,
    schemas: &[Value],
    taxonomies: &Map<String, Value>,
    holds: &dyn Fn(&Value, &Value) -> bool,
) -> Report {
    let mut report = Report::default();
    let type_name = filter.get("type").and_then(Value::as_str).unwrap_or("");
    let Some(target) = schemas
        .iter()
        .find(|schema| type_const(schema) == Some(type_name))
    else {
        report.problems.push(Problem {
            condition: None,
            message: format!("no type {type_name}"),
        });
        return report;
    };
    let target = Type::of(target);
    let conditions = filter.get("where").and_then(Value::as_array);
    for (index, text) in conditions.into_iter().flatten().enumerate() {
        let mut checker = Checker {
            schemas,
            taxonomies,
            holds,
            warnings: Vec::new(),
        };
        let found = match text.as_str() {
            Some(text) => match parse(text) {
                Ok(condition) => checker.condition(&condition, &target),
                Err(_) if parse(&spaced(text)).is_ok() => {
                    Err("bad condition: write spaces around - in an offset".to_owned())
                }
                Err(_) => Err("bad condition".to_owned()),
            },
            None => Err("bad condition".to_owned()),
        };
        match found {
            Err(message) => report.problems.push(Problem {
                condition: Some(index),
                message,
            }),
            Ok(()) => report
                .warnings
                .extend(checker.warnings.into_iter().map(|message| Problem {
                    condition: Some(index),
                    message,
                })),
        }
    }
    report
}

/// `text` with a space on each side of every `-` straight after a letter, a
/// digit or `_` and straight before a digit, outside double quotes: what a
/// condition written as `end_date-1 day` means (spec/filters.md § Checking a
/// filter). Only used to say so when the condition doesn't parse as written.
fn spaced(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 8);
    let mut quoted = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if quoted && ch == '\\' {
            out.extend(&chars[i..(i + 2).min(chars.len())]);
            i += 2;
            continue;
        }
        if ch == '"' {
            quoted = !quoted;
        }
        let glued = !quoted
            && ch == '-'
            && i > 0
            && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_')
            && chars.get(i + 1).is_some_and(char::is_ascii_digit);
        if glued {
            out.push_str(" - ");
        } else {
            out.push(ch);
        }
        i += 1;
    }
    out
}

fn type_const(schema: &Value) -> Option<&str> {
    schema
        .get("properties")?
        .get("$type")?
        .get("const")?
        .as_str()
}

/// A type's schema, as a checker reads it.
struct Type<'v> {
    properties: &'v Map<String, Value>,
    defs: &'v Map<String, Value>,
    filterable: Vec<&'v str>,
}

impl<'v> Type<'v> {
    fn of(schema: &'v Value) -> Type<'v> {
        static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
        let empty = EMPTY.get_or_init(Map::new);
        Type {
            properties: schema
                .get("properties")
                .and_then(Value::as_object)
                .unwrap_or(empty),
            defs: schema
                .get("$defs")
                .and_then(Value::as_object)
                .unwrap_or(empty),
            filterable: schema
                .get("x-filterable")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect(),
        }
    }
}

/// What a side of a comparison is read as, from its schema.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Number,
    Day,
    Moment,
}

struct Checker<'v> {
    schemas: &'v [Value],
    taxonomies: &'v Map<String, Value>,
    holds: &'v dyn Fn(&Value, &Value) -> bool,
    warnings: Vec<String>,
}

impl<'v> Checker<'v> {
    fn condition(&mut self, condition: &Condition, here: &Type<'v>) -> Result<(), String> {
        match condition {
            Condition::Not(inner) => self.condition(inner, here),
            Condition::AnyOf(inner) => inner.iter().try_for_each(|c| self.condition(c, here)),
            Condition::Follow(path, inner) => {
                let there = self.reference(path, here)?;
                inner.iter().try_for_each(|c| self.condition(c, &there))
            }
            Condition::Test(path, test) => self.test(path, test, here),
        }
    }

    fn test(&mut self, path: &Path, test: &Test, here: &Type<'v>) -> Result<(), String> {
        let field = resolve(path, here)?;
        if *test == Test::Given {
            return Ok(());
        }
        filterable(path, here)?;
        match test {
            Test::Given => Ok(()),
            Test::Equals(value) => self.value(value, path, &field, here),
            Test::In(values) => values
                .iter()
                .try_for_each(|value| self.value(value, path, &field, here)),
            Test::Contains(_) | Test::ContainsAny(_) => {
                if schema_path::is_list(field.target) {
                    Ok(())
                } else {
                    Err(format!("contains needs a list: {path}"))
                }
            }
            Test::Under(value) => self.under(value, path, &field, here),
            Test::Compare(compare, operand) => self.compare(*compare, operand, path, &field, here),
        }
    }

    /// `=` and `in`: the value must be one the field's schema can hold, and
    /// should be one an open list names.
    fn value(
        &mut self,
        value: &Value,
        path: &Path,
        field: &Resolved<'v>,
        here: &Type<'v>,
    ) -> Result<(), String> {
        let chain = schema_path::chain(field.written, here.defs);
        let mut checks = Vec::new();
        for node in &chain {
            let mut check = Map::new();
            for keyword in ["type", "enum", "const", "pattern"] {
                if let Some(v) = node.get(keyword) {
                    check.insert(keyword.to_owned(), v.clone());
                }
            }
            if !check.is_empty() {
                checks.push(Value::Object(check));
            }
        }
        let schema = json!({ "allOf": checks });
        if !(self.holds)(&schema, value) {
            return Err(format!("{} can't be {path}", shown(value)));
        }
        if let Some(examples) = chain.iter().find_map(|node| known(node)) {
            if !examples.iter().any(|example| example == value) {
                self.warnings
                    .push(format!("{} isn't a known {path}", shown(value)));
            }
        }
        Ok(())
    }

    fn under(
        &self,
        value: &Value,
        path: &Path,
        field: &Resolved<'v>,
        here: &Type<'v>,
    ) -> Result<(), String> {
        let node = if schema_path::is_list(field.target) {
            field
                .target
                .get("items")
                .map_or(field.target, |items| schema_path::deref(items, here.defs))
        } else {
            field.target
        };
        let Some(taxonomy) = node.get("x-taxonomy") else {
            return Err(format!("under needs a taxonomy field: {path}"));
        };
        let id = taxonomy.get("id").and_then(Value::as_str).unwrap_or("");
        let version = taxonomy
            .get("version")
            .map(Value::to_string)
            .unwrap_or_default();
        let list = taxonomy.get("list").and_then(Value::as_str).unwrap_or("");
        let name = format!("{id}@{version}");
        let Some(found) = self.taxonomies.get(&name) else {
            return Err(format!("no taxonomy {name}"));
        };
        let known = found
            .get(list)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|entry| entry.get("key") == Some(value));
        if known {
            Ok(())
        } else {
            Err(format!("{} isn't in {name} {list}", shown(value)))
        }
    }

    fn compare(
        &self,
        compare: Compare,
        operand: &Operand,
        path: &Path,
        field: &Resolved<'v>,
        here: &Type<'v>,
    ) -> Result<(), String> {
        let needs = |path: &Path| {
            format!(
                "{} needs numbers, dates or datetimes: {path}",
                compare.word()
            )
        };
        let left = kind(field.written, here.defs).ok_or_else(|| needs(path))?;
        let (right, offset, right_name): (Kind, Option<Offset>, String) = match operand {
            Operand::Today(offset) => (Kind::Day, *offset, "today".to_owned()),
            Operand::Literal(value) => {
                let kind = match value {
                    Value::Number(_) => Kind::Number,
                    Value::String(text) if read_day(text).is_some() => Kind::Day,
                    Value::String(text) if read_moment(text).is_some() => Kind::Moment,
                    _ => return Err("bad condition".to_owned()),
                };
                (kind, None, shown(value))
            }
            Operand::Field { via, key, offset } => {
                let there;
                let owner = match via {
                    Some(via) => {
                        there = self.reference(via, here)?;
                        &there
                    }
                    None => here,
                };
                let found = resolve(key, owner)?;
                filterable(key, owner)?;
                let kind = kind(found.written, owner.defs).ok_or_else(|| needs(key))?;
                (kind, *offset, key.to_string())
            }
        };
        let numbers = (left == Kind::Number, right == Kind::Number);
        if numbers.0 != numbers.1 || (numbers.0 && offset.is_some()) {
            return Err(format!("{} compares a number with a date", compare.word()));
        }
        if offset.is_some_and(|offset| offset.unit.is_clock()) {
            if left != Kind::Moment {
                return Err(format!("hours and minutes need datetimes: {path}"));
            }
            if right != Kind::Moment {
                return Err(format!("hours and minutes need datetimes: {right_name}"));
            }
        }
        Ok(())
    }

    /// The type a `->` path leads to: the path must end at a `ref(…)` of one
    /// kind, and that kind must have a schema.
    fn reference(&self, path: &Path, here: &Type<'v>) -> Result<Type<'v>, String> {
        let field = resolve(path, here)?;
        let Some(kind) = field.written.get("ref").and_then(Value::as_str) else {
            return Err(format!("-> needs a reference to one kind: {path}"));
        };
        self.schemas
            .iter()
            .find(|schema| {
                schema.get("title").and_then(Value::as_str) == Some(kind)
                    || type_const(schema).and_then(|t| t.rsplit('.').next()) == Some(kind)
            })
            .map(Type::of)
            .ok_or_else(|| format!("no type for {kind}"))
    }
}

fn resolve<'v>(path: &Path, here: &Type<'v>) -> Result<Resolved<'v>, String> {
    schema_path::resolve(&path.0, here.properties, here.defs).map_err(|miss| match miss {
        Miss::NoField(name) => format!("no field {name}"),
        Miss::NotList(name) => format!("{name} isn't a list"),
    })
}

fn filterable(path: &Path, here: &Type<'_>) -> Result<(), String> {
    let written = path.to_string();
    if here.filterable.iter().any(|listed| *listed == written) {
        Ok(())
    } else {
        Err(format!("{written} isn't filterable"))
    }
}

/// A field's kind for comparing, from its schema: a `$ref` to common's
/// `date` or `datetime`, a `format`, or a number `type`.
fn kind(written: &Value, defs: &Map<String, Value>) -> Option<Kind> {
    let date = format!("{}#/$defs/date", crate::COMMON_V1_ID);
    let datetime = format!("{}#/$defs/datetime", crate::COMMON_V1_ID);
    for node in schema_path::chain(written, defs) {
        match node.get("$ref").and_then(Value::as_str) {
            Some(target) if target == date => return Some(Kind::Day),
            Some(target) if target == datetime => return Some(Kind::Moment),
            _ => {}
        }
        match node.get("format").and_then(Value::as_str) {
            Some("date") => return Some(Kind::Day),
            Some("date-time") => return Some(Kind::Moment),
            _ => {}
        }
        let types = match node.get("type") {
            Some(Value::String(one)) => vec![one.as_str()],
            Some(Value::Array(many)) => many.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if types.iter().any(|t| matches!(*t, "integer" | "number")) {
            return Some(Kind::Number);
        }
    }
    None
}

/// The values of an open list, as `known(…)` expands to: a non-empty
/// `examples` of strings beside a string `type`, with nothing else but
/// `description` and `x-data`.
fn known(node: &Value) -> Option<&Vec<Value>> {
    let object = node.as_object()?;
    let string = match object.get("type")? {
        Value::String(t) => t == "string",
        Value::Array(ts) => ts.iter().any(|t| t == "string"),
        _ => false,
    };
    let examples = object.get("examples")?.as_array()?;
    let plain = object
        .keys()
        .all(|key| matches!(key.as_str(), "type" | "examples" | "description" | "x-data"));
    (string && plain && !examples.is_empty() && examples.iter().all(Value::is_string))
        .then_some(examples)
}

/// A value as a message shows it: a string as written, anything else as JSON.
fn shown(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// The filters inside a record: each value where `schema`, the record's
/// type's expanded schema, has a field that is `common.filter`, with its
/// JSON Pointer. Fields are followed through `properties`, `items`, `allOf`
/// and the schema's own `$defs`.
pub fn filters_in<'r>(schema: &Value, record: &'r Value) -> Vec<(String, &'r Value)> {
    let mut found = Vec::new();
    walk(schema, schema, record, String::new(), &mut found, 0);
    found
}

fn walk<'r>(
    root: &Value,
    node: &Value,
    value: &'r Value,
    at: String,
    found: &mut Vec<(String, &'r Value)>,
    depth: usize,
) {
    // Schemas nest a few levels; a deeper walk is a $defs loop.
    if depth > 64 {
        return;
    }
    if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
        if reference == format!("{}#/$defs/filter", crate::COMMON_V1_ID) {
            found.push((at, value));
            return;
        }
        if let Some(local) = reference.strip_prefix('#') {
            if let Some(target) = root.pointer(local) {
                walk(root, target, value, at.clone(), found, depth + 1);
            }
        }
    }
    for part in node
        .get("allOf")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        walk(root, part, value, at.clone(), found, depth + 1);
    }
    match value {
        Value::Object(fields) => {
            let properties = node.get("properties").and_then(Value::as_object);
            for (name, field) in properties.into_iter().flatten() {
                if let Some(inner) = fields.get(name) {
                    let pointer = format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"));
                    walk(root, field, inner, pointer, found, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            if let Some(item) = node.get("items") {
                for (i, inner) in items.iter().enumerate() {
                    walk(root, item, inner, format!("{at}/{i}"), found, depth + 1);
                }
            }
        }
        _ => {}
    }
}
