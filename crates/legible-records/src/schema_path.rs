//! Paths into an expanded schema's properties, as filters and `x-filterable`
//! write them (spec/filters.md § Paths): fields joined by `.`, with `[]`
//! after a list to step into its items. A path steps through `properties`,
//! `items`, `$ref`s to the schema's own `$defs` (`#/$defs/<name>`) and
//! `$ref`s to `org.legiblerecords.common` version 1.

use std::sync::OnceLock;

use serde_json::{Map, Value};

/// How many `$ref`s in a row a path follows before giving up.
const MAX_REFS: usize = 32;

/// One step of a path: a field's name, and whether it steps into a list.
pub type Step = (String, bool);

/// Parses `a.b[].c`, or `None` when it doesn't fit the grammar.
pub fn parse(text: &str) -> Option<Vec<Step>> {
    text.split('.')
        .map(|step| {
            let (name, list) = match step.strip_suffix("[]") {
                Some(name) => (name, true),
                None => (step, false),
            };
            is_name(name).then(|| (name.to_owned(), list))
        })
        .collect()
}

/// `[A-Za-z_][A-Za-z0-9_-]*`.
pub fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

/// Why a path doesn't resolve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Miss {
    /// `no field <name>`.
    NoField(String),
    /// A `[]` step on a field that isn't a list.
    NotList(String),
}

/// Where a path leads.
pub struct Resolved<'v> {
    /// Each step's property, as written.
    pub steps: Vec<(String, &'v Value)>,
    /// What the last step holds: its property with refs followed, or, after
    /// `[]`, its items.
    pub target: &'v Value,
    /// The same before its own refs are followed: the last property as
    /// written, or, after `[]`, the items as written. A `ref(…)` field keeps
    /// its `ref` here.
    pub written: &'v Value,
}

fn common() -> &'static Map<String, Value> {
    static COMMON: OnceLock<Map<String, Value>> = OnceLock::new();
    COMMON.get_or_init(|| {
        let schema: Value = serde_json::from_str(crate::COMMON_V1).expect("common-v1.json is JSON");
        schema["$defs"].as_object().cloned().unwrap_or_default()
    })
}

/// Follows one `$ref`, to the schema's own `$defs` or to common's: `None`
/// when there is none to follow.
pub fn deref_once<'v>(node: &'v Value, defs: &'v Map<String, Value>) -> Option<&'v Value> {
    let target = node.get("$ref").and_then(Value::as_str)?;
    match target.strip_prefix("#/$defs/") {
        Some(name) => defs.get(name),
        None => target
            .strip_prefix(crate::COMMON_V1_ID)
            .and_then(|rest| rest.strip_prefix("#/$defs/"))
            .and_then(|name| common().get(name)),
    }
}

/// Follows `$ref`s to the schema's own `$defs` and to common's.
pub fn deref<'v>(mut node: &'v Value, defs: &'v Map<String, Value>) -> &'v Value {
    for _ in 0..MAX_REFS {
        match deref_once(node, defs) {
            Some(def) => node = def,
            None => break,
        }
    }
    node
}

/// Each node a property passes through as its `$ref`s are followed, itself
/// first.
pub fn chain<'v>(mut node: &'v Value, defs: &'v Map<String, Value>) -> Vec<&'v Value> {
    let mut out = vec![node];
    for _ in 0..MAX_REFS {
        match deref_once(node, defs) {
            Some(def) => {
                node = def;
                out.push(node);
            }
            None => break,
        }
    }
    out
}

/// Resolves `steps` from an object's `properties`.
pub fn resolve<'v>(
    steps: &[Step],
    properties: &'v Map<String, Value>,
    defs: &'v Map<String, Value>,
) -> Result<Resolved<'v>, Miss> {
    let mut properties = properties;
    let mut out = Vec::new();
    let mut target = None;
    let mut written = None;
    for (index, (name, list)) in steps.iter().enumerate() {
        let property = properties
            .get(name)
            .ok_or_else(|| Miss::NoField(name.clone()))?;
        out.push((name.clone(), property));
        let mut here = deref(property, defs);
        written = Some(property);
        if *list {
            if !is_list(here) {
                return Err(Miss::NotList(name.clone()));
            }
            if let Some(items) = here.get("items") {
                written = Some(items);
                here = deref(items, defs);
            }
        }
        target = Some(here);
        let Some((next, _)) = steps.get(index + 1) else {
            break;
        };
        properties = here
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| Miss::NoField(next.clone()))?;
    }
    Ok(Resolved {
        steps: out,
        target: target.unwrap_or(&Value::Null),
        written: written.unwrap_or(&Value::Null),
    })
}

/// Whether a property, refs followed, is a list: `"type": "array"`, or
/// `["array", "null"]`.
pub fn is_list(property: &Value) -> bool {
    match property.get("type") {
        Some(Value::String(kind)) => kind == "array",
        Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == "array"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn steps_through_common() {
        let schema = json!({
            "identifiers": {"type": "array", "items": {"$ref": format!("{}#/$defs/identifier", crate::COMMON_V1_ID)}}
        });
        let properties = schema.as_object().unwrap();
        let defs = Map::new();
        let found = resolve(&parse("identifiers[].system").unwrap(), properties, &defs).unwrap();
        assert_eq!(found.target["type"], "string");
        assert_eq!(
            resolve(&parse("identifiers[].kind").unwrap(), properties, &defs).err(),
            Some(Miss::NoField("kind".to_owned()))
        );
        assert_eq!(
            resolve(&parse("identifiers.system").unwrap(), properties, &defs).err(),
            Some(Miss::NoField("system".to_owned()))
        );
        assert!(parse("a[").is_none() && parse("a..b").is_none() && parse("1a").is_none());
    }
}
