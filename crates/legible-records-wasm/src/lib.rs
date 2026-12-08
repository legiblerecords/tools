//! WebAssembly bindings for `legible-records`, published to npm as
//! `@legiblerecords/legible`.
//!
//! Values cross into JavaScript as plain JSON-compatible objects and
//! arrays. Record validation isn't included: JavaScript has good JSON Schema
//! validators (such as Ajv), and the expanded schemas are standard JSON
//! Schema 2020-12.

use std::collections::BTreeMap;

use legible_records::bundle::SignatureStatus;
use legible_records::code::Code;
use legible_records::feed::{
    parse_connection, pull, Fetched, IndexOutcome, KeySetFiles, KeySetOutcome, KeySource,
    PullOptions, PullReport, ReaderState, Source, StreamOutcome,
};
use legible_records::keys::{parse_pin_any_alg, parse_pin_text, KeySet, Trust};
use legible_records::short_form::{self, Options};
use legible_records::sign::{self, SignatureFile, SigningKey};
use legible_records::{bundle, compat, lint, time, yaml};
use serde::Serialize;
use serde_json::Value;
use wasm_bindgen::prelude::*;

fn to_js<T: Serialize + ?Sized>(value: &T) -> Result<JsValue, JsError> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| JsError::new(&e.to_string()))
}

fn from_js(value: JsValue, what: &str) -> Result<Value, JsError> {
    serde_wasm_bindgen::from_value(value).map_err(|e| JsError::new(&format!("{what}: {e}")))
}

/// Reads `{ base?, common?, location? }`. A `base` makes the options those of
/// a published type, whose shared names point at org.legiblerecords.common.
fn options(value: JsValue) -> Result<Options, JsError> {
    if value.is_undefined() || value.is_null() {
        return Ok(Options::default());
    }
    let value = from_js(value, "options")?;
    let text = |key: &str| -> Result<Option<String>, JsError> {
        match value.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(JsError::new(&format!("options.{key} must be a string"))),
        }
    };
    let mut options = match text("base")? {
        Some(base) => Options::published(&base),
        None => Options::default(),
    };
    if let Some(common) = text("common")? {
        options.common = common;
    }
    if let Some(location) = text("location")? {
        options.location = location;
    }
    Ok(options)
}

#[derive(Serialize)]
struct Problem<'a> {
    line: usize,
    path: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
struct Located<'a> {
    pointer: &'a str,
    message: &'a str,
}

/// Expands a short-form schema. Returns `{ ok: true, body }`, or
/// `{ ok: false, problems: [{ line, path, message }] }` with every problem
/// in the file.
#[wasm_bindgen]
pub fn expand(text: &str, name: &str, options_value: JsValue) -> Result<JsValue, JsError> {
    let options = options(options_value)?;
    match short_form::expand(text, name, &options) {
        Ok(body) => to_js(&serde_json::json!({"ok": true, "body": body})),
        Err(problems) => {
            let problems: Vec<Problem> = problems
                .iter()
                .map(|p| Problem {
                    line: p.line,
                    path: &p.path,
                    message: &p.message,
                })
                .collect();
            #[derive(Serialize)]
            struct Failed<'a> {
                ok: bool,
                problems: Vec<Problem<'a>>,
            }
            to_js(&Failed {
                ok: false,
                problems,
            })
        }
    }
}

/// Generates the canonical short form of a JSON Schema body. Throws when the
/// body isn't an object.
#[wasm_bindgen]
pub fn generate(body: JsValue, name: &str, options_value: JsValue) -> Result<String, JsError> {
    let options = options(options_value)?;
    let body = from_js(body, "body")?;
    short_form::generate(&body, name, &options).map_err(|e| JsError::new(&e))
}

/// The JSON normal form of a schema body: what expanding its generated short
/// form gives back.
#[wasm_bindgen]
pub fn normalize(body: JsValue) -> Result<JsValue, JsError> {
    to_js(&short_form::normalize(&from_js(body, "body")?))
}

/// Checks an expanded schema against the published subset. Returns
/// `[{ pointer, message }]`, empty when it passes.
#[wasm_bindgen]
pub fn lint(schema: JsValue) -> Result<JsValue, JsError> {
    let findings = lint::lint(&from_js(schema, "schema")?);
    let out: Vec<Located> = findings
        .iter()
        .map(|f| Located {
            pointer: &f.pointer,
            message: &f.message,
        })
        .collect();
    to_js(&out)
}

/// Lists the changes from `old` to `new` that break compatibility within a
/// major version. Returns `[{ pointer, message }]`, empty when compatible.
#[wasm_bindgen(js_name = checkCompat)]
pub fn check_compat(old: JsValue, new: JsValue) -> Result<JsValue, JsError> {
    let breaks = compat::check(&from_js(old, "old")?, &from_js(new, "new")?);
    let out: Vec<Located> = breaks
        .iter()
        .map(|b| Located {
            pointer: &b.pointer,
            message: &b.message,
        })
        .collect();
    to_js(&out)
}

/// Checks a filter against its type (spec/filters.md § Checking a filter).
/// `filter` is `{ type, where }`, or a named filter
/// (`org.legiblerecords.filter`), whose `filter` is checked. `schemas` are
/// the expanded schemas of the filter's type and of each type its `->`
/// conditions reach. `taxonomies`, optional, are the taxonomies its `under`
/// conditions name, each a document with an `id` and a `version`. Returns
/// `{ problems, warnings }`, each `[{ condition, message }]` with
/// `condition` the position in `where` (`null` for the whole filter), as the
/// spec's vectors write them. A filter with problems mustn't be written.
#[wasm_bindgen(js_name = checkFilter)]
pub fn check_filter(
    filter: JsValue,
    schemas: JsValue,
    taxonomies: JsValue,
) -> Result<JsValue, JsError> {
    let mut filter = from_js(filter, "filter")?;
    if filter.get("$type").and_then(Value::as_str) == Some("org.legiblerecords.filter") {
        filter = filter
            .get("filter")
            .cloned()
            .ok_or_else(|| JsError::new("filter: a named filter without a filter"))?;
    }
    if !filter.is_object() {
        return Err(JsError::new("filter must be an object"));
    }
    let Value::Array(schemas) = from_js(schemas, "schemas")? else {
        return Err(JsError::new("schemas must be an array of expanded schemas"));
    };
    let mut by_key = serde_json::Map::new();
    if !(taxonomies.is_undefined() || taxonomies.is_null()) {
        let Value::Array(list) = from_js(taxonomies, "taxonomies")? else {
            return Err(JsError::new("taxonomies must be an array of taxonomies"));
        };
        for (i, taxonomy) in list.into_iter().enumerate() {
            let id = taxonomy.get("id").and_then(Value::as_str);
            let version = taxonomy.get("version").and_then(Value::as_u64);
            let (Some(id), Some(version)) = (id, version) else {
                return Err(JsError::new(&format!(
                    "taxonomies[{i}]: a taxonomy needs an id and a version"
                )));
            };
            let key = format!("{id}@{version}");
            if by_key.insert(key.clone(), taxonomy).is_some() {
                return Err(JsError::new(&format!("taxonomies[{i}]: a second {key}")));
            }
        }
    }
    let report = legible_records::filter::check_with(&filter, &schemas, &by_key, &holds);
    let list = |items: &[legible_records::filter::Problem]| -> Vec<Value> {
        items
            .iter()
            .map(|p| serde_json::json!({"condition": p.condition, "message": p.message}))
            .collect()
    };
    to_js(&serde_json::json!({
        "problems": list(&report.problems),
        "warnings": list(&report.warnings),
    }))
}

/// The filters inside a record, so that each can be given to `checkFilter`:
/// each value where `schema`, the record's type's expanded schema, has a
/// field that is `common.filter`. Returns `[{ pointer, filter }]`, with the
/// filter's JSON Pointer in the record, in document order.
#[wasm_bindgen(js_name = filtersIn)]
pub fn filters_in(schema: JsValue, record: JsValue) -> Result<JsValue, JsError> {
    let schema = from_js(schema, "schema")?;
    let record = from_js(record, "record")?;
    let found: Vec<Value> = legible_records::filter::filters_in(&schema, &record)
        .into_iter()
        .map(|(pointer, filter)| serde_json::json!({"pointer": pointer, "filter": filter}))
        .collect();
    to_js(&found)
}

/// Where a check (`org.legiblerecords.check`) doesn't add up: its counts,
/// outcome and `changes_on` against its rows and findings (spec
/// selections-and-checks.md § What must add up). Returns the problems'
/// messages, in the spec's order; empty when it adds up. It reads only the
/// check, not the records it judged.
#[wasm_bindgen(js_name = checkAddsUp)]
pub fn check_adds_up(check: JsValue) -> Result<JsValue, JsError> {
    to_js(&legible_records::check::add_up(&from_js(check, "check")?))
}

/// Whether `value` meets `schema`: `{"allOf": [...]}`, each entry holding
/// only `type`, `enum`, `const` and `pattern`, as `checkFilter` asks. JSON
/// Schema's patterns are ECMAScript regular expressions, so a pattern is
/// tested with the host's `RegExp`, with the `u` flag. Anything this can't
/// read, such as a pattern `RegExp` refuses, holds, as the CLI's check does
/// with a schema it can't compile.
fn holds(schema: &Value, value: &Value) -> bool {
    let Some(entries) = schema.get("allOf").and_then(Value::as_array) else {
        return true;
    };
    entries.iter().all(|entry| {
        let type_ok = match entry.get("type") {
            Some(Value::String(name)) => is_type(value, name),
            Some(Value::Array(names)) => names
                .iter()
                .any(|name| name.as_str().is_none_or(|name| is_type(value, name))),
            _ => true,
        };
        let enum_ok = match entry.get("enum") {
            Some(Value::Array(options)) => options.iter().any(|option| same(option, value)),
            _ => true,
        };
        let const_ok = entry.get("const").is_none_or(|c| same(c, value));
        let pattern_ok = match (entry.get("pattern"), value) {
            (Some(Value::String(pattern)), Value::String(text)) => matches(pattern, text),
            _ => true,
        };
        type_ok && enum_ok && const_ok && pattern_ok
    })
}

/// JSON Schema's `type`: an integer is any number with no fraction, `1.0` too.
fn is_type(value: &Value, name: &str) -> bool {
    match name {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64()
                || value.is_u64()
                || value
                    .as_f64()
                    .is_some_and(|n| n.is_finite() && n.fract() == 0.0)
        }
        _ => true,
    }
}

/// JSON Schema's equality, for `enum` and `const`: numbers by value, so `1`
/// and `1.0` are the same; lists item by item; objects by their members.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            match (x.as_i64(), y.as_i64(), x.as_u64(), y.as_u64()) {
                (Some(x), Some(y), _, _) => x == y,
                (_, _, Some(x), Some(y)) => x == y,
                _ => x.as_f64() == y.as_f64(),
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| same(v, w)))
        }
        _ => a == b,
    }
}

#[wasm_bindgen]
extern "C" {
    /// The host's `RegExp`, bound here so that a pattern it refuses comes
    /// back as an error rather than a thrown exception.
    #[wasm_bindgen(js_name = RegExp)]
    type HostRegExp;
    #[wasm_bindgen(constructor, catch, js_class = "RegExp")]
    fn new(pattern: &str, flags: &str) -> Result<HostRegExp, JsValue>;
    #[wasm_bindgen(method, js_class = "RegExp")]
    fn test(this: &HostRegExp, text: &str) -> bool;
}

fn matches(pattern: &str, text: &str) -> bool {
    HostRegExp::new(pattern, "u").map_or(true, |regexp| regexp.test(text))
}

/// Parses restricted YAML. Returns `{ ok: true, value }`, or
/// `{ ok: false, error: { reason, line, col, message } }`.
#[wasm_bindgen(js_name = parseYaml)]
pub fn parse_yaml(text: &str) -> Result<JsValue, JsError> {
    match yaml::parse_restricted(text) {
        Ok(value) => to_js(&serde_json::json!({"ok": true, "value": value})),
        Err(error) => to_js(&serde_json::json!({
            "ok": false,
            "error": {
                "reason": error.reason,
                "line": error.line,
                "col": error.col,
                "message": error.message,
            }
        })),
    }
}

/// The bundled `org.legiblerecords.common` version 1 schema.
#[wasm_bindgen(js_name = commonSchema)]
pub fn common_schema() -> Result<JsValue, JsError> {
    let common: Value = serde_json::from_str(legible_records::COMMON_V1)
        .expect("the bundled common schema is JSON");
    to_js(&common)
}

fn schema_list(schemas: JsValue) -> Result<Vec<Value>, JsError> {
    if schemas.is_undefined() || schemas.is_null() {
        return Ok(Vec::new());
    }
    match from_js(schemas, "schemas")? {
        Value::Array(list) => Ok(list),
        _ => Err(JsError::new("schemas must be an array")),
    }
}

fn problems_error(problems: &[String]) -> JsError {
    JsError::new(&problems.join("\n"))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
extern "C" {
    /// JavaScript's `Date.now()`: WebAssembly has no clock of its own.
    #[wasm_bindgen(js_namespace = Date, js_name = now)]
    fn date_now() -> f64;
}

/// The current instant, from the host's clock on WebAssembly.
fn now() -> time::Instant {
    #[cfg(target_arch = "wasm32")]
    {
        time::from_unix_millis(date_now() as i64)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        time::now()
    }
}

/// Makes an ML-DSA-65 signing key for a publisher (a lowercase domain) and a
/// key id.
/// Returns `{ secretKey: Uint8Array, keySetEntry }`: the secret key file's
/// bytes, to be kept private, and the entry to add to the publisher's
/// keys.json.
#[wasm_bindgen(js_name = generateKey)]
pub fn generate_key(publisher: &str, id: &str) -> Result<JsValue, JsError> {
    let key = SigningKey::generate(publisher, id).map_err(|e| JsError::new(&e))?;
    let entry = serde_json::json!({
        "id": key.id,
        "alg": key.alg().as_str(),
        "public_key": sign::b64url(&key.public().key),
        "created_at": time::format(now()),
    });
    let secret = key.to_json();
    let out = js_sys::Object::new();
    let secret_key = js_sys::Uint8Array::from(secret.as_slice());
    js_sys::Reflect::set(&out, &"secretKey".into(), &secret_key)
        .and_then(|_| js_sys::Reflect::set(&out, &"keySetEntry".into(), &to_js(&entry)?))
        .map_err(|_| JsError::new("couldn't build the result"))?;
    Ok(out.into())
}

/// Signs a bundle's manifest as stored, returning the bundle's bytes with
/// `manifest.sig` added. `secretKey` is the file `generateKey` returned.
/// Throws when the bundle has problems or is already signed.
#[wasm_bindgen(js_name = signBundle)]
pub fn sign_bundle(zip: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let key = SigningKey::from_json(secret_key).map_err(|e| JsError::new(&e))?;
    bundle::add_signature(zip, &key, bundle::Limits::default()).map_err(|p| problems_error(&p))
}

/// Checks a record set's bytes against its manifest entry, `{ recordType,
/// recordVersion, count, sha256 }`, and returns its records. Throws with the
/// first problem, naming its line.
#[wasm_bindgen(js_name = recordSet)]
pub fn record_set(bytes: &[u8], expect: JsValue) -> Result<JsValue, JsError> {
    let expect = from_js(expect, "expect")?;
    let field = |key: &str| {
        expect
            .get(key)
            .ok_or_else(|| JsError::new(&format!("expect.{key} is missing")))
    };
    let (Some(record_type), Some(record_version), Some(count), Some(sha256)) = (
        field("recordType")?.as_str(),
        field("recordVersion")?.as_u64(),
        field("count")?.as_u64(),
        field("sha256")?.as_str(),
    ) else {
        return Err(JsError::new(
            "expect needs recordType and sha256 strings, and recordVersion and count integers",
        ));
    };
    let records = legible_records::record_set::check(
        bytes,
        legible_records::record_set::Expect {
            record_type,
            record_version,
            count,
            sha256,
        },
    )
    .map_err(|p| problems_error(&p))?;
    to_js(&records)
}

/// A record's content line (spec/records.md § Content lines): its canonical
/// line without the top-level `produced_by` and `source`, and without the
/// final newline. Takes the record's text, not a parsed object, so that a
/// key that appears twice or an integer a double can't hold is refused
/// rather than quietly changed by `JSON.parse`. Throws with the reason.
#[wasm_bindgen(js_name = contentLine)]
pub fn content_line(text: &[u8]) -> Result<Vec<u8>, JsError> {
    let record = legible_records::record::parse(text).map_err(|e| JsError::new(&e))?;
    Ok(legible_records::record::content_line(&record))
}

/// A record's content hash: the SHA-256 of its content line, in lowercase
/// hex. What an external reference's `sha256` pins. Takes the record's text,
/// as `contentLine` does, and throws with the reason it has no canonical form.
#[wasm_bindgen(js_name = recordHash)]
pub fn record_hash(text: &[u8]) -> Result<String, JsError> {
    let record = legible_records::record::parse(text).map_err(|e| JsError::new(&e))?;
    Ok(legible_records::record::content_sha256(&record))
}

/// Builds a bundle: `add` each file, then `finish`. A `.json` file with
/// `$type` and `version` becomes a record; anything else an attachment.
#[wasm_bindgen]
#[derive(Default)]
pub struct BundleBuilder {
    inputs: Vec<bundle::Input>,
    sets: bundle::SetMode,
}

#[wasm_bindgen]
impl BundleBuilder {
    #[wasm_bindgen(constructor)]
    pub fn new() -> BundleBuilder {
        BundleBuilder::default()
    }

    /// Adds a file by its name and bytes. A `.ndjson` file is a record set
    /// and is packed as it is.
    pub fn add(&mut self, name: String, bytes: Vec<u8>) {
        self.inputs.push(bundle::Input { name, bytes });
    }

    /// Writes these kinds as record sets, whatever their size.
    #[wasm_bindgen(js_name = setKinds)]
    pub fn set_kinds(&mut self, kinds: Vec<String>) {
        self.sets = bundle::SetMode::Kinds(kinds);
    }

    /// Writes every record as its own file (`.ndjson` inputs stay sets).
    #[wasm_bindgen(js_name = noSets)]
    pub fn no_sets(&mut self) {
        self.sets = bundle::SetMode::Never;
    }

    /// Packs the files. `schemas` (expanded, optional) give each record's
    /// folder, its type's title; without one it's the type's last segment.
    /// Throws with every problem, one per line.
    pub fn finish(&self, schemas: JsValue, produced_by: JsValue) -> Result<PackedBundle, JsError> {
        let schemas = schema_list(schemas)?;
        let produced_by = if produced_by.is_undefined() || produced_by.is_null() {
            None
        } else {
            Some(from_js(produced_by, "producedBy")?)
        };
        let options = bundle::PackOptions {
            produced_by,
            sets: self.sets.clone(),
            ..bundle::PackOptions::default()
        };
        let packed =
            bundle::pack_with(&self.inputs, &schemas, &options).map_err(|p| problems_error(&p))?;
        Ok(PackedBundle { packed })
    }
}

/// A packed bundle: its zip, its manifest, and its attachments as records
/// refer to them.
#[wasm_bindgen]
pub struct PackedBundle {
    packed: bundle::Packed,
}

#[wasm_bindgen]
impl PackedBundle {
    /// The zip's bytes.
    pub fn zip(&self) -> Vec<u8> {
        self.packed.zip.clone()
    }

    /// The manifest.
    pub fn manifest(&self) -> Result<JsValue, JsError> {
        to_js(&self.packed.manifest)
    }

    /// `[{ sha256, name, media_type }]`, for referring to the attachments from records.
    pub fn attachments(&self) -> Result<JsValue, JsError> {
        let list: Vec<Value> = self
            .packed
            .attachments
            .iter()
            .map(|a| serde_json::json!({"sha256": a.sha256, "name": a.name, "media_type": a.media_type}))
            .collect();
        to_js(&list)
    }
}

/// An opened bundle. `Bundle.open` refuses unsafe paths, duplicates, and
/// more than 10,000 files or 1 GiB of contents.
#[wasm_bindgen]
pub struct Bundle {
    opened: bundle::Opened,
}

#[wasm_bindgen]
impl Bundle {
    /// Opens a bundle's zip. Throws with every problem, one per line.
    pub fn open(zip: &[u8]) -> Result<Bundle, JsError> {
        let opened =
            bundle::open(zip, bundle::Limits::default()).map_err(|p| problems_error(&p))?;
        Ok(Bundle { opened })
    }

    /// The manifest.
    pub fn manifest(&self) -> Result<JsValue, JsError> {
        to_js(&self.opened.manifest)
    }

    /// Every path in the bundle except the manifest, sorted.
    pub fn paths(&self) -> Vec<String> {
        self.opened.files.keys().cloned().collect()
    }

    /// A file's bytes, or `undefined`.
    pub fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.opened.files.get(path).cloned()
    }

    /// The bundle's record sets: `[{ path, recordType, recordVersion, count }]`.
    #[wasm_bindgen(js_name = recordSets)]
    pub fn record_sets(&self) -> Result<JsValue, JsError> {
        let sets: Vec<Value> = self
            .opened
            .manifest
            .get("files")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|f| {
                f.get("path")
                    .and_then(Value::as_str)
                    .and_then(legible_records::record_set::kind_of_path)
                    .is_some()
            })
            .map(|f| {
                serde_json::json!({
                    "path": f["path"],
                    "recordType": f["record_type"],
                    "recordVersion": f["record_version"],
                    "count": f["count"],
                })
            })
            .collect();
        to_js(&sets)
    }

    /// The manifest's bytes exactly as stored: what a signature covers.
    #[wasm_bindgen(js_name = manifestBytes)]
    pub fn manifest_bytes(&self) -> Vec<u8> {
        self.opened.manifest_bytes.clone()
    }

    /// `manifest.sig`'s bytes exactly as stored, or `undefined` for an
    /// unsigned bundle.
    pub fn signature(&self) -> Option<Vec<u8>> {
        self.opened.signature.clone()
    }

    /// Checks hashes, the file list and references, and that `published_at`
    /// is no more than 24 hours after the reader's clock: `nowMillis` (Unix
    /// milliseconds), or the host's `Date.now()` when it is omitted.
    /// `schemas` are expanded schemas; record references are checked for the
    /// types among them. Returns `{ problems: string[], uncheckedTypes:
    /// string[] }`.
    pub fn verify(&self, schemas: JsValue, now_millis: Option<f64>) -> Result<JsValue, JsError> {
        let schemas = schema_list(schemas)?;
        let now = match now_millis {
            Some(millis) => time::from_unix_millis(millis as i64),
            None => now(),
        };
        let report = bundle::verify_at(&self.opened, &schemas, now);
        to_js(&serde_json::json!({
            "problems": report.problems,
            "uncheckedTypes": report.unchecked_types,
        }))
    }

    /// Checks the manifest's signature against the keys given:
    /// `{ pins?: [{ publisher, id, alg?, publicKey }], keySets?: [Uint8Array],
    /// expectedPublisher? }`, a key set being a publisher's keys.json as
    /// stored. Returns `{ status: "verified", publisher, key }` or
    /// `{ status: "unverified" }`. Throws an `Error` whose `message` is the
    /// outcome code, such as `unknown_key` or `bad_signature`.
    #[wasm_bindgen(js_name = verifySignature)]
    pub fn verify_signature(&self, options: JsValue) -> Result<JsValue, JsError> {
        let (trust, expected) = trust_options(options)?;
        match bundle::check_signature(&self.opened, &trust, expected.as_deref()) {
            Ok(bundle::SignatureStatus::Verified { publisher, key, .. }) => to_js(
                &serde_json::json!({"status": "verified", "publisher": publisher, "key": key}),
            ),
            Ok(bundle::SignatureStatus::Unverified) => {
                to_js(&serde_json::json!({"status": "unverified"}))
            }
            Err(code) => Err(code_error(code)),
        }
    }

    /// Who the manifest says signed it, without checking: `{ publisher, key }`,
    /// or `undefined` for an unsigned bundle. Throws `bad_signature_file` when
    /// manifest.sig isn't the JSON the spec defines.
    #[wasm_bindgen(js_name = signedBy)]
    pub fn signed_by(&self) -> Result<JsValue, JsError> {
        match &self.opened.signature {
            None => Ok(JsValue::UNDEFINED),
            Some(bytes) => {
                let sig = SignatureFile::parse(bytes).map_err(code_error)?;
                to_js(&serde_json::json!({"publisher": sig.publisher, "key": sig.key}))
            }
        }
    }
}

/// Reads a pin written `<publisher>/<id>=<public_key>`, as the command
/// line's `--pin` takes it. Returns `{ publisher, id, alg, publicKey }`, as
/// `verifySignature` takes pins; throws with what is wrong.
#[wasm_bindgen(js_name = parsePin)]
pub fn parse_pin_js(text: &str) -> Result<JsValue, JsError> {
    let pin = parse_pin_text(text).map_err(|e| JsError::new(&e))?;
    to_js(&serde_json::json!({
        "publisher": pin.publisher,
        "id": pin.id,
        "alg": pin.alg,
        "publicKey": sign::b64url(&pin.public_key),
    }))
}

/// Reads a key set (a publisher's keys.json, as stored) on its own, as
/// `verifySignature` would. Returns its publisher; throws an `Error` whose
/// `message` is the outcome code (`bad_key_set`).
#[wasm_bindgen(js_name = checkKeySet)]
pub fn check_key_set(bytes: &[u8]) -> Result<String, JsError> {
    KeySet::parse(bytes)
        .map(|set| set.publisher)
        .map_err(code_error)
}

fn code_error(code: Code) -> JsError {
    JsError::new(code.as_str())
}

/// Reads `{ pins?, keySets?, expectedPublisher? }`.
fn trust_options(value: JsValue) -> Result<(Trust, Option<String>), JsError> {
    let mut trust = Trust::default();
    if value.is_undefined() || value.is_null() {
        return Ok((trust, None));
    }
    let get = |name: &str| -> Result<JsValue, JsError> {
        js_sys::Reflect::get(&value, &name.into())
            .map_err(|_| JsError::new("options must be an object"))
    };
    let pins = get("pins")?;
    if !pins.is_undefined() && !pins.is_null() {
        let Value::Array(list) = from_js(pins, "pins")? else {
            return Err(JsError::new("pins must be an array"));
        };
        for p in &list {
            let text = |key: &str| {
                p.get(key)
                    .and_then(Value::as_str)
                    .ok_or_else(|| JsError::new(&format!("a pin needs a string {key}")))
            };
            // Without an alg, the key's length names it.
            let alg = match p.get("alg") {
                None | Some(Value::Null) => None,
                Some(_) => Some(text("alg")?),
            };
            let pin = parse_pin_any_alg(text("publisher")?, text("id")?, alg, text("publicKey")?)
                .map_err(|e| JsError::new(&format!("a pin's {e}")))?;
            trust.pins.push(pin);
        }
    }
    let sets = get("keySets")?;
    if !sets.is_undefined() && !sets.is_null() {
        if !js_sys::Array::is_array(&sets) {
            return Err(JsError::new("keySets must be an array"));
        }
        for set in js_sys::Array::from(&sets).iter() {
            if !set.is_instance_of::<js_sys::Uint8Array>() {
                return Err(JsError::new("a key set must be a Uint8Array of its JSON"));
            }
            let bytes = js_sys::Uint8Array::new(&set).to_vec();
            let parsed = KeySet::parse(&bytes).map_err(code_error)?;
            let publisher = parsed.publisher.clone();
            if trust.key_sets.insert(publisher.clone(), parsed).is_some() {
                return Err(JsError::new(&format!("a second key set for {publisher}")));
            }
        }
    }
    let expected = get("expectedPublisher")?;
    let expected = if expected.is_undefined() || expected.is_null() {
        None
    } else {
        Some(
            expected
                .as_string()
                .ok_or_else(|| JsError::new("expectedPublisher must be a string"))?,
        )
    };
    Ok((trust, expected))
}

/// A feed's files as the caller fetched them, or why one couldn't be
/// fetched. A path it wasn't given is recorded as missing and fails to
/// fetch, so the poll that asked for it doesn't count.
struct GivenFiles {
    files: BTreeMap<String, Result<Fetched, String>>,
    missing: Vec<String>,
}

impl Source for GivenFiles {
    fn get(&mut self, path: &str, _etag: Option<&str>) -> Result<Fetched, String> {
        match self.files.get(path) {
            Some(fetched) => fetched.clone(),
            None => {
                if !self.missing.iter().any(|p| p == path) {
                    self.missing.push(path.to_owned());
                }
                Err("not fetched".to_owned())
            }
        }
    }
}

/// The publisher's key set as the caller fetched it: its files, `None` for
/// a 404, or why it couldn't be fetched.
struct GivenKeySet(Result<Option<KeySetFiles>, String>);

impl KeySource for GivenKeySet {
    fn key_set(&mut self, _publisher: &str) -> Result<Option<KeySetFiles>, String> {
        self.0.clone()
    }
}

/// `object[name]`, `None` when it is undefined or null.
fn field(object: &JsValue, name: &str) -> Result<Option<JsValue>, JsError> {
    let value = js_sys::Reflect::get(object, &name.into())
        .map_err(|_| JsError::new(&format!("{name}: not readable")))?;
    Ok((!value.is_undefined() && !value.is_null()).then_some(value))
}

fn bytes_field(object: &JsValue, name: &str, what: &str) -> Result<Option<Vec<u8>>, JsError> {
    match field(object, name)? {
        None => Ok(None),
        Some(v) if v.is_instance_of::<js_sys::Uint8Array>() => {
            Ok(Some(js_sys::Uint8Array::new(&v).to_vec()))
        }
        Some(_) => Err(JsError::new(&format!("{what} must be a Uint8Array"))),
    }
}

fn string_field(object: &JsValue, name: &str, what: &str) -> Result<Option<String>, JsError> {
    field(object, name)?
        .map(|v| {
            v.as_string()
                .ok_or_else(|| JsError::new(&format!("{what} must be a string")))
        })
        .transpose()
}

/// Reads `files`: `{ [path]: { bytes, etag? } | "not_found" | "not_modified"
/// | { failed } }`.
fn given_files(
    value: Option<JsValue>,
) -> Result<BTreeMap<String, Result<Fetched, String>>, JsError> {
    let mut files = BTreeMap::new();
    let Some(value) = value else {
        return Ok(files);
    };
    if !value.is_object() {
        return Err(JsError::new("files must be an object"));
    }
    for path in js_sys::Object::keys(&value.clone().into()).iter() {
        let path = path.as_string().expect("object keys are strings");
        let entry = js_sys::Reflect::get(&value, &path.as_str().into())
            .map_err(|_| JsError::new(&format!("files[{path}]: not readable")))?;
        let fetched = match entry.as_string().as_deref() {
            Some("not_found") => Ok(Fetched::NotFound),
            Some("not_modified") => Ok(Fetched::NotModified),
            _ if entry.is_object() => {
                if let Some(failed) =
                    string_field(&entry, "failed", &format!("files[{path}].failed"))?
                {
                    files.insert(path, Err(failed));
                    continue;
                }
                let what = format!("files[{path}].bytes");
                let bytes = bytes_field(&entry, "bytes", &what)?
                    .ok_or_else(|| JsError::new(&format!("{what} is missing")))?;
                let etag = string_field(&entry, "etag", &format!("files[{path}].etag"))?;
                Ok(Fetched::Found { bytes, etag })
            }
            _ => {
                return Err(JsError::new(&format!(
                    "files[{path}] must be {{ bytes, etag? }}, \"not_found\", \"not_modified\" or {{ failed }}"
                )))
            }
        };
        files.insert(path, fetched);
    }
    Ok(files)
}

/// Reads `keySet`: `{ json, sig? }`, `null` for a 404, or `{ failed }`.
/// Undefined is refused, so that forgetting it isn't taken for a 404.
fn given_key_set(value: JsValue) -> Result<GivenKeySet, JsError> {
    if value.is_null() {
        return Ok(GivenKeySet(Ok(None)));
    }
    if !value.is_object() {
        return Err(JsError::new(
            "keySet must be { json, sig? }, null or { failed }",
        ));
    }
    if let Some(failed) = string_field(&value, "failed", "keySet.failed")? {
        return Ok(GivenKeySet(Err(failed)));
    }
    let json = bytes_field(&value, "json", "keySet.json")?
        .ok_or_else(|| JsError::new("keySet.json is missing"))?;
    let sig = bytes_field(&value, "sig", "keySet.sig")?;
    Ok(GivenKeySet(Ok(Some((json, sig)))))
}

fn failed(message: &str) -> Value {
    serde_json::json!({ "failed": message })
}

fn pin_value(publisher: &str, id: &str, alg: Option<&str>, public_key: &[u8]) -> Value {
    let mut pin = serde_json::json!({
        "publisher": publisher,
        "id": id,
        "publicKey": sign::b64url(public_key),
    });
    if let Some(alg) = alg {
        pin["alg"] = alg.into();
    }
    pin
}

/// A poll's report, in the shape `pullFeed` returns.
fn report_value(report: &PullReport) -> Value {
    let index = match &report.index {
        IndexOutcome::Accepted => "ok".into(),
        IndexOutcome::NotModified => "not_modified".into(),
        IndexOutcome::Refused(code) => code.as_str().into(),
        IndexOutcome::Failed(e) => failed(e),
    };
    let key_set = match &report.key_set {
        KeySetOutcome::NotServed => "not_served".into(),
        KeySetOutcome::Accepted => "accepted".into(),
        KeySetOutcome::Pending(_) => "needs_approval".into(),
        KeySetOutcome::Refused(code) => code.as_str().into(),
        KeySetOutcome::Failed(e) => failed(e),
    };
    let pending: Vec<Value> = match &report.key_set {
        KeySetOutcome::Pending(pins) => pins
            .iter()
            .map(|p| pin_value(&p.publisher, &p.id, Some(&p.alg), &p.public_key))
            .collect(),
        _ => Vec::new(),
    };
    let streams: serde_json::Map<String, Value> = report
        .streams
        .iter()
        .map(|(id, outcome)| {
            let outcome = match outcome {
                StreamOutcome::Accepted => "accepted".into(),
                StreamOutcome::Unchanged => "unchanged".into(),
                StreamOutcome::Withdrawn => "withdrawn".into(),
                StreamOutcome::Refused(code) => code.as_str().into(),
                StreamOutcome::Failed(e) => failed(e),
            };
            (id.clone(), outcome)
        })
        .collect();
    let revocations: Vec<Value> = report
        .revocations
        .iter()
        .map(|r| {
            let mut value = pin_value(&r.publisher, &r.id, None, &r.public_key);
            value["held"] = r.held.into();
            value
        })
        .collect();
    serde_json::json!({
        "index": index,
        "indexDetail": report.index_detail,
        "keySet": key_set,
        "pending": pending,
        "streams": streams,
        "etag": report.etag,
        "indexUpdatedAt": report.index_updated_at,
        "indexExpiresAt": report.index_expires_at,
        "streamIds": report.stream_ids,
        "revocations": revocations,
    })
}

fn set(object: &js_sys::Object, name: &str, value: &JsValue) -> Result<(), JsError> {
    js_sys::Reflect::set(object, &name.into(), value)
        .map(|_| ())
        .map_err(|_| JsError::new("couldn't build the result"))
}

/// Polls a feed once, from files the caller fetched (`spec/feeds.md`
/// § Reading a feed). Takes `{ connection, state, files, keySet, etag, now }`:
/// the connection file as an object; the reader state's bytes, or `null` for
/// a stateless reader; the feed's files by path, each `{ bytes: Uint8Array,
/// etag? }`, `"not_found"`, `"not_modified"` or `{ failed }` for a fetch
/// that failed (a network error or a 5xx: it fails the index or that
/// stream, as a failing source does); the publisher's key set as
/// `{ json: Uint8Array, sig?: Uint8Array }`, `null` when it serves none, or
/// `{ failed }` (undefined is refused); the last report's ETag; and the
/// reader's clock in Unix milliseconds.
///
/// Returns `{ missing, report, state, delivered }`. When the poll asked for
/// paths that aren't in `files`, `missing` lists them and the rest is empty
/// (`report` and `state` `null`): fetch them and call again with the same
/// input; only a call with nothing missing counts. Otherwise `report` is
/// `{ index, indexDetail, keySet, pending, streams, etag, indexUpdatedAt, indexExpiresAt,
/// streamIds, revocations }`, with outcome codes as strings and failures as
/// `{ failed }`; `state` is the reader state's bytes after the poll (`null`
/// for a stateless reader); and `delivered` is each accepted bundle,
/// `{ stream, zip, publishedAt, signer: { publisher, key, publicKey } | null }`.
#[wasm_bindgen(js_name = pullFeed)]
pub fn pull_feed(options: JsValue) -> Result<JsValue, JsError> {
    if !options.is_object() {
        return Err(JsError::new("options must be an object"));
    }
    let connection =
        field(&options, "connection")?.ok_or_else(|| JsError::new("connection is missing"))?;
    let connection =
        serde_json::to_vec(&from_js(connection, "connection")?).expect("JSON values serialize");
    let connection = parse_connection(&connection).map_err(|e| JsError::new(&e))?;
    let mut state = bytes_field(&options, "state", "state")?
        .map(|bytes| ReaderState::parse(&bytes))
        .transpose()
        .map_err(|e| JsError::new(&e))?;
    let mut source = GivenFiles {
        files: given_files(field(&options, "files")?)?,
        missing: Vec::new(),
    };
    let key_set = js_sys::Reflect::get(&options, &"keySet".into())
        .map_err(|_| JsError::new("keySet: not readable"))?;
    let mut keys = given_key_set(key_set)?;
    let etag = string_field(&options, "etag", "etag")?;
    let now = field(&options, "now")?
        .and_then(|v| v.as_f64())
        .filter(|ms| ms.is_finite())
        .ok_or_else(|| JsError::new("now must be a number, Unix milliseconds"))?;
    let pull_options = PullOptions {
        now: Some(time::from_unix_millis(now as i64)),
        etag,
        ..PullOptions::default()
    };

    let mut delivered = Vec::new();
    let report = pull(
        &mut source,
        &mut keys,
        &connection,
        state.as_mut(),
        &mut |d| {
            delivered.push(d);
            Ok(())
        },
        &pull_options,
    );

    let out = js_sys::Object::new();
    set(&out, "missing", &to_js(&source.missing)?)?;
    let list = js_sys::Array::new();
    if !source.missing.is_empty() {
        set(&out, "report", &JsValue::NULL)?;
        set(&out, "state", &JsValue::NULL)?;
        set(&out, "delivered", &list)?;
        return Ok(out.into());
    }
    set(&out, "report", &to_js(&report_value(&report))?)?;
    let state = match &state {
        Some(state) => js_sys::Uint8Array::from(state.to_bytes().as_slice()).into(),
        None => JsValue::NULL,
    };
    set(&out, "state", &state)?;
    for d in &delivered {
        let signer = match &d.signature {
            SignatureStatus::Verified {
                publisher,
                key,
                public_key,
            } => serde_json::json!({
                "publisher": publisher,
                "key": key,
                "publicKey": sign::b64url(public_key),
            }),
            SignatureStatus::Unverified => Value::Null,
        };
        let item = js_sys::Object::new();
        set(&item, "stream", &d.stream.id.as_str().into())?;
        set(&item, "zip", &js_sys::Uint8Array::from(d.zip.as_slice()))?;
        set(&item, "publishedAt", &d.published_at.as_str().into())?;
        set(&item, "signer", &to_js(&signer)?)?;
        list.push(&item);
    }
    set(&out, "delivered", &list)?;
    Ok(out.into())
}
