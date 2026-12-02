//! `legible filter`: checking a filter against its type, and running one
//! over records (spec/filters.md).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use legible_records::bundle;
use legible_records::filter::{self, Filter, Outcome, Zone};
use serde_json::{json, Map, Value};

use crate::{load_schemas, open_bundle, outcome, read, read_json, SchemaArgs, Stop};

const NAMED_FILTER: &str = "org.legiblerecords.filter";

#[derive(Subcommand)]
pub enum FilterCommand {
    /// Check a filter against its type's schema: its conditions parse, name fields the type
    /// has, compare only filterable fields, and use values those fields can hold. Problems
    /// exit 1; warnings (a value an open list doesn't name yet) don't.
    Check {
        #[command(flatten)]
        filter: FilterArgs,
        /// The schema (.yaml or .json) of the filter's type, and of each type its -> conditions
        /// reach; repeat for several.
        #[arg(long = "schema", short = 's', required = true)]
        schemas: Vec<PathBuf>,
        /// A taxonomy (.json) its `under` conditions name; repeat for several.
        #[arg(long = "taxonomy", short = 't', value_name = "FILE")]
        taxonomies: Vec<PathBuf>,
        /// Print one JSON object, {"problems": [...], "warnings": [...]}, each with
        /// `condition` (its position in where, or null) and `message`, as the spec's
        /// vectors write them.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        schema: SchemaArgs,
    },
    /// Run a filter over records, as of a day in the organization's zone, and print each
    /// record of its type with its result: in, out or unknown, and the condition that
    /// decided it. Given --schema, the filter is checked first and refused if it has
    /// problems.
    Run {
        #[command(flatten)]
        filter: FilterArgs,
        /// The organization's IANA time zone, such as America/Los_Angeles. A datetime
        /// becomes a day only in this zone.
        #[arg(long)]
        zone: String,
        /// The day to evaluate on (YYYY-MM-DD): what `today` is. Defaults to today in --zone.
        #[arg(long = "as-of", value_name = "DAY")]
        as_of: Option<String>,
        /// Schemas (.yaml or .json): to check the filter first, and to name the kinds of
        /// records given as files (a type's title, or its last segment without a schema).
        #[arg(long = "schema", short = 's')]
        schemas: Vec<PathBuf>,
        /// A taxonomy (.json), for checking; repeat for several.
        #[arg(long = "taxonomy", short = 't', value_name = "FILE")]
        taxonomies: Vec<PathBuf>,
        /// Print one JSON object per record (record, result, condition) instead of text.
        #[arg(long)]
        json: bool,
        /// An age identity file, to decrypt a bundle that is encrypted.
        #[arg(long, short = 'i')]
        identity: Option<PathBuf>,
        /// The records: bundles (.zip, .zip.age), record files (.json one record, .ndjson
        /// one per line), or directories of record files. Records of the types the filter's
        /// -> conditions reach go here too.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[command(flatten)]
        schema: SchemaArgs,
    },
}

#[derive(Args)]
#[group(required = true, multiple = true)]
pub struct FilterArgs {
    /// The filter (.json): a filter ({"type", "where"}), or a named filter
    /// (org.legiblerecords.filter), whose `filter` is used.
    #[arg(long, short = 'f', value_name = "FILE", conflicts_with_all = ["type_", "conditions"])]
    filter: Option<PathBuf>,
    /// The filter's type, for a filter given on the command line with --where.
    #[arg(long = "type", value_name = "TYPE", id = "type_")]
    type_: Option<String>,
    /// A condition, for a filter given on the command line; repeat for several, which all
    /// must hold.
    #[arg(
        long = "where",
        short = 'w',
        value_name = "CONDITION",
        requires = "type_",
        id = "conditions"
    )]
    conditions: Vec<String>,
}

impl FilterArgs {
    /// The filter's JSON, and a name for it in messages.
    fn load(&self) -> Result<(Value, String), Stop> {
        let (filter, _, name) = self.load_named()?;
        Ok((filter, name))
    }

    /// The filter's JSON, the named filter it came from, and a name for it in messages.
    pub(crate) fn load_named(&self) -> Result<(Value, Option<Value>, String), Stop> {
        let Some(path) = &self.filter else {
            let type_ = self.type_.clone().ok_or_else(|| {
                Stop::Failed("give a filter with --filter, or --type and --where".to_owned())
            })?;
            return Ok((
                json!({"type": type_, "where": self.conditions}),
                None,
                "filter".to_owned(),
            ));
        };
        let value = read_json(path)?;
        let name = path.display().to_string();
        if value.get("$type").and_then(Value::as_str) == Some(NAMED_FILTER) {
            let inner = value
                .get("filter")
                .cloned()
                .ok_or_else(|| Stop::Failed(format!("{name}: a named filter without a filter")))?;
            return Ok((inner, Some(value), name));
        }
        Ok((value, None, name))
    }
}

pub fn run(command: FilterCommand) -> Result<(), Stop> {
    match command {
        FilterCommand::Check {
            filter,
            schemas,
            taxonomies,
            json,
            schema,
        } => {
            let (filter, name) = filter.load()?;
            let schemas = load_schemas(&schemas, &schema)?;
            let taxonomies = load_taxonomies(&taxonomies)?;
            if json {
                let report = filter::check(&filter, &schemas, &taxonomies);
                let list = |items: &[filter::Problem]| {
                    items
                        .iter()
                        .map(|p| json!({"condition": p.condition, "message": p.message}))
                        .collect::<Vec<_>>()
                };
                println!(
                    "{}",
                    json!({"problems": list(&report.problems), "warnings": list(&report.warnings)})
                );
                return outcome(report.problems.is_empty());
            }
            outcome(check(&filter, &name, &schemas, &taxonomies, false))
        }
        FilterCommand::Run {
            filter,
            zone,
            as_of,
            schemas,
            taxonomies,
            json,
            identity,
            inputs,
            schema,
        } => {
            let (value, name) = filter.load()?;
            let schemas = load_schemas(&schemas, &schema)?;
            if !schemas.is_empty() {
                let taxonomies = load_taxonomies(&taxonomies)?;
                if !check(&value, &name, &schemas, &taxonomies, true) {
                    return Err(Stop::Problems);
                }
            }
            let filter = Filter::from_json(&value).map_err(|e| {
                println!("{name}: {e}");
                Stop::Problems
            })?;
            let (zone, day) = zone_and_day(&zone, as_of.as_deref())?;
            let zone_name = zone.name();
            let records = load_records(&inputs, identity.as_deref(), &schemas)?;
            let decisions = filter.evaluate(&records, day, &zone);
            let mut counts = [0usize; 3];
            for decision in &decisions {
                counts[decision.outcome as usize] += 1;
                if json {
                    let mut line =
                        json!({"record": decision.record, "result": decision.outcome.as_str()});
                    if let Some(index) = decision.condition {
                        line["condition"] = json!(index);
                    }
                    println!("{line}");
                } else {
                    let reason = decision.condition.map_or(String::new(), |index| {
                        format!("  where[{index}]: {}", filter.conditions[index].0)
                    });
                    println!(
                        "{:<8} {}{reason}",
                        decision.outcome.as_str(),
                        decision.record
                    );
                }
            }
            eprintln!(
                "{} {}, as of {day} in {zone_name}: {} in, {} out, {} unknown",
                decisions.len(),
                if decisions.len() == 1 {
                    "record"
                } else {
                    "records"
                },
                counts[Outcome::In as usize],
                counts[Outcome::Out as usize],
                counts[Outcome::Unknown as usize],
            );
            Ok(())
        }
    }
}

/// The zone named by --zone, and the day of --as-of, or today in that zone.
pub(crate) fn zone_and_day(zone: &str, as_of: Option<&str>) -> Result<(Zone, time::Date), Stop> {
    let zone = Zone::named(zone).map_err(|e| Stop::Failed(format!("--zone: {e}")))?;
    let day = match as_of {
        Some(text) => filter::read_day(text)
            .ok_or_else(|| Stop::Failed(format!("--as-of {text}: not a date (YYYY-MM-DD)")))?,
        // The one place the clock is read: a filter is handed its day.
        None => zone
            .day_at(legible_records::time::now())
            .ok_or_else(|| Stop::Failed("couldn't tell today's date".to_owned()))?,
    };
    Ok((zone, day))
}

/// Prints a check's problems and warnings, and says whether there were no
/// problems. Warnings go to stderr when `warnings_to_stderr`, since a run's
/// output is its results.
pub(crate) fn check(
    filter: &Value,
    name: &str,
    schemas: &[Value],
    taxonomies: &Map<String, Value>,
    warnings_to_stderr: bool,
) -> bool {
    let report = filter::check(filter, schemas, taxonomies);
    let at = |condition: Option<usize>| match condition {
        Some(index) => {
            let text = filter["where"][index].as_str().unwrap_or_default();
            format!("{name}: where[{index}] {text}")
        }
        None => name.to_owned(),
    };
    for problem in &report.problems {
        println!("{}: {}", at(problem.condition), problem.message);
    }
    for warning in &report.warnings {
        let line = format!("{}: warning: {}", at(warning.condition), warning.message);
        if warnings_to_stderr {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
    report.problems.is_empty()
}

/// Taxonomies by `<id>@<version>`.
pub(crate) fn load_taxonomies(paths: &[PathBuf]) -> Result<Map<String, Value>, Stop> {
    let mut out = Map::new();
    for path in paths {
        let taxonomy = read_json(path)?;
        let id = taxonomy.get("id").and_then(Value::as_str);
        let version = taxonomy.get("version").and_then(Value::as_u64);
        let (Some(id), Some(version)) = (id, version) else {
            return Err(Stop::Failed(format!(
                "{}: a taxonomy needs an id and a version",
                path.display()
            )));
        };
        let key = format!("{id}@{version}");
        if out.insert(key.clone(), taxonomy).is_some() {
            return Err(Stop::Failed(format!("{}: a second {key}", path.display())));
        }
    }
    Ok(out)
}

/// Every record given, by `kind:key`. In a bundle, a record's kind and key
/// are where it is stored; in a file, its kind is its type's (see
/// [`bundle::kind_of`]) and its key its `id`.
pub(crate) fn load_records(
    inputs: &[PathBuf],
    identity: Option<&Path>,
    schemas: &[Value],
) -> Result<BTreeMap<String, Value>, Stop> {
    let mut records = BTreeMap::new();
    let mut problems = Vec::new();
    for path in inputs {
        let name = path.display().to_string();
        if is_bundle(path) {
            let opened = open_bundle(path, identity)?;
            for (file, bytes) in &opened.files {
                let Some(rest) = file.strip_prefix("records/") else {
                    continue;
                };
                let at = format!("{name}: {file}");
                if let Some(kind) = rest.strip_suffix(".ndjson") {
                    for (line, record) in lines(bytes) {
                        match record.map(|r| (key_of(&r), r)) {
                            Ok((Some(key), record)) => add(
                                &mut records,
                                &mut problems,
                                format!("{at}: line {line}"),
                                kind.to_owned(),
                                key,
                                record,
                            ),
                            Ok((None, _)) => problems.push(format!("{at}: line {line}: no id")),
                            Err(e) => problems.push(format!("{at}: line {line}: {e}")),
                        }
                    }
                } else if let Some((kind, key)) =
                    rest.strip_suffix(".json").and_then(|r| r.split_once('/'))
                {
                    match serde_json::from_slice(bytes) {
                        Ok(record) => add(
                            &mut records,
                            &mut problems,
                            at,
                            kind.to_owned(),
                            key.to_owned(),
                            record,
                        ),
                        Err(e) => problems.push(format!("{at}: not JSON: {e}")),
                    }
                }
            }
        } else {
            let mut files = Vec::new();
            record_files(path, true, &mut files)?;
            for file in files {
                let at = file.display().to_string();
                let text = read(&file)?;
                let given: Vec<(String, Result<Value, String>)> = if crate::is_ndjson(&file) {
                    lines(text.as_bytes())
                        .map(|(line, record)| (format!("{at}: line {line}"), record))
                        .collect()
                } else {
                    vec![(
                        at.clone(),
                        serde_json::from_str(&text).map_err(|e| format!("not JSON: {e}")),
                    )]
                };
                for (at, record) in given {
                    let record = match record {
                        Ok(record) => record,
                        Err(e) => {
                            problems.push(format!("{at}: {e}"));
                            continue;
                        }
                    };
                    let type_ = record.get("$type").and_then(Value::as_str);
                    let version = record.get("version").and_then(Value::as_u64);
                    let (Some(type_), Some(version)) = (type_, version) else {
                        problems.push(format!("{at}: not a record: no $type and version"));
                        continue;
                    };
                    let kind = bundle::kind_of(schemas, type_, version);
                    match key_of(&record) {
                        Some(key) => add(&mut records, &mut problems, at, kind, key, record),
                        None => problems.push(format!("{at}: no id")),
                    }
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(records)
    } else {
        problems.iter().for_each(|p| println!("{p}"));
        Err(Stop::Problems)
    }
}

fn add(
    records: &mut BTreeMap<String, Value>,
    problems: &mut Vec<String>,
    at: String,
    kind: String,
    key: String,
    record: Value,
) {
    let reference = format!("{kind}:{key}");
    if records.insert(reference.clone(), record).is_some() {
        problems.push(format!("{at}: {reference} appears twice"));
    }
}

fn key_of(record: &Value) -> Option<String> {
    record.get("id").and_then(Value::as_str).map(str::to_owned)
}

/// An NDJSON file's records, by line number; blank lines are skipped.
fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, Result<Value, String>)> + '_ {
    bytes
        .split(|b| *b == b'\n')
        .enumerate()
        .filter(|(_, line)| !line.trim_ascii().is_empty())
        .map(|(i, line)| {
            (
                i + 1,
                serde_json::from_slice(line).map_err(|e| format!("not JSON: {e}")),
            )
        })
}

fn is_bundle(path: &Path) -> bool {
    let name = path.to_string_lossy().to_ascii_lowercase();
    name.ends_with(".zip") || name.ends_with(".zip.age")
}

/// A record file, or the .json and .ndjson files under a directory. In a
/// directory, a bundle's own manifest.json is skipped.
fn record_files(path: &Path, top: bool, out: &mut Vec<PathBuf>) -> Result<(), Stop> {
    let failed = |e: std::io::Error| Stop::Failed(format!("{}: {e}", path.display()));
    let meta = std::fs::symlink_metadata(path).map_err(failed)?;
    if meta.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
            .map_err(failed)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<Result<_, _>>()
            .map_err(failed)?;
        entries.sort();
        for entry in entries {
            record_files(&entry, false, out)?;
        }
    } else if meta.is_file() {
        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let manifest = path.file_name().and_then(|n| n.to_str()) == Some(bundle::MANIFEST);
        if top || (matches!(extension, "json" | "ndjson") && !manifest) {
            out.push(path.to_owned());
        }
    }
    Ok(())
}
