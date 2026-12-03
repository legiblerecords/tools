//! `legible check`: judging records against what is expected and keeping
//! the judgement as a check record, and verifying one against records
//! (spec/filters.md § Running a check, § Verifying a check).

use std::path::PathBuf;

use clap::Subcommand;
use legible_records::check::{self, Entry, Judgement};
use legible_records::selection::{NAMED_FILTER_TYPE, SELECTION_TYPE};
use legible_records::validate::Schemas;
use serde_json::{json, Value};

use crate::filter_cmd::{self, load_records, load_taxonomies, zone_and_day};
use crate::{load_schemas, outcome, pointer, read_json, write_output, SchemaArgs, Stop};

/// org.legiblerecords.check version 1, copied from the spec's
/// schemas/org.legiblerecords.check/v1.json: what `run` writes is checked
/// against it.
const CHECK_V1: &str = include_str!("check-v1.json");

#[derive(Subcommand)]
pub enum CheckCommand {
    /// Judge records and keep the judgement as a check (org.legiblerecords.check): the records
    /// the scope picks, whether each met the --expects filters, the counts and the outcome
    /// (met, not_met or unknown). Its `at` is stamped from the clock; `by` is left out, since
    /// the tool doesn't know who ran it. Exit 0 whatever the outcome: the check is the output.
    Run {
        /// What the check looks at, in order; repeat for several. Each is a file (.json): a
        /// filter ({"type", "where"}), a named filter (org.legiblerecords.filter) or a
        /// selection (org.legiblerecords.selection), which is pinned by its content hash.
        #[arg(long = "scope", value_name = "FILE", required = true)]
        scope: Vec<PathBuf>,
        /// A filter the records must meet (.json): a filter, or a named filter, whose `filter`
        /// is used. It goes to every scope entry of its type. Repeat for several; with none,
        /// every record in is met.
        #[arg(long = "expects", value_name = "FILE")]
        expects: Vec<PathBuf>,
        /// The record this is a check of, such as a control (.json); it is pinned by its
        /// content hash.
        #[arg(long, value_name = "FILE")]
        of: Option<PathBuf>,
        /// The check's id, a slug such as mfa-2026-12-02.
        #[arg(long)]
        id: String,
        /// The organization's IANA time zone, such as America/Los_Angeles.
        #[arg(long)]
        zone: String,
        /// The day to judge on (YYYY-MM-DD). Defaults to today in --zone.
        #[arg(long = "as-of", value_name = "DAY")]
        as_of: Option<String>,
        /// List the records that are out too, each with the condition that left it out.
        #[arg(long = "records-out")]
        records_out: bool,
        /// Why the check was made, in a sentence.
        #[arg(long)]
        reason: Option<String>,
        /// Where to write the check (.json), or - for stdout.
        #[arg(long, short = 'o', default_value = "-")]
        output: PathBuf,
        /// Schemas (.yaml or .json): to check the filters first, and to name the kinds of
        /// records given as files.
        #[arg(long = "schema", short = 's')]
        schemas: Vec<PathBuf>,
        /// A taxonomy (.json), for checking; repeat for several.
        #[arg(long = "taxonomy", short = 't', value_name = "FILE")]
        taxonomies: Vec<PathBuf>,
        /// An age identity file, to decrypt a bundle that is encrypted.
        #[arg(long, short = 'i')]
        identity: Option<PathBuf>,
        /// The records: bundles, record files or directories, as for filter run.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[command(flatten)]
        schema: SchemaArgs,
    },
    /// Verify a check judged by conditions against the records it was made from: judge them
    /// again, as of its own day and zone, and list what is different: records that are gone,
    /// results and met that moved, results decided by another condition, and the outcome. A
    /// selection in its scope must be among the records, unchanged. Exit 0 when it verifies, 1
    /// when anything is different, like diff.
    Verify {
        /// The check (.json).
        check: PathBuf,
        /// Print the findings as one JSON array of {record, message}; the whole check's has no
        /// record.
        #[arg(long)]
        json: bool,
        /// Schemas (.yaml or .json), to name the kinds of records given as files.
        #[arg(long = "schema", short = 's')]
        schemas: Vec<PathBuf>,
        /// An age identity file, to decrypt a bundle that is encrypted.
        #[arg(long, short = 'i')]
        identity: Option<PathBuf>,
        /// The records: bundles, record files or directories, as for filter run.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[command(flatten)]
        schema: SchemaArgs,
    },
}

pub fn run(command: CheckCommand) -> Result<(), Stop> {
    match command {
        CheckCommand::Run {
            scope,
            expects,
            of,
            id,
            zone,
            as_of,
            records_out,
            reason,
            output,
            schemas,
            taxonomies,
            identity,
            inputs,
            schema,
        } => {
            let scope: Vec<(Value, String)> = scope
                .iter()
                .map(|path| Ok((read_json(path)?, path.display().to_string())))
                .collect::<Result<_, Stop>>()?;
            let mut expects_filters = Vec::new();
            for path in &expects {
                let value = read_json(path)?;
                let name = path.display().to_string();
                expects_filters.push((filter_of(value, &name)?, name));
            }
            let of = of.as_deref().map(read_json).transpose()?;
            let schemas = load_schemas(&schemas, &schema)?;
            if !schemas.is_empty() {
                let taxonomies = load_taxonomies(&taxonomies)?;
                let mut clean = true;
                for (value, name) in &scope {
                    if value.get("$type").and_then(Value::as_str) == Some(SELECTION_TYPE) {
                        continue;
                    }
                    let filter = filter_of(value.clone(), name)?;
                    clean &= filter_cmd::check(&filter, name, &schemas, &taxonomies, true);
                }
                for (filter, name) in &expects_filters {
                    clean &= filter_cmd::check(filter, name, &schemas, &taxonomies, true);
                }
                if !clean {
                    return Err(Stop::Problems);
                }
            }
            let (zone, day) = zone_and_day(&zone, as_of.as_deref())?;
            let records = load_records(&inputs, identity.as_deref(), &schemas)?;
            let entries = scope
                .iter()
                .map(
                    |(value, _)| match value.get("$type").and_then(Value::as_str) {
                        Some(SELECTION_TYPE) => Entry::Selection(value),
                        Some(NAMED_FILTER_TYPE) => Entry::Named(value),
                        _ => Entry::Filter(value),
                    },
                )
                .collect();
            let expects_json: Vec<Value> = expects_filters.into_iter().map(|(f, _)| f).collect();
            let judgement = Judgement {
                scope: entries,
                expects: &expects_json,
                as_of: day,
                zone: &zone,
                id: &id,
                of: of.as_ref(),
                records_out,
            };
            let mut made = check::run(&judgement, &records).map_err(|e| {
                println!("check: {e}");
                Stop::Problems
            })?;
            if let Some(reason) = reason {
                made["reason"] = json!(reason);
            }
            made["at"] = json!(legible_records::time::format(legible_records::time::now()));
            let mut set = Schemas::default();
            let check_schema: Value =
                serde_json::from_str(CHECK_V1).expect("the bundled check schema is JSON");
            set.add(check_schema.clone())
                .map_err(|e| Stop::Failed(format!("the bundled check schema: {e}")))?;
            let failures = set
                .validate(&check_schema, &made)
                .map_err(|e| Stop::Failed(e.to_string()))?;
            if !failures.is_empty() {
                for failure in &failures {
                    println!("check: {}: {}", pointer(&failure.pointer), failure.message);
                }
                return Err(Stop::Problems);
            }
            let mut text = serde_json::to_string_pretty(&made).expect("JSON values serialize");
            text.push('\n');
            write_output(&output, text.as_bytes())?;
            let count = |name: &str| made["counts"][name].as_u64().unwrap_or_default();
            eprintln!(
                "{id}: {}: {} in ({} met, {} not met, {} met unknown), {} unknown, {} out, as of {day} in {}",
                made["outcome"].as_str().unwrap_or_default(),
                count("in"),
                count("met"),
                count("not_met"),
                count("met_unknown"),
                count("unknown"),
                count("out"),
                zone.name()
            );
            Ok(())
        }
        CheckCommand::Verify {
            check: path,
            json,
            schemas,
            identity,
            inputs,
            schema,
        } => {
            let kept = read_json(&path)?;
            let schemas = load_schemas(&schemas, &schema)?;
            let records = load_records(&inputs, identity.as_deref(), &schemas)?;
            let findings = check::verify(&kept, &records)
                .map_err(|e| Stop::Failed(format!("{}: {e}", path.display())))?;
            if json {
                let list: Vec<Value> = findings
                    .iter()
                    .map(|f| match &f.record {
                        Some(record) => json!({"record": record, "message": f.message}),
                        None => json!({"message": f.message}),
                    })
                    .collect();
                println!("{}", Value::Array(list));
            } else {
                for finding in &findings {
                    let at = finding.record.as_deref().unwrap_or("check");
                    println!("{at}: {}", finding.message);
                }
                if findings.is_empty() {
                    eprintln!("{}: no differences", path.display());
                }
            }
            outcome(findings.is_empty())
        }
    }
}

/// A filter given as a file: a filter, or a named filter's `filter`.
fn filter_of(value: Value, name: &str) -> Result<Value, Stop> {
    if value.get("$type").and_then(Value::as_str) == Some(NAMED_FILTER_TYPE) {
        return value
            .get("filter")
            .cloned()
            .ok_or_else(|| Stop::Failed(format!("{name}: a named filter without a filter")));
    }
    Ok(value)
}
