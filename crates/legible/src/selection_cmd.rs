//! `legible selection`: keeping a filter's run as a selection record, and
//! verifying one against records (spec/filters.md § Making a selection,
//! § Verifying a selection).

use std::path::PathBuf;

use clap::Subcommand;
use legible_records::selection::{self, Source};
use legible_records::validate::Schemas;
use serde_json::{json, Value};

use crate::filter_cmd::{check, load_records, load_taxonomies, zone_and_day, FilterArgs};
use crate::{load_schemas, outcome, pointer, read_json, write_output, SchemaArgs, Stop};

/// org.legiblerecords.selection version 1, copied from the spec's
/// schemas/org.legiblerecords.selection/v1.json: what `make` writes is
/// checked against it.
const SELECTION_V1: &str = include_str!("selection-v1.json");

#[derive(Subcommand)]
pub enum SelectionCommand {
    /// Run a filter over records and keep the run as a selection (org.legiblerecords.selection):
    /// the records that are in as members, and those that are unknown with the condition
    /// that left them so. Its `at` is stamped from the clock; `by` is left out, since the
    /// tool doesn't know who ran it.
    Make {
        #[command(flatten)]
        filter: FilterArgs,
        /// The selection's id, a slug such as mfa-scope-2026-12-02.
        #[arg(long)]
        id: String,
        /// The organization's IANA time zone, such as America/Los_Angeles.
        #[arg(long)]
        zone: String,
        /// The day to evaluate on (YYYY-MM-DD). Defaults to today in --zone.
        #[arg(long = "as-of", value_name = "DAY")]
        as_of: Option<String>,
        /// Pin each member: keep its content hash, so verifying can tell when it changed.
        #[arg(long)]
        pin: bool,
        /// Why the selection was made, in a sentence.
        #[arg(long)]
        reason: Option<String>,
        /// Where to write the selection (.json), or - for stdout.
        #[arg(long, short = 'o', default_value = "-")]
        output: PathBuf,
        /// Schemas (.yaml or .json): to check the filter first, and to name the kinds of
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
    /// Verify a selection against the records it was made from: run its filter again, as of
    /// its own day and zone, and list what is different: records that are gone, pinned members
    /// that changed, and results that moved. Exit 0 when it verifies, 1 when anything is
    /// different, like diff.
    Verify {
        /// The selection (.json).
        selection: PathBuf,
        /// Print the findings as one JSON array of {key, message}.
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

pub fn run(command: SelectionCommand) -> Result<(), Stop> {
    match command {
        SelectionCommand::Make {
            filter,
            id,
            zone,
            as_of,
            pin,
            reason,
            output,
            schemas,
            taxonomies,
            identity,
            inputs,
            schema,
        } => {
            let (value, named, name) = filter.load_named()?;
            let schemas = load_schemas(&schemas, &schema)?;
            if !schemas.is_empty() {
                let taxonomies = load_taxonomies(&taxonomies)?;
                if !check(&value, &name, &schemas, &taxonomies, true) {
                    return Err(Stop::Problems);
                }
            }
            let (zone, day) = zone_and_day(&zone, as_of.as_deref())?;
            let records = load_records(&inputs, identity.as_deref(), &schemas)?;
            let source = match &named {
                Some(named) => Source::Named(named),
                None => Source::Filter(&value),
            };
            let mut made =
                selection::make(source, &records, day, &zone, &id, pin).map_err(|e| {
                    println!("{name}: {e}");
                    Stop::Problems
                })?;
            if let Some(reason) = reason {
                made["reason"] = json!(reason);
            }
            made["at"] = json!(legible_records::time::format(legible_records::time::now()));
            let mut set = Schemas::default();
            let selection_schema: Value =
                serde_json::from_str(SELECTION_V1).expect("the bundled selection schema is JSON");
            set.add(selection_schema.clone())
                .map_err(|e| Stop::Failed(format!("the bundled selection schema: {e}")))?;
            let failures = set
                .validate(&selection_schema, &made)
                .map_err(|e| Stop::Failed(e.to_string()))?;
            if !failures.is_empty() {
                for failure in &failures {
                    println!(
                        "selection: {}: {}",
                        pointer(&failure.pointer),
                        failure.message
                    );
                }
                return Err(Stop::Problems);
            }
            let members = made["members"].as_array().map_or(0, Vec::len);
            let unknown = made
                .get("unknown")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let mut text = serde_json::to_string_pretty(&made).expect("JSON values serialize");
            text.push('\n');
            write_output(&output, text.as_bytes())?;
            eprintln!(
                "{id}: {members} {}, {unknown} unknown, as of {day} in {}",
                if members == 1 { "member" } else { "members" },
                zone.name()
            );
            Ok(())
        }
        SelectionCommand::Verify {
            selection: path,
            json,
            schemas,
            identity,
            inputs,
            schema,
        } => {
            let kept = read_json(&path)?;
            let schemas = load_schemas(&schemas, &schema)?;
            let records = load_records(&inputs, identity.as_deref(), &schemas)?;
            let findings = selection::verify(&kept, &records)
                .map_err(|e| Stop::Failed(format!("{}: {e}", path.display())))?;
            if json {
                let list: Vec<Value> = findings
                    .iter()
                    .map(|f| json!({"key": f.key, "message": f.message}))
                    .collect();
                println!("{}", Value::Array(list));
            } else {
                for finding in &findings {
                    println!("{}: {}", finding.key, finding.message);
                }
                if findings.is_empty() {
                    eprintln!("{}: no differences", path.display());
                }
            }
            outcome(findings.is_empty())
        }
    }
}
