//! Legible Records (<https://github.com/legiblerecords/spec>): legible,
//! portable, pragmatic security records.
//!
//! - [`age`]: encrypted bundles and feeds (encrypting and decrypting need
//!   feature `age`);
//! - [`bundle`]: packing, opening and verifying bundles;
//! - [`record`]: a record's content line and content hash;
//! - [`record_set`]: record sets, many records of one type in one NDJSON
//!   file, written, checked and read as a stream;
//! - [`rules`]: rules between a record's fields, parsed from their text,
//!   with the messages they fail with and the own shapes evaluated;
//! - [`code`]: the outcome codes readers return;
//! - [`feed`]: feed indexes, connection files, reader state and reading a
//!   feed;
//! - [`intent`]: intents, checking their signatures, their ops' bodies
//!   and a producer's log;
//! - [`keys`]: key sets, endorsement and what a reader trusts;
//! - [`dns`]: key sets in DNS, the `_legible-records` record and its check
//!   (looking it up needs feature `net`);
//! - `net`: reading feeds and key sets over HTTPS and S3 (feature `net`);
//! - [`sign`]: ML-DSA-65 and Ed25519 keys, contexts and signature files;
//! - [`time`]: RFC 3339 instants;
//! - [`filter`]: filters, which pick records of a type, evaluated as of a
//!   day in the organization's zone (checking one against its type's schema
//!   needs feature `validate`);
//! - [`selection`]: selections, a filter's run kept as a record, made and
//!   verified;
//! - [`check`]: checks, one judgement over records as of a day, run,
//!   verified, and checked to add up;
//! - [`schema_path`]: paths into an expanded schema's properties, as
//!   filters and `x-filterable` write them;
//! - [`short_form`]: the schema language, expanding short-form schemas to
//!   JSON Schema 2020-12 and generating them back;
//! - [`yaml`]: the restricted YAML the short form is written in;
//! - [`lint`]: checks a published type against the published subset;
//! - [`compat`]: checks that a new version of a type is compatible with the
//!   last one;
//! - [`validate`]: validates records against their types (feature
//!   `validate`).

pub mod age;
pub mod bundle;
pub mod check;
pub mod code;
pub mod compat;
pub mod dns;
pub mod feed;
pub mod filter;
pub mod intent;
pub mod keys;
pub mod lint;
#[cfg(feature = "net")]
pub mod net;
pub mod record;
pub mod record_set;
pub mod rules;
pub mod schema_path;
pub mod selection;
pub mod short_form;
pub mod sign;
pub mod time;
#[cfg(feature = "validate")]
pub mod validate;
pub mod yaml;

/// The `$id` of `org.legiblerecords.common` version 1.
pub const COMMON_V1_ID: &str =
    "https://legiblerecords.org/schemas/org.legiblerecords.common/v1.json";

/// `org.legiblerecords.common` version 1, as published.
pub const COMMON_V1: &str = include_str!("common-v1.json");
