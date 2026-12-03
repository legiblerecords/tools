//! Filters (spec/filters.md): a type and a list of conditions that pick
//! records of that type. Each record is in, out or unknown, with the
//! condition that decided it.
//!
//! - [`parse`] reads one condition;
//! - [`Filter`] is a filter, read from its JSON;
//! - [`Filter::evaluate`] gives each record's result, as of a day in a zone;
//! - [`check`] checks a filter against its type's schema (feature
//!   `validate`).
//!
//! Evaluating reads only the filter and the records: never a schema, a clock
//! or the network.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use serde_json::{Number, Value};
use time::format_description::well_known::Rfc3339;
use time::{Date, Duration, Month, OffsetDateTime};

#[cfg(feature = "validate")]
mod check;
#[cfg(feature = "validate")]
pub use check::{check, filters_in, Problem, Report};

// ---------- Conditions ----------

/// A path: each step's field name, and whether it steps into a list (`[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path(pub Vec<(String, bool)>);

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, (name, list)) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            f.write_str(name)?;
            if *list {
                f.write_str("[]")?;
            }
        }
        Ok(())
    }
}

/// One condition (spec/filters.md § Conditions).
#[derive(Clone, Debug, PartialEq)]
pub enum Condition {
    Not(Box<Condition>),
    AnyOf(Vec<Condition>),
    /// `r -> (C, …)`: the record `r` refers to meets every `C`.
    Follow(Path, Vec<Condition>),
    Test(Path, Test),
}

/// What a condition tests at its path.
#[derive(Clone, Debug, PartialEq)]
pub enum Test {
    Given,
    Equals(Value),
    In(Vec<Value>),
    Contains(Value),
    ContainsAny(Vec<Value>),
    Under(Value),
    Compare(Compare, Operand),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compare {
    Before,
    NotAfter,
    After,
    NotBefore,
}

impl Compare {
    pub fn word(self) -> &'static str {
        match self {
            Compare::Before => "before",
            Compare::NotAfter => "not_after",
            Compare::After => "after",
            Compare::NotBefore => "not_before",
        }
    }
}

/// The right side of a comparison (spec/filters.md § Comparisons).
#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    /// The as-of day, with an offset.
    Today(Option<Offset>),
    /// A number, or a date or datetime string.
    Literal(Value),
    /// Another field of the record, or (`via`) of the record a reference
    /// points to.
    Field {
        via: Option<Path>,
        key: Path,
        offset: Option<Offset>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offset {
    pub amount: i64,
    pub unit: Unit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Days,
    Weeks,
    Months,
    Years,
    Hours,
    Minutes,
}

impl Unit {
    fn of(word: &str) -> Option<Unit> {
        Some(match word {
            "day" | "days" => Unit::Days,
            "week" | "weeks" => Unit::Weeks,
            "month" | "months" => Unit::Months,
            "year" | "years" => Unit::Years,
            "hour" | "hours" => Unit::Hours,
            "minute" | "minutes" => Unit::Minutes,
            _ => return None,
        })
    }

    pub fn is_clock(self) -> bool {
        matches!(self, Unit::Hours | Unit::Minutes)
    }
}

/// A condition that doesn't fit the grammar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadCondition(pub String);

impl fmt::Display for BadCondition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bad condition: {}", self.0)
    }
}

/// Parses one condition of a filter's `where`.
pub fn parse(text: &str) -> Result<Condition, BadCondition> {
    let mut parser = Parser { s: text, i: 0 };
    let condition = parser.condition(false)?;
    if parser.i != text.len() {
        return Err(parser.bad("text after the condition"));
    }
    Ok(condition)
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
}

fn is_name_start(ch: u8) -> bool {
    ch.is_ascii_alphabetic() || ch == b'_'
}

fn is_name_char(ch: u8) -> bool {
    ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-'
}

impl Parser<'_> {
    fn bad(&self, why: &str) -> BadCondition {
        BadCondition(why.to_owned())
    }

    fn rest(&self) -> &str {
        &self.s[self.i..]
    }

    fn byte(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }

    fn spaces(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn take(&mut self, text: &str) -> Result<(), BadCondition> {
        if !self.rest().starts_with(text) {
            return Err(self.bad(&format!("expected {text}")));
        }
        self.i += text.len();
        Ok(())
    }

    /// The word followed by a space, which is required; then any spaces.
    fn keyword(&mut self, word: &str) -> bool {
        let rest = self.rest();
        if rest.starts_with(word) && rest[word.len()..].starts_with(' ') {
            self.i += word.len() + 1;
            self.spaces();
            true
        } else {
            false
        }
    }

    fn name(&mut self) -> Result<String, BadCondition> {
        let bytes = self.s.as_bytes();
        let start = self.i;
        if !self.byte().is_some_and(is_name_start) {
            return Err(self.bad("expected a name"));
        }
        while self.i < bytes.len() && is_name_char(bytes[self.i]) {
            self.i += 1;
        }
        Ok(self.s[start..self.i].to_owned())
    }

    fn path(&mut self, lists: bool) -> Result<Path, BadCondition> {
        let mut steps = Vec::new();
        loop {
            let name = self.name()?;
            let mut list = false;
            if self.rest().starts_with("[]") {
                if !lists {
                    return Err(self.bad("[] where one value is needed"));
                }
                self.i += 2;
                list = true;
            }
            steps.push((name, list));
            let next = self.s.as_bytes().get(self.i + 1).copied();
            if self.byte() == Some(b'.') && next.is_some_and(is_name_start) {
                self.i += 1;
            } else {
                return Ok(Path(steps));
            }
        }
    }

    fn condition(&mut self, inner: bool) -> Result<Condition, BadCondition> {
        self.spaces();
        let condition = if self.keyword("not") {
            Condition::Not(Box::new(self.condition(inner)?))
        } else if self.rest().starts_with("any_of(") {
            self.i += "any_of".len();
            Condition::AnyOf(self.conditions(inner)?)
        } else {
            self.test(inner)?
        };
        self.spaces();
        Ok(condition)
    }

    fn conditions(&mut self, inner: bool) -> Result<Vec<Condition>, BadCondition> {
        self.take("(")?;
        let mut out = vec![self.condition(inner)?];
        while self.byte() == Some(b',') {
            self.i += 1;
            out.push(self.condition(inner)?);
        }
        self.take(")")?;
        Ok(out)
    }

    /// `->` after a path, with exactly one space before it and one after.
    fn arrow(&mut self, at: usize, inner: bool) -> Result<bool, BadCondition> {
        if !self.rest().starts_with("->") {
            return Ok(false);
        }
        if inner || &self.s[at..self.i] != " " || !self.rest().starts_with("-> ") {
            return Err(self.bad("-> takes one step, with a space on each side"));
        }
        self.i += 3;
        self.spaces();
        Ok(true)
    }

    fn test(&mut self, inner: bool) -> Result<Condition, BadCondition> {
        let path = self.path(true)?;
        let at = self.i;
        self.spaces();
        if self.arrow(at, inner)? {
            return Ok(Condition::Follow(path, self.conditions(true)?));
        }
        if self.byte() == Some(b'=') {
            self.i += 1;
            return Ok(Condition::Test(path, Test::Equals(self.value()?)));
        }
        if self.i == at && !matches!(self.byte(), None | Some(b',' | b')')) {
            return Err(self.bad("expected a space after the path"));
        }
        let test = if self.keyword("in") {
            Test::In(self.values()?)
        } else if self.keyword("contains") {
            let rest = self.rest();
            if rest.starts_with("any ") && rest[4..].trim_start_matches(' ').starts_with('(') {
                self.i += 4;
                self.spaces();
                Test::ContainsAny(self.values()?)
            } else {
                Test::Contains(self.value()?)
            }
        } else if self.keyword("under") {
            Test::Under(self.value()?)
        } else if let Some(compare) = self.compare() {
            Test::Compare(compare, self.operand(inner)?)
        } else {
            Test::Given
        };
        Ok(Condition::Test(path, test))
    }

    fn compare(&mut self) -> Option<Compare> {
        [
            Compare::NotAfter,
            Compare::NotBefore,
            Compare::Before,
            Compare::After,
        ]
        .into_iter()
        .find(|compare| self.keyword(compare.word()))
    }

    /// A value, read as `enum`'s values are, with `true` and `false` as
    /// booleans.
    fn value(&mut self) -> Result<Value, BadCondition> {
        self.spaces();
        if self.byte() == Some(b'"') {
            let value = self.quoted()?;
            self.spaces();
            return Ok(value);
        }
        let start = self.i;
        while !matches!(self.byte(), None | Some(b',' | b')')) {
            self.i += 1;
        }
        let text = self.s[start..self.i]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if text.is_empty() || text.starts_with('\'') || text == "null" {
            return Err(self.bad("bad value"));
        }
        Ok(match text.as_str() {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ if is_json_number(&text) => {
                serde_json::from_str(&text).map_err(|_| self.bad("bad number"))?
            }
            _ => Value::String(text),
        })
    }

    /// A double-quoted JSON string.
    fn quoted(&mut self) -> Result<Value, BadCondition> {
        let bytes = self.s.as_bytes();
        let start = self.i;
        let mut j = self.i + 1;
        while j < bytes.len() && bytes[j] != b'"' {
            j += if bytes[j] == b'\\' { 2 } else { 1 };
        }
        if j >= bytes.len() {
            return Err(self.bad("unclosed quote"));
        }
        let value: String =
            serde_json::from_str(&self.s[start..=j]).map_err(|_| self.bad("bad string"))?;
        self.i = j + 1;
        Ok(Value::String(value))
    }

    fn values(&mut self) -> Result<Vec<Value>, BadCondition> {
        self.take("(")?;
        let mut out = vec![self.value()?];
        while self.byte() == Some(b',') {
            self.i += 1;
            out.push(self.value()?);
        }
        self.take(")")?;
        Ok(out)
    }

    fn operand(&mut self, inner: bool) -> Result<Operand, BadCondition> {
        self.spaces();
        let rest = self.rest();
        if rest.starts_with("today")
            && !rest[5..]
                .bytes()
                .next()
                .is_some_and(|ch| is_name_char(ch) || ch == b'.')
        {
            self.i += 5;
            return Ok(Operand::Today(self.offset()?));
        }
        if self.byte() == Some(b'"') {
            let value = self.quoted()?;
            self.spaces();
            return literal(value, true).ok_or_else(|| self.bad("bad literal"));
        }
        let token_len = rest
            .bytes()
            .take_while(|ch| !ch.is_ascii_whitespace() && !matches!(ch, b',' | b'(' | b')'))
            .count();
        if token_len > 0 && !is_name_start(rest.as_bytes()[0]) {
            let token = rest[..token_len].to_owned();
            self.i += token_len;
            return literal(Value::String(token), false).ok_or_else(|| self.bad("bad literal"));
        }
        let key = self.path(false)?;
        let at = self.i;
        self.spaces();
        let (via, key) = if self.arrow(at, inner)? {
            (Some(key), self.path(false)?)
        } else {
            self.i = at;
            (None, key)
        };
        Ok(Operand::Field {
            via,
            key,
            offset: self.offset()?,
        })
    }

    fn offset(&mut self) -> Result<Option<Offset>, BadCondition> {
        self.spaces();
        let sign = match self.byte() {
            Some(b'+') => 1,
            Some(b'-') => -1,
            _ => return Ok(None),
        };
        self.i += 1;
        self.spaces();
        let digits = self.rest().bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 4 {
            return Err(self.bad("an amount is 0 to 9999"));
        }
        let amount: i64 = self.rest()[..digits].parse().expect("digits");
        self.i += digits;
        if self.byte() != Some(b' ') {
            return Err(self.bad("expected a unit"));
        }
        self.spaces();
        let letters = self
            .rest()
            .bytes()
            .take_while(u8::is_ascii_lowercase)
            .count();
        let unit = Unit::of(&self.rest()[..letters]).ok_or_else(|| self.bad("bad unit"))?;
        self.i += letters;
        Ok(Some(Offset {
            amount: sign * amount,
            unit,
        }))
    }
}

/// A literal operand: a number (unquoted), or a date or datetime.
fn literal(value: Value, quoted: bool) -> Option<Operand> {
    let Value::String(text) = value else {
        return None;
    };
    if !quoted && is_json_number(&text) {
        return Some(Operand::Literal(serde_json::from_str(&text).ok()?));
    }
    (read_day(&text).is_some() || read_moment(&text).is_some())
        .then_some(Operand::Literal(Value::String(text)))
}

/// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`
fn is_json_number(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'-'));
    let digits = |i: &mut usize| {
        let start = *i;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        *i - start
    };
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            digits(&mut i);
        }
        _ => return false,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if digits(&mut i) == 0 {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if digits(&mut i) == 0 {
            return false;
        }
    }
    i == b.len()
}

// ---------- Values ----------

/// A `YYYY-MM-DD` date that exists.
pub fn read_day(text: &str) -> Option<Date> {
    let b = text.as_bytes();
    let shape = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, ch)| i == 4 || i == 7 || ch.is_ascii_digit());
    if !shape {
        return None;
    }
    let year: i32 = text[0..4].parse().ok()?;
    let month = Month::try_from(text[5..7].parse::<u8>().ok()?).ok()?;
    let day: u8 = text[8..10].parse().ok()?;
    Date::from_calendar_date(year, month, day).ok()
}

/// An RFC 3339 `date-time`, with `Z` or an offset.
pub fn read_moment(text: &str) -> Option<OffsetDateTime> {
    if text.len() < 20 {
        return None;
    }
    OffsetDateTime::parse(text, &Rfc3339).ok()
}

/// What a value is compared as.
#[derive(Clone, Copy, Debug)]
enum Point {
    Number(f64, Option<i128>),
    Day(Date),
    Moment(OffsetDateTime),
}

fn point(value: &Value) -> Option<Point> {
    match value {
        Value::Number(n) => Some(Point::Number(n.as_f64()?, integer(n))),
        Value::String(text) => read_day(text)
            .map(Point::Day)
            .or_else(|| read_moment(text).map(Point::Moment)),
        _ => None,
    }
}

fn integer(n: &Number) -> Option<i128> {
    n.as_i64()
        .map(i128::from)
        .or_else(|| n.as_u64().map(i128::from))
}

/// Whether two JSON values are equal as `uniqueItems` compares them:
/// numbers by value, and values of different JSON types never.
pub fn json_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (integer(x), integer(y)) {
            (Some(x), Some(y)) => x == y,
            _ => x.as_f64() == y.as_f64(),
        },
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| json_equal(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(key, v)| y.get(key).is_some_and(|w| json_equal(v, w)))
        }
        _ => a == b,
    }
}

/// Given: present, and not `null`, an empty list or an empty string.
fn given(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::String(text)) => !text.is_empty(),
        Some(_) => true,
    }
}

/// The values at a path's end: `None` where a step isn't there.
fn walk<'v>(record: &'v Value, path: &Path) -> Vec<Option<&'v Value>> {
    let mut current = vec![Some(record)];
    for (name, list) in &path.0 {
        let mut next = Vec::new();
        for value in current {
            let Some(child) = value.and_then(Value::as_object).and_then(|o| o.get(name)) else {
                next.push(None);
                continue;
            };
            if *list {
                match child {
                    Value::Array(items) if !items.is_empty() => next.extend(items.iter().map(Some)),
                    _ => next.push(None),
                }
            } else {
                next.push(Some(child));
            }
        }
        current = next;
    }
    current
}

// ---------- Results ----------

/// A record's result, or one condition's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    In,
    Out,
    Unknown,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::In => "in",
            Outcome::Out => "out",
            Outcome::Unknown => "unknown",
        }
    }

    fn not(self) -> Outcome {
        match self {
            Outcome::In => Outcome::Out,
            Outcome::Out => Outcome::In,
            Outcome::Unknown => Outcome::Unknown,
        }
    }
}

/// All of them: out if any is out, else unknown if any is unknown, else in.
fn all_of(results: impl IntoIterator<Item = Outcome>) -> Outcome {
    let mut unknown = false;
    for result in results {
        match result {
            Outcome::Out => return Outcome::Out,
            Outcome::Unknown => unknown = true,
            Outcome::In => {}
        }
    }
    if unknown {
        Outcome::Unknown
    } else {
        Outcome::In
    }
}

/// Any of them: in if any is in, else unknown if any is unknown, else out.
fn any_of(results: impl IntoIterator<Item = Outcome>) -> Outcome {
    let mut unknown = false;
    for result in results {
        match result {
            Outcome::In => return Outcome::In,
            Outcome::Unknown => unknown = true,
            Outcome::Out => {}
        }
    }
    if unknown {
        Outcome::Unknown
    } else {
        Outcome::Out
    }
}

fn holds(yes: bool) -> Outcome {
    if yes {
        Outcome::In
    } else {
        Outcome::Out
    }
}

/// The organization's time zone, from the IANA database bundled here.
#[derive(Clone, Debug)]
pub struct Zone {
    tz: jiff::tz::TimeZone,
    name: String,
}

impl Zone {
    /// The zone with this IANA name, such as `America/Los_Angeles`.
    pub fn named(name: &str) -> Result<Zone, String> {
        jiff::tz::db()
            .get(name)
            .map(|tz| Zone {
                tz,
                name: name.to_owned(),
            })
            .map_err(|_| format!("{name} isn't an IANA time zone"))
    }

    /// The zone's IANA name, as given.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The organization's day at `now`, for a caller that reads the clock:
    /// an as-of day for [`Filter::evaluate`].
    pub fn day_at(&self, now: crate::time::Instant) -> Option<Date> {
        self.day_of(now.offset_date_time())
    }

    /// The day on which `moment` falls in this zone.
    pub fn day_of(&self, moment: OffsetDateTime) -> Option<Date> {
        let stamp = jiff::Timestamp::from_second(moment.unix_timestamp()).ok()?;
        let date = stamp.to_zoned_datetime(self.tz.clone()).date();
        let month = Month::try_from(u8::try_from(date.month()).ok()?).ok()?;
        Date::from_calendar_date(
            i32::from(date.year()),
            month,
            u8::try_from(date.day()).ok()?,
        )
        .ok()
    }
}

/// A day moved by a calendar offset: a month is the same date that many
/// months away, or that month's last day; a year is twelve months. `None`
/// outside the years 0001 to 9999.
fn shift_day(day: Date, offset: Offset) -> Option<Date> {
    let shifted = match offset.unit {
        Unit::Days => day.checked_add(Duration::days(offset.amount))?,
        Unit::Weeks => day.checked_add(Duration::days(7 * offset.amount))?,
        Unit::Months | Unit::Years => {
            let months = if offset.unit == Unit::Years {
                12 * offset.amount
            } else {
                offset.amount
            };
            let total = i64::from(day.year()) * 12 + i64::from(u8::from(day.month())) - 1 + months;
            let year = i32::try_from(total.div_euclid(12)).ok()?;
            let month = Month::try_from(u8::try_from(total.rem_euclid(12) + 1).ok()?).ok()?;
            let last = time::util::days_in_month(month, year);
            Date::from_calendar_date(year, month, day.day().min(last)).ok()?
        }
        Unit::Hours | Unit::Minutes => return None,
    };
    (1..=9999).contains(&shifted.year()).then_some(shifted)
}

/// One record's result: its `kind:key`, the outcome, and the position in
/// `where` of the condition that decided it (none when it is in).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub record: String,
    pub outcome: Outcome,
    pub condition: Option<usize>,
}

/// A filter: the records' `$type`, and its conditions with their text.
#[derive(Clone, Debug)]
pub struct Filter {
    pub type_: String,
    pub conditions: Vec<(String, Condition)>,
}

impl Filter {
    /// Reads a filter's JSON (`common.filter`), parsing every condition.
    /// The error names the first condition that doesn't parse.
    pub fn from_json(filter: &Value) -> Result<Filter, String> {
        let type_ = filter
            .get("type")
            .and_then(Value::as_str)
            .ok_or("a filter needs type")?
            .to_owned();
        let mut conditions = Vec::new();
        match filter.get("where") {
            None => {}
            Some(Value::Array(items)) => {
                for (index, item) in items.iter().enumerate() {
                    let text = item
                        .as_str()
                        .ok_or_else(|| format!("where[{index}] isn't a string"))?;
                    let condition =
                        parse(text).map_err(|e| format!("where[{index}]: {e} in `{text}`"))?;
                    conditions.push((text.to_owned(), condition));
                }
            }
            Some(_) => return Err("where must be a list of conditions".to_owned()),
        }
        Ok(Filter { type_, conditions })
    }

    /// Each record of the filter's type, in `kind:key` order, with its
    /// result. `records` holds every input, by `kind:key`, the ones `->`
    /// may reach included.
    pub fn evaluate(
        &self,
        records: &BTreeMap<String, Value>,
        as_of: Date,
        zone: &Zone,
    ) -> Vec<Decision> {
        let context = Context {
            records,
            today: as_of,
            zone,
        };
        records
            .iter()
            .filter(|(_, record)| {
                record.get("$type").and_then(Value::as_str) == Some(self.type_.as_str())
            })
            .map(|(key, record)| {
                let results: Vec<Outcome> = self
                    .conditions
                    .iter()
                    .map(|(_, condition)| context.condition(condition, record))
                    .collect();
                let outcome = all_of(results.iter().copied());
                let condition = (outcome != Outcome::In)
                    .then(|| results.iter().position(|r| *r == outcome))
                    .flatten();
                Decision {
                    record: key.clone(),
                    outcome,
                    condition,
                }
            })
            .collect()
    }
}

struct Context<'a> {
    records: &'a BTreeMap<String, Value>,
    today: Date,
    zone: &'a Zone,
}

/// A `kind:key` reference without `#part`.
fn is_reference(text: &str) -> bool {
    let Some((kind, key)) = text.split_once(':') else {
        return false;
    };
    kind.starts_with(|ch: char| ch.is_ascii_lowercase())
        && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        && !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Context<'_> {
    fn target(&self, value: &Value) -> Option<&Value> {
        let text = value.as_str().filter(|text| is_reference(text))?;
        self.records.get(text)
    }

    /// The test at each of the path's values, joined as `any_of` joins
    /// them; a value that isn't given is unknown.
    fn each(&self, record: &Value, path: &Path, test: impl Fn(&Value) -> Outcome) -> Outcome {
        any_of(walk(record, path).into_iter().map(|value| match value {
            Some(value) if given(Some(value)) => test(value),
            _ => Outcome::Unknown,
        }))
    }

    fn condition(&self, condition: &Condition, record: &Value) -> Outcome {
        match condition {
            Condition::Not(inner) => self.condition(inner, record).not(),
            Condition::AnyOf(inner) => any_of(inner.iter().map(|c| self.condition(c, record))),
            Condition::Follow(path, inner) => {
                self.each(record, path, |value| match self.target(value) {
                    Some(target) => all_of(inner.iter().map(|c| self.condition(c, target))),
                    None => Outcome::Unknown,
                })
            }
            Condition::Test(path, test) => self.test(record, path, test),
        }
    }

    fn test(&self, record: &Value, path: &Path, test: &Test) -> Outcome {
        match test {
            Test::Given => holds(walk(record, path).into_iter().any(given)),
            Test::Equals(v) => self.each(record, path, |value| holds(json_equal(value, v))),
            Test::In(vs) => self.each(record, path, |value| {
                holds(vs.iter().any(|v| json_equal(value, v)))
            }),
            Test::Contains(v) => self.each(record, path, |value| {
                contains(value, std::slice::from_ref(v))
            }),
            Test::ContainsAny(vs) => self.each(record, path, |value| contains(value, vs)),
            Test::Under(key) => self.each(record, path, |value| match value {
                Value::Array(items) => any_of(items.iter().map(|item| under(item, key))),
                _ => under(value, key),
            }),
            Test::Compare(compare, operand) => match self.operand(operand, record) {
                None => Outcome::Unknown,
                Some((right, offset)) => self.each(record, path, |value| {
                    self.compare(value, *compare, right, offset)
                }),
            },
        }
    }

    /// The right side, read, with its offset; `None` when it isn't given or
    /// can't be read.
    fn operand(&self, operand: &Operand, record: &Value) -> Option<(Point, Option<Offset>)> {
        match operand {
            Operand::Today(offset) => Some((Point::Day(self.today), *offset)),
            Operand::Literal(value) => Some((point(value)?, None)),
            Operand::Field { via, key, offset } => {
                let source = match via {
                    None => record,
                    Some(via) => {
                        let reference = walk(record, via).into_iter().next().flatten();
                        if !given(reference) {
                            return None;
                        }
                        self.target(reference?)?
                    }
                };
                let value = walk(source, key).into_iter().next().flatten();
                if !given(value) {
                    return None;
                }
                Some((point(value?)?, *offset))
            }
        }
    }

    fn compare(
        &self,
        value: &Value,
        compare: Compare,
        right: Point,
        offset: Option<Offset>,
    ) -> Outcome {
        let Some(left) = point(value) else {
            return Outcome::Unknown;
        };
        let ordering = match offset {
            Some(offset) if offset.unit.is_clock() => match (left, right) {
                (Point::Moment(l), Point::Moment(r)) => {
                    let shift = match offset.unit {
                        Unit::Hours => Duration::hours(offset.amount),
                        _ => Duration::minutes(offset.amount),
                    };
                    r.checked_add(shift).map(|r| l.cmp(&r))
                }
                _ => None,
            },
            Some(offset) => match (self.as_day(left), self.as_day(right)) {
                (Some(l), Some(r)) => shift_day(r, offset).map(|r| l.cmp(&r)),
                _ => None,
            },
            None => match (left, right) {
                (Point::Number(l, li), Point::Number(r, ri)) => match (li, ri) {
                    (Some(l), Some(r)) => Some(l.cmp(&r)),
                    _ => l.partial_cmp(&r),
                },
                (Point::Number(..), _) | (_, Point::Number(..)) => None,
                (Point::Moment(l), Point::Moment(r)) => Some(l.cmp(&r)),
                (l, r) => match (self.as_day(l), self.as_day(r)) {
                    (Some(l), Some(r)) => Some(l.cmp(&r)),
                    _ => None,
                },
            },
        };
        let Some(ordering) = ordering else {
            return Outcome::Unknown;
        };
        holds(match compare {
            Compare::Before => ordering == Ordering::Less,
            Compare::NotAfter => ordering != Ordering::Greater,
            Compare::After => ordering == Ordering::Greater,
            Compare::NotBefore => ordering != Ordering::Less,
        })
    }

    /// A day, or a moment as the organization's day; `None` for a number.
    fn as_day(&self, point: Point) -> Option<Date> {
        match point {
            Point::Day(day) => Some(day),
            Point::Moment(moment) => self.zone.day_of(moment),
            Point::Number(..) => None,
        }
    }
}

fn contains(value: &Value, wanted: &[Value]) -> Outcome {
    match value {
        Value::Array(items) => holds(
            items
                .iter()
                .any(|item| wanted.iter().any(|w| json_equal(item, w))),
        ),
        _ => Outcome::Unknown,
    }
}

fn under(value: &Value, key: &Value) -> Outcome {
    match (value, key) {
        (Value::String(value), Value::String(key)) => holds(
            value == key
                || value
                    .strip_prefix(key.as_str())
                    .is_some_and(|rest| rest.starts_with('.')),
        ),
        _ => Outcome::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_the_grammar() {
        assert_eq!(
            parse("person -> (status = terminated, end_date before today - 1 day)").unwrap(),
            Condition::Follow(
                Path(vec![("person".into(), false)]),
                vec![
                    Condition::Test(
                        Path(vec![("status".into(), false)]),
                        Test::Equals(json!("terminated"))
                    ),
                    Condition::Test(
                        Path(vec![("end_date".into(), false)]),
                        Test::Compare(
                            Compare::Before,
                            Operand::Today(Some(Offset {
                                amount: -1,
                                unit: Unit::Days
                            }))
                        )
                    ),
                ]
            )
        );
        for bad in [
            "status =",
            "a = 'x'",
            "a = null",
            "a in(x)",
            "any_of (a)",
            "a before today - 10000 days",
            "a before today - 3 fortnights",
            "a -> (b -> (c))",
            "a->(b)",
            "a before \"7\"",
            "a before 2026-02-30",
            "",
        ] {
            assert!(parse(bad).is_err(), "{bad} should not parse");
        }
        assert!(parse("a contains any(x)").is_err());
        assert_eq!(
            parse("tags contains \"any\"").unwrap(),
            Condition::Test(
                Path(vec![("tags".into(), false)]),
                Test::Contains(json!("any"))
            )
        );
    }

    #[test]
    fn months_clamp_to_the_month_end() {
        let day = |text| read_day(text).unwrap();
        let months = |n| Offset {
            amount: n,
            unit: Unit::Months,
        };
        assert_eq!(
            shift_day(day("2026-03-31"), months(-1)),
            Some(day("2026-02-28"))
        );
        assert_eq!(
            shift_day(day("2028-02-29"), months(-12)),
            Some(day("2027-02-28"))
        );
        assert_eq!(
            shift_day(day("2026-01-31"), months(13)),
            Some(day("2027-02-28"))
        );
        assert_eq!(shift_day(day("0001-01-01"), months(-1)), None);
    }
}
