//! What a dapp says about its own methods, so that a client can offer them
//! without knowing the dapp. `neptune-defi-wallet` describes its own methods the
//! same way, for the screens that clients draw.
//!
//! A dapp registers a [`Method`] for each of its operations. From these alone a
//! client reads the parameters that the user typed and shows the result. All of it
//! is in the dapp's words, so it is checked when it is registered, and a result
//! loses its control characters before the user sees it.

use std::collections::HashMap;
use std::collections::HashSet;

use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use serde_json::Map;
use serde_json::Value;
use tasm_lib::prelude::Digest;

use super::api;
use super::build::Recipient;

/// The most methods that one dapp may register.
const MAX_METHODS: usize = 100;

/// The most parameters that a method may have, and the most fields that a row of
/// its result may, counting those of the lists inside it.
const MAX_FIELDS: usize = 20;

/// The longest name of a method or of a field.
const MAX_NAME: usize = 64;

/// The most characters in a unit.
const MAX_UNIT: usize = 8;

/// The most characters of a dapp's text that the user is shown.
const MAX_TEXT: usize = 200;

/// The type of a parameter, or of a field of a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FieldType {
    /// A string that counts nau, which the user reads and types in coins.
    Amount,

    /// An address, as a string.
    Address,

    /// An integer of at least 0 and below 2^64.
    Integer,

    /// Any other string.
    Text,

    /// A [`Timestamp`], which the user reads as a date. It is shown, never typed.
    Date,

    /// A [`Digest`], which the user reads and types in hex.
    Hash,

    /// `true` or `false`.
    Boolean,

    /// A percentage, as a JSON number: 12.5 is 12.5%. It is shown, never typed.
    Percent,

    /// A list of objects with these fields, none of which is a list itself.
    Rows(Vec<Field>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Field {
    /// The field's name. That of a result's field may be a path, names joined by
    /// dots, which reaches into objects: `status.state` is the field `state` of
    /// the field `status`.
    pub name: String,

    #[serde(rename = "type")]
    pub field_type: FieldType,

    /// Whether a parameter may be left out, which it is if the user types
    /// nothing. A result's field is not shown if it is absent or null, whether
    /// or not it is optional.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,

    /// The coin that an amount counts, such as `vNPT`, which a client shows
    /// beside the field's name. Only an amount has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

impl Field {
    pub fn new(name: &str, field_type: FieldType) -> Self {
        Self {
            name: name.to_owned(),
            field_type,
            optional: false,
            unit: None,
        }
    }

    /// The field, an amount, counting the coin `unit`.
    pub fn of(self, unit: &str) -> Self {
        Self {
            unit: Some(unit.to_owned()),
            ..self
        }
    }

    /// The field's name as the user reads it, with its unit if it has one, as in
    /// "available (vNPT)".
    pub fn label(&self) -> String {
        match &self.unit {
            Some(unit) => format!("{} ({unit})", words(&self.name)),
            None => words(&self.name),
        }
    }

    pub fn optional(name: &str, field_type: FieldType) -> Self {
        Self {
            optional: true,
            ..Self::new(name, field_type)
        }
    }
}

/// What a method returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MethodResult {
    /// An [`Asked`](api::Asked), the transaction that the dapp asked for.
    Transaction,

    /// One object with these fields.
    Record(Vec<Field>),

    /// A list of objects with these fields. A field may be null, or absent.
    Rows(Vec<Field>),

    /// A curve: a list of points, objects whose first field is the horizontal
    /// coordinate and whose second is the vertical one, in the order of the
    /// first. A client draws it as a chart, or lists the points.
    Curve(Vec<Field>),
}

/// Where a client shows a method that only reads and takes no parameters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Shown {
    /// As an action, which the user starts.
    #[default]
    Action,

    /// Its result, above the actions, as the screen opens.
    Above,

    /// Its result, below the actions, as the screen opens.
    Below,
}

impl Shown {
    fn is_action(&self) -> bool {
        *self == Shown::Action
    }
}

/// One of a dapp's own methods, which the user's client calls with
/// `defi_askDapp`, or one of `neptune-defi-wallet`'s, which it calls directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Method {
    pub name: String,

    /// What the method does, in one line.
    pub help: String,

    /// The parameters, which the method takes as an object.
    #[serde(default)]
    pub params: Vec<Field>,

    pub result: MethodResult,

    /// Whether the method asks for no transaction. While the dapp is always
    /// allowed, `defi_askDapp` takes the password for all other methods.
    #[serde(default)]
    pub only_reads: bool,

    /// The method of the same dapp that says what this one would do, which a
    /// client shows for the user to confirm before calling this one. It only
    /// reads, takes the same parameters, and answers a [`MethodResult::Record`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,

    /// Where a client shows the method. Only a method that only reads and takes
    /// no parameters is shown otherwise than as an action. A dapp that places
    /// none of its methods has its first such method shown above the actions.
    #[serde(default, skip_serializing_if = "Shown::is_action")]
    pub shown: Shown,
}

/// What the user typed for one parameter: text, or, for a parameter of type
/// [`Rows`](FieldType::Rows), the text typed for each field of each row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Typed {
    Text(String),
    Rows(Vec<HashMap<String, String>>),
}

impl Method {
    /// The method's name and parameters, as the user types them.
    pub fn usage(&self) -> String {
        let params = self.params.iter().map(|param| match &param.unit {
            Some(unit) => format!(" <{} in {unit}>", param.name),
            None => format!(" <{}>", param.name),
        });
        [self.name.clone()].into_iter().chain(params).collect()
    }

    /// The parameters that the user typed, by name, as the method takes them. An
    /// optional parameter typed as nothing is left out.
    pub fn read(&self, typed: &HashMap<String, Typed>, network: Network) -> Result<Value, String> {
        read_fields(&self.params, typed, network).map(Value::Object)
    }

    /// The parameters that the user typed, in order, as the method takes them.
    pub fn read_in_order(&self, typed: &[String], network: Network) -> Result<Value, String> {
        if typed.len() != self.params.len() {
            return Err(format!("usage: {}", self.usage()));
        }
        let names = self.params.iter().map(|param| param.name.clone());
        let typed = names.zip(typed.iter().cloned().map(Typed::Text)).collect();
        self.read(&typed, network)
    }

    /// The parameters that a client fills in for the user, which the user may
    /// change. A parameter named `account` is the account `account` that the
    /// user selected, and one with the name of a field of `row`, the row that
    /// the user selected, takes that field's value.
    pub fn filled(&self, account: u32, row: Option<&Map<String, Value>>) -> HashMap<String, Typed> {
        let mut typed = HashMap::new();
        for param in &self.params {
            let value = match param.name.as_str() {
                "account" => Some(account.to_string()),
                name => row
                    .and_then(|row| row.get(name))
                    .and_then(|value| shown(&param.field_type, value)),
            };
            if let Some(value) = value {
                typed.insert(param.name.clone(), Typed::Text(value));
            }
        }
        typed
    }

    /// Check that the method can be offered to the user, and make its help fit to
    /// be shown.
    fn check(&mut self) -> Result<(), String> {
        let fields = match &self.result {
            MethodResult::Transaction if self.only_reads => {
                return Err(format!(
                    "the method {} asks for a transaction, so it does not only read",
                    plain(&self.name)
                ))
            }
            MethodResult::Transaction => &vec![],
            MethodResult::Record(fields) | MethodResult::Rows(fields) => fields,
            MethodResult::Curve(fields) => {
                let is_number = |field: Option<&Field>| {
                    field.is_some_and(|field| {
                        matches!(
                            field.field_type,
                            FieldType::Percent | FieldType::Amount | FieldType::Integer
                        )
                    })
                };
                if !is_number(fields.first()) || !is_number(fields.get(1)) {
                    return Err(format!(
                        "the curve of {} has no two numbers first",
                        plain(&self.name)
                    ));
                }
                fields
            }
        };
        if self.shown != Shown::Action && !(self.only_reads && self.params.is_empty()) {
            return Err(format!(
                "the method {} is shown with the screen, but takes parameters or asks \
                 for a transaction",
                plain(&self.name)
            ));
        }
        check_names([&self.name], false)?;
        for (fields, are_results) in [(&self.params, false), (fields, true)] {
            let inner = fields.iter().map(|field| match &field.field_type {
                FieldType::Rows(fields) => fields.len(),
                _ => 0,
            });
            if fields.len() + inner.sum::<usize>() > MAX_FIELDS {
                return Err(format!(
                    "the method {} has more than {MAX_FIELDS} parameters or fields",
                    self.name
                ));
            }
            check_fields(fields, are_results)?;
        }
        self.help = plain(&self.help);
        Ok(())
    }
}

/// Check that `fields`, a method's parameters or the fields of its result, as
/// `are_results` says, can be typed or shown.
fn check_fields(fields: &[Field], are_results: bool) -> Result<(), String> {
    check_names(fields.iter().map(|field| &field.name), are_results)?;
    for field in fields {
        if let Some(unit) = &field.unit {
            let is_unit = (1..=MAX_UNIT).contains(&unit.len())
                && unit.bytes().all(|byte| byte.is_ascii_alphanumeric());
            if field.field_type != FieldType::Amount || !is_unit {
                return Err(format!(
                    "the unit of {} is not 1 to {MAX_UNIT} letters and digits of an amount",
                    field.name
                ));
            }
        }
        match &field.field_type {
            FieldType::Date | FieldType::Percent if !are_results => {
                return Err(format!(
                    "the parameter {} is shown, never typed",
                    field.name
                ))
            }
            FieldType::Rows(inner) => {
                if inner
                    .iter()
                    .any(|inner| matches!(inner.field_type, FieldType::Rows(_)))
                {
                    return Err(format!(
                        "the field {} has lists inside its rows",
                        field.name
                    ));
                }
                check_fields(inner, are_results)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// The methods `methods` as a client can offer them, or why it cannot.
pub fn checked(mut methods: Vec<Method>) -> Result<Vec<Method>, String> {
    if methods.len() > MAX_METHODS {
        return Err(format!("there are more than {MAX_METHODS} methods"));
    }
    for method in &mut methods {
        method.check()?;
    }
    check_names(methods.iter().map(|method| &method.name), false)?;
    for method in &methods {
        let Some(name) = &method.preview else {
            continue;
        };
        let previews = methods.iter().any(|preview| {
            preview.name == *name
                && preview.only_reads
                && preview.params == method.params
                && matches!(preview.result, MethodResult::Record(_))
        });
        if !previews {
            return Err(format!(
                "the preview of {} is not a method that only reads, takes the same \
                 parameters, and answers a record",
                method.name
            ));
        }
    }
    Ok(methods)
}

/// Check that `names` are distinct, and each fit to be typed and shown. A name
/// may be a path, names joined by dots, if and only if `paths`.
fn check_names<'a>(names: impl IntoIterator<Item = &'a String>, paths: bool) -> Result<(), String> {
    let is_name = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    let mut seen = HashSet::new();
    for name in names {
        let is_name = name.len() <= MAX_NAME
            && match paths {
                true => name.split('.').all(is_name),
                false => is_name(name),
            };
        if !is_name {
            return Err(format!(
                "a method's or field's name has 1 to {MAX_NAME} letters, digits and \
                 underscores, unlike {}",
                plain(name)
            ));
        }
        if !seen.insert(name) {
            return Err(format!("the name {name} is there twice"));
        }
    }
    Ok(())
}

/// The parameters `fields` from what the user typed, `typed`.
fn read_fields(
    fields: &[Field],
    typed: &HashMap<String, Typed>,
    network: Network,
) -> Result<Map<String, Value>, String> {
    if let Some(name) = typed
        .keys()
        .find(|name| !fields.iter().any(|field| field.name == **name))
    {
        return Err(format!("there is no parameter {}", plain(name)));
    }
    let mut params = Map::new();
    for field in fields {
        let typed = typed.get(&field.name);
        let is_blank = match typed {
            None => true,
            Some(Typed::Text(text)) => text.is_empty(),
            Some(Typed::Rows(_)) => false,
        };
        if is_blank && field.optional {
            continue;
        }
        // A parameter that is not optional needs something typed, so that an
        // empty field is no empty address, say.
        if is_blank && typed.is_some() {
            return Err(format!("{}: nothing typed", words(&field.name)));
        }
        let value = match (&field.field_type, typed) {
            (_, None) => Err("missing".to_owned()),
            (FieldType::Rows(fields), Some(Typed::Rows(rows))) => rows
                .iter()
                .map(|row| {
                    let row = row
                        .iter()
                        .map(|(name, text)| (name.clone(), Typed::Text(text.clone())))
                        .collect();
                    read_fields(fields, &row, network).map(Value::Object)
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array),
            (field_type, Some(Typed::Text(text))) => read_one(field_type, text, network),
            (_, Some(Typed::Rows(_))) => Err("takes text, not rows".to_owned()),
        };
        let value = value.map_err(|error| format!("{}: {error}", field.name))?;
        params.insert(field.name.clone(), value);
    }
    Ok(params)
}

/// The value of type `field_type` that the user typed as `typed`.
fn read_one(field_type: &FieldType, typed: &str, network: Network) -> Result<Value, String> {
    match field_type {
        FieldType::Amount => {
            api::parse_amount(typed).map(|amount| json!(RpcNativeCurrencyAmount::from(amount)))
        }
        FieldType::Address => Recipient::parse(typed, network).map(|_| json!(typed)),
        FieldType::Integer => typed
            .parse::<u64>()
            .map(|integer| json!(integer))
            .map_err(|error| error.to_string()),
        FieldType::Text => Ok(json!(typed)),
        FieldType::Hash => Digest::try_from_hex(typed)
            .map(|digest| json!(digest))
            .map_err(|error| error.to_string()),
        FieldType::Boolean => typed
            .parse::<bool>()
            .map(|boolean| json!(boolean))
            .map_err(|_| "neither true nor false".to_owned()),
        FieldType::Date | FieldType::Percent | FieldType::Rows(_) => {
            Err("is not typed as text".to_owned())
        }
    }
}

/// `value`, of type `field_type`, as text for the user; none if it is not of that
/// type, or is a list.
fn shown(field_type: &FieldType, value: &Value) -> Option<String> {
    match field_type {
        FieldType::Amount => serde_json::from_value::<RpcNativeCurrencyAmount>(value.clone())
            .ok()
            .map(|amount| api::rounded(NativeCurrencyAmount::from(amount))),
        FieldType::Address => value.as_str().map(printable),
        FieldType::Integer => value.as_u64().map(|integer| integer.to_string()),
        FieldType::Text => value.as_str().map(plain),
        FieldType::Date => serde_json::from_value::<Timestamp>(value.clone())
            .ok()
            .map(to_the_minute),
        FieldType::Hash => serde_json::from_value::<Digest>(value.clone())
            .ok()
            .map(|digest| digest.to_hex()),
        FieldType::Boolean => value.as_bool().map(|boolean| boolean.to_string()),
        FieldType::Percent => value.as_f64().map(|percent| format!("{percent:.2}%")),
        FieldType::Rows(_) => None,
    }
}

/// `value`, of type `field_type`, as a number to draw: coins for an amount. None
/// if it is no number.
fn number(field_type: &FieldType, value: &Value) -> Option<f64> {
    match field_type {
        FieldType::Amount => serde_json::from_value::<RpcNativeCurrencyAmount>(value.clone())
            .ok()
            .map(|amount| {
                let coin = NativeCurrencyAmount::coins(1).to_nau() as f64;
                NativeCurrencyAmount::from(amount).to_nau() as f64 / coin
            }),
        FieldType::Integer => value.as_u64().map(|integer| integer as f64),
        FieldType::Percent => value.as_f64(),
        _ => None,
    }
}

/// `number`, a value of `field`, as a chart's axis labels it: without trailing
/// zeros, and with its unit or percent sign.
fn tick_label(field: &Field, number: f64) -> String {
    // A tick just below zero is labelled 0, not -0.
    let number = match number.abs() < 0.005 {
        true => 0.0,
        false => number,
    };
    let digits = format!("{number:.2}");
    let digits = digits.trim_end_matches('0').trim_end_matches('.');
    match (&field.field_type, &field.unit) {
        (FieldType::Percent, _) => format!("{digits}%"),
        (_, Some(unit)) => format!("{digits} {unit}"),
        _ => digits.to_owned(),
    }
}

/// The smallest round number, 1, 2, 2.5 or 5 times a power of ten, that is at
/// least `at_least`, which is positive.
fn round_step(at_least: f64) -> f64 {
    let power = 10f64.powf(at_least.log10().floor());
    [1.0, 2.0, 2.5, 5.0, 10.0]
        .into_iter()
        .map(|mantissa| mantissa * power)
        .find(|step| *step >= at_least * (1.0 - 1e-9))
        .unwrap_or(10.0 * power)
}

/// The eighths of a character cell, filled from the bottom.
const EIGHTHS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// The rows of a chart, `height` rows high and about `width` columns wide, of the
/// curve `result`, whose fields are `fields`: from its first point on, the
/// straight lines between its points. Both axes are labelled at round numbers, as many as
/// fit. None if there are no points.
pub fn chart(
    fields: &[Field],
    result: &Value,
    width: usize,
    height: usize,
) -> Result<Vec<String>, String> {
    let (Some(x_field), Some(y_field)) = (fields.first(), fields.get(1)) else {
        return Err(malformed());
    };
    let points = result.as_array().ok_or_else(malformed)?;
    let points: Vec<(f64, f64)> = points
        .iter()
        .map(|point| {
            let (x, y) = (point.get(&x_field.name)?, point.get(&y_field.name)?);
            Some((
                number(&x_field.field_type, x)?,
                number(&y_field.field_type, y)?,
            ))
        })
        .collect::<Option<_>>()
        .ok_or_else(malformed)?;
    let (Some(first), Some(last)) = (points.first(), points.last()) else {
        return Ok(vec![]);
    };
    let height = height.max(2);

    // The vertical axis runs from 0 to a round number, labelled every few rows
    // at multiples of a round step; of the ways to divide the rows, the one that
    // ends lowest above the highest point.
    let y_top = points.iter().map(|point| point.1).fold(0.0, f64::max);
    let y_top = if y_top > 0.0 { y_top } else { 1.0 };
    let divisions = [4, 2, 1]
        .into_iter()
        .filter(|divisions| height.is_multiple_of(*divisions));
    let (y_step, divisions) = divisions
        .map(|divisions| (round_step(y_top / divisions as f64), divisions))
        .min_by(|a, b| (a.0 * a.1 as f64).total_cmp(&(b.0 * b.1 as f64)))
        .unwrap_or((y_top, 1));
    let y_max = y_step * divisions as f64;
    let rows_per_tick = height / divisions;
    let margin = (1..=divisions)
        .map(|tick| tick_label(y_field, y_step * tick as f64).chars().count())
        .max()
        .unwrap_or(1);
    let columns = width.saturating_sub(margin + 2).max(10);

    // The horizontal axis runs a tenth of the curve's span past either end, so
    // that the first rise and the last step are seen.
    let pad = match last.0 - first.0 {
        span if span > 0.0 => span / 10.0,
        _ => (first.0.abs() / 10.0).max(1.0),
    };
    let (start, span) = (first.0 - pad, last.0 - first.0 + 2.0 * pad);
    let column = |x: f64| (((x - start) / span) * (columns - 1) as f64).round() as usize;

    // The curve's height in each column, in eighths of a cell: none before the
    // first point, then on the straight line between the points on either
    // side, then the last point's. The chart is too coarse to show each step,
    // so it shows the slope.
    let eighths = |y: f64| y / y_max * (height * 8) as f64;
    let mut levels = vec![0.0; columns];
    for (index, level) in levels.iter_mut().enumerate() {
        let x = start + span * index as f64 / (columns - 1) as f64;
        let after = points.iter().position(|point| point.0 > x);
        *level = match after {
            Some(0) => 0.0,
            None => eighths(last.1),
            Some(after) => {
                let ((x0, y0), (x1, y1)) = (points[after - 1], points[after]);
                eighths(y0 + (y1 - y0) * (x - x0) / (x1 - x0))
            }
        };
    }
    let mut rows = vec![];
    for row in (0..height).rev() {
        let cells: String = levels
            .iter()
            .map(|level| {
                let eighths = (level - (row * 8) as f64).round().clamp(0.0, 8.0) as usize;
                match eighths {
                    0 => ' ',
                    eighths => EIGHTHS[eighths - 1],
                }
            })
            .collect();
        // The row whose top is a multiple of the step is labelled with it.
        let (label, axis) = match (row + 1) % rows_per_tick {
            0 => (
                tick_label(y_field, y_step * ((row + 1) / rows_per_tick) as f64),
                '+',
            ),
            _ => (String::new(), '|'),
        };
        rows.push(format!("{label:>margin$} {axis}{cells}"));
    }

    // The horizontal axis is labelled at multiples of a round step, each label
    // centred under its tick, as many as fit with room between them.
    let widest = [first.0, last.0]
        .into_iter()
        .map(|x| tick_label(x_field, x).chars().count())
        .max()
        .unwrap_or(1);
    let fitting = (columns / (widest + 3)).max(1);
    let x_step = round_step(span / fitting as f64);
    let mut axis: Vec<char> = "-".repeat(columns).chars().collect();
    let mut labels: Vec<char> = " ".repeat(columns + widest).chars().collect();
    let mut tick = (start / x_step).ceil() * x_step;
    while tick <= start + span {
        let at = column(tick).min(columns - 1);
        let label: Vec<char> = tick_label(x_field, tick).chars().collect();
        let from = at.saturating_sub(label.len() / 2);
        let is_clear = labels[from.saturating_sub(1)..(from + label.len() + 1).min(labels.len())]
            .iter()
            .all(|cell| *cell == ' ');
        if is_clear && from + label.len() <= labels.len() {
            axis[at] = '+';
            labels[from..from + label.len()].copy_from_slice(&label);
        }
        tick += x_step;
    }
    let axis: String = axis.into_iter().collect();
    let labels: String = labels.into_iter().collect();
    rows.push(format!("{:>margin$} +{axis}", "0"));
    rows.push(format!("{:margin$}  {}", "", labels.trim_end()));
    rows.push(format!(
        "{:margin$}  {:^columns$}",
        "",
        words(&x_field.name)
    ));
    Ok(rows)
}

/// The value at `path`, names joined by dots, in `object`.
fn at<'a>(object: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut names = path.split('.');
    let first = object.get(names.next()?)?;
    names.try_fold(first, |value, name| value.get(name))
}

fn malformed() -> String {
    "the result is not what its method's description says".to_owned()
}

/// One line of a result as the user sees it: a field's name and its value, the
/// name of a list, or the empty line between two rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// How many lists the line is inside.
    pub depth: usize,

    /// The field's name; empty for the line between two rows.
    pub name: String,

    /// The width of the names of the line's object, a colon included.
    pub width: usize,

    /// The whole value, as text; none for the name of a list and the line between
    /// two rows.
    pub value: Option<String>,

    /// The object that the line is a field of; empty for the line between two
    /// rows.
    pub row: Map<String, Value>,

    /// Whether the line is a line of a table. Then its name is drawn as it is:
    /// the column names, or the values of a row but the last, which is its
    /// value.
    pub table: bool,
}

impl Entry {
    /// The line before its value: the indentation and the name, padded.
    pub fn label(&self) -> String {
        let indent = "  ".repeat(self.depth);
        if self.table {
            return format!("{indent}{}", self.name);
        }
        let name = format!("{}:", self.name);
        match (&self.value, self.name.is_empty()) {
            (_, true) => String::new(),
            (None, false) => format!("{indent}{name}"),
            (Some(_), false) => format!("{indent}{name:width$} ", width = self.width),
        }
    }

    /// The line, with the whole value.
    pub fn line(&self) -> String {
        self.label() + self.value.as_deref().unwrap_or("")
    }
}

/// `name`, of a method or a field, as words for the user: without the
/// wallet's prefix `defi_`, with a space for each underscore and dot, and with
/// each capital letter lowered after a space, so that `defi_receivingAddress`
/// is "receiving address".
pub fn words(name: &str) -> String {
    let name = name.strip_prefix("defi_").unwrap_or(name);
    let mut words = String::new();
    for character in name.chars() {
        match character {
            '_' | '.' => words.push(' '),
            capital if capital.is_uppercase() => {
                words.push(' ');
                words.extend(capital.to_lowercase());
            }
            other => words.push(other),
        }
    }
    words
}

/// The lines of `result`, which a method whose result is `result_type`
/// returned. A transaction has none.
pub fn entries(result_type: &MethodResult, result: &Value) -> Result<Vec<Entry>, String> {
    match result_type {
        MethodResult::Transaction => Ok(vec![]),
        MethodResult::Record(fields) => object_entries(fields, result, 0),
        MethodResult::Rows(fields) | MethodResult::Curve(fields) => {
            top_rows_entries(fields, result)
        }
    }
}

/// The lines of the rows `result`, whose fields are `fields`: a table if no field
/// is a list.
fn top_rows_entries(fields: &[Field], result: &Value) -> Result<Vec<Entry>, String> {
    match is_flat(fields) {
        true => table_entries(fields, result, 0),
        false => rows_entries(fields, result, 0),
    }
}

/// Whether rows of the fields `fields` can be a table: there are fields, and
/// none is a list.
fn is_flat(fields: &[Field]) -> bool {
    let is_list = |field: &Field| matches!(field.field_type, FieldType::Rows(_));
    !fields.is_empty() && !fields.iter().any(is_list)
}

/// The rows `result`, whose fields are `fields`, as text for the user: one line
/// for each field, and an empty line between two rows.
pub fn show(fields: &[Field], result: &Value) -> Result<String, String> {
    Ok(text(&top_rows_entries(fields, result)?))
}

/// The object `result`, whose fields are `fields`, as text for the user: one line
/// for each field.
pub fn show_record(fields: &[Field], result: &Value) -> Result<String, String> {
    Ok(text(&object_entries(fields, result, 0)?))
}

fn text(entries: &[Entry]) -> String {
    entries.iter().map(|entry| entry.line() + "\n").collect()
}

/// The lines of the rows `rows`, inside `depth` lists.
fn rows_entries(fields: &[Field], rows: &Value, depth: usize) -> Result<Vec<Entry>, String> {
    let mut entries = vec![];
    for (index, row) in rows.as_array().ok_or_else(malformed)?.iter().enumerate() {
        if index > 0 {
            entries.push(Entry {
                depth,
                name: String::new(),
                width: 0,
                value: None,
                row: Map::new(),
                table: false,
            });
        }
        entries.extend(object_entries(fields, row, depth)?);
    }
    Ok(entries)
}

/// The lines of the rows `rows`, inside `depth` lists, as a table: a line of the
/// column names, then a line for each row, its columns as wide as their widest
/// value. The rows' fields are `fields`, none of which is a list. A line wider
/// than the screen is cut at its edge, so the long values, such as ids, come
/// last.
fn table_entries(fields: &[Field], rows: &Value, depth: usize) -> Result<Vec<Entry>, String> {
    let rows = rows.as_array().ok_or_else(malformed)?;
    if rows.is_empty() {
        return Ok(vec![Entry {
            depth,
            name: "none".to_owned(),
            width: 0,
            value: None,
            row: Map::new(),
            table: true,
        }]);
    }
    let mut cells = vec![];
    for row in rows {
        let object = row.as_object().ok_or_else(malformed)?;
        let row_cells = fields.iter().map(|field| match at(object, &field.name) {
            None | Some(Value::Null) => Some(String::new()),
            Some(value) => shown(&field.field_type, value),
        });
        let row_cells: Option<Vec<String>> = row_cells.collect();
        cells.push((object.clone(), row_cells.ok_or_else(malformed)?));
    }
    let widths: Vec<usize> = (0..fields.len())
        .map(|column| {
            let values = cells.iter().map(|(_, row)| row[column].chars().count());
            values
                .chain([fields[column].label().chars().count()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    // All columns but the last, padded and each followed by two spaces.
    let padded = |row: &[String]| -> String {
        let columns = row.iter().zip(&widths).take(fields.len() - 1);
        columns
            .map(|(cell, width)| format!("{cell:width$}  "))
            .collect()
    };
    let names: Vec<String> = fields.iter().map(Field::label).collect();
    let mut entries = vec![Entry {
        depth,
        name: padded(&names) + &names[fields.len() - 1],
        width: 0,
        value: None,
        row: Map::new(),
        table: true,
    }];
    for (object, mut row) in cells {
        let last = row.pop();
        entries.push(Entry {
            depth,
            name: padded(&row),
            width: 0,
            value: last,
            row: object,
            table: true,
        });
    }
    Ok(entries)
}

/// The lines of the object `object`, inside `depth` lists. A list is shown under
/// its name, indented further.
fn object_entries(fields: &[Field], object: &Value, depth: usize) -> Result<Vec<Entry>, String> {
    let object = object.as_object().ok_or_else(malformed)?;
    let width = fields
        .iter()
        .map(|field| field.label().chars().count())
        .max();
    let width = width.unwrap_or(0) + 1;
    let mut entries = vec![];
    for field in fields {
        let value = match at(object, &field.name) {
            None | Some(Value::Null) => continue,
            Some(value) => value,
        };
        let shown = match &field.field_type {
            FieldType::Rows(_) => None,
            field_type => Some(shown(field_type, value).ok_or_else(malformed)?),
        };
        entries.push(Entry {
            depth,
            name: field.label(),
            width,
            value: shown,
            row: object.clone(),
            table: false,
        });
        if let FieldType::Rows(fields) = &field.field_type {
            entries.extend(match is_flat(fields) {
                true => table_entries(fields, value, depth + 1)?,
                false => rows_entries(fields, value, depth + 1)?,
            });
        }
    }
    Ok(entries)
}

/// `date` in local time, to the minute, such as 2026-12-30 00:53.
pub fn to_the_minute(date: Timestamp) -> String {
    let date = date.standard_format();
    match date.get(..16) {
        Some(minute) if date.as_bytes().get(10) == Some(&b'T') => minute.replace('T', " "),
        _ => date,
    }
}

/// `text`, which a dapp wrote, without characters that move the cursor or reorder
/// the text around them, so that it cannot pass for `neptune-defi-wallet`'s own.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|character| {
            let reorders = matches!(
                character,
                '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            );
            !character.is_control() && !reorders
        })
        .collect()
}

/// `text`, which a dapp wrote, as it can be shown to the user: without control
/// characters, and not too long.
pub fn plain(text: &str) -> String {
    printable(text).chars().take(MAX_TEXT).collect()
}

#[cfg(test)]
mod tests {
    use neptune_wallet::address::generation_address::GenerationSpendingKey;
    use tasm_lib::prelude::Digest;

    use super::*;

    const NETWORK: Network = Network::RegTest;

    fn method(params: &[(&str, FieldType)], result: MethodResult) -> Method {
        let params = params
            .iter()
            .map(|(name, field_type)| Field::new(name, field_type.clone()));
        Method {
            name: "do_it".to_owned(),
            help: "Do it.".to_owned(),
            params: params.collect(),
            result,
            only_reads: false,
            preview: None,
            shown: Shown::Action,
        }
    }

    /// Parameters of every type are read, and a malformed one of any type that has
    /// malformed ones, or a wrong number of them, is refused.
    #[test]
    fn typed_parameters_are_read_by_their_types() {
        let method = method(
            &[
                ("amount", FieldType::Amount),
                ("to", FieldType::Address),
                ("count", FieldType::Integer),
                ("note", FieldType::Text),
            ],
            MethodResult::Transaction,
        );
        assert_eq!("do_it <amount> <to> <count> <note>", method.usage());

        let key = GenerationSpendingKey::derive_from_seed(Digest::default());
        let address = key.to_address().to_bech32m(NETWORK).unwrap();
        let read = |typed: [&str; 4]| method.read_in_order(&typed.map(str::to_owned), NETWORK);
        let half = NativeCurrencyAmount::coins(1).half().to_nau().to_string();
        let largest = u64::MAX.to_string();
        let expected = json!({
            "amount": half, "to": address, "count": u64::MAX, "note": "a b",
        });
        assert_eq!(Ok(expected), read(["0.5", &address, &largest, "a b"]));

        for (typed, name) in [
            (["x", &address, "1", ""], "amount"),
            (["1", "nolgam1", "1", ""], "to"),
            (["1", &address, "-1", ""], "count"),
            (["1", &address, "18446744073709551616", ""], "count"),
        ] {
            let error = read(typed).unwrap_err();
            assert!(error.starts_with(&format!("{name}: ")), "{error}");
        }
        let error = method
            .read_in_order(&["1".to_owned()], NETWORK)
            .unwrap_err();
        assert!(error.contains(&method.usage()), "{error}");
    }

    /// A method is refused if and only if a client could not offer it.
    #[test]
    fn malformed_methods_are_refused() {
        let field = |name: &str| Field::new(name, FieldType::Text);
        let fields = |count: usize| (0..count).map(|i| field(&format!("f{i}"))).collect();
        let good = method(&[("a", FieldType::Text)], MethodResult::Rows(vec![]));
        assert!(checked(vec![good.clone()]).is_ok());
        assert!(checked(vec![good.clone(); 2]).is_err());

        let with = |change: &dyn Fn(&mut Method)| {
            let mut method = good.clone();
            change(&mut method);
            checked(vec![method]).is_ok()
        };
        assert!(with(&|method| method.name = "a".repeat(MAX_NAME)));
        assert!(!with(&|method| method.name = "a".repeat(MAX_NAME + 1)));
        for name in ["", "a b", "a\u{1b}", "é", "--off"] {
            assert!(!with(&|method| method.name = name.to_owned()), "{name}");
            assert!(!with(&|method| method.params = vec![field(name)]));
            assert!(!with(
                &|method| method.result = MethodResult::Rows(vec![field(name)])
            ));
        }
        assert!(!with(&|method| method.params = vec![field("a"), field("a")]));
        assert!(with(&|method| method.params = fields(MAX_FIELDS)));
        assert!(!with(&|method| method.params = fields(MAX_FIELDS + 1)));
        assert!(with(&|method| method.only_reads = true));
        assert!(!with(&|method| {
            method.only_reads = true;
            method.result = MethodResult::Transaction;
        }));

        let many = |count: usize| {
            let methods = (0..count).map(|i| Method {
                name: format!("m{i}"),
                ..good.clone()
            });
            checked(methods.collect()).is_ok()
        };
        assert!(many(MAX_METHODS));
        assert!(!many(MAX_METHODS + 1));

        // A preview only reads, takes the same parameters, and answers a record.
        let previewed = |change: &dyn Fn(&mut Method)| {
            let mut acting = good.clone();
            acting.preview = Some("do_it_preview".to_owned());
            let mut preview = good.clone();
            preview.name = "do_it_preview".to_owned();
            preview.only_reads = true;
            preview.result = MethodResult::Record(vec![]);
            change(&mut preview);
            checked(vec![acting, preview]).is_ok()
        };
        assert!(previewed(&|_| {}));
        assert!(!previewed(&|preview| preview.only_reads = false));
        assert!(!previewed(&|preview| preview.params = vec![]));
        assert!(!previewed(
            &|preview| preview.result = MethodResult::Rows(vec![])
        ));
        assert!(!previewed(&|preview| preview.name = "other".to_owned()));

        let mut noisy = good;
        noisy.help = format!("\u{1b}[2Ja\n\u{202e}{}", "b".repeat(MAX_TEXT));
        let [shown] = checked(vec![noisy]).unwrap().try_into().unwrap();
        assert!(shown.help.starts_with("[2Jab"), "{}", shown.help);
        assert_eq!(MAX_TEXT, shown.help.len());
    }

    /// Narrow rows are a table: the column names, then a line for each row,
    /// whose value, which is copied, is its last column.
    #[test]
    fn narrow_rows_are_a_table() {
        let fields = [
            Field::new("at", FieldType::Integer),
            Field::new("note", FieldType::Text),
        ];
        let rows = json!([{ "at": 7, "note": "seven" }, { "at": 10 }]);
        let expected = "at  note\n7   seven\n10  \n";
        assert_eq!(Ok(expected.to_owned()), show(&fields, &rows));
        let lines = entries(&MethodResult::Rows(fields.to_vec()), &rows).unwrap();
        assert_eq!(Some("seven"), lines[1].value.as_deref());
    }

    /// Rows are shown as a table, however wide. What is null or absent is left
    /// blank, what was not registered is not shown, and a value of another type
    /// is an error.
    #[test]
    fn rows_are_shown_by_the_types_of_their_fields() {
        let fields = [
            Field::new("amount", FieldType::Amount),
            Field::new("to", FieldType::Address),
            Field::new("at", FieldType::Integer),
            Field::new("note", FieldType::Text),
        ];
        let amount = NativeCurrencyAmount::coins(5).half().to_nau().to_string();
        let long = "a".repeat(MAX_TEXT + 1);
        let rows = json!([
            { "amount": amount, "to": long, "at": 7, "note": "\u{1b}[2Jx\n", "more": 1 },
            { "at": 8, "note": null },
        ]);
        let gap = " ".repeat(long.len() - 2);
        let blank = " ".repeat(long.len() + 10);
        let expected =
            format!("amount  to{gap}  at  note\n2.5     {long}  7   [2Jx\n{blank}8   \n");
        assert_eq!(Ok(expected), show(&fields, &rows));
        assert_eq!(Ok("none\n".to_owned()), show(&fields, &json!([])));

        for wrong in [
            json!({}),
            json!([1]),
            json!([{ "amount": "x" }]),
            json!([{ "to": 1 }]),
            json!([{ "at": "1" }]),
            json!([{ "note": [] }]),
        ] {
            assert!(show(&fields, &wrong).is_err(), "{wrong}");
        }
    }

    /// The types added for `neptune-defi-wallet`'s own methods are read and shown,
    /// a list is read row by row and shown under its name, a path reaches into
    /// objects, and an optional parameter typed as nothing is left out.
    #[test]
    fn records_lists_and_paths_are_read_and_shown() {
        let row_fields = vec![
            Field::new("id", FieldType::Hash),
            Field::new("status.state", FieldType::Text),
        ];
        let fields = [
            Field::new("at", FieldType::Date),
            Field::new("isSynced", FieldType::Boolean),
            Field::new("items", FieldType::Rows(row_fields)),
        ];
        let id = Digest::default().to_hex();
        let at = Timestamp::now();
        let record = json!({
            "at": at,
            "isSynced": true,
            "items": [{ "id": id, "status": { "state": "queued" } }, { "id": id }],
        });
        let gap = " ".repeat(id.len() - 2);
        let expected = format!(
            "at:        {}\nis synced: true\nitems:\n  id{gap}  status state\n  \
             {id}  queued\n  {id}  \n",
            to_the_minute(at)
        );
        assert_eq!(Ok(expected), show_record(&fields, &record));
        for wrong in [
            json!([]),
            json!({ "at": "now" }),
            json!({ "isSynced": 1 }),
            json!({ "items": [{ "id": "xyz" }] }),
            json!({ "items": {} }),
        ] {
            assert!(show_record(&fields, &wrong).is_err(), "{wrong}");
        }

        let payment = vec![
            Field::new("note", FieldType::Text),
            Field::new("allow", FieldType::Boolean),
        ];
        let method = method(
            &[
                ("payments", FieldType::Rows(payment)),
                ("id", FieldType::Hash),
            ],
            MethodResult::Record(vec![]),
        );
        let mut method = method;
        method
            .params
            .push(Field::optional("fee", FieldType::Amount));
        let row = |note: &str, allow: &str| {
            HashMap::from([
                ("note".to_owned(), note.to_owned()),
                ("allow".to_owned(), allow.to_owned()),
            ])
        };
        let typed = |rows, id: &str, fee: &str| {
            HashMap::from([
                ("payments".to_owned(), Typed::Rows(rows)),
                ("id".to_owned(), Typed::Text(id.to_owned())),
                ("fee".to_owned(), Typed::Text(fee.to_owned())),
            ])
        };
        let read = method.read(
            &typed(vec![row("a", "true"), row("b", "false")], &id, ""),
            NETWORK,
        );
        let expected = json!({
            "payments": [{ "note": "a", "allow": true }, { "note": "b", "allow": false }],
            "id": id,
        });
        assert_eq!(Ok(expected), read);
        let read = method.read(&typed(vec![], &id, "1"), NETWORK).unwrap();
        assert_eq!(
            json!(NativeCurrencyAmount::coins(1).to_nau().to_string()),
            read["fee"]
        );

        for (typed, name) in [
            (typed(vec![row("a", "yes")], &id, ""), "payments"),
            (typed(vec![], "xyz", ""), "id"),
            (
                HashMap::from([("id".to_owned(), Typed::Text(id.clone()))]),
                "payments",
            ),
        ] {
            let error = method.read(&typed, NETWORK).unwrap_err();
            assert!(error.starts_with(&format!("{name}: ")), "{error}");
        }
        let mut unknown = typed(vec![], &id, "");
        unknown.insert("fees".to_owned(), Typed::Text("1".to_owned()));
        assert!(method.read(&unknown, NETWORK).is_err());
    }

    /// A list inside a list's rows, a path as a parameter's name, and a date as
    /// a parameter are refused, and so are too many fields, counting those of
    /// the lists. A path as a result's field's name is accepted.
    #[test]
    fn what_a_client_cannot_type_or_show_is_refused() {
        let rows = |fields| FieldType::Rows(fields);
        let text = |name: &str| Field::new(name, FieldType::Text);
        let offered = |params: Vec<Field>, result: Vec<Field>| {
            let method = Method {
                params,
                ..method(&[], MethodResult::Record(result))
            };
            checked(vec![method]).is_ok()
        };
        assert!(offered(vec![], vec![text("status.state")]));
        assert!(!offered(vec![text("status.state")], vec![]));
        assert!(!offered(vec![], vec![text("status..state")]));
        assert!(!offered(vec![Field::new("at", FieldType::Date)], vec![]));
        assert!(offered(vec![], vec![Field::new("at", FieldType::Date)]));
        let list = Field::new("list", rows(vec![text("a")]));
        assert!(offered(vec![list.clone()], vec![list.clone()]));
        let nested = Field::new("nested", rows(vec![list]));
        assert!(!offered(vec![nested.clone()], vec![]));
        assert!(!offered(vec![], vec![nested]));
        let wide = |count: usize| {
            let inner = (0..count).map(|i| text(&format!("f{i}"))).collect();
            vec![Field::new("list", rows(inner))]
        };
        assert!(offered(wide(MAX_FIELDS - 1), vec![]));
        assert!(!offered(wide(MAX_FIELDS), vec![]));
        assert!(!offered(vec![], wide(MAX_FIELDS)));
    }

    /// The account and the fields of the selected row fill the parameters of
    /// their names, as the user would type them.
    #[test]
    fn the_account_and_the_selected_row_fill_parameters() {
        let method = method(
            &[
                ("account", FieldType::Integer),
                ("bid", FieldType::Integer),
                ("amount", FieldType::Amount),
                ("note", FieldType::Text),
            ],
            MethodResult::Transaction,
        );
        let amount = NativeCurrencyAmount::coins(5).half().to_nau().to_string();
        let row = json!({ "bid": 7, "amount": amount, "other": 1 });
        let filled = method.filled(3, row.as_object());
        let text = |text: &str| Typed::Text(text.to_owned());
        let expected = HashMap::from([
            ("account".to_owned(), text("3")),
            ("bid".to_owned(), text("7")),
            ("amount".to_owned(), text("2.5")),
        ]);
        assert_eq!(expected, filled);
        assert_eq!(
            HashMap::from([("account".to_owned(), text("0"))]),
            method.filled(0, None)
        );

        let mut typed = filled;
        typed.insert("note".to_owned(), text("n"));
        let read = method.read(&typed, NETWORK).unwrap();
        assert_eq!(
            json!({ "account": 3, "bid": 7, "amount": amount, "note": "n" }),
            read
        );
    }
}
