//! What a dapp says about its own methods, so that a client can offer them
//! without knowing the dapp.
//!
//! A dapp registers a [`Method`] for each of its operations. From these alone a
//! client reads the parameters that the user typed and shows the result. All of it
//! is in the dapp's words, so it is checked when it is registered, and a result
//! loses its control characters before the user sees it.

use std::collections::HashSet;

use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_primitives::network::Network;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use serde_json::Map;
use serde_json::Value;

use super::api;
use super::build::Recipient;

/// The most methods that one dapp may register.
const MAX_METHODS: usize = 100;

/// The most parameters that a method may have, and the most fields that a row of
/// its result may.
const MAX_FIELDS: usize = 20;

/// The longest name of a method or of a field.
const MAX_NAME: usize = 64;

/// The most characters of a dapp's text that the user is shown.
const MAX_TEXT: usize = 200;

/// The type of a parameter, or of a field of a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Field {
    pub name: String,

    #[serde(rename = "type")]
    pub field_type: FieldType,
}

impl Field {
    pub fn new(name: &str, field_type: FieldType) -> Self {
        Self {
            name: name.to_owned(),
            field_type,
        }
    }
}

/// What a method returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MethodResult {
    /// An [`Asked`](api::Asked), the transaction that the dapp asked for.
    Transaction,

    /// A list of objects with these fields. A field may be null, or absent.
    Rows(Vec<Field>),
}

/// One of a dapp's own methods, which the user's client calls with
/// `defi_askDapp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Method {
    pub name: String,

    /// What the method does, in one line.
    pub help: String,

    /// The parameters, all of them required, which the method takes as an object.
    #[serde(default)]
    pub params: Vec<Field>,

    pub result: MethodResult,

    /// Whether the method asks for no transaction. While the dapp is always
    /// allowed, `defi_askDapp` takes the password for all other methods.
    #[serde(default)]
    pub only_reads: bool,
}

impl Method {
    /// The method's name and parameters, as the user types them.
    pub fn usage(&self) -> String {
        let params = self.params.iter().map(|param| format!(" <{}>", param.name));
        [self.name.clone()].into_iter().chain(params).collect()
    }

    /// The parameters that the user typed, in order, as the method takes them.
    pub fn read(&self, typed: &[String], network: Network) -> Result<Value, String> {
        if typed.len() != self.params.len() {
            return Err(format!("usage: {}", self.usage()));
        }
        let mut params = Map::new();
        for (param, typed) in self.params.iter().zip(typed) {
            let value = match param.field_type {
                FieldType::Amount => api::parse_amount(typed)
                    .map(|amount| json!(RpcNativeCurrencyAmount::from(amount))),
                FieldType::Address => Recipient::parse(typed, network).map(|_| json!(typed)),
                FieldType::Integer => typed
                    .parse::<u64>()
                    .map(|integer| json!(integer))
                    .map_err(|error| error.to_string()),
                FieldType::Text => Ok(json!(typed)),
            };
            let value = value.map_err(|error| format!("{}: {error}", param.name))?;
            params.insert(param.name.clone(), value);
        }
        Ok(Value::Object(params))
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
            MethodResult::Rows(fields) => fields,
        };
        check_names([&self.name])?;
        for fields in [&self.params, fields] {
            if fields.len() > MAX_FIELDS {
                return Err(format!(
                    "the method {} has more than {MAX_FIELDS} parameters or fields",
                    self.name
                ));
            }
            check_names(fields.iter().map(|field| &field.name))?;
        }
        self.help = plain(&self.help);
        Ok(())
    }
}

/// The methods `methods` as a client can offer them, or why it cannot.
pub fn checked(mut methods: Vec<Method>) -> Result<Vec<Method>, String> {
    if methods.len() > MAX_METHODS {
        return Err(format!("there are more than {MAX_METHODS} methods"));
    }
    for method in &mut methods {
        method.check()?;
    }
    check_names(methods.iter().map(|method| &method.name))?;
    Ok(methods)
}

/// Check that `names` are distinct, and each fit to be typed and shown.
fn check_names<'a>(names: impl IntoIterator<Item = &'a String>) -> Result<(), String> {
    let mut seen = HashSet::new();
    for name in names {
        let is_name = (1..=MAX_NAME).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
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

/// The rows `result`, whose fields are `fields`, as text for the user: one line
/// for each field, and an empty line between two rows.
pub fn show(fields: &[Field], result: &Value) -> Result<String, String> {
    let malformed = || "the dapp's result is not what it registered".to_owned();
    let width = fields.iter().map(|field| field.name.len()).max();
    let width = width.unwrap_or(0) + 1;
    let mut rows = vec![];
    for row in result.as_array().ok_or_else(malformed)? {
        let row = row.as_object().ok_or_else(malformed)?;
        let mut lines = String::new();
        for field in fields {
            let value = match row.get(&field.name) {
                None | Some(Value::Null) => continue,
                Some(value) => value,
            };
            let shown = match field.field_type {
                FieldType::Amount => {
                    let amount: Option<RpcNativeCurrencyAmount> =
                        serde_json::from_value(value.clone()).ok();
                    amount.map(|amount| api::exact(NativeCurrencyAmount::from(amount)))
                }
                FieldType::Address => value.as_str().map(printable),
                FieldType::Integer => value.as_u64().map(|integer| integer.to_string()),
                FieldType::Text => value.as_str().map(plain),
            };
            let name = format!("{}:", field.name);
            lines += &format!("{name:width$} {}\n", shown.ok_or_else(malformed)?);
        }
        rows.push(lines);
    }
    Ok(rows.join("\n"))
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
            .map(|(name, field_type)| Field::new(name, *field_type));
        Method {
            name: "do_it".to_owned(),
            help: "Do it.".to_owned(),
            params: params.collect(),
            result,
            only_reads: false,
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
        let read = |typed: [&str; 4]| method.read(&typed.map(str::to_owned), NETWORK);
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
        let error = method.read(&["1".to_owned()], NETWORK).unwrap_err();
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

        let mut noisy = good;
        noisy.help = format!("\u{1b}[2Ja\n\u{202e}{}", "b".repeat(MAX_TEXT));
        let [shown] = checked(vec![noisy]).unwrap().try_into().unwrap();
        assert!(shown.help.starts_with("[2Jab"), "{}", shown.help);
        assert_eq!(MAX_TEXT, shown.help.len());
    }

    /// Rows are shown field by field. What is null or absent is left out, what
    /// was not registered is not shown, and a value of another type is an error.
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
        let expected =
            format!("amount: 2.5\nto:     {long}\nat:     7\nnote:   [2Jx\n\nat:     8\n");
        assert_eq!(Ok(expected), show(&fields, &rows));
        assert_eq!(Ok(String::new()), show(&fields, &json!([])));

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
}
