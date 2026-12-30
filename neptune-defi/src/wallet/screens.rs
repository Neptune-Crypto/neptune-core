//! The screens that a user's client draws, in the terminal or as a web page,
//! from this description alone.
//!
//! A screen is a list of methods that a client shows together: optionally a view,
//! a method that only reads, which the client calls when the screen opens and
//! whose result it shows, and actions, which the user starts after typing their
//! parameters. `neptune-defi-wallet` describes its own screens here, and a dapp's
//! screen follows from the methods that the dapp registered.
//!
//! Approving a dapp's transaction is not drawn from a screen. Each client shows a
//! waiting transaction in its own fixed words, since it is what the account pays.

use serde::Deserialize;
use serde::Serialize;

use super::api;
use super::methods::Field;
use super::methods::FieldType;
use super::methods::Method;
use super::methods::MethodResult;
use super::methods::Shown;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Screen {
    pub name: String,

    /// What the screen is for, in one line.
    pub help: String,

    /// The dapp whose methods these are, which the client calls through
    /// `defi_askDapp`; none for `neptune-defi-wallet`'s own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dapp: Option<String>,

    /// The method that the client calls, without typed parameters, when the
    /// screen opens.
    #[serde(default)]
    pub view: Option<Method>,

    /// More methods that the client calls when the screen opens, whose results
    /// it shows above or below the actions, as each method's
    /// [`shown`](Method::shown) says, in this order. Unlike the view's, their
    /// lines are not chosen from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<Method>,

    pub actions: Vec<Method>,

    /// The methods that only preview an action, which the client calls before
    /// that action and does not offer by themselves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previews: Vec<Method>,
}

/// The screen of the dapp of `connection`. Its view is the first of the dapp's
/// methods shown above the actions, and its lists are the others shown with the
/// screen. A dapp that shows none has as its view the first of its methods that
/// only reads and takes no parameter, if there is one. Its previews are the
/// methods that another one names as its preview, and its actions are the
/// others.
pub fn dapp_screen(connection: &api::ConnectedDapp) -> Screen {
    let methods = &connection.methods;
    let is_preview = |method: &Method| {
        methods
            .iter()
            .any(|other| other.preview.as_ref() == Some(&method.name))
    };
    let (previews, others): (Vec<_>, Vec<_>) = methods.iter().cloned().partition(is_preview);
    let (mut lists, mut actions): (Vec<_>, Vec<_>) = others
        .into_iter()
        .partition(|method| method.shown != Shown::Action);
    let view = match lists.iter().position(|method| method.shown == Shown::Above) {
        Some(index) => Some(lists.remove(index)),
        None if lists.is_empty() => actions
            .iter()
            .position(|method| method.only_reads && method.params.is_empty())
            .map(|index| actions.remove(index)),
        None => None,
    };
    Screen {
        name: connection.dapp.clone(),
        help: connection
            .help
            .clone()
            .unwrap_or_else(|| format!("What {} can do", connection.dapp)),
        dapp: Some(connection.dapp.clone()),
        view,
        lists,
        actions,
        previews,
    }
}

/// The screens of `neptune-defi-wallet`'s own methods.
pub fn wallet_screens() -> Vec<Screen> {
    use FieldType::Address;
    use FieldType::Amount;
    use FieldType::Boolean;
    use FieldType::Date;
    use FieldType::Hash;
    use FieldType::Integer;
    use FieldType::Rows;
    use FieldType::Text;
    let field = Field::new;
    let account = || field("account", Integer);
    let fee = || Field::optional("fee", Amount);
    // Unticked, the wallet spends no input that consensus makes it lustrate.
    let allow_lustration = || Field::optional("allowLustration", Boolean);
    let none = || MethodResult::Record(vec![]);
    let method = |name: &str, help: &str, params, result, only_reads| Method {
        name: name.to_owned(),
        help: help.to_owned(),
        params,
        result,
        only_reads,
        preview: None,
        shown: Shown::Action,
    };
    let screen = |name: &str, help: &str, view, actions| Screen {
        name: name.to_owned(),
        help: help.to_owned(),
        dapp: None,
        view,
        lists: vec![],
        actions,
        previews: vec![],
    };
    let sent = || {
        MethodResult::Record(vec![
            field("id", Hash),
            field("fee", Amount),
            field("retirement", Date),
        ])
    };
    let other_coins = |name: &str| {
        field(
            name,
            Rows(vec![
                field("description", Text),
                field("typeScriptHash", Hash),
            ]),
        )
    };
    let cancel = || {
        method(
            "defi_cancel",
            "Drop a transaction that was not submitted",
            vec![field("id", Hash)],
            none(),
            false,
        )
    };

    vec![
        screen(
            "Overview",
            "Whether the wallet and the node are up to date with the network",
            Some(method(
                "defi_status",
                "Show the wallet's status",
                vec![],
                MethodResult::Record(vec![
                    field("ready", Text),
                    field("network", Text),
                    field("block.height", Integer),
                    field("nodeHeight", Integer),
                    field("tipTime", Date),
                    field(
                        "peers",
                        Rows(vec![
                            // The address comes last, so that the table copies it.
                            field("height", Integer),
                            field("inbound", Boolean),
                            field("version", Text),
                            field("address", Text),
                        ]),
                    ),
                    field("isSynced", Boolean),
                    field("needsPassword", Boolean),
                ]),
                true,
            )),
            vec![
                method(
                    "defi_dial",
                    "Connect the node to a peer, at an address such as /ip4/1.2.3.4/tcp/9798",
                    vec![field("address", Text)],
                    none(),
                    false,
                ),
                method("defi_rescan", "Scan the chain again", vec![], none(), false),
            ],
        ),
        screen(
            "Accounts",
            "The accounts, and the NPT that each can spend now",
            Some(method(
                "defi_accounts",
                "Show the accounts",
                vec![],
                MethodResult::Rows(vec![
                    field("account", Integer),
                    field("label", Text),
                    field("available", Amount),
                ]),
                true,
            )),
            vec![
                method(
                    "defi_createAccount",
                    "Create an account",
                    vec![field("label", Text)],
                    MethodResult::Record(vec![field("account", Integer)]),
                    false,
                ),
                method(
                    "defi_labelAccount",
                    "Give the account a label",
                    vec![account(), field("label", Text)],
                    none(),
                    false,
                ),
            ],
        ),
        screen(
            "Balance",
            "What the account holds",
            Some(method(
                "defi_balance",
                "Show the account's balance",
                vec![account()],
                MethodResult::Record(vec![
                    field("available", Amount),
                    field("unconfirmed", Amount),
                    field(
                        "constrained",
                        Rows(vec![field("amount", Amount), field("what", Text)]),
                    ),
                    other_coins("otherCoins"),
                ]),
                true,
            )),
            vec![
                method(
                    "defi_receivingAddress",
                    "Show an address to receive a payment",
                    vec![account()],
                    MethodResult::Record(vec![field("address", Address)]),
                    true,
                ),
                method(
                    "defi_consolidate",
                    "Join the account's UTXOs into one",
                    vec![fee(), account(), allow_lustration()],
                    sent(),
                    false,
                ),
            ],
        ),
        screen(
            "Send",
            "Pay addresses from the account",
            None,
            vec![method(
                "defi_send",
                "Send NPT",
                vec![
                    field(
                        "payments",
                        Rows(vec![field("address", Address), field("amount", Amount)]),
                    ),
                    fee(),
                    account(),
                    allow_lustration(),
                ],
                sent(),
                false,
            )],
        ),
        screen(
            "History",
            "What the account received, and the transactions it made",
            Some(method(
                "defi_history",
                "Show the account's history",
                vec![Field::optional("page", Integer), account()],
                MethodResult::Record(vec![
                    field(
                        "received",
                        Rows(vec![
                            field("amount", Amount),
                            field("block.height", Integer),
                            field("spentIn.height", Integer),
                            field("isChange", Boolean),
                            field("releaseDate", Date),
                        ]),
                    ),
                    field(
                        "transactions",
                        Rows(vec![
                            // The columns of a table that matter most come
                            // first, and the id, which is long, last.
                            field("timestamp", Date),
                            field("status.state", Text),
                            field("paid", Amount),
                            field("to", Text),
                            field("fee", Amount),
                            field("dapp", Text),
                            field("status.block.height", Integer),
                            field("retirement", Date),
                            field("status.reason", Text),
                            field("id", Hash),
                        ]),
                    ),
                ]),
                true,
            )),
            vec![
                method(
                    "defi_transaction",
                    "Show how far a transaction is",
                    vec![field("id", Hash), account()],
                    MethodResult::Record(vec![
                        field("status.state", Text),
                        field("status.block.height", Integer),
                        field("status.reason", Text),
                        field("retirement", Date),
                        field("fee", Amount),
                        field(
                            "payments",
                            Rows(vec![field("amount", Amount), field("address", Address)]),
                        ),
                    ]),
                    true,
                ),
                cancel(),
            ],
        ),
        screen(
            "Approvals",
            "The dapps' transactions that wait for approval",
            Some(method(
                "defi_pending",
                "Show the transactions that wait for approval",
                vec![],
                MethodResult::Rows(vec![
                    field("dapp", Text),
                    field("summary.netNpt", Amount),
                    field("summary.fee", Amount),
                    field("expires", Date),
                    field("account", Integer),
                    field("note", Text),
                    field("id", Hash),
                ]),
                true,
            )),
            vec![cancel()],
        ),
        screen(
            "Dapps",
            "The dapps connected, and what each may do. An always allowed dapp's \
             transactions are sent without asking you to approve them",
            Some(method(
                "defi_connections",
                "Show the dapps connected",
                vec![],
                MethodResult::Rows(vec![
                    field("dapp", Text),
                    field("account", Integer),
                    field("alwaysAllowed", Boolean),
                ]),
                true,
            )),
            vec![
                method(
                    "defi_connect",
                    "Let a dapp use the account",
                    vec![field("dapp", Text), account()],
                    MethodResult::Record(vec![field("tokenFile", Text)]),
                    false,
                ),
                method(
                    "defi_disconnect",
                    "End a dapp's connection to the account",
                    vec![field("dapp", Text), account()],
                    none(),
                    false,
                ),
                method(
                    "defi_alwaysAllow",
                    "Let a dapp spend without approval, or no longer",
                    vec![field("dapp", Text), account(), field("allow", Boolean)],
                    none(),
                    false,
                ),
            ],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
    use neptune_primitives::network::Network;
    use neptune_primitives::timestamp::Timestamp;
    use neptune_wallet::address::generation_address::GenerationSpendingKey;
    use serde::de::DeserializeOwned;
    use serde_json::json;
    use serde_json::Value;
    use tasm_lib::prelude::Digest;

    use super::*;
    use crate::chain::BlockId;
    use crate::standing_swap_order::sofun;
    use crate::vault;
    use crate::wallet::api::TransactionStatus;
    use crate::wallet::daemon::NoParams;
    use crate::wallet::methods::checked;
    use crate::wallet::methods::show;
    use crate::wallet::methods::show_record;
    use crate::wallet::methods::Typed;

    const NETWORK: Network = Network::RegTest;

    fn every_method() -> Vec<Method> {
        let screens = wallet_screens().into_iter();
        screens
            .flat_map(|screen| screen.view.into_iter().chain(screen.actions))
            .collect()
    }

    fn connected(methods: Vec<Method>) -> api::ConnectedDapp {
        api::ConnectedDapp {
            dapp: "sofun".to_owned(),
            account: 0,
            type_scripts: vec![],
            methods,
            always_allowed: false,
            help: None,
        }
    }

    /// Whether a method whose request type is `T` takes `params`.
    fn takes<T: DeserializeOwned>(params: Value) -> Result<(), String> {
        serde_json::from_value::<T>(params)
            .map(drop)
            .map_err(|error| error.to_string())
    }

    fn names(methods: &[Method]) -> Vec<&str> {
        methods.iter().map(|method| method.name.as_str()).collect()
    }

    /// A dapp that shows methods with the screen has the first shown above the
    /// actions as its view, and the others shown as its lists, in order; the
    /// rest are actions, a method that only reads and takes no parameter
    /// among them.
    #[test]
    fn a_dapps_shown_methods_are_its_view_and_lists() {
        let method = |name: &str, shown| Method {
            name: name.to_owned(),
            help: name.to_owned(),
            params: vec![],
            result: MethodResult::Rows(vec![]),
            only_reads: true,
            preview: None,
            shown,
        };
        let methods = vec![
            method("balance", Shown::Action),
            method("history", Shown::Below),
            method("mine", Shown::Above),
            method("market", Shown::Above),
        ];
        let screen = dapp_screen(&connected(methods));
        assert_eq!("mine", screen.view.unwrap().name);
        assert_eq!(vec!["history", "market"], names(&screen.lists));
        assert_eq!(vec!["balance"], names(&screen.actions));
    }

    /// A dapp's view is the first of its methods shown above the actions, or,
    /// if it shows none, the first that only reads and takes no parameter. Its
    /// actions are the others, in order.
    #[test]
    fn a_dapps_screen_follows_from_its_methods() {
        let sofun = [sofun::service::methods(), vault::service::methods()].concat();
        let screen = dapp_screen(&connected(sofun));
        assert_eq!(Some("sofun"), screen.dapp.as_deref());
        assert_eq!("bid_list", screen.view.unwrap().name);
        assert_eq!(vec!["bid_market", "bid_history"], names(&screen.lists));
        let actions = [
            "bid_place",
            "bid_cancel",
            "bid_claim",
            "vault_balance",
            "vault_deposit",
            "vault_withdraw",
            "vault_send",
        ];
        assert_eq!(actions.to_vec(), names(&screen.actions));
        assert_eq!(vec!["bid_preview"], names(&screen.previews));

        let screen = dapp_screen(&connected(vault::service::methods()));
        assert_eq!("vault_balance", screen.view.unwrap().name);
        assert!(screen.lists.is_empty());

        let mut methods = sofun::service::methods();
        methods.retain(|method| method.shown == Shown::Action);
        let screen = dapp_screen(&connected(methods.clone()));
        assert_eq!(None, screen.view);
        methods.retain(|method| method.name != "bid_preview");
        assert_eq!(methods, screen.actions);
    }

    /// The wallet's screens could be offered as a dapp's are, and every view
    /// only reads.
    #[test]
    fn the_wallets_screens_can_be_offered() {
        for screen in wallet_screens() {
            let view = screen.view.clone().into_iter();
            assert!(view.clone().all(|view| view.only_reads), "{}", screen.name);
            let methods: Vec<_> = view.chain(screen.actions.clone()).collect();
            assert_eq!(Ok(&methods), checked(methods.clone()).as_ref());
        }
    }

    /// A value of each method's result type is shown by its description.
    #[test]
    fn each_result_is_shown_by_its_description() {
        let amount = || NativeCurrencyAmount::coins(5).half().into();
        let hash = Digest::default();
        let now = Timestamp::now();
        let block = BlockId {
            height: 3u64.into(),
            hash,
        };
        let sent = || {
            json!(api::Sent {
                id: hash,
                fee: amount(),
                retirement: Some(now)
            })
        };
        let results = HashMap::from([
            (
                "defi_accounts",
                json!([api::Account {
                    account: 0,
                    label: Some("main".to_owned()),
                    available: amount(),
                }]),
            ),
            (
                "defi_createAccount",
                json!(api::CreatedAccount { account: 1 }),
            ),
            (
                "defi_balance",
                json!(api::Balance {
                    available: amount(),

                    unconfirmed: amount(),
                    constrained: vec![api::Constrained {
                        amount: amount(),
                        what: "NPT time-locked".to_owned(),
                    }],
                    other_coins: vec![api::OtherCoins {
                        type_script_hash: hash,
                        states: vec![],
                        description: Some("12.5 vNPT".to_owned()),
                    }],
                }),
            ),
            (
                "defi_receivingAddress",
                json!(api::Receive {
                    address: "nolgam1x".to_owned()
                }),
            ),
            ("defi_consolidate", sent()),
            ("defi_send", sent()),
            (
                "defi_history",
                json!(api::History {
                    received: vec![api::Received {
                        amount: amount(),
                        other_coins: vec![],
                        block,
                        spent_in: None,
                        release_date: Some(now),
                        is_change: true,
                    }],
                    transactions: vec![api::Transaction {
                        id: hash,
                        paid: amount(),
                        to: "nolgar1abcd...wxyz".to_owned(),
                        payments: vec![],
                        dapp: Some("sofun".to_owned()),
                        fee: amount(),
                        timestamp: now,
                        retirement: None,
                        status: TransactionStatus::Confirmed { block },
                    }],
                }),
            ),
            (
                "defi_pending",
                json!([api::Pending {
                    id: hash,
                    mast_hash: hash,
                    dapp: "sofun".to_owned(),
                    account: 0,
                    expires: now,
                    summary: api::Summary {
                        net_npt: amount(),
                        fee: amount(),
                        lustrated: vec![],
                        spent: vec![],
                        returned: vec![],
                        outputs: vec![],
                        foreign_inputs: vec![],
                    },
                    note: Some("a bid".to_owned()),
                }]),
            ),
            (
                "defi_connections",
                json!([api::ConnectedDapp {
                    always_allowed: true,
                    help: None,
                    ..connected(vec![])
                }]),
            ),
            (
                "defi_connect",
                json!(api::Connected {
                    token_file: PathBuf::from("/token")
                }),
            ),
            (
                "defi_status",
                json!(api::Status {
                    ready: api::Readiness::Ready,
                    network: NETWORK,
                    block: Some(block),
                    node_height: Some(4),
                    tip_time: Some(Timestamp::now()),
                    peers: Some(vec![api::Peer {
                        address: "/ip4/1.2.3.4/tcp/9798".to_owned(),
                        height: 4,
                        inbound: false,
                        version: "0.21.0".to_owned(),
                    }]),
                    is_synced: true,
                    needs_password: false,
                }),
            ),
        ]);
        let mut shown = HashMap::new();
        for method in every_method() {
            let result = results.get(method.name.as_str()).cloned();
            let result = result.unwrap_or(json!({}));
            let text = match &method.result {
                MethodResult::Record(fields) => show_record(fields, &result),
                MethodResult::Rows(fields) | MethodResult::Curve(fields) => show(fields, &result),
                MethodResult::Transaction => panic!("{} asks for a transaction", method.name),
            };
            let text = text.unwrap_or_else(|error| panic!("{}: {error}", method.name));
            shown.insert(method.name, text);
        }
        for (name, expected) in [
            ("defi_balance", "12.5 vNPT    0000"),
            (
                "defi_history",
                "confirmed     2.5   nolgar1abcd...wxyz  2.5  sofun  3",
            ),
            ("defi_history", "spent in height  is change"),
            ("defi_pending", "sofun  2.5              2.5"),
            ("defi_status", "block height:   3"),
            ("defi_status", "0.21.0   /ip4/1.2.3.4/tcp/9798"),
            ("defi_connect", "token file: /token"),
            ("defi_send", &format!("id:         {}", hash.to_hex())),
        ] {
            assert!(shown[name].contains(expected), "{name}:\n{}", shown[name]);
        }
    }

    /// What the user typed, as a method's description reads it, is what the
    /// method takes.
    #[test]
    fn each_method_takes_the_parameters_that_its_description_reads() {
        let key = GenerationSpendingKey::derive_from_seed(Digest::default());
        let address = key.to_address().to_bech32m(NETWORK).unwrap();
        let hash = Digest::default().to_hex();
        let sample = |field_type: &FieldType| match field_type {
            FieldType::Amount => "1.5".to_owned(),
            FieldType::Address => address.clone(),
            FieldType::Integer => "1".to_owned(),
            FieldType::Text => "x".to_owned(),
            FieldType::Hash => hash.clone(),
            FieldType::Boolean => "true".to_owned(),
            FieldType::Date | FieldType::Percent | FieldType::Rows(_) => unreachable!(),
        };
        for method in every_method() {
            let typed = method.params.iter().map(|param| {
                let typed = match &param.field_type {
                    FieldType::Rows(fields) => Typed::Rows(vec![fields
                        .iter()
                        .map(|field| (field.name.clone(), sample(&field.field_type)))
                        .collect()]),
                    field_type => Typed::Text(sample(field_type)),
                };
                (param.name.clone(), typed)
            });
            let params = method.read(&typed.collect(), NETWORK).unwrap();
            let taken = match method.name.as_str() {
                "defi_createAccount" => takes::<api::CreateAccountRequest>(params),
                "defi_labelAccount" => takes::<api::LabelAccountRequest>(params),
                "defi_balance" | "defi_receivingAddress" => takes::<api::AccountRequest>(params),
                "defi_consolidate" => takes::<api::ConsolidateRequest>(params),
                "defi_send" => takes::<api::SendRequest>(params),
                "defi_history" => takes::<api::HistoryRequest>(params),
                "defi_cancel" => takes::<api::IdRequest>(params),
                "defi_transaction" => takes::<api::TransactionRequest>(params),
                "defi_connect" | "defi_disconnect" => takes::<api::ConnectionRequest>(params),
                "defi_alwaysAllow" => takes::<api::AlwaysAllowRequest>(params),
                "defi_dial" => takes::<api::DialRequest>(params),
                "defi_accounts" | "defi_pending" | "defi_connections" | "defi_status"
                | "defi_rescan" => takes::<NoParams>(params),
                name => panic!("no request type for {name}"),
            };
            assert_eq!(Ok(()), taken, "{}", method.name);
        }
    }

    /// `defi_send` without a fee typed takes the default fee.
    #[test]
    fn a_fee_typed_as_nothing_is_the_default_fee() {
        let [send] = wallet_screens()
            .into_iter()
            .find(|screen| screen.name == "Send")
            .unwrap()
            .actions
            .try_into()
            .unwrap();
        let read = |fee: &str| {
            let mut typed = send.filled(2, None);
            typed.insert("payments".to_owned(), Typed::Rows(vec![]));
            typed.insert("fee".to_owned(), Typed::Text(fee.to_owned()));
            let params = send.read(&typed, NETWORK).unwrap();
            serde_json::from_value::<api::SendRequest>(params).unwrap()
        };
        assert_eq!((None, 2), (read("").fee, read("").account));
        let fee = Some(NativeCurrencyAmount::coins(1).half().into());
        assert_eq!(fee, read("0.5").fee);
    }
}
