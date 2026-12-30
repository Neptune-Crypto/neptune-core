//! Placing, cancelling, claiming and listing the bids of an account: the methods
//! `bid_*` of the dapp that [`VaultService`] is.
//!
//! A bid is a SOFuN order. Everything of a bid that is secret comes from the
//! account's secrets at one index, so a restored account finds its bids again and
//! can cancel or claim them. Two bids must not share an index: they would have the
//! same rewards, and one payment could fill both. So the next index is kept in a
//! file, which is written before `neptune-defi-wallet` hears of the bid.

use std::io;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

use neptune_consensus::block::Block;
use neptune_consensus::block::MINING_REWARD_TIME_LOCK_PERIOD;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use num_traits::Zero;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use tasm_lib::triton_vm::prelude::BFieldCodec;

use super::own::Bid;
use super::own::BidKeys;
use super::own::Closing;
use super::Sofun;
use super::SofunParams;
use crate::standing_swap_order::StandingSwapOrder;
use crate::vault::service::call;
use crate::vault::service::positive;
use crate::vault::service::with_note;
use crate::vault::service::AmountRequest;
use crate::vault::service::Failure;
use crate::vault::service::VaultService;
use crate::wallet::api;
use crate::wallet::daemon;
use crate::wallet::daemon::parse;
use crate::wallet::daemon::NoParams;
use crate::wallet::keys::LockHash;
use crate::wallet::methods::to_the_minute;
use crate::wallet::methods::Field;
use crate::wallet::methods::FieldType;
use crate::wallet::methods::Method;
use crate::wallet::methods::MethodResult;
use crate::wallet::methods::Shown;
use crate::wallet::session::CallError;
use crate::wallet::session::DappSession;

/// The parameters of `bid_cancel` and of `bid_claim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BidRequest {
    /// The bid's number, as `bid_list` gives it: the AOCL leaf index of its UTXO.
    pub bid: u64,
}

/// The result of `bid_preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BidPreview {
    /// The two amounts together, in words.
    pub exchange: String,

    /// As in [`BidRow::markup`].
    pub markup: String,

    /// The NPT deposited for the vNPT that the account lacks.
    #[serde(rename = "deposit")]
    pub deposit_npt: RpcNativeCurrencyAmount,
}

/// `offered` vNPT for `demanded` NPT, in words.
fn exchange(offered: NativeCurrencyAmount, demanded: NativeCurrencyAmount) -> String {
    format!(
        "{} vNPT now for {} NPT time-locked for three years",
        api::rounded(offered),
        api::rounded(demanded)
    )
}

/// How much more `demanded` is than `offered`, in percent of `offered`, to two
/// decimals.
// ponytail: f64 is exact enough for two decimals of a percentage.
fn markup(offered: NativeCurrencyAmount, demanded: NativeCurrencyAmount) -> String {
    let ratio = demanded.to_nau() as f64 / offered.to_nau() as f64;
    format!("{:.2}%", (ratio - 1.0) * 100.0)
}

/// One point of the result of `bid_market`: of the bids that a composer could
/// fill in the next block, those whose markup is at most `markup`, and the vNPT
/// that they offer together.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketPoint {
    /// In percent, as in [`BidRow::markup`].
    pub markup: f64,
    pub offered: RpcNativeCurrencyAmount,
    pub bids: u64,
}

/// The market of `orders` for a block with subsidy `subsidy` filled at `now`:
/// the vNPT that the orders fillable then offer, cumulative by markup. There is
/// a point at each markup that an order has.
///
/// A block fills the one order that offers the most, that is, the one with the
/// lowest markup, since all demand the same. So a bid at markup `m` waits for
/// the bids at the point before `m` to be filled.
pub fn market<'a>(
    orders: impl Iterator<Item = &'a StandingSwapOrder<Sofun>>,
    subsidy: NativeCurrencyAmount,
    now: Timestamp,
) -> Vec<MarketPoint> {
    let mut offers: Vec<NativeCurrencyAmount> = orders
        .filter(|order| order.subsidy() == subsidy && order.is_fillable_at(now))
        .map(|order| order.offered_amount())
        .filter(|offered| offered.is_positive())
        .collect();
    // The most vNPT first is the lowest markup first.
    offers.sort_unstable_by_key(|offered| std::cmp::Reverse(*offered));
    let demanded = subsidy.half();
    let mut points: Vec<MarketPoint> = vec![];
    let mut total = NativeCurrencyAmount::zero();
    for (index, offered) in offers.iter().enumerate() {
        total += *offered;
        if offers.get(index + 1) == Some(offered) {
            continue;
        }
        let ratio = demanded.to_nau() as f64 / offered.to_nau() as f64;
        points.push(MarketPoint {
            markup: (ratio - 1.0) * 100.0,
            offered: total.into(),
            bids: index as u64 + 1,
        });
    }
    points
}

/// One row of the result of `bid_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BidRow {
    pub bid: u64,
    pub offers_vnpt: RpcNativeCurrencyAmount,

    /// The reward, which is time-locked.
    pub demands_npt: RpcNativeCurrencyAmount,

    /// The two amounts together, in words.
    pub exchange: String,

    /// How much more NPT the bid demands than it offers vNPT, in percent of
    /// what it offers, over the three years that the NPT are time-locked.
    pub markup: String,

    /// `open`, `cancelled`, `filled` or `claimed`.
    pub status: String,

    /// Until when the bid can be filled, if it is open.
    pub fillable_until: Option<Timestamp>,

    /// When the reward is released, if the bid is filled.
    pub release_date: Option<Timestamp>,
}

/// The methods `bid_*`.
pub(crate) fn methods() -> Vec<Method> {
    let asks = |name: &str, help: &str, param| Method {
        name: name.to_owned(),
        help: help.to_owned(),
        params: vec![param],
        result: MethodResult::Transaction,
        only_reads: false,
        preview: None,
        shown: Shown::Action,
    };
    let bid = Field::new("bid", FieldType::Integer);
    let bid_rows = || {
        MethodResult::Rows(vec![
            bid.clone(),
            Field::new("exchange", FieldType::Text),
            Field::new("markup", FieldType::Text),
            Field::new("status", FieldType::Text),
            Field::new("fillableUntil", FieldType::Date),
            Field::new("releaseDate", FieldType::Date),
        ])
    };
    vec![
        Method {
            name: "bid_list".to_owned(),
            help: "Your bids: open, or filled and not claimed".to_owned(),
            params: vec![],
            result: bid_rows(),
            only_reads: true,
            preview: None,
            shown: Shown::Above,
        },
        Method {
            name: "bid_market".to_owned(),
            help: "Market: the vNPT of all open bids, cumulative by markup".to_owned(),
            params: vec![],
            result: MethodResult::Curve(vec![
                Field::new("markup", FieldType::Percent),
                Field::new("offered", FieldType::Amount).of("vNPT"),
                Field::new("bids", FieldType::Integer),
            ]),
            only_reads: true,
            preview: None,
            shown: Shown::Above,
        },
        Method {
            name: "bid_history".to_owned(),
            help: "Your past bids: cancelled, or claimed".to_owned(),
            params: vec![],
            result: bid_rows(),
            only_reads: true,
            preview: None,
            shown: Shown::Below,
        },
        Method {
            preview: Some("bid_preview".to_owned()),
            ..asks(
                "bid_place",
                "Offer vNPT for half of a block subsidy, time-locked for three years. \
                 NPT is deposited for the vNPT that the account lacks",
                Field::new("amount", FieldType::Amount).of("vNPT"),
            )
        },
        Method {
            name: "bid_preview".to_owned(),
            help: "Show what bid place would offer and get".to_owned(),
            params: vec![Field::new("amount", FieldType::Amount).of("vNPT")],
            result: MethodResult::Record(vec![
                Field::new("exchange", FieldType::Text),
                Field::new("markup", FieldType::Text),
                Field::new("deposit", FieldType::Amount).of("NPT"),
            ]),
            only_reads: true,
            preview: None,
            shown: Shown::Action,
        },
        asks(
            "bid_cancel",
            "Take back the vNPT of an open bid",
            bid.clone(),
        ),
        asks(
            "bid_claim",
            "Claim the NPT of a filled bid, once it is released",
            bid,
        ),
    ]
}

impl<C: RpcApi + Clone + Send + Sync + 'static> VaultService<C> {
    /// The result of the method `method`, one of [`methods`].
    pub(crate) async fn call_bid(
        &self,
        account: u32,
        method: &str,
        params: Value,
    ) -> Result<Value, daemon::Failure> {
        let failed = |error| daemon::Failure::new(daemon::Failure::REFUSED, error);
        Ok(match method {
            "bid_list" | "bid_history" => {
                let NoParams {} = parse(params)?;
                let bids = self.list_bids(account).await.map_err(failed)?;
                let is_past = |bid: &BidRow| matches!(bid.status.as_str(), "cancelled" | "claimed");
                let wanted = method == "bid_history";
                json!(bids
                    .into_iter()
                    .filter(|bid| is_past(bid) == wanted)
                    .collect::<Vec<_>>())
            }
            "bid_market" => {
                let NoParams {} = parse(params)?;
                json!(self.market().await.map_err(failed)?)
            }
            "bid_preview" => {
                let request = parse(params)?;
                json!(self.preview_bid(account, request).await.map_err(failed)?)
            }
            "bid_place" => {
                let request = parse(params)?;
                json!(self.place_bid(account, request).await.map_err(failed)?)
            }
            "bid_cancel" => {
                let request = parse(params)?;
                json!(self.cancel_bid(account, request).await.map_err(failed)?)
            }
            "bid_claim" => {
                let request = parse(params)?;
                json!(self.claim_bid(account, request).await.map_err(failed)?)
            }
            _ => {
                return Err(daemon::Failure::new(
                    daemon::Failure::METHOD_NOT_FOUND,
                    format!("there is no method {method}"),
                ))
            }
        })
    }

    /// Have `keys` be the account's, as many as it takes to find all its bids.
    ///
    /// The first key is asked for every time, since `neptune-defi-wallet` may have
    /// been restarted with another phrase.
    async fn derive_keys(
        &self,
        wallet: &DappSession,
        keys: &mut Vec<BidKeys>,
    ) -> Result<(), Failure> {
        let first = derive(wallet, 0).await?;
        if keys.first() != Some(&first) {
            *keys = vec![first];
        }
        loop {
            let needed = {
                let inner = self.inner.lock().await;
                inner.check_synced()?;
                inner.driver.state().1.keys_needed(keys)
            };
            if keys.len() >= needed {
                return Ok(());
            }
            while keys.len() < needed {
                keys.push(derive(wallet, keys.len()).await?);
            }
        }
    }

    /// The account's bid `number`, its index and its keys.
    async fn own_bid(
        &self,
        wallet: &DappSession,
        account: u32,
        number: u64,
    ) -> Result<(usize, Bid, BidKeys), Failure> {
        let mut all_keys = self.bid_keys.lock().await;
        let keys = all_keys.entry(account).or_default();
        self.derive_keys(wallet, keys).await?;
        let inner = self.inner.lock().await;
        let own = inner.driver.state().1.own(keys);
        let (index, bid) = own
            .into_iter()
            .find(|(_, bid)| bid.id.0 == number)
            .ok_or_else(|| format!("account {account} has no bid {number}"))?;
        Ok((index, bid.clone(), keys[index]))
    }

    /// The market for the next block, of every open bid on the chain.
    async fn market(&self) -> Result<Vec<MarketPoint>, Failure> {
        let inner = self.inner.lock().await;
        inner.check_synced()?;
        let tip = inner.driver.tip().ok_or("no block was read yet")?;
        let subsidy = Block::generation_subsidy(tip.height.next().get_generation());
        let open = inner.driver.state().1.open().map(|bid| &bid.order);
        Ok(market(open, subsidy, Timestamp::now()))
    }

    /// The bids of the account, those placed last at the end.
    pub(crate) async fn list_bids(&self, account: u32) -> Result<Vec<BidRow>, Failure> {
        let wallet = self.wallet(account).await?;
        let mut all_keys = self.bid_keys.lock().await;
        let keys = all_keys.entry(account).or_default();
        self.derive_keys(&wallet, keys).await?;
        let own: Vec<_> = {
            let inner = self.inner.lock().await;
            let own = inner.driver.state().1.own(keys).into_iter();
            own.map(|(index, bid)| (bid.clone(), keys[index])).collect()
        };
        drop(all_keys);

        let mut rows = vec![];
        for (bid, keys) in own {
            let status = match bid.closed {
                None => "open",
                Some((_, Closing::Cancelled)) => "cancelled",
                Some((_, Closing::Filled(_))) if self.is_claimed(&bid, &keys).await? => "claimed",
                Some((_, Closing::Filled(_))) => "filled",
            };
            let last_release_date = bid.order.params().last_release_date();
            let fillable_until = last_release_date
                .ok()
                .filter(|_| bid.closed.is_none())
                .map(|last| last - MINING_REWARD_TIME_LOCK_PERIOD);
            let (offered, demanded) = (bid.order.offered_amount(), bid.order.demanded_amount());
            rows.push(BidRow {
                bid: bid.id.0,
                exchange: exchange(offered, demanded),
                markup: markup(offered, demanded),
                offers_vnpt: bid.order.offered_amount().into(),
                demands_npt: bid.order.demanded_amount().into(),
                status: status.to_owned(),
                fillable_until,
                release_date: bid.release_date(),
            });
        }
        Ok(rows)
    }

    /// Whether the reward of the bid, made with `keys`, is spent.
    async fn is_claimed(&self, bid: &Bid, keys: &BidKeys) -> Result<bool, Failure> {
        let Some(index_set) = bid.reward_index_set(keys) else {
            return Ok(false);
        };
        let answer = self.chain.client.are_bloom_indices_set(index_set).await;
        Ok(answer.map_err(|error| error.to_string())?.are_set)
    }

    /// The file that holds the index of the next bid of the account whose keys at
    /// index 0 are `first`. Another phrase has another file.
    fn next_index_path(&self, account: u32, first: &BidKeys) -> PathBuf {
        let phrase = &first.seed.to_hex()[..16];
        let directory = self.settings.wallet_directory.join("dapps");
        directory.join(format!("{account}-sofun-{phrase}.next-bid"))
    }

    /// Ask for a transaction that places a bid for a block of the generation of the
    /// next one. It spends the account's vNPT, and deposits NPT for the rest.
    //
    // ponytail: the bid is for the current generation even shortly before it ends,
    // after which nobody can fill it. Let the user name the generation when the next
    // one, years away, comes near.
    /// What `bid_place` would offer and get for `request`, and the NPT it would
    /// deposit for the vNPT that the account lacks.
    async fn preview_bid(
        &self,
        account: u32,
        request: AmountRequest,
    ) -> Result<BidPreview, Failure> {
        let offered = positive(request.amount)?;
        let wallet = self.wallet(account).await?;
        let tip = self.inner.lock().await.driver.tip();
        let tip = tip.ok_or("no block was read yet")?;
        let demanded = Block::generation_subsidy(tip.height.next().get_generation()).half();
        let mut scratch = with_note(String::new());
        let deposit = self.spend_up_to(&wallet, offered, &mut scratch).await?;
        Ok(BidPreview {
            exchange: exchange(offered, demanded),
            markup: markup(offered, demanded),
            deposit_npt: deposit.into(),
        })
    }

    async fn place_bid(&self, account: u32, request: AmountRequest) -> Result<api::Asked, Failure> {
        let offered = positive(request.amount)?;
        let wallet = self.wallet(account).await?;

        // The lock is held until the index is recorded as used, so that no other
        // bid takes it.
        let mut all_keys = self.bid_keys.lock().await;
        let keys = all_keys.entry(account).or_default();
        self.derive_keys(&wallet, keys).await?;
        let (after_last, tip) = {
            let inner = self.inner.lock().await;
            let own = inner.driver.state().1.own(keys);
            let last = own.iter().map(|(index, _)| *index).max();
            let tip = inner.driver.tip().ok_or("no block was read yet")?;
            (last.map_or(0, |last| last + 1), tip)
        };

        let path = self.next_index_path(account, &keys[0]);
        let recorded = read_index(&path).map_err(|error| cannot("read", &path, &error))?;
        if recorded.is_none() && self.settings.scan_from > BlockHeight::genesis() {
            return Err(
                "it is not known which bids the account placed before; start neptune-sofun \
                 without --scan-from to place the first one"
                    .to_owned(),
            );
        }
        let index = recorded.unwrap_or(0).max(after_last);
        let Some(bid_keys) = keys.get(index) else {
            return Err(format!(
                "none of the last {} bids was found on the chain, and after a restore no further \
                 one would be found. Start neptune-sofun without --scan-from; if they are still \
                 not found and none of them will be confirmed, delete {}",
                index - after_last,
                path.display()
            ));
        };

        let epoch = tip.height.next().get_generation();
        let order = StandingSwapOrder::<Sofun>::new(
            offered,
            SofunParams {
                d_zero: Timestamp::now() + MINING_REWARD_TIME_LOCK_PERIOD,
                epoch: epoch.try_into().map_err(|_| "the chain is too long")?,
            },
            bid_keys.seed,
            bid_keys.hash_lock.post_image,
            bid_keys.reward_lock_script_hash,
            bid_keys.reward_receiver_preimage.hash(),
        )
        .map_err(|error| format!("cannot make the bid: {error:?}"))?;

        let mut transaction = with_note(format!(
            "bid {} vNPT for {} NPT, time-locked for three years",
            api::exact(offered),
            api::exact(order.demanded_amount())
        ));
        let lacking = self.spend_up_to(&wallet, offered, &mut transaction).await?;
        if !lacking.is_zero() {
            self.create_vault(lacking, &mut transaction);
        }
        let utxo = order.order_utxo();
        transaction.outputs.push(api::Output::Utxo {
            utxo: utxo.utxo.into(),
            sender_randomness: utxo.sender_randomness,
            receiver_digest: utxo.receiver_digest,
        });
        let announcement = order.announce(&Sofun::asset_pair());
        transaction.announcements.push(announcement.message.into());

        let record =
            |next| write_index(&path, next).map_err(|error| cannot("write", &path, &error));
        record(index + 1)?;
        let drafted = match wallet.call("dapp_transact", transaction).await {
            Ok(drafted) => drafted,
            // There is no transaction, so the index is still free.
            Err(error @ CallError::Refused(_)) => {
                record(index)?;
                return Err(error.to_string());
            }
            // There may be one.
            Err(error) => return Err(error.to_string()),
        };
        let id = self.complete(&wallet, drafted).await?;
        Ok(api::Asked { id })
    }

    /// Ask for a transaction that spends an open bid of the account's with its
    /// cancel secret, and returns the vNPT.
    async fn cancel_bid(&self, account: u32, request: BidRequest) -> Result<api::Asked, Failure> {
        let wallet = self.wallet(account).await?;
        let (index, bid, _) = self.own_bid(&wallet, account, request.bid).await?;
        match bid.closed {
            None => {}
            Some((_, Closing::Cancelled)) => return Err("the bid is cancelled already".to_owned()),
            Some((_, Closing::Filled(_))) => {
                return Err("the bid is filled; `bid_claim` claims its reward".to_owned())
            }
        }

        let secret = secret(&wallet, index).await?;
        let offered = bid.order.offered_amount();
        let mut transaction = with_note(format!(
            "cancel bid {}, of {} vNPT",
            request.bid,
            api::exact(offered)
        ));
        transaction.foreign_inputs.push(foreign_input(
            bid.order.order_utxo().utxo,
            bid.id.0,
            bid.order.offered_sender_randomness(),
            bid.order.offered_receiver_preimage(),
            &bid.order.lock_script().cancel(&secret),
        ));
        transaction.outputs.push(api::Output::Change {
            coins: vec![self.token(offered)],
        });
        let id = self.ask_for(&wallet, transaction).await?;
        Ok(api::Asked { id })
    }

    /// Ask for a transaction that spends the released reward of a filled bid of the
    /// account's. It has no outputs of its own, so `neptune-defi-wallet` pays all
    /// but the fee to the account.
    async fn claim_bid(&self, account: u32, request: BidRequest) -> Result<api::Asked, Failure> {
        let wallet = self.wallet(account).await?;
        let (index, bid, keys) = self.own_bid(&wallet, account, request.bid).await?;
        let (Some(reward), Some(release_date)) = (bid.reward(), bid.release_date()) else {
            return Err("the bid is not filled".to_owned());
        };
        let paid = bid.order.reward(reward.grid_point);
        let paid = paid.expect("a reward is at a point of the grid");
        if !paid.utxo.can_spend_at(Timestamp::now()) {
            return Err(format!(
                "the reward is time-locked until {}",
                to_the_minute(release_date)
            ));
        }
        if self.is_claimed(&bid, &keys).await? {
            return Err("the reward is claimed already".to_owned());
        }

        let secret = secret(&wallet, index).await?;
        let mut transaction = with_note(format!("claim the reward of bid {}", request.bid));
        transaction.foreign_inputs.push(foreign_input(
            paid.utxo,
            reward.aocl_leaf_index,
            paid.sender_randomness,
            keys.reward_receiver_preimage,
            &keys.hash_lock.unlock(&secret),
        ));
        let id = self.ask_for(&wallet, transaction).await?;
        Ok(api::Asked { id })
    }
}

/// The keys of the account's bid at `index`.
async fn derive(wallet: &DappSession, index: usize) -> Result<BidKeys, Failure> {
    let request = hash_lock(index)?;
    let key = api::DappKeyRequest {
        index: request.index,
    };
    let key: api::DappKey = call(wallet, "dapp_key", key).await?;
    let image: api::HashLockImage = call(wallet, "dapp_hashLock", request).await?;
    Ok(BidKeys::new(key.key, &image.image))
}

/// The secret that cancels the account's bid at `index`, and unlocks its reward.
async fn secret(wallet: &DappSession, index: usize) -> Result<[u8; 32], Failure> {
    let secret: api::HashLockSecret =
        call(wallet, "dapp_hashLockSecret", hash_lock(index)?).await?;
    Ok(secret.secret)
}

fn hash_lock(index: usize) -> Result<api::HashLockRequest, Failure> {
    Ok(api::HashLockRequest {
        hash: LockHash::Sha3_256.code(),
        index: index.try_into().map_err(|_| "there are too many bids")?,
    })
}

fn foreign_input(
    utxo: Utxo,
    aocl_leaf_index: u64,
    sender_randomness: Digest,
    receiver_preimage: Digest,
    unlock: &LockScriptAndWitness,
) -> api::ForeignInput {
    api::ForeignInput {
        utxo: utxo.into(),
        aocl_leaf_index,
        sender_randomness,
        receiver_preimage,
        lock_script_and_witness: unlock.encode().into(),
    }
}

fn cannot(what: &str, path: &Path, error: &io::Error) -> Failure {
    format!("cannot {what} {}: {error}", path.display())
}

/// The index in the file at `path`, or none if there is no such file.
fn read_index(path: &Path) -> io::Result<Option<usize>> {
    match std::fs::read_to_string(path) {
        Ok(index) => index.trim().parse().map(Some).map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Write `index` to the file at `path`, which is replaced by a rename, so that it
/// always holds an index.
fn write_index(path: &Path, index: usize) -> io::Result<()> {
    let temporary = path.with_extension("next-bid-new");
    let mut file = std::fs::File::create(&temporary)?;
    writeln!(file, "{index}")?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(coins: u32, d_zero: Timestamp, epoch: u32) -> StandingSwapOrder<Sofun> {
        let keys = BidKeys::new(Digest::default(), &[0; 32]);
        StandingSwapOrder::<Sofun>::new(
            NativeCurrencyAmount::coins(coins),
            SofunParams { d_zero, epoch },
            keys.seed,
            keys.hash_lock.post_image,
            keys.reward_lock_script_hash,
            keys.reward_receiver_preimage.hash(),
        )
        .unwrap()
    }

    /// The market adds up the vNPT of the bids fillable now for the subsidy, the
    /// lowest markup first, with one point for bids of the same markup. A bid
    /// that can no longer be filled, or is for another subsidy, is left out.
    #[test]
    fn the_market_is_cumulative_by_markup() {
        let now = Timestamp::now();
        let fresh = now + MINING_REWARD_TIME_LOCK_PERIOD;
        let orders = [
            order(10, fresh, 0),
            order(20, fresh, 0),
            order(5, fresh, 0),
            order(20, fresh, 0),
            order(100, now - Timestamp::years(20), 0),
            order(50, fresh, 1),
        ];
        let subsidy = Block::generation_subsidy(0);
        let points = market(orders.iter(), subsidy, now);
        let amounts: Vec<(u64, NativeCurrencyAmount)> = points
            .iter()
            .map(|point| (point.bids, point.offered.into()))
            .collect();
        let coins = NativeCurrencyAmount::coins;
        assert_eq!(
            vec![(2, coins(40)), (3, coins(50)), (4, coins(55))],
            amounts
        );
        let half = subsidy.half().to_nau() as f64;
        let expected = |offered: u32| (half / coins(offered).to_nau() as f64 - 1.0) * 100.0;
        let markups: Vec<f64> = points.iter().map(|point| point.markup).collect();
        assert_eq!(vec![expected(20), expected(10), expected(5)], markups);
        assert!(market([].iter(), subsidy, now).is_empty());
    }
}
