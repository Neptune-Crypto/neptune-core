//! A driver reading a RegTest node over JSON-RPC.

use neptune_defi::chain::BlockId;
use neptune_defi::chain::ObservedBlock;
use neptune_defi::driver::Chain;
use neptune_defi::driver::ChainError;
use neptune_defi::driver::ChainState;
use neptune_defi::driver::Driver;
use neptune_defi::driver::RpcChain;

use common::mine_block;
use common::start_node;

mod common;

/// The blocks a driver applied, in order.
#[derive(Debug, Default)]
struct Applied(Vec<ObservedBlock>);

impl ChainState for Applied {
    fn apply(&mut self, block: &ObservedBlock) {
        self.0.push(block.clone());
    }

    fn roll_back_to(&mut self, _: BlockId) {
        panic!("a RegTest node of its own does not reorganize");
    }
}

/// The RPC chain reads every block as the node holds it, and the tip; and a
/// driver reading it fills a gap of missed notifications.
#[tokio::test(flavor = "multi_thread")]
async fn a_driver_follows_the_node_over_json_rpc() {
    let (client, mut state) = start_node().await;
    let mut blocks = vec![];
    for _ in 0..3 {
        blocks.push(mine_block(&mut state).await);
    }
    let chain = RpcChain { client };

    for block in &blocks {
        assert_eq!(
            Ok(ObservedBlock::from(block)),
            chain.block(block.hash()).await
        );
    }
    assert_eq!(Ok(blocks[2].hash()), chain.tip().await);
    let unknown = rand::random();
    assert_eq!(
        Err(ChainError::Unknown(unknown)),
        chain.block(unknown).await
    );

    // `blocks` gives the genesis block alone, the others as the node holds
    // them, and none beyond the tip.
    let genesis = chain.blocks(0u64.into(), 3u64.into()).await.unwrap();
    assert_eq!(1, genesis.len());
    assert_eq!(blocks[0].header().prev_block_digest, genesis[0].id.hash);
    assert_eq!(
        blocks.iter().map(ObservedBlock::from).collect::<Vec<_>>(),
        chain.blocks(1u64.into(), 3u64.into()).await.unwrap()
    );
    assert_eq!(Ok(vec![]), chain.blocks(4u64.into(), 10u64.into()).await);

    let mut driver = Driver::new(Applied::default(), 10);
    driver.on_block(blocks[0].hash(), &chain).await.unwrap();
    driver.on_block(blocks[2].hash(), &chain).await.unwrap();
    assert_eq!(
        blocks.iter().map(ObservedBlock::from).collect::<Vec<_>>(),
        driver.state().0
    );
}

/// An observed block's timestamp and guesser are the block's, and so are its
/// guesser outputs, which follow its transaction's outputs in the AOCL.
#[tokio::test(flavor = "multi_thread")]
async fn an_observed_block_has_the_blocks_guesser_outputs() {
    let (_, mut state) = start_node().await;
    let mut blocks = vec![];
    for _ in 0..3 {
        blocks.push(mine_block(&mut state).await);
    }

    for (block, next) in blocks.iter().zip(&blocks[1..]) {
        let observed = ObservedBlock::from(block);
        assert_eq!(block.header().timestamp, observed.timestamp);
        assert_eq!(
            block.header().guesser_receiver_data,
            observed.guesser_receiver_data
        );
        assert_eq!(
            block.kernel.guesser_fee_utxos().unwrap(),
            observed.guesser_utxos
        );

        let (leafs, addition_records): (Vec<_>, Vec<_>) = observed
            .guesser_outputs()
            .map(|(leaf, addition_record, _)| (leaf, addition_record))
            .unzip();
        assert_eq!(
            block.guesser_fee_addition_records().unwrap(),
            addition_records
        );
        assert_eq!(2, leafs.len());
        assert_eq!(
            observed.first_leaf_index + observed.outputs.len() as u64,
            leafs[0]
        );
        assert_eq!(leafs[0] + 1, leafs[1]);
        assert_eq!(block.body().max_aocl_leaf_index(), leafs[1]);
        assert_eq!(ObservedBlock::from(next).first_leaf_index, leafs[1] + 1);
    }
}
