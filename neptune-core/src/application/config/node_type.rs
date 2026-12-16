/// What a node stores of the blockchain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum NodeType {
    /// All historical blocks and the archival mutator set.
    #[default]
    Archival,

    /// The tip and the archival mutator set, but no historical blocks.
    Light,
}
