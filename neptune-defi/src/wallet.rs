//! The defi wallet, `neptune-defi-wallet`, as `wallet-design.md` describes it.

pub mod address;
pub mod api;
pub mod approval;
pub mod build;
pub mod client;
pub mod daemon;
pub mod keys;
pub mod methods;
#[cfg(feature = "mock")]
pub mod mock;
pub mod prove;
pub mod scan;
pub mod screens;
pub mod session;
pub mod signing;
pub mod state;
pub mod ui;
