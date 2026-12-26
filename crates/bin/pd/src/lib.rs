//! Source code for the Penumbra node software.
#![allow(clippy::clone_on_copy)]
#![deny(clippy::unwrap_used)]
#![recursion_limit = "512"]
// Requires nightly.
#![cfg_attr(docsrs, feature(doc_auto_cfg))]

pub mod metrics;

pub mod cli;
pub mod bridge_proofs;
pub mod compute_provider;
pub mod custody_daemon;
pub mod dex_candles;
pub mod fill_bridge;
pub mod hub;
pub mod kms_signer;
pub mod migrate;
pub mod network;
pub mod pq;
pub mod relay_bnb;
pub mod relay_dot;
pub mod relay_evm;
pub mod relay_inj;
pub mod relay_l2;
pub mod relay_wum;
pub mod relay_zcash;
pub mod rpc_security;
pub mod simplex_ibc;
pub mod simplex_join;
pub mod simplex_node;
pub mod zcash_intent_light_client;
pub mod zcash_scanner;
pub mod zipserve;

pub use crate::metrics::register_metrics;
pub use penumbra_sdk_app::app::App;

pub const MINIFRONT_ARCHIVE_BYTES: &[u8] = include_bytes!("../../../../assets/minifront.zip");

pub const NODE_STATUS_ARCHIVE_BYTES: &[u8] = include_bytes!("../../../../assets/node-status.zip");
