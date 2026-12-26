//! Recover unclaimed swaps (e.g. a `pcli tx swap` interrupted before the claim
//! transaction was submitted) by constructing and broadcasting the SwapClaim.
//!
//! Mirrors the swap-claim section of `pcli tx swap` but operates on all swaps
//! the view service reports as unclaimed (`height_claimed IS NULL`).
//!
//! Usage: cargo run --example recover_swap  (from crates/bin/pcli)

use anyhow::{bail, Context};
use camino::Utf8PathBuf;
use decaf377::Fq;
use penumbra_sdk_asset::Value;
use penumbra_sdk_custody::soft_kms::SoftKms;
use penumbra_sdk_dex::swap_claim::SwapClaimPlan;
use penumbra_sdk_fee::FeeTier;
use penumbra_sdk_keys::keys::AddressIndex;
use penumbra_sdk_proto::{
    box_grpc_svc,
    custody::v1::{
        custody_service_client::CustodyServiceClient, custody_service_server::CustodyServiceServer,
    },
    view::v1::{view_service_client::ViewServiceClient, view_service_server::ViewServiceServer},
};
use penumbra_sdk_view::{ViewClient, ViewServer};
use penumbra_sdk_wallet::plan::Planner;
use rand_core::OsRng;

use pcli::{config::CustodyConfig, config::PcliConfig, App};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install rustls crypto provider");

    let home = match std::env::var("PENUMBRA_PCLI_HOME") {
        Ok(h) => Utf8PathBuf::from(h),
        Err(_) => pcli::default_home(),
    };
    let config = PcliConfig::load(home.join("config.toml"))?;

    // Custody service (softkms, as configured).
    let custody = match &config.custody {
        CustodyConfig::SoftKms(soft_kms_config) => {
            let soft_kms = SoftKms::new(soft_kms_config.clone());
            let custody_svc = CustodyServiceServer::new(soft_kms);
            CustodyServiceClient::new(box_grpc_svc::local(custody_svc))
        }
        _ => bail!("unsupported custody backend, only SoftKms is supported"),
    };

    // In-process view service over the existing pcli database.
    let path = home.join("pcli-view.sqlite");
    let registry_path = home.join("registry.json");
    let registry_path = registry_path.exists().then_some(registry_path);
    let svc = ViewServer::load_or_initialize(
        Some(path),
        registry_path,
        &config.full_viewing_key,
        config.grpc_url.clone(),
    )
    .await?;
    let svc = ViewServiceServer::new(svc);
    let view = Some(ViewServiceClient::new(box_grpc_svc::local(svc)));

    let mut app = App {
        view,
        custody: custody.clone(),
        governance_custody: custody,
        config,
        home,
        save_transaction_here_instead: None,
    };

    app.sync().await?;

    let swaps = app.view().unclaimed_swaps().await?;
    if swaps.is_empty() {
        println!("no unclaimed swaps");
        return Ok(());
    }

    let params = app.view().app_params().await?;
    let gas_prices = app.view().gas_prices().await?;
    let asset_cache = app.view().assets().await?;

    for swap_record in swaps {
        println!(
            "unclaimed swap at position {:?}, claimed: {:?}",
            swap_record.position, swap_record.height_claimed
        );
        let pro_rata_outputs = swap_record
            .output_data
            .pro_rata_outputs((swap_record.swap.delta_1_i, swap_record.swap.delta_2_i));
        println!(
            "outputs: {} and {}",
            Value {
                amount: pro_rata_outputs.0,
                asset_id: swap_record.output_data.trading_pair.asset_1(),
            }
            .format(&asset_cache),
            Value {
                amount: pro_rata_outputs.1,
                asset_id: swap_record.output_data.trading_pair.asset_2(),
            }
            .format(&asset_cache)
        );

        let mut planner = Planner::new(OsRng);
        planner
            .set_gas_prices(gas_prices.clone())
            .set_fee_tier(FeeTier::Low);
        let plan = planner
            .swap_claim(SwapClaimPlan {
                swap_plaintext: swap_record.swap.clone(),
                position: swap_record.position,
                output_data: swap_record.output_data,
                epoch_duration: params.sct_params.epoch_duration,
                proof_blinding_r: Fq::rand(&mut OsRng),
                proof_blinding_s: Fq::rand(&mut OsRng),
            })
            .plan(app.view(), AddressIndex::new(0))
            .await
            .context("can't plan swap claim")?;

        let tx_id = app.build_and_submit_transaction(plan).await?;
        println!("submitted swap claim transaction: {tx_id}");
    }

    Ok(())
}
