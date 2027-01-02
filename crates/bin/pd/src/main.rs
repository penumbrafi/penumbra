#![allow(clippy::clone_on_copy)]
#![deny(clippy::unwrap_used)]
#![recursion_limit = "512"]
use std::io::IsTerminal as _;
use std::{error::Error, process::exit};

use metrics_tracing_context::{MetricsLayer, TracingContextLayer};
use metrics_util::layers::Stack;

use anyhow::{anyhow, Context};
use cnidarium::Storage;
use metrics_exporter_prometheus::PrometheusBuilder;
use pd::{
    cli::{MigrateCommand, NetworkCommand, Opt, RootCommand},
    migrate::Migration::{IbcClientRecovery, Mainnet6, NoOp, ReadyToStart},
    network::{
        config::{get_network_dir, parse_tm_address, url_has_necessary_parts},
        generate::NetworkConfig,
        join::network_join,
    },
};
use penumbra_sdk_app::app_version::check_and_update_app_version;
use penumbra_sdk_app::{APP_VERSION, SUBSTORE_PREFIXES};
use penumbra_sdk_tower_trace::remote_addr;
use rand::Rng;
use rand_core::OsRng;
use rustls::crypto::aws_lc_rs;
use tendermint_config::net::Address as TendermintAddress;
use tower::ServiceBuilder;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::Instrument as _;
use tracing_subscriber::{prelude::*, EnvFilter};
use url::Url;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Validate options immediately.
    let Opt { cmd } = <Opt as clap::Parser>::parse();

    // Instantiate tracing layers.
    // The MetricsLayer handles enriching metrics output with labels from tracing spans.
    let metrics_layer = MetricsLayer::new();
    // The `FmtLayer` writes structured logs to stderr so CLI commands (`pd pq-keygen`, etc.)
    // emit clean machine-parseable JSON on stdout without log pollution.
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(true);
    // The `EnvFilter` layer is used to filter events based on `RUST_LOG`.
    let filter_layer = EnvFilter::try_from_default_env().or_else(|_| EnvFilter::try_new("info"))?;

    // Register the tracing subscribers.
    let registry = tracing_subscriber::registry()
        .with(filter_layer)
        .with(fmt_layer)
        .with(metrics_layer);
    registry.init();

    // Initialize HTTPS support
    // We log the error and continue, so the node is operational.
    if let Err(e) = aws_lc_rs::default_provider().install_default() {
        tracing::error!("failed to initialize rustls support: {:?}", e);
    }

    tracing::info!(version = env!("CARGO_PKG_VERSION"), "starting pd command");
    match cmd {
        RootCommand::Start {
            home,
            abci_bind,
            grpc_bind,
            grpc_auto_https,
            acme_staging,
            metrics_bind,
            cometbft_addr,
            enable_expensive_rpc,
        } => {
            // Use the given `grpc_bind` address if one was specified. If not, we will choose a
            // default depending on whether or not `grpc_auto_https` was set. See the
            // `RootCommand::Start::grpc_bind` documentation above.
            let grpc_bind = {
                use std::net::{IpAddr, Ipv4Addr, SocketAddr};
                const HTTP_DEFAULT: SocketAddr =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
                const HTTPS_DEFAULT: SocketAddr =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 443);
                let default = || {
                    if grpc_auto_https.is_some() {
                        HTTPS_DEFAULT
                    } else {
                        HTTP_DEFAULT
                    }
                };
                grpc_bind.unwrap_or_else(default)
            };

            // Ensure we have all necessary parts in the URL
            if !url_has_necessary_parts(&cometbft_addr) {
                anyhow::bail!(
                    "Failed to parse '--cometbft-addr' as URL: {}",
                    cometbft_addr
                )
            }

            // Unpack home directory. Accept an explicit path, but default
            // to a sane value if unspecified.
            let pd_home = match home {
                Some(h) => h,
                None => get_network_dir(None).join("node0").join("pd"),
            };
            let rocksdb_home = pd_home.join("rocksdb");

            // An interrupted `pd migrate prune` leaves `rocksdb_old` without `rocksdb`.
            // Opening storage here would silently create an empty database and
            // start syncing from genesis, so refuse instead.
            let rocksdb_old = pd_home.join("rocksdb_old");
            anyhow::ensure!(
                !(rocksdb_old.exists() && !rocksdb_home.exists()),
                "found {} but no {}: a `pd migrate prune` was interrupted mid-swap. \
                 Restore the database with `mv {} {}` before starting pd.",
                rocksdb_old.display(),
                rocksdb_home.display(),
                rocksdb_old.display(),
                rocksdb_home.display(),
            );

            let storage = Storage::load(rocksdb_home, SUBSTORE_PREFIXES.to_vec())
                .await
                .context(
                    "Unable to initialize RocksDB storage - is there another `pd` process running?",
                )?;
            check_and_update_app_version(storage.clone()).await?;

            tracing::info!(
                APP_VERSION,
                ?abci_bind,
                ?grpc_bind,
                ?grpc_auto_https,
                ?acme_staging,
                ?metrics_bind,
                %cometbft_addr,
                ?enable_expensive_rpc,
                "starting pd"
            );

            if penumbra_sdk_app::app::App::is_ready(storage.latest_snapshot()).await {
                tracing::info!("application ready to start");
            } else {
                tracing::warn!("application is halted, refusing to start");
                exit(0)
            }

            let abci_server = tokio::task::spawn(
                penumbra_sdk_app::server::new(storage.clone()).listen_tcp(abci_bind),
            );

            let tm_proxy = penumbra_sdk_tendermint_proxy::TendermintProxy::new(cometbft_addr);

            let grpc_routes =
                penumbra_sdk_app::rpc::routes(&storage, tm_proxy, enable_expensive_rpc)?
                    .into_axum_router()
                    .layer(
                        ServiceBuilder::new().layer(TraceLayer::new_for_grpc().make_span_with(
                            |req: &http::Request<_>| match remote_addr(req) {
                                Some(remote_addr) => {
                                    tracing::error_span!("grpc", ?remote_addr)
                                }
                                None => tracing::error_span!("grpc"),
                            },
                        )),
                    );

            // Create Axum routes for the frontend app.
            let frontend = pd::zipserve::router("/app/", pd::MINIFRONT_ARCHIVE_BYTES);
            let node_status = pd::zipserve::router("/", pd::NODE_STATUS_ARCHIVE_BYTES);

            // Now we drop down a layer of abstraction, from tonic to axum, and merge handlers.
            let router = grpc_routes
                .merge(frontend)
                .merge(node_status)
                // Set rather permissive CORS headers for pd's gRPC: the service
                // should be accessible from arbitrary web contexts, such as localhost,
                // or any FQDN that wants to reference its data.
                .layer(CorsLayer::permissive());

            let make_svc = router.into_make_service();

            // Now start the GRPC server, initializing an ACME client to use as a certificate
            // resolver if auto-https has been enabled. if auto-https is not enabled, we will
            // instead spawn a future that will never return.

            // TODO(janis): Is `axum_server::bind` sufficient to accept http1 (for grpc-web) and
            // http2 (for grpc) requests?
            //
            // See also this (about axum::serve, suggesting that it just works out of the box; does that
            // apply to axum_server::bind as well?)
            // https://github.com/tokio-rs/axum/blob/c596deafe48ed608775e312eef7d12ddbb0fd424/examples/websockets-http2/src/main.rs#L57-L59
            let grpc_server = axum_server::bind(grpc_bind);
            let (grpc_server, acme_worker) = match grpc_auto_https {
                Some(domain) => {
                    let (acceptor, acme_worker) =
                        penumbra_sdk_auto_https::axum_acceptor(pd_home, domain, !acme_staging);
                    let acme_worker = tokio::spawn(acme_worker);
                    let grpc_server =
                        tokio::task::spawn(grpc_server.acceptor(acceptor).serve(make_svc));
                    (grpc_server, acme_worker)
                }
                None => {
                    let acme_worker = tokio::task::spawn(futures::future::pending());
                    let grpc_server = tokio::task::spawn(grpc_server.serve(make_svc));
                    (grpc_server, acme_worker)
                }
            };

            // Configure a Prometheus recorder and exporter.
            use penumbra_sdk_dex::component::metrics::PrometheusBuilderExt;
            let (recorder, exporter) = PrometheusBuilder::new()
                .with_http_listener(metrics_bind)
                // Set explicit buckets so that Prometheus endpoint emits true histograms, rather
                // than the default distribution type summaries, for time-series data.
                .set_buckets_for_dex_metrics()?
                .build()
                .map_err(|e| {
                    let msg = format!(
                        "failed to build prometheus recorder; make sure {} is available",
                        &metrics_bind
                    );
                    tracing::error!(?e, ?msg);
                    anyhow!(msg)
                })?;

            Stack::new(recorder)
                // Adding the `TracingContextLayer` will add labels from the tracing span to metrics.
                // The only labels to be included are "chain_id" and "role".
                .push(TracingContextLayer::only_allow(["chain_id", "role"]))
                .install()
                .expect("global recorder already installed");

            // Spawn the HTTP service that lets Prometheus pull metrics from `pd`, and then
            // register pd's metrics with the exporter.
            tokio::spawn(exporter);
            pd::register_metrics();
            tokio::spawn(pd::metrics::sleep_worker::run());
            tokio::spawn(pd::metrics::cpu_worker::run());

            // We error out if a service errors, rather than keep running.
            // A special attempt is made to detect whether binding to target socket failed;
            // if so, we report that error explicitly, otherwise we fall back to reporting
            // whatever the error was.
            tokio::select! {
                x = abci_server => x?.map_err(|e| {
                    // The display impl on the ABCI error is sufficiently informative,
                    // so we don't need special handling of the failed-to-bind case.
                    let msg = format!("abci server on {} failed: {}", abci_bind, e);
                    tracing::error!("{}", msg);
                    anyhow::anyhow!(msg)
                }
                )?,

                x = grpc_server => x?.map_err(|e| {
                    let mut msg = format!("grpc server on {} failed: {}", grpc_bind, e);
                    // Detect if we have a bind error. We need to unpack nested errors, from
                    // tonic -> hyper -> std. Otherwise, only "transport error" is reported,
                    // which isn't informative enough to take action.
                    if let Some(e) = e.source() {
                        if let Some(e) = e.source() {
                            if let Some(e) = e.downcast_ref::<std::io::Error>() {
                                if e.kind().to_string().contains("address in use") {
                                    msg = format!("grpc bind socket already in use: {}", grpc_bind);
                                }
                            }
                        }
                    }
                    tracing::error!("{}", msg);
                    anyhow::anyhow!(msg)
                }
                )?,

                // if the acme worker returns an error, let's propagate it!
                x = acme_worker => x?.map_err(|error| {
                    let msg = format!("acme worker failed: {error}");
                    tracing::error!("{}", msg);
                    anyhow::anyhow!(msg)
                })?,
            };
        }

        RootCommand::Network {
            net_cmd: NetworkCommand::UnsafeResetAll {},
            network_dir,
        } => {
            let network_dir = get_network_dir(network_dir);
            if network_dir.exists() {
                tracing::info!("removing network directory: {}", network_dir.display());
                std::fs::remove_dir_all(network_dir)?;
            } else {
                tracing::info!(
                    "network directory does not exist, so not removing: {}",
                    network_dir.display()
                );
            }
        }

        RootCommand::Network {
            net_cmd:
                NetworkCommand::Join {
                    node,
                    archive_url,
                    moniker,
                    external_address,
                    tendermint_rpc_bind,
                    tendermint_p2p_bind,
                    leave_archive,
                },
            network_dir,
        } => {
            let output_dir = get_network_dir(network_dir);

            // If the output directory already exists, bail out, rather than overwriting.
            if output_dir.exists() {
                anyhow::bail!(
                    "output directory {:?} already exists, refusing to overwrite it",
                    output_dir
                );
            }

            // Check whether an external address was set, and parse as TendermintAddress.
            let external_address: Option<TendermintAddress> = match external_address {
                Some(a) => {
                    let u = Url::parse(format!("tcp://{}", a).as_str())?;
                    parse_tm_address(None, &u).ok()
                }
                None => None,
            };

            // Set custom moniker, or default to random string suffix.
            let node_name = match moniker {
                Some(m) => m,
                None => format!("node-{}", hex::encode(OsRng.gen::<u32>().to_le_bytes())),
            };

            // Join the target network, looking up network info and writing
            // local configs for pd and cometbft.
            network_join(
                output_dir.clone(),
                node,
                &node_name,
                external_address,
                tendermint_rpc_bind,
                tendermint_p2p_bind,
            )
            .await?;

            // Download and extract archive URL, if set.
            if let Some(archive_url) = archive_url {
                pd::network::join::unpack_state_archive(archive_url, output_dir, leave_archive)
                    .await?;
            }
        }

        RootCommand::Network {
            net_cmd:
                NetworkCommand::Generate {
                    peer_address_template,
                    timeout_commit,
                    epoch_duration,
                    unbonding_delay,
                    active_validator_limit,
                    allocations_input_file,
                    allocation_address,
                    validators_input_file,
                    chain_id,
                    gas_price_simple,
                    preserve_chain_id,
                    external_addresses,
                    proposal_voting_blocks,
                },
            network_dir,
        } => {
            // Build script computes the latest testnet name and sets it as an env variable
            let chain_id = match preserve_chain_id {
                true => chain_id.unwrap_or_else(|| env!("PD_LATEST_TESTNET_NAME").to_string()),
                false => {
                    // If preserve_chain_id is false, we append a random suffix to avoid collisions
                    let randomizer = OsRng.gen::<u32>();
                    let chain_id =
                        chain_id.unwrap_or_else(|| env!("PD_LATEST_TESTNET_NAME").to_string());
                    // We insert an 'x' in the randomized hex string to ensure it's not parsed as a
                    // revision id.
                    format!("{}-x{}", chain_id, hex::encode(randomizer.to_le_bytes()))
                }
            };

            let output_dir = get_network_dir(network_dir);
            // If the output directory already exists, bail out, rather than overwriting.
            if output_dir.exists() {
                anyhow::bail!(
                    "output directory {:?} already exists, refusing to overwrite it",
                    output_dir
                );
            }

            // Unpack external address information into a vec, since there could be multiple
            // values. We don't yet know how many validators will be in the genesis, but the
            // Testnet::generate constructor will assert that the number of external addresses,
            // if Some, is equal to the number of validators.
            let external_addresses: anyhow::Result<Vec<TendermintAddress>> =
                match external_addresses {
                    Some(a) => a
                        .split(',')
                        .map(|x| {
                            x.parse()
                                .context(format!("Failed to parse external address: {x}"))
                        })
                        .collect(),
                    None => Ok(Vec::new()),
                };

            let external_addresses = external_addresses?;

            // Build and write local configs based on input flags.
            tracing::info!(?chain_id, "Generating network config");
            let t = NetworkConfig::generate(
                &chain_id,
                Some(output_dir),
                peer_address_template,
                Some(external_addresses),
                allocations_input_file,
                allocation_address,
                validators_input_file,
                timeout_commit,
                active_validator_limit,
                epoch_duration,
                unbonding_delay,
                proposal_voting_blocks,
                gas_price_simple,
            )?;
            tracing::info!(
                n_validators = t.validators.len(),
                chain_id = %t.genesis.chain_id,
                "Writing config files for network"
            );
            t.write_configs()?;
        }
        RootCommand::Export {
            home,
            export_directory,
            export_archive,
            prune,
        } => {
            use fs_extra;

            // Export state as directory.
            let src_rocksdb_dir = home.join("rocksdb");
            tracing::info!(
                "copying node state {} -> {}",
                src_rocksdb_dir.display(),
                export_directory.display()
            );
            std::fs::create_dir_all(&export_directory)?;
            let copy_opts = fs_extra::dir::CopyOptions::new();
            fs_extra::copy_items(
                &[src_rocksdb_dir.as_path()],
                export_directory.as_path(),
                &copy_opts,
            )?;
            tracing::info!("finished copying node state");

            let dst_rocksdb_dir = export_directory.join("rocksdb");
            // If prune=true, then export-directory is required, because we must munge state prior
            // to compressing. So we'll just mandate the presence of the --export-directory arg
            // always.
            if prune {
                unimplemented!("storage pruning is unimplemented (for now)")
            }

            // Compress to tarball if requested.
            if let Some(archive_filepath) = export_archive {
                pd::migrate::archive_directory(
                    dst_rocksdb_dir.clone(),
                    archive_filepath.clone(),
                    Some("rocksdb".to_owned()),
                )?;
                tracing::info!("export complete: {}", archive_filepath.display());
            } else {
                // Provide friendly "OK" message that's still accurate without archiving.
                tracing::info!("export complete: {}", export_directory.display());
            }
        }
        RootCommand::MigrateRestart {
            home,
            comet_home,
            remove,
            disable,
            unsafe_test_chain_id,
            unsafe_test_rekey,
        } => {
            let (pd_home, comet_home) = match home {
                Some(h) => (h, comet_home),
                None => {
                    let base = get_network_dir(None).join("node0");
                    (base.join("pd"), Some(base.join("cometbft")))
                }
            };
            let remove = remove
                .iter()
                .map(|s| {
                    let bytes = hex::decode(s.trim())
                        .with_context(|| format!("invalid hex cometbft address: {s}"))?;
                    let arr: [u8; 20] = bytes
                        .try_into()
                        .map_err(|_| anyhow!("cometbft address must be 20 bytes: {s}"))?;
                    Ok(arr)
                })
                .collect::<anyhow::Result<Vec<[u8; 20]>>>()?;
            let new_state = if disable {
                penumbra_sdk_stake::validator::State::Disabled
            } else {
                penumbra_sdk_stake::validator::State::Jailed
            };
            tracing::info!(
                ?pd_home,
                ?comet_home,
                n_remove = remove.len(),
                ?new_state,
                "running restart-fork migration"
            );
            let parse_key = |b64: &str| -> anyhow::Result<tendermint::PublicKey> {
                serde_json::from_value(serde_json::json!({
                    "type": "tendermint/PubKeyEd25519",
                    "value": b64,
                }))
                .with_context(|| format!("invalid ed25519 consensus key {b64:?}"))
            };
            let rekey = unsafe_test_rekey
                .iter()
                .map(|pair| {
                    let (old, new) = pair
                        .split_once(':')
                        .with_context(|| format!("expected OLD_B64:NEW_B64, got {pair:?}"))?;
                    Ok((parse_key(old)?, parse_key(new)?))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let unsafe_test = pd::migrate::mainnet5_community_fork::UnsafeTestOptions {
                chain_id: unsafe_test_chain_id,
                rekey,
            };
            if unsafe_test.chain_id.is_some() || !unsafe_test.rekey.is_empty() {
                tracing::warn!(
                    ?unsafe_test,
                    "DRILL MODE: the result is NOT the mainnet restart state"
                );
            }
            pd::migrate::mainnet5_community_fork::run(
                pd_home,
                comet_home,
                remove,
                new_state,
                unsafe_test,
            )
            .await
            .context("restart-fork migration failed")?;
        }
        RootCommand::Migrate {
            home,
            comet_home,
            force,
            ready_to_start,
            migration_type,
        } => {
            let (pd_home, comet_home) = match home {
                Some(h) => (h, comet_home),
                None => {
                    // If no pd_home was configured, we're assuming we set up the
                    // data in the default location, in which case we also know where comet lives.
                    let base = get_network_dir(None).join("node0");
                    (base.join("pd"), Some(base.join("cometbft")))
                }
            };
            let pd_migrate_span = tracing::error_span!("pd_migrate");
            pd_migrate_span
                .in_scope(|| tracing::info!("migrating pd state in {}", pd_home.display()));

            // Handle migration subcommands
            match migration_type {
                Some(MigrateCommand::Prune {
                    chunk_size,
                    delete_old_db,
                    dry_run,
                    yes,
                    unverified,
                    i_understand_this_drops_per_chunk_verification,
                }) => {
                    // `--unverified` is a foot-gun for anyone restoring an archive
                    // fetched over an untrusted network; require the paired
                    // confirmation flag so the operator has to affirm they know
                    // what they are opting into.
                    if unverified && !i_understand_this_drops_per_chunk_verification {
                        eprintln!(
                            "--unverified drops per-chunk range-proof verification. \
                             Only run this against a source database you trust; a filesystem \
                             snapshot (ZFS/btrfs/LVM) taken before the prune is strongly \
                             recommended for rollback. Add \
                             --i-understand-this-drops-per-chunk-verification to proceed."
                        );
                        exit(2)
                    }
                    let mode = if unverified {
                        cnidarium::PruneMode::Unverified
                    } else {
                        cnidarium::PruneMode::Verified
                    };

                    // Preflight: report source size, estimated duration, RAM peak,
                    // faster alternatives, and whether this looks like a live node.
                    // Runs first even in the normal (non-dry-run) path so the
                    // operator can bail out before we hold pd's rocksdb open for
                    // hours.
                    let preflight =
                        pd::migrate::prune_preflight::Preflight::collect(&pd_home, chunk_size)
                            .context("preflight failed")?;
                    preflight.print();

                    if dry_run {
                        // Reported the plan, touched no disk. Exit 0 so scripts
                        // can `--dry-run` in CI without failing.
                        exit(0)
                    }

                    let long_downtime = preflight.estimated_rebuild_duration().as_secs() > 3600;
                    let requires_confirm = preflight.live_node_detected || long_downtime;
                    if requires_confirm && !yes {
                        let ok = pd::migrate::prune_preflight::confirm_prompt()
                            .context("confirmation prompt failed")?;
                        if !ok {
                            eprintln!("Aborted by operator. No changes made.");
                            exit(1)
                        }
                    }

                    // Non-consensus-breaking and safe to run any time the node is stopped.
                    // Handled before any halt-bit check so the database is opened once.
                    tracing::info!(?mode, "performing JMT pruning");
                    let options = pd::migrate::prune::PruneOptions {
                        chunk_size,
                        delete_old_db,
                        mode,
                    };
                    let (root_hash, version) = pd::migrate::prune::prune(&pd_home, &options)
                        .instrument(pd_migrate_span)
                        .await
                        .context("failed to perform JMT pruning")?;
                    tracing::info!(?root_hash, version, "JMT pruning complete");
                    exit(0)
                }
                Some(MigrateCommand::ReadyToStart) => {
                    tracing::info!("disabling halt order in local state");
                    ReadyToStart
                        .migrate(pd_home, comet_home, None, force)
                        .instrument(pd_migrate_span)
                        .await
                        .context("failed to disable halt bit in local state")?;
                    exit(0)
                }
                Some(MigrateCommand::IbcRecovery {
                    old_client_id,
                    new_client_id,
                    target_app_version,
                }) => {
                    tracing::info!(
                        "performing IBC client recovery: {} -> {} (app_version: {:?})",
                        old_client_id,
                        new_client_id,
                        target_app_version
                    );
                    IbcClientRecovery
                        .migrate_with_params(
                            pd_home,
                            comet_home,
                            None,
                            force,
                            vec![
                                old_client_id,
                                new_client_id,
                                target_app_version
                                    .map(|v| v.to_string())
                                    .unwrap_or_default(),
                            ],
                        )
                        .instrument(pd_migrate_span)
                        .await
                        .context("failed to perform IBC client recovery")?;
                }
                Some(MigrateCommand::Mainnet6) => {
                    // Every validator must write the same genesis.json, so the genesis
                    // time comes from the halted chain's last block, never the wall clock.
                    let genesis_start = pd::migrate::last_block_timestamp(pd_home.clone()).await?;
                    tracing::info!(?genesis_start, "performing mainnet-6 migration");
                    Mainnet6
                        .migrate(pd_home, comet_home, Some(genesis_start), force)
                        .instrument(pd_migrate_span)
                        .await
                        .context("failed to perform mainnet-6 migration")?;
                }
                Some(MigrateCommand::NoOp { target_app_version }) => {
                    tracing::info!(target_app_version, "performing no-op migration");
                    NoOp.migrate_with_params(
                        pd_home,
                        comet_home,
                        None,
                        force,
                        vec![target_app_version
                            .map(|v| v.to_string())
                            .unwrap_or_default()],
                    )
                    .instrument(pd_migrate_span)
                    .await
                    .context("failed to perform no-op migration")?;
                }
                Some(MigrateCommand::SimplexUpgrade { target_app_version }) => {
                    tracing::info!(
                        target_app_version,
                        "performing continuous-height Penumbra v2 Simplex upgrade migration"
                    );
                    pd::migrate::Migration::SimplexUpgrade
                        .migrate_with_params(
                            pd_home,
                            comet_home,
                            None,
                            force,
                            vec![target_app_version
                                .map(|v| v.to_string())
                                .unwrap_or_default()],
                        )
                        .instrument(pd_migrate_span)
                        .await
                        .context("failed to perform simplex-upgrade migration")?;
                }
                None => {
                    if ready_to_start {
                        // backward compatible interface.
                        tracing::info!("disabling halt flag in local state");
                        ReadyToStart
                            .migrate(pd_home, comet_home, None, force)
                            .instrument(pd_migrate_span)
                            .await
                            .context("failed to disable halt bit in local state")?;
                        exit(0)
                    }

                    let genesis_start = pd::migrate::last_block_timestamp(pd_home.clone()).await?;
                    tracing::info!(?genesis_start, "last block timestamp");
                    tracing::error!("This is the wrong migration routine for APP_VERSION=12. Mainnet upgrades with `pd migrate mainnet6`");
                }
            }
        }
        RootCommand::PqDevnet {
            validators,
            zoda_k,
            blocks_per_epoch,
            rpc_bind,
        } => {
            pd::pq::run_pq_devnet(validators, zoda_k, blocks_per_epoch, rpc_bind).await?;
        }
        RootCommand::PqKeygen {
            validator_id,
            seed_out,
            epoch_upper_depth,
        } => {
            pd::pq::run_pq_keygen(validator_id, seed_out, epoch_upper_depth)?;
        }
        RootCommand::PqNode {
            validator_id,
            p2p_bind,
            peers,
            zoda_k,
            blocks_per_epoch,
            slot_ms,
            genesis_unix_ms,
            nullify_timeout_ms,
            data_dir,
            zoda_retain_blocks,
            rpc_bind,
            validator_seed_file,
            validators_public_file,
            mainnet,
        } => {
            pd::pq::run_pq_node(
                validator_id,
                p2p_bind,
                peers,
                zoda_k,
                blocks_per_epoch,
                slot_ms,
                genesis_unix_ms,
                nullify_timeout_ms,
                data_dir,
                zoda_retain_blocks,
                rpc_bind,
                validator_seed_file,
                validators_public_file,
                mainnet,
            )
            .await?;
        }
        RootCommand::ComputeProvider { bind, upstream, pq_rpc, provider_id, serve, state } => {
            pd::compute_provider::run(bind, upstream, pq_rpc, provider_id, serve, state).await?;
        }
        RootCommand::HubServe { store, bind, pq_rpc } => {
            pd::hub::serve(store, bind, pq_rpc).await?;
        }
        RootCommand::CustodySigner { cmd } => {
            pd::pq::run_custody_signer(cmd).await?;
        }
        RootCommand::SimplexJoin {
            bootstrap_url,
            home,
            moniker,
            external_address,
            p2p_bind,
            grpc_bind,
            pq_rpc_bind,
            kms_bind,
            systemd_user,
            systemd_install,
            pd_bin,
            force,
            expected_validators_hash,
        } => {
            pd::simplex_join::run_simplex_join(pd::simplex_join::SimplexJoinOptions {
                bootstrap_url,
                home,
                moniker,
                external_address,
                p2p_bind,
                grpc_bind,
                pq_rpc_bind,
                kms_bind,
                systemd_user,
                systemd_install,
                pd_bin,
                force,
                expected_validators_hash,
            })
            .await?;
        }
        RootCommand::SimplexStart {
            home,
            chain_id,
            grpc_bind,
            pq_rpc_bind,
            admin_rpc_bind,
            slot_ms,
            empty_block_interval_ms,
            validators,
            seed_dex,
            bootstrap_url,
            observer,
            validator_index,
            p2p_bind,
            peers,
            validator_seed_file,
            validators_public_file,
            zoda_k,
            genesis_unix_ms,
            nullify_timeout_ms,
            epoch_upper_depth,
            unsafe_devnet,
            archive,
            jmt_keep_versions,
            jmt_in_place,
            compact_proposals,
            block_prover,
        } => {
            let file_cfg = match home.as_deref() {
                Some(dir) => pd::simplex_join::SimplexNodeConfig::load_from_home(dir)?,
                None => None,
            };
            let resolve_cfg_path = |p: Option<std::path::PathBuf>, fallback: Option<std::path::PathBuf>| -> Option<std::path::PathBuf> {
                if p.is_some() {
                    return p;
                }
                match (home.as_deref(), fallback) {
                    (Some(dir), Some(rel)) => {
                        Some(pd::simplex_join::SimplexNodeConfig::resolve_path(dir, &rel))
                    }
                    (_, other) => other,
                }
            };
            let eff_chain_id = chain_id
                .or_else(|| file_cfg.as_ref().map(|c| c.chain_id.clone()))
                .unwrap_or_else(|| "penumbra-1".to_string());
            let eff_grpc_bind = grpc_bind
                .or_else(|| file_cfg.as_ref().map(|c| c.grpc_bind))
                .unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 8080)));
            let eff_pq_rpc_bind = pq_rpc_bind
                .or_else(|| file_cfg.as_ref().map(|c| c.pq_rpc_bind))
                .unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 26657)));
            let eff_admin_rpc_bind = admin_rpc_bind
                .unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 26659)));
            let eff_slot_ms = slot_ms
                .or_else(|| file_cfg.as_ref().map(|c| c.slot_ms))
                .unwrap_or(3000);
            let eff_empty_block_interval_ms = empty_block_interval_ms
                .or_else(|| file_cfg.as_ref().and_then(|c| c.empty_block_interval_ms))
                .unwrap_or(pd::simplex_node::DEFAULT_EMPTY_BLOCK_INTERVAL_MS);
            let eff_validators = validators
                .or_else(|| file_cfg.as_ref().map(|c| c.validators))
                .unwrap_or(7);
            let eff_zoda_k = zoda_k
                .or_else(|| file_cfg.as_ref().map(|c| c.zoda_k))
                .unwrap_or(3);
            let eff_genesis_unix_ms = genesis_unix_ms
                .or_else(|| file_cfg.as_ref().map(|c| c.genesis_unix_ms))
                .unwrap_or(0);
            let eff_nullify_timeout_ms = nullify_timeout_ms
                .or_else(|| file_cfg.as_ref().map(|c| c.nullify_timeout_ms))
                .unwrap_or(2000);
            let eff_epoch_upper_depth = epoch_upper_depth
                .or_else(|| file_cfg.as_ref().and_then(|c| c.epoch_upper_depth));
            let eff_validator_index = validator_index
                .or_else(|| file_cfg.as_ref().and_then(|c| c.validator_index));
            let eff_p2p_bind = p2p_bind
                .or_else(|| file_cfg.as_ref().and_then(|c| c.p2p_bind));
            let eff_peers = if !peers.is_empty() {
                peers
            } else {
                file_cfg
                    .as_ref()
                    .map(|c| c.peers.clone())
                    .unwrap_or_default()
            };
            let eff_validator_seed_file = resolve_cfg_path(
                validator_seed_file,
                file_cfg.as_ref().and_then(|c| c.validator_seed_file.clone()),
            );
            let eff_validators_public_file = resolve_cfg_path(
                validators_public_file,
                file_cfg
                    .as_ref()
                    .and_then(|c| c.validators_public_file.clone()),
            );
            let eff_bootstrap_url = bootstrap_url
                .or_else(|| file_cfg.as_ref().and_then(|c| c.bootstrap_url.clone()));
            let eff_unsafe_devnet =
                unsafe_devnet || file_cfg.as_ref().map(|c| c.unsafe_devnet).unwrap_or(false);
            let cfg_observer = file_cfg
                .as_ref()
                .map(|c| c.role == "observer")
                .unwrap_or(false);

            let (p2p_opts, observer_opts) = if let Some(idx) = eff_validator_index {
                let bind = eff_p2p_bind.ok_or_else(|| {
                    anyhow::anyhow!(
                        "--p2p-bind is required when --validator-index is set for replicated P2P mode"
                    )
                })?;
                if eff_peers.len() < 4 {
                    anyhow::bail!(
                        "--peers must list at least 4 validator socket addresses in replicated P2P mode (got {})",
                        eff_peers.len()
                    );
                }
                (
                    Some(pd::simplex_node::SimplexP2pOptions {
                        validator_index: idx,
                        p2p_bind: bind,
                        peers: eff_peers,
                        zoda_k: eff_zoda_k,
                        genesis_unix_ms: eff_genesis_unix_ms,
                        nullify_timeout_ms: eff_nullify_timeout_ms,
                        validator_seed_file: eff_validator_seed_file,
                        validators_public_file: eff_validators_public_file,
                        epoch_upper_depth: eff_epoch_upper_depth,
                        compact_proposals,
                    }),
                    None,
                )
            } else if observer || cfg_observer || eff_bootstrap_url.is_some() {
                let url = eff_bootstrap_url.ok_or_else(|| {
                    anyhow::anyhow!(
                        "--bootstrap-url (or bootstrap_url in node.toml) is required in observer mode"
                    )
                })?;
                (
                    None,
                    Some(pd::simplex_node::SimplexObserverOptions {
                        bootstrap_url: url,
                        validators_public_file: eff_validators_public_file,
                    }),
                )
            } else {
                (None, None)
            };
            const DEFAULT_JMT_KEEP_VERSIONS: u64 = 10_000;
            let cfg_archive = file_cfg.as_ref().map(|c| c.archive).unwrap_or(false);
            let cfg_in_place = file_cfg.as_ref().map(|c| c.jmt_in_place).unwrap_or(false);
            if archive && (jmt_in_place || cfg_in_place) {
                anyhow::bail!("--archive and --jmt-in-place are mutually exclusive");
            }
            let eff_retention = if archive {
                cnidarium::RetentionPolicy::Archive
            } else if jmt_in_place {
                cnidarium::RetentionPolicy::LatestOnly
            } else if let Some(keep) = jmt_keep_versions {
                cnidarium::RetentionPolicy::KeepVersions(keep)
            } else if cfg_archive && cfg_in_place {
                anyhow::bail!("node.toml cannot enable both `archive` and `jmt_in_place`");
            } else if cfg_archive {
                cnidarium::RetentionPolicy::Archive
            } else if cfg_in_place {
                cnidarium::RetentionPolicy::LatestOnly
            } else {
                cnidarium::RetentionPolicy::KeepVersions(
                    file_cfg
                        .as_ref()
                        .and_then(|c| c.jmt_keep_versions)
                        .unwrap_or(DEFAULT_JMT_KEEP_VERSIONS),
                )
            };
            pd::simplex_node::run_simplex_node(
                home,
                eff_chain_id,
                eff_grpc_bind,
                eff_pq_rpc_bind,
                eff_admin_rpc_bind,
                eff_slot_ms,
                eff_empty_block_interval_ms,
                eff_validators,
                seed_dex,
                p2p_opts,
                observer_opts,
                eff_unsafe_devnet,
                eff_retention,
                block_prover,
            )
            .await?;
        }
        RootCommand::CustodyNode {
            signer_index,
            bind,
            share_file,
            backend,
            network,
            epoch,
            ledger_file,
        } => {
            pd::custody_daemon::run_custody_signer(
                signer_index,
                bind,
                share_file,
                backend,
                network,
                epoch,
                ledger_file,
            )
            .await?;
        }
        RootCommand::RelayEvm {
            beacon_rpc,
            eth_rpc,
            pd_rpc,
            relayer_address,
            vault_address,
            scan_blocks,
            verify_receipts_block,
            poll_secs,
            once,
        } => {
            pd::relay_evm::run_relay_evm(pd::relay_evm::RelayEvmOptions {
                beacon_rpc,
                eth_rpc,
                pd_rpc,
                relayer_address,
                vault_address,
                scan_blocks,
                verify_receipts_block,
                poll_secs,
                once,
            })
            .await?;
        }
        RootCommand::RelayBnb {
            bsc_rpc,
            pd_rpc,
            relayer_address,
            vault_address,
            scan_blocks,
            verify_block,
            poll_secs,
            once,
        } => {
            pd::relay_bnb::run_relay_bnb(pd::relay_bnb::RelayBnbOptions {
                bsc_rpc,
                pd_rpc,
                relayer_address,
                vault_address,
                scan_blocks,
                verify_block,
                poll_secs,
                once,
            })
            .await?;
        }
        RootCommand::RelayL2 {
            eth_rpc,
            base_rpc,
            arb_rpc,
            pd_rpc,
            relayer_address,
            vault_address,
            verify_arb,
            verify_base,
            poll_secs,
            once,
        } => {
            pd::relay_l2::run_relay_l2(pd::relay_l2::RelayL2Options {
                eth_rpc,
                base_rpc,
                arb_rpc,
                pd_rpc,
                relayer_address,
                vault_address,
                verify_arb,
                verify_base,
                poll_secs,
                once,
            })
            .await?;
        }
        RootCommand::RelayInj {
            tm_rpc,
            evm_rpc,
            pd_rpc,
            relayer_address,
            vault_address,
            verify_live,
            poll_secs,
            once,
        } => {
            pd::relay_inj::run_relay_inj(pd::relay_inj::RelayInjOptions {
                tm_rpc,
                evm_rpc,
                pd_rpc,
                relayer_address,
                vault_address,
                verify_live,
                poll_secs,
                once,
            })
            .await?;
        }
        RootCommand::RelayDot {
            relay_rpc,
            ah_rpc,
            evm_rpc,
            pd_rpc,
            relayer_address,
            vault_address,
            verify_live,
            poll_secs,
            once,
        } => {
            pd::relay_dot::run_relay_dot(pd::relay_dot::RelayDotOptions {
                relay_rpc,
                ah_rpc,
                evm_rpc,
                pd_rpc,
                relayer_address,
                vault_address,
                verify_live,
                poll_secs,
                once,
            })
            .await?;
        }
        RootCommand::RelayWum {
            pd_rpc,
            minter_key_file,
            max_mint_micro,
            poll_secs,
            once,
        } => {
            pd::relay_wum::run_relay_wum(pd::relay_wum::RelayWumOptions {
                pd_rpc,
                minter_key_file,
                max_mint_micro,
                poll_secs,
                once,
            })
            .await?;
        }
        RootCommand::RelayZcash {
            zcash_rpc,
            pd_rpc,
            verify_live,
            poll_secs,
            once,
            window_blocks,
            min_confirmations,
            state_file,
            epoch_start,
        } => {
            pd::relay_zcash::run_relay_zcash(pd::relay_zcash::RelayZcashOptions {
                zcash_rpc,
                pd_rpc,
                verify_live,
                poll_secs,
                once,
                window_blocks,
                min_confirmations,
                state_file,
                epoch_start,
            })
            .await?;
        }
        RootCommand::FillBridge {
            pd_rpc,
            eth_rpc,
            arb_rpc,
            base_rpc,
            vault_address,
            seed_file,
            fee_bps,
            min_confirmations,
            max_fill_micro,
            poll_secs,
            qrom,
            once,
        } => {
            pd::fill_bridge::run_fill_bridge(pd::fill_bridge::FillBridgeOptions {
                pd_rpc,
                eth_rpc,
                arb_rpc,
                base_rpc,
                vault_address,
                seed_file,
                fee_bps,
                min_confirmations,
                max_fill_micro,
                poll_secs,
                qrom,
                once,
            })
            .await?;
        }
        RootCommand::CustodyKeygen {
            signer_index,
            share_file,
            url,
            operator_name,
            backend,
            network,
        } => {
            let entry = pd::custody_daemon::load_or_init_operator_entry(
                signer_index,
                operator_name,
                url,
                &share_file,
                &backend,
                &network,
            )?;
            println!("{}", serde_json::to_string_pretty(&entry)?);
        }
        RootCommand::CustodyCoordinator {
            bind,
            signers,
            threshold,
            backend,
            network,
            epoch,
            manifest,
        } => {
            pd::custody_daemon::run_custody_coordinator(
                bind,
                signers,
                threshold,
                backend,
                network,
                epoch,
                manifest,
            )
            .await?;
        }
        RootCommand::CustodyInitCommittee {
            out_dir,
            urls,
            backend,
            frost_threshold,
            stakes,
            threshold_bps,
            network,
            epoch,
            existing_vault,
        } => {
            let manifest = if backend.trim().eq_ignore_ascii_case("zcash-pq-bonsai") {
                let effective_stakes = if stakes.is_empty() {
                    vec![100u64; urls.len()]
                } else {
                    stakes
                };
                pd::custody_daemon::init_zcash_pq_bonsai_committee(
                    &out_dir,
                    &urls,
                    &effective_stakes,
                    &network,
                    epoch,
                    threshold_bps,
                )?
            } else {
                pd::custody_daemon::init_orchard_zoda_committee(
                    &out_dir,
                    &urls,
                    frost_threshold,
                    &network,
                    epoch,
                    existing_vault.as_deref(),
                )?
            };
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        RootCommand::KmsSigner {
            bind,
            key_file,
            watermark_file,
            chain_id,
        } => {
            pd::kms_signer::run_kms_signer(bind, key_file, watermark_file, chain_id).await?;
        }
        RootCommand::KmsKeygen { key_file } => {
            let pk = pd::kms_signer::load_or_create_kms_pubkey(&key_file)?;
            println!("{}", hex::encode(pk));
        }
    }
    Ok(())
}
