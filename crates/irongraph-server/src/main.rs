use clap::{Parser, Subcommand};
use irongraph_cedar::{AutonomyRolloutMode, CedarPolicyEngine, CedarPolicySymbolicVerifier};
use irongraph_contracts::{ContractBundle, ContractManifest};
use irongraph_enricher::{QuarantinedSummarizerClient, SummarizerConfig};
use irongraph_server::{build_router, run_behavioral_equivalence_ci, IronGraphPipeline};
use irongraph_sglang::{SglangClient, SglangClientConfig};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(
    name = "irongraph-server",
    version = "2.1.0",
    about = "IronGraph Live Identity Attack Graph + Self-Hosted SGLang SOC/SOAR Platform"
)]
struct Cli {
    /// Directory containing Part IV contracts (`contracts/`).
    #[arg(long, env = "IRONGRAPH_CONTRACTS_DIR", default_value = "contracts")]
    contracts_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Signed, journal-backed lineage and control projections (shadow only).
    Hybrid(irongraph_server::hybrid::HybridArgs),
    /// Join scoped metadata locally and prepare an unsigned page for a trusted signer.
    PrepareEvidence {
        #[arg(long)]
        trust: PathBuf,
        batch: PathBuf,
    },
    /// Compile and strictly validate the v4.1 Cedar policies and v3 registry.
    VerifyHybrid,
    /// Start the production IronGraph HTTP/JSON server integrated with self-hosted SGLang endpoints.
    Serve {
        #[arg(long, env = "IRONGRAPH_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
        /// Operator-managed access file. Required for non-loopback listeners.
        #[arg(long, env = "IRONGRAPH_ACCESS_FILE")]
        access: Option<PathBuf>,
        #[arg(
            long,
            env = "SGLANG_VERDICT_URL",
            default_value = "http://127.0.0.1:30000"
        )]
        sglang_verdict_url: String,
        #[arg(
            long,
            env = "SGLANG_VERDICT_MODEL",
            default_value = "inkling-2-mini-secgraph-v2.1"
        )]
        sglang_verdict_model: String,
        #[arg(long, env = "SGLANG_API_KEY")]
        sglang_api_key: Option<String>,
        #[arg(long, env = "SGLANG_SUMMARIZER_URL")]
        sglang_summarizer_url: Option<String>,
        #[arg(long, env = "SPIFFE_IDENTITY_PEM")]
        spiffe_identity_pem: Option<PathBuf>,
        #[arg(long, env = "SPIFFE_CA_BUNDLE")]
        spiffe_ca_bundle: Option<PathBuf>,
        #[arg(long, env = "IRONGRAPH_SHADOW_MODE", default_value_t = true)]
        shadow_mode: bool,
        /// Automatically run triage on every emitted D1-D4 situation (continuous event->alert->ledger loop).
        #[arg(long, env = "IRONGRAPH_AUTO_TRIAGE", default_value_t = true)]
        auto_triage: bool,
        /// Optional durable state directory preserving graph, tombstones, remediations, and WORM ledger across restarts.
        #[arg(long, env = "IRONGRAPH_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Run CI Symbolic Property Verification over Track A v2.1 Cedar policy bundle (§3.5).
    VerifyCedar,
    /// Run Gate 0 Semantic Contract + optional OMS v1.0 Model Supply-Chain Compatibility check (§3.6, v5.1 §2.2).
    Gate0Check {
        #[arg(long)]
        training_manifest: PathBuf,
        #[arg(long)]
        production_manifest: PathBuf,
        /// Optional OpenSSF Model Signing (OMS) v1.0 JSON bundle for `safetensors`-only + OCI digest check.
        #[arg(long)]
        oms_bundle: Option<PathBuf>,
        /// Optional 64-hex Ed25519 publisher verification key for `--oms-bundle`.
        #[arg(long)]
        oms_pub_key_hex: Option<String>,
    },
    /// Run v2.1 5,000-World Deterministic Behavioral Equivalence CI check for container image patches (§3.6).
    EquivalenceCi {
        #[arg(long, default_value_t = 5000)]
        worlds: usize,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,irongraph=debug".into()),
        )
        .json()
        .init();

    let cli = Cli::parse();
    let contracts = ContractBundle::load_from_dir(&cli.contracts_dir)?;

    match cli.command {
        Commands::PrepareEvidence { trust, batch } => {
            let registry = irongraph_esr::Registry::compile(&contracts)?;
            let trust: irongraph_lineage::Trust = serde_json::from_slice(&std::fs::read(trust)?)?;
            trust.validate(&registry)?;
            let batch: irongraph_lineage::discovery::Batch =
                serde_json::from_slice(&std::fs::read(batch)?)?;
            let page = batch.prepare(&trust, &registry)?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"signing_bytes_hex":hex::encode(page.signing_bytes()?),"page":page})
                )?
            );
        }
        Commands::Hybrid(args) => args.run(&contracts).await?,
        Commands::VerifyHybrid => {
            let pdp = irongraph_cedar::hybrid::HybridPdp::load()?;
            pdp.verify_policy_assurance()?;
            let frontier = irongraph_cedar::hybrid::FrontierEnsemblePdp::load()?;
            frontier.verify_policy_assurance()?;
            let registry = irongraph_esr::Registry::compile(&contracts)?;
            println!(
                "Verified {} ESR kinds, digest {}, Cedar v4.1 (11 actions) and Frontier Ensemble (8 invariants) assurance passed",
                registry.kinds().count(),
                registry.digest
            );
        }
        Commands::VerifyCedar => {
            let engine = CedarPolicyEngine::from_policy_source(
                contracts.manifest.semantic_contracts.cedar_bundle.clone(),
                contracts.cedar_policy_src.clone(),
            )?;
            let results = CedarPolicySymbolicVerifier::verify_all_theorems(&engine);
            println!("{}", serde_json::to_string_pretty(&results)?);
            if results.iter().any(|r| !r.passed) {
                std::process::exit(1);
            }
        }
        Commands::Gate0Check {
            training_manifest,
            production_manifest,
            oms_bundle,
            oms_pub_key_hex,
        } => {
            let train = ContractManifest::load_yaml(training_manifest)?;
            let prod = ContractManifest::load_yaml(production_manifest)?;
            let decision = ContractManifest::verify_gate0_compatibility(&train, &prod)?;
            if let Some(bundle_path) = oms_bundle {
                let pub_hex = oms_pub_key_hex.ok_or_else(|| {
                    anyhow::anyhow!("--oms-pub-key-hex is required when --oms-bundle is provided")
                })?;
                let pub_bytes: [u8; 32] = hex::decode(pub_hex)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid 32-byte OMS Ed25519 public key hex"))?;
                let bundle: irongraph_server::hybrid::OmsModelSupplyChainBundle =
                    serde_json::from_slice(&std::fs::read(bundle_path)?)?;
                irongraph_server::hybrid::verify_oms_model_supply_chain(&bundle, &pub_bytes)?;
            }
            println!("{}", serde_json::to_string_pretty(&decision)?);
        }
        Commands::EquivalenceCi { worlds } => {
            let report = run_behavioral_equivalence_ci(&contracts, worlds);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                std::process::exit(1);
            }
        }
        Commands::Serve {
            bind,
            access,
            sglang_verdict_url,
            sglang_verdict_model,
            sglang_api_key,
            sglang_summarizer_url,
            spiffe_identity_pem,
            spiffe_ca_bundle,
            shadow_mode,
            auto_triage,
            state_dir,
        } => {
            let access = access
                .map(irongraph_server::access::Access::load)
                .transpose()?;
            anyhow::ensure!(
                access.is_some() || (bind.ip().is_loopback() && shadow_mode),
                "supply --access or use local shadow mode"
            );
            anyhow::ensure!(
                access.is_some()
                    || !state_dir
                        .as_ref()
                        .is_some_and(|p| p.join("tenant.id").exists()),
                "authenticated state requires access file"
            );
            if let Some(auth) = &access {
                if let Some(dir) = &state_dir {
                    auth.bind_directory(dir)?;
                }
            }
            // Mandatory startup Cedar symbolic self-verification
            let cedar_check = CedarPolicyEngine::from_policy_source(
                contracts.manifest.semantic_contracts.cedar_bundle.clone(),
                contracts.cedar_policy_src.clone(),
            )?;
            let theorems = CedarPolicySymbolicVerifier::verify_all_theorems(&cedar_check);
            if theorems.iter().any(|t| !t.passed) {
                anyhow::bail!("Startup aborted: Cedar Track A v2.1 symbolic verification failed");
            }

            let sglang_client = SglangClient::new(SglangClientConfig {
                base_url: sglang_verdict_url.clone(),
                served_model_name: sglang_verdict_model,
                request_timeout_ms: 4800,
                api_key: sglang_api_key.clone(),
                spiffe_identity_pem_path: spiffe_identity_pem,
                spiffe_ca_bundle_path: spiffe_ca_bundle,
                pass_reasoning_effort_in_template_kwargs: true,
                temperature: 0.0,
            })?;

            let summarizer = match sglang_summarizer_url {
                Some(url) => Some(QuarantinedSummarizerClient::new(SummarizerConfig {
                    base_url: url,
                    model_name: contracts.manifest.summarizer_artifact.clone(),
                    timeout_ms: 1500,
                    schema: contracts.summarizer_schema.clone(),
                    api_key: sglang_api_key,
                })?),
                None => None,
            };

            let mode = if shadow_mode {
                AutonomyRolloutMode::ObserveOnlyShadow
            } else {
                AutonomyRolloutMode::Phase3AStabilization
            };

            let pipeline = Arc::new(IronGraphPipeline::with_options(
                contracts,
                sglang_client,
                summarizer,
                mode,
                auto_triage,
                state_dir.as_deref(),
            )?);

            // Spawn background periodic unbounded reachability sweep & D4 integrity worker (15m / 5m cadence)
            let bg_pipeline = pipeline.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(300));
                tick.tick().await; // skip immediate zero-tick
                loop {
                    tick.tick().await;
                    let _ = bg_pipeline.run_d4_integrity_audit(&[]).await;
                    let _ = bg_pipeline.run_d5_posture_snapshot().await;
                }
            });

            tracing::info!(
                bind = %bind,
                sglang_url = %sglang_verdict_url,
                rollout_mode = ?mode,
                auto_triage = auto_triage,
                "IronGraph production server started"
            );

            let app = irongraph_server::access::protect(build_router(pipeline), access);
            let listener = tokio::net::TcpListener::bind(bind).await?;
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}
