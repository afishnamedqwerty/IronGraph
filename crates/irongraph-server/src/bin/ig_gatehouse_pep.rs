//! Standalone Gatehouse v2 Inline PEP & M1 HSM Egress Broker Network Daemon (`ig-gatehouse-pep`).
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "ig-gatehouse-pep",
    version = "2.1.0",
    about = "IronGraph v4 Gatehouse v2 Inline PEP (Envoy ext_authz / AuthZEN 1.0 / ID-JAG / M1 Broker / CAEP 1.0)"
)]
struct Args {
    /// Path to JSON PepConfig (pinned keys, tool manifests, control-plane delta/usage endpoints).
    #[arg(long, env = "IRONGRAPH_PEP_CONFIG")]
    config: PathBuf,
    /// Socket address to bind (loopback or pod-internal Envoy sidecar/cluster listener).
    #[arg(long, env = "IRONGRAPH_PEP_BIND", default_value = "127.0.0.1:9001")]
    bind: SocketAddr,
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
    let args = Args::parse();
    irongraph_server::pep::serve_pep(&args.config, args.bind).await
}
