//! A narrow receiver for a protected, fixed local status artifact. A trusted
//! supervisor selects configuration and establishes the caller's OS identity.
//! Only the proof or signed suspension comes from stdin.
use anyhow::{ensure, Context, Result};
use gatehouse::*;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    policy: Policy,
    /// Optional signed policy envelope + pinned policy-authority public key (§0.4).
    /// When present, `ig-receiver` verifies signature, domain, expiry, and exact policy match.
    #[serde(default)]
    signed_policy: Option<Signed<Policy>>,
    #[serde(default)]
    policy_authority: Option<PubKey>,
    published_at: i64,
    ledger: PathBuf,
    signing_key: PathBuf,
    status_file: PathBuf,
    status_sha256: Key,
    manifest: Key,
    tool: String,
    target: String,
    downstream: String,
    context: String,
    sender: PubKey,
    revision: u64,
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    ensure!(
        args.len() == 3,
        "usage: ig-receiver init|contain|recover|read CONFIG"
    );
    let c: Config = serde_json::from_slice(&fs::read(&args[2])?)?;
    ensure!(
        c.ledger.is_absolute() && c.status_file.is_absolute() && c.signing_key.is_absolute(),
        "require absolute receiver paths"
    );
    if args[1] == "init" {
        fs::File::create_new(&c.ledger)?;
        Receiver::open(&c.ledger)?;
        println!("Initialized receiver ledger");
        return Ok(());
    }
    ensure!(
        c.ledger.is_file() && fs::metadata(&c.ledger)?.len() > 0,
        "missing ledger, restore before use"
    );
    let mut receiver = Receiver::open(&c.ledger)?;
    let mut body = vec![];
    io::stdin().take(262145).read_to_end(&mut body)?;
    ensure!(body.len() <= 262144, "input too large");
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    ensure!(
        c.published_at >= 0
            && c.published_at <= now
            && c.policy.expires > now
            && c.policy.expires - c.published_at <= 180,
        "stale policy snapshot"
    );
    if let Some(signed) = &c.signed_policy {
        let authority = c
            .policy_authority
            .context("missing pinned policy_authority")?;
        signed.verify(&c.policy.tenant, &c.policy.audience, now, 180, &authority)?;
        ensure!(
            hash(&signed.body)? == hash(&c.policy)?,
            "signed policy does not match configured policy"
        );
    }
    match args[1].as_str() {
        "contain" => {
            let [(a, x), (b, y)]: [(PubKey, Signed<Containment>); 2] =
                serde_json::from_slice(&body)?;
            receiver.contain(&c.policy, [(&a, &x), (&b, &y)], now)?;
            println!("Suspension recorded")
        }
        "recover" => {
            let [(a, x), (b, y)]: [(PubKey, Signed<Containment>); 2] =
                serde_json::from_slice(&body)?;
            receiver.recover(&c.policy, [(&a, &x), (&b, &y)], now)?;
            println!("Recovery recorded")
        }
        "read" => {
            let proof: Proof = serde_json::from_slice(&body)?;
            let key = MlDsa87KeyPair::from_bytes(&fs::read(c.signing_key)?)
                .map_err(|_| anyhow::anyhow!("invalid resource ML-DSA-87 key"))?;
            let actual = Invocation {
                authenticated_sender: c.sender,
                downstream: &c.downstream,
                operation: "read",
                context: &c.context,
                tool: &c.tool,
                target: &c.target,
                args: b"{}",
                graph_revision: c.revision,
                manifest: c.manifest,
            };
            let mut status = None;
            let receipt = receiver.execute(&c.policy, &proof, actual, now, &key, |_, nonce| {
                let read = || -> Result<String> {
                    let mut raw = Vec::new();
                    fs::File::open(&c.status_file)?
                        .take(4097)
                        .read_to_end(&mut raw)?;
                    ensure!(
                        raw.len() <= 4096 && <Key>::from(Sha256::digest(&raw)) == c.status_sha256,
                        "unapproved artifact"
                    );
                    let value: serde_json::Value = serde_json::from_slice(&raw)?;
                    let label = value["status"].as_str().context("invalid status")?;
                    ensure!(
                        matches!(label, "healthy" | "degraded" | "unavailable"),
                        "invalid status"
                    );
                    Ok(label.to_owned())
                };
                status = read().ok();
                Ok((
                    nonce.iter().map(|b| format!("{b:02x}")).collect(),
                    status.is_some(),
                ))
            })?;
            println!("{}", json!({"receipt":receipt,"status":status}));
            ensure!(
                status.is_some(),
                "protected read failed, retain failed receipt"
            );
        }
        _ => anyhow::bail!("unsupported command"),
    }
    Ok(())
}
