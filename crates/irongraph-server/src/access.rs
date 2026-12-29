//! One authenticated tenant per process. TLS terminates at the trusted ingress.
use anyhow::{ensure, Result};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Arc};

#[derive(Debug, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Ingest,
    Analyst,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    /// Stable principal identity derived from verified transport credentials (SHA-256 token digest).
    pub principal_id: String,
    pub role: Role,
    /// Role group used for two-person separation (e.g., calibration review across distinct groups).
    pub group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub tenant: String,
    /// Lowercase SHA-256 of independent high-entropy bearer secrets.
    pub principals: BTreeMap<String, Role>,
    /// Optional explicit role-group mapping keyed by token SHA-256 digest (v4 Defect 5).
    #[serde(default)]
    pub groups: BTreeMap<String, String>,
}
impl Access {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let config: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        ensure!(
            !config.tenant.trim().is_empty()
                && !config.principals.is_empty()
                && config.principals.keys().all(|k| k.len() == 64
                    && k.bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())),
            "invalid access file"
        );
        Ok(config)
    }
    pub fn bind_directory(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        std::fs::create_dir_all(path)?;
        let marker = path.join("tenant.id");
        if !marker.exists() {
            ensure!(
                std::fs::read_dir(path)?.next().is_none(),
                "unbound state directory requires explicit migration"
            );
            let mut f = std::fs::File::create_new(&marker)?;
            f.write_all(self.tenant.as_bytes())?;
            f.sync_all()?;
        }
        ensure!(
            std::fs::read_to_string(marker)? == self.tenant,
            "state tenant mismatch"
        );
        Ok(())
    }
}
fn required(path: &str) -> Role {
    if path.starts_with("/mcp/v1/tools/") {
        return Role::Analyst;
    }
    match path {
        "/v3/pages" | "/v3/usage" | "/v1/telemetry/raw" => Role::Ingest,
        "/v3/triage"
        | "/v3/governance/trust-epoch"
        | "/v3/dark-identities/transition"
        | "/v3/feedback/submit"
        | "/v3/feedback/confirm"
        | "/v3/calibrator/refit"
        | "/v1/cedar/rollout-mode"
        | "/v1/triage/situation"
        | "/v1/calibrator/refit"
        | "/v1/feedback/submit"
        | "/v1/feedback/confirm" => Role::Admin,
        "/v3/ready"
        | "/v3/live"
        | "/v3/metrics"
        | "/v3/explain"
        | "/v3/preflight"
        | "/v3/gatehouse/delta"
        | "/v3/ledger"
        | "/v3/connectors/format"
        | "/v3/cases"
        | "/v3/dark-identities"
        | "/v3/maturity"
        | "/v1/graph/speculative-gate"
        | "/v1/detectors/d4/audit"
        | "/v1/detectors/d5/snapshot"
        | "/v1/cedar/verify"
        | "/v1/remediations"
        | "/v1/ledger/worm"
        | "/v1/connectors/format"
        | "/health"
        | "/ready" => Role::Analyst,
        _ => Role::Admin,
    }
}
async fn authorize(
    State(config): State<Option<Arc<Access>>>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let need = required(path);
    if let Some(cfg) = config {
        let Some(token) = req
            .headers()
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .filter(|s| s.len() >= 32)
        else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        let digest_hex = hex::encode(Sha256::digest(token.as_bytes()));
        let Some(role) = cfg.principals.get(&digest_hex) else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        if (*role != need && *role != Role::Admin)
            || req
                .headers()
                .get("x-irongraph-tenant")
                .is_some_and(|v| v.as_bytes() != cfg.tenant.as_bytes())
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        let default_group = match role {
            Role::Admin => "admin",
            Role::Analyst => "analyst",
            Role::Ingest => "ingest",
        };
        let group = cfg
            .groups
            .get(&digest_hex)
            .cloned()
            .unwrap_or_else(|| default_group.to_string());
        req.extensions_mut().insert(AuthenticatedPrincipal {
            principal_id: format!("principal:{digest_hex}"),
            role: *role,
            group,
        });
    } else if need == Role::Admin {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}
pub fn protect(router: Router, config: Option<Access>) -> Router {
    router.layer(middleware::from_fn_with_state(
        config.map(Arc::new),
        authorize,
    ))
}
