use chrono::{DateTime, Utc};
use dashmap::DashMap;
use irongraph_contracts::{AwfRegistry, OcsfEvent};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Strictly permitted cryptographically or authoritatively bound join key namespaces (§1.2.4).
pub const PERMITTED_CRYPTO_JOIN_KEYS: &[&str] = &[
    "idp.object_id",
    "saml.name_id",
    "oidc.iss_sub",
    "hris.employee_id",
    "aws.role_source_identity",
    "gcp.sa_unique_id",
    "github.actor_id",
    "spiffe.svid_uri",
    "oauth.client_iss",
    "tpm.ak_fingerprint",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AmbiguityEdgeKind {
    SharedBy,
    AliasOf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmbiguityLink {
    pub from_canonical_id: String,
    pub to_canonical_id: String,
    pub kind: AmbiguityEdgeKind,
    pub resolution_confidence: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityRepairEvent {
    pub repair_id: String,
    pub operation: String, // MERGE | SPLIT | STITCH_REPAIR
    pub affected_canonical_ids: Vec<String>,
    pub occurred_at: DateTime<Utc>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolutionOutcome {
    pub canonical_uuid: String,
    pub fallback_used: bool,
    pub rejected_forbidden_keys: Vec<String>,
    pub ambiguity_links: Vec<AmbiguityLink>,
    pub repair_event: Option<EntityRepairEvent>,
}

/// Stateful Cross-Plane Entity Resolution Engine (Flink RocksDB + Redis Read-Through model, §1.2.4).
/// Enforces the Cryptographic-Only Join Invariant and never collapses shared/ambiguous accounts.
pub struct EntityResolver {
    awf: AwfRegistry,
    /// Map `(namespace::value)` -> `canonical_uuid`
    key_to_canonical: DashMap<String, String>,
    /// Map `provider:native_id` -> `canonical_uuid`
    native_to_canonical: DashMap<String, String>,
    /// Shared/break-glass/contractor principal IDs that must NEVER be collapsed.
    shared_principals: DashMap<String, bool>,
    /// Audit trail of all merge/split repairs (exported to `pipeline.health.v1` and D4).
    repairs: DashMap<String, EntityRepairEvent>,
}

impl EntityResolver {
    pub fn new(awf: AwfRegistry) -> Self {
        Self {
            awf,
            key_to_canonical: DashMap::new(),
            native_to_canonical: DashMap::new(),
            shared_principals: DashMap::new(),
            repairs: DashMap::new(),
        }
    }

    pub fn mark_shared_principal(&self, native_key: impl Into<String>) {
        self.shared_principals.insert(native_key.into(), true);
    }

    pub fn is_permitted_join_key(&self, key: &str) -> bool {
        !self.awf.is_forbidden_join_key(key) && PERMITTED_CRYPTO_JOIN_KEYS.contains(&key)
    }

    fn scoped_native_key(source: &str, account: Option<&str>, native_id: &str) -> String {
        match account {
            Some(acct) if !acct.trim().is_empty() => format!("{source}:{acct}:{native_id}"),
            _ => format!("{source}:{native_id}"),
        }
    }

    /// Resolves an OCSF event's actor (and optional target) to immutable canonical UUIDs
    /// using tenant/account-scoped keys to prevent cross-account fallback collisions.
    pub fn resolve_event(&self, event: &mut OcsfEvent) -> ResolutionOutcome {
        let acct = event.metadata.source_account_id.as_deref();
        let native_composite =
            Self::scoped_native_key(&event.metadata.source, acct, &event.actor_native_id);
        let is_shared = self.shared_principals.contains_key(&native_composite)
            || event.actor_kind == "SharedServiceAccount"
            || event.actor_kind == "BreakGlassAccount";

        let mut rejected_forbidden_keys = Vec::new();
        let mut valid_keys: Vec<String> = Vec::new();

        for (k, v) in &event.crypto_join_keys {
            if self.is_permitted_join_key(k) && !v.trim().is_empty() {
                valid_keys.push(format!("{k}::{v}"));
            } else {
                rejected_forbidden_keys.push(k.clone());
            }
        }
        valid_keys.sort();

        // Collect all existing canonical UUIDs matched by valid cryptographic join keys
        let mut matched_ids: Vec<String> = Vec::new();
        for ck in &valid_keys {
            if let Some(existing) = self.key_to_canonical.get(ck) {
                let id = existing.value().clone();
                if !matched_ids.contains(&id) {
                    matched_ids.push(id);
                }
            }
        }

        let mut ambiguity_links = Vec::new();
        let mut repair_event = None;
        let fallback_used;

        let canonical_uuid = if is_shared {
            // Non-collapsing ambiguity modeling: never merge shared accounts into a user node.
            fallback_used = false;
            let shared_id = self
                .native_to_canonical
                .entry(native_composite.clone())
                .or_insert_with(|| Self::deterministic_uuid(&native_composite))
                .value()
                .clone();

            for other in &matched_ids {
                if other != &shared_id {
                    ambiguity_links.push(AmbiguityLink {
                        from_canonical_id: other.clone(),
                        to_canonical_id: shared_id.clone(),
                        kind: AmbiguityEdgeKind::SharedBy,
                        resolution_confidence: 0.95,
                        reason:
                            "Shared/break-glass principal preserved via explicit SHARED_BY edge"
                                .to_string(),
                    });
                }
            }
            shared_id
        } else if matched_ids.is_empty() {
            if valid_keys.is_empty() {
                // Fallback to provider:native_id with future async stitch repair capability
                fallback_used = true;
                self.native_to_canonical
                    .entry(native_composite.clone())
                    .or_insert_with(|| native_composite.clone())
                    .value()
                    .clone()
            } else {
                fallback_used = false;
                let id = Self::deterministic_uuid(&valid_keys[0]);
                for ck in &valid_keys {
                    self.key_to_canonical.insert(ck.clone(), id.clone());
                }
                // If native_composite previously used a fallback ID, emit stitch repair
                if let Some(prev) = self
                    .native_to_canonical
                    .insert(native_composite.clone(), id.clone())
                {
                    if prev != id {
                        let ev = EntityRepairEvent {
                            repair_id: format!("rep_{}", Uuid::new_v4().simple()),
                            operation: "STITCH_REPAIR".to_string(),
                            affected_canonical_ids: vec![prev, id.clone()],
                            occurred_at: Utc::now(),
                            reason: "Async stitch repair upgraded fallback native ID to cryptographic UUID".to_string(),
                        };
                        self.repairs.insert(ev.repair_id.clone(), ev.clone());
                        repair_event = Some(ev);
                    }
                }
                id
            }
        } else if matched_ids.len() == 1 {
            fallback_used = false;
            let id = matched_ids[0].clone();
            for ck in &valid_keys {
                self.key_to_canonical.insert(ck.clone(), id.clone());
            }
            self.native_to_canonical
                .insert(native_composite.clone(), id.clone());
            id
        } else {
            // Multiple cryptographic IDs collided -> deterministic merge to lexicographically smallest ID + audit repair event!
            fallback_used = false;
            matched_ids.sort();
            let primary = matched_ids[0].clone();
            for ck in &valid_keys {
                self.key_to_canonical.insert(ck.clone(), primary.clone());
            }
            self.native_to_canonical
                .insert(native_composite.clone(), primary.clone());

            let ev = EntityRepairEvent {
                repair_id: format!("rep_{}", Uuid::new_v4().simple()),
                operation: "MERGE".to_string(),
                affected_canonical_ids: matched_ids.clone(),
                occurred_at: Utc::now(),
                reason: "Multiple cryptographic join keys converged to one canonical principal"
                    .to_string(),
            };
            self.repairs.insert(ev.repair_id.clone(), ev.clone());
            repair_event = Some(ev);
            primary
        };

        event.canonical_actor_uuid = Some(canonical_uuid.clone());

        // Resolve target using the identical tenant/account-scoped namespace as actor resolution
        if let Some(target_native) = &event.target_native_id {
            let t_comp = Self::scoped_native_key(&event.metadata.source, acct, target_native);
            let t_id = self
                .native_to_canonical
                .get(&t_comp)
                .map(|r| r.value().clone())
                .unwrap_or(t_comp);
            event.target_canonical_id = Some(t_id);
        }

        ResolutionOutcome {
            canonical_uuid,
            fallback_used,
            rejected_forbidden_keys,
            ambiguity_links,
            repair_event,
        }
    }

    pub fn recent_repairs(&self) -> Vec<EntityRepairEvent> {
        self.repairs.iter().map(|r| r.value().clone()).collect()
    }

    fn deterministic_uuid(seed: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"irongraph-entity-v2.1:");
        hasher.update(seed.as_bytes());
        let hash = hasher.finalize();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&hash[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x50;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let u = Uuid::from_bytes(bytes);
        format!("canon_{u}")
    }
}
