//! Tenant-local, signed metadata ingestion. No credential or arbitrary JSON fields.
pub mod conformance;
pub mod dark;
pub mod discovery;
use anyhow::{ensure, Context, Result};
pub use conformance::{
    contains_raw_credential_material, schedule_discovery_budget, ApiTranscript, BaselineStore,
    BehaviorObservation, ConnectorAssurance, GraphWeightedDrift, IdentityBehaviorBaseline,
    ProducerFrontier, ScheduledCollection,
};
pub use dark::{
    compute_completeness_metrics, reconcile_egress_dns_witness, reconcile_idp_org_sandboxes,
    CompletenessMetrics, DarkIdentityCase, DarkIdentityState, EgressDnsWitness, FederatedCloudEnv,
    OperatorOverride, UnmonitoredSandboxFinding,
};
use irongraph_esr::{Registry, Role};
use irongraph_wire::{MlDsa87PublicKey, PubKey, ML_DSA_87_PK_LEN};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub fn digest(value: &impl Serialize) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(value).expect("serializable wire tuple"),
    ))
}

fn id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 192
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b))
}

/// One trust file per tenant. Keys are ML-DSA-87 (FIPS 204) public keys in hex, never supplied by events.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub tenant: String,
    pub producers: BTreeMap<String, Producer>,
    /// Independent inventory. Keep a missing producer here until its scope is explicitly retired.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expected: BTreeMap<String, ExpectedSource>,
    pub nodes: BTreeMap<String, Node>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ReviewKeys>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub receivers: BTreeMap<String, ReceiverKeys>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiverKeys {
    pub graph: PubKey,
    pub resource: PubKey,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewKeys {
    pub approvers: BTreeSet<PubKey>,
    pub provider: PubKey,
    pub workload: PubKey,
    pub per_partition: u32,
    pub global: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedSource {
    pub scope: String,
    pub family: Family,
    pub required: BTreeMap<String, BTreeSet<String>>, // relation -> subjects
    pub verified_since: i64,
    pub review_expires: i64,
    pub conformance_digest: String,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    CloudIam,
    Idp,
    Hr,
    Vault,
    Cicd,
    Scm,
    Collaboration,
    Saas,
    Endpoint,
    AiPlatform,
    SelfHosted,
    Helpdesk,
}

impl Family {
    /// Static producer-family dependency matrix (comments.md §1.5 Defect #8 hardening):
    /// returns upstream families capable of emitting cross-boundary trust edges incident to
    /// changes in `self` (e.g., an SCM/CI PR depends on CloudIam & Idp OIDC trust, NOT SaaS Snowflake).
    pub fn dependent_families(self) -> &'static [Family] {
        match self {
            Family::Scm | Family::Cicd => &[Family::CloudIam, Family::Idp],
            Family::AiPlatform | Family::Endpoint => {
                &[Family::Idp, Family::CloudIam, Family::Vault]
            }
            Family::CloudIam => &[Family::Idp],
            Family::Vault => &[Family::CloudIam, Family::Idp],
            Family::Saas => &[Family::Idp],
            _ => &[],
        }
    }

    /// Hard maximum inter-poll ceiling (seconds) for starvation-proof WFQ scheduling (comments.md §2).
    pub fn max_poll_ceiling_s(self) -> u64 {
        match self {
            Family::Idp | Family::CloudIam => 300,
            Family::Cicd | Family::Vault | Family::AiPlatform | Family::Scm => 600,
            _ => 1800,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub public_key: String,
    pub scope: String,
    pub kinds: BTreeSet<String>,
    pub max_age_s: i64,
    pub canary_sla_s: i64,
}
/// v5.1 Stratified Sink Taxonomy: separates infrastructure roots of trust (`Tier0ControlPlane`)
/// from confidentiality/integrity crown jewels reachable via read-only `DATA_ACCESS` (`HighValueAsset`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "tier", content = "class", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SinkTier {
    /// Infrastructure roots of trust (KMS, IdP Admin, Prod CI Signing, `irongraph-t0`).
    Tier0ControlPlane,
    /// Confidentiality/integrity crown jewels reachable via read-only `DATA_ACCESS`.
    HighValueAsset(HvaClass),
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HvaClass {
    /// Model code, eval harnesses, weights, checkpoints (non-prod sandboxes NEVER exempt).
    AiModelIp,
    /// Customer PII, PHI, PCI warehouses.
    RegulatedPii,
    /// Core product & cryptographic repositories.
    SourceCode,
    /// Treasury, M&A, billing ledgers.
    Financial,
    /// Organization-defined crown jewel class.
    Custom(String),
}

/// Cloud-transcript-measured perimeter enforcement reference (AWS Org SCP / GCP VPC-SC / Azure Private Link).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnforcedPerimeterRef {
    pub perimeter_id: String,
    /// Must equal `"ENFORCED"` (dry-run / audit-only mode fails closed).
    pub enforcement_mode: String,
    pub external_public_api_blocked: bool,
    pub egress_cross_org_blocked: bool,
    pub verified_at: i64,
    /// True iff backed by an `Authoritative` cloud collector `ApiTranscript` checkpoint.
    pub authoritative: bool,
}

impl EnforcedPerimeterRef {
    pub fn is_enforced_verified(&self) -> bool {
        !self.perimeter_id.trim().is_empty()
            && self.enforcement_mode == "ENFORCED"
            && self.external_public_api_blocked
            && self.egress_cross_org_blocked
            && self.authoritative
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub role: Role,
    #[serde(default)]
    pub tier0: bool,
    /// v5.1 Generalized stratified sink tier (`Tier0ControlPlane` or `HighValueAsset(HvaClass)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink_tier: Option<SinkTier>,
    /// Deprecated v5.0 alias: maps to `Some(SinkTier::HighValueAsset(HvaClass::AiModelIp))` when `sink_tier` is `None`.
    #[serde(default)]
    pub ai_ip_crown_jewel: bool,
    /// v5.1 Cloud-transcript-verified perimeter enforcement state for this node/environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced_perimeter: Option<EnforcedPerimeterRef>,
    /// Legacy optional perimeter ID string (informational only; does NOT satisfy `enforced_perimeter_verified`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpc_sc_perimeter: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub vault: bool,
    #[serde(default)]
    pub credential: Option<Credential>,
    #[serde(default)]
    pub mediation: Option<Mediation>,
    #[serde(default)]
    pub registered: Option<bool>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub terminated: bool,
}

impl Node {
    /// Resolve canonical v5.1 `SinkTier` (honoring legacy `tier0` and deprecated `ai_ip_crown_jewel`).
    pub fn effective_sink_tier(&self) -> Option<SinkTier> {
        if self.tier0 {
            Some(SinkTier::Tier0ControlPlane)
        } else if let Some(tier) = &self.sink_tier {
            Some(tier.clone())
        } else if self.ai_ip_crown_jewel {
            Some(SinkTier::HighValueAsset(HvaClass::AiModelIp))
        } else {
            None
        }
    }

    /// True strictly for infrastructure roots of trust (`Tier0ControlPlane` — feeds `TRE` & `Tier0_Effective`).
    pub fn is_tier0_control_plane(&self) -> bool {
        matches!(
            self.effective_sink_tier(),
            Some(SinkTier::Tier0ControlPlane)
        )
    }

    /// True strictly for `HighValueAsset(_)` crown jewels (feeds `TRE_HVA` & read-only `DATA_ACCESS` reach).
    pub fn is_high_value_asset(&self) -> bool {
        matches!(
            self.effective_sink_tier(),
            Some(SinkTier::HighValueAsset(_))
        )
    }

    /// True if this node is any Stage B protected sink (`Tier0ControlPlane` OR `HighValueAsset(_)`).
    pub fn is_protected_sink(&self) -> bool {
        self.effective_sink_tier().is_some()
    }

    /// True iff this node has a live, `Authoritative`, `"ENFORCED"` cloud perimeter blocking external
    /// public API access and cross-org egress (never satisfied by dry-run or local enrollment flags).
    pub fn enforced_perimeter_verified(&self) -> bool {
        self.enforced_perimeter
            .as_ref()
            .is_some_and(EnforcedPerimeterRef::is_enforced_verified)
    }

    /// Canonical sink classification label for reporting, routing, and D2/D8 escalation.
    pub fn sink_tier_label(&self) -> Option<&'static str> {
        match self.effective_sink_tier() {
            Some(SinkTier::Tier0ControlPlane) => Some("TIER0_CONTROL_PLANE"),
            Some(SinkTier::HighValueAsset(HvaClass::AiModelIp)) => Some("HVA_AI_MODEL_IP"),
            Some(SinkTier::HighValueAsset(HvaClass::RegulatedPii)) => Some("HVA_REGULATED_PII"),
            Some(SinkTier::HighValueAsset(HvaClass::SourceCode)) => Some("HVA_SOURCE_CODE"),
            Some(SinkTier::HighValueAsset(HvaClass::Financial)) => Some("HVA_FINANCIAL"),
            Some(SinkTier::HighValueAsset(HvaClass::Custom(_))) => Some("HVA_CUSTOM"),
            None => None,
        }
    }
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Credential {
    C0,
    C0b,
    C1,
    C2,
    /// v4 per-transaction, call-chain scoped (IETF Transaction Tokens / ID-JAG).
    C3,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mediation {
    M0,
    M1,
    M2,
    M3,
}

/// v4 provider-evaluated edge condition / explicit-deny verdict (SCPs, permission boundaries, Entra CA).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GuardVerdict {
    #[default]
    Allowed,
    Denied,
    /// Unevaluable conditions mark the edge `possible`, never confirmed.
    Unevaluable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EdgeGuard {
    pub evaluator_version: String,
    pub verdict: GuardVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPage {
    pub page: Page,
    pub signature: String,
}

/// All times are Unix seconds. Each producer has a single contiguous offset stream.
/// Each page is a delta: omitted objects never mean removal.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub tenant: String,
    pub producer: String,
    pub scope: String,
    pub sequence: i64,
    pub event: String,
    pub observed_at: i64,
    pub coverage: Vec<Coverage>,
    pub changes: Vec<Change>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub kind: String,
    pub subject: String,
    pub since: i64,
    pub through: i64,
    pub canary_at: i64,
    pub reconciled: bool,
    pub permissions_ok: bool,
    pub all_pages: bool,
    /// v4 Defect 9: SHA-256 digest of the measured API transcript (pagination, permissions, canary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_digest: Option<String>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Decision {
    Verified,
    Unknown,
    Denied,
    Delete,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub kind: String,
    pub from: String,
    pub to: String,
    /// Immutable grant, session, copy, or provider request ID.
    pub binding: String,
    pub predicate: String,
    pub evidence: String,
    pub decision: Decision,
    pub valid_from: i64,
    #[serde(default)]
    pub valid_until: Option<i64>,
    /// Digest/opaque ID of one evaluated invocation context. None is unconditional.
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub tainted: bool,
    #[serde(default)]
    pub cost: Option<u32>,
    /// v4 Defect 1: monotonic provider-side revision for versioned withdrawals & re-observations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<u64>,
    /// v4 provider policy evaluator guard (SCP / permission boundary / Entra CA / explicit deny).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<EdgeGuard>,
    /// v4 `CAN_MINT_AS` measured hourly mint rate (unbounded renewal = standing trust).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mint_rate_per_hour: Option<u32>,
    /// v4 `CAN_MINT_AS` configured mint-rate budget; absence caps credential class at C1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mint_rate_budget: Option<u32>,
    /// v4 conjunctive prerequisite group ID (AND-node: all inputs in the group must be reached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conjunctive_group: Option<String>,
}
impl Change {
    pub fn relation(&self) -> String {
        digest(&(
            &self.kind,
            &self.from,
            &self.to,
            &self.binding,
            &self.context,
            &self.action,
        ))
    }
}

impl Page {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&("irongraph.page.v1", self))?)
    }
}

impl Trust {
    pub fn validate(&self, registry: &Registry) -> Result<()> {
        ensure!(
            id(&self.tenant) && !self.producers.is_empty() && !self.nodes.is_empty(),
            "missing tenant inventory"
        );
        if let Some(keys) = &self.review {
            ensure!(
                keys.approvers.len() >= 2
                    && keys.provider != keys.workload
                    && !keys.approvers.contains(&keys.provider)
                    && !keys.approvers.contains(&keys.workload)
                    && keys.per_partition > 0
                    && keys.global >= keys.per_partition,
                "invalid review authorities"
            );
            for p in self.producers.values() {
                let key = MlDsa87PublicKey::from_hex(&p.public_key)
                    .map_err(|_| anyhow::anyhow!("invalid ML-DSA-87 public key"))?;
                ensure!(
                    key != keys.provider && key != keys.workload && !keys.approvers.contains(&key),
                    "collector cannot approve or confirm an effect"
                );
            }
        }
        let mut resources = BTreeSet::new();
        for (audience, receiver) in &self.receivers {
            ensure!(
                id(audience) && resources.insert(receiver.resource.clone()),
                "invalid or duplicate resource identity"
            );
            for key in [&receiver.graph, &receiver.resource] {
                ensure!(
                    !key.is_zero()
                        && self
                            .producers
                            .values()
                            .all(|p| !p.public_key.eq_ignore_ascii_case(&key.to_hex()))
                        && self.review.as_ref().is_none_or(|r| key != &r.provider
                            && key != &r.workload
                            && !r.approvers.contains(key)),
                    "receiver key conflicts with an evidence role"
                );
            }
        }
        ensure!(
            self.receivers
                .values()
                .all(|r| !resources.contains(&r.graph)),
            "graph and receiver must be independent"
        );
        for (name, source) in &self.expected {
            ensure!(
                id(name)
                    && id(&source.scope)
                    && source.verified_since >= 0
                    && source.review_expires > source.verified_since
                    && hex::decode(&source.conformance_digest)?.len() == 32
                    && !source.required.is_empty()
                    && source
                        .required
                        .iter()
                        .all(|(k, subjects)| registry.rule(k).is_some()
                            && !subjects.is_empty()
                            && subjects.iter().all(|id| self.nodes.contains_key(id))),
                "invalid expected coverage"
            );
        }
        for (name, p) in &self.producers {
            ensure!(
                id(name)
                    && id(&p.scope)
                    && p.max_age_s > 0
                    && p.canary_sla_s > 0
                    && hex::decode(&p.public_key)?.len() == ML_DSA_87_PK_LEN
                    && MlDsa87PublicKey::from_hex(&p.public_key).is_ok(),
                "invalid producer"
            );
            ensure!(
                !p.kinds.is_empty() && p.kinds.iter().all(|k| registry.rule(k).is_some()),
                "ESR_UNMAPPED_KIND"
            );
        }
        for (name, node) in &self.nodes {
            ensure!(
                id(name) && (!node.vault || node.role == Role::SecretStore),
                "invalid inventory node"
            );
            ensure!(
                node.environment.as_deref().is_none_or(id),
                "invalid environment"
            );
        }
        Ok(())
    }
    pub fn verify(&self, envelope: &SignedPage, now: i64) -> Result<()> {
        let p = &envelope.page;
        let producer = self
            .producers
            .get(&p.producer)
            .context("COLLECTOR_UNREGISTERED")?;
        ensure!(
            p.tenant == self.tenant && p.scope == producer.scope,
            "scope mismatch"
        );
        let payload = p.signing_bytes()?;
        let pub_key = MlDsa87PublicKey::from_hex(&producer.public_key)
            .map_err(|_| anyhow::anyhow!("invalid producer ML-DSA-87 public key"))?;
        pub_key
            .verify(&payload, &hex::decode(&envelope.signature)?)
            .map_err(|_| anyhow::anyhow!("unverified page"))?;
        self.validate_page(p, now)
    }

    /// v4 Defect 2: Verify signature, scope, and reject collector impersonation (`COLLECTOR_KIND_MISMATCH`)
    /// at admission whenever a producer asserts a known ESR kind outside its bound `producer.kinds`.
    pub fn verify_for_registry(
        &self,
        registry: &Registry,
        envelope: &SignedPage,
        now: i64,
    ) -> Result<()> {
        self.verify(envelope, now)?;
        let producer = self
            .producers
            .get(&envelope.page.producer)
            .context("COLLECTOR_UNREGISTERED")?;
        for c in &envelope.page.changes {
            if registry.rule(&c.kind).is_some() {
                ensure!(producer.kinds.contains(&c.kind), "COLLECTOR_KIND_MISMATCH");
            }
        }
        Ok(())
    }
    pub fn validate_page(&self, p: &Page, now: i64) -> Result<()> {
        let producer = self
            .producers
            .get(&p.producer)
            .context("COLLECTOR_UNREGISTERED")?;
        ensure!(
            p.sequence > 0 && p.observed_at >= 0 && p.observed_at <= now && id(&p.event),
            "invalid event"
        );
        ensure!(
            p.changes.len() <= 5000 && p.coverage.len() <= 5000,
            "page limit"
        );
        let mut seen = BTreeSet::new();
        for c in &p.changes {
            ensure!(
                id(&c.from)
                    && id(&c.to)
                    && id(&c.kind)
                    && id(&c.predicate)
                    && id(&c.evidence)
                    && id(&c.binding)
                    && c.context.as_deref().is_none_or(id)
                    && c.action.as_deref().is_none_or(id),
                "invalid evidence reference"
            );
            ensure!(
                c.valid_from >= 0
                    && c.valid_from <= p.observed_at
                    && c.valid_until.is_none_or(|t| t > c.valid_from)
                    && c.cost != Some(0)
                    && seen.insert(c.relation()),
                "invalid or duplicate change"
            );
        }
        let mut coverage = BTreeSet::new();
        for c in &p.coverage {
            ensure!(
                producer.kinds.contains(&c.kind)
                    && self.nodes.contains_key(&c.subject)
                    && coverage.insert((&c.kind, &c.subject))
                    && c.since >= 0
                    && c.through >= c.since
                    && c.through <= p.observed_at
                    && c.canary_at >= 0
                    && c.canary_at <= p.observed_at,
                "invalid coverage"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Fact {
    pub id: String,
    pub producer: String,
    pub sequence: i64,
    pub change: Change,
}

/// v4 Defect 3: Fault keyed to `(producer, kind, subject_scope)` so a bad page from one
/// producer never blinds nodes outside that producer's scope and clears on the next clean checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScopedFault {
    pub code: String,
    pub producer: Option<String>,
    pub kind: Option<String>,
    pub subject_scope: Option<String>,
}

impl ScopedFault {
    pub fn global(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            producer: None,
            kind: None,
            subject_scope: None,
        }
    }
    pub fn scoped(
        code: impl Into<String>,
        producer: impl Into<String>,
        kind: Option<String>,
        subject_scope: Option<String>,
    ) -> Self {
        Self {
            code: code.into(),
            producer: Some(producer.into()),
            kind,
            subject_scope,
        }
    }
}

#[derive(Default)]
pub struct View {
    pub facts: Vec<Fact>,
    pub possible: Vec<Fact>,
    pub faults: BTreeSet<String>,
    /// v4 Defect 3: structured faults scoped to `(producer, kind, subject_scope)`.
    pub scoped_faults: BTreeSet<ScopedFault>,
    /// v4 Defect 6: identities observed in authoritative pages absent from `trust.nodes`.
    pub dark_identities: BTreeMap<String, DarkIdentityCase>,
    pub at: i64,
    pub revision: i64,
    health: BTreeMap<String, (i64, Vec<Coverage>)>,
}

impl View {
    /// Returns the inventory node if known, or synthesizes a `Role::Unclassified` node for a
    /// discovered dark identity so reachability is computed immediately.
    pub fn node_for(&self, trust: &Trust, node_id: &str) -> Option<Node> {
        trust.nodes.get(node_id).cloned().or_else(|| {
            self.dark_identities
                .get(node_id)
                .map(|d| d.synthetic_node())
        })
    }

    /// True if any unscoped/global fault (not tied to a single producer) is active.
    pub fn has_global_fault(&self) -> bool {
        self.scoped_faults.iter().any(|f| f.producer.is_none())
            || self.faults.iter().any(|code| {
                matches!(
                    code.as_str(),
                    "STREAM_FAULT"
                        | "COLLECTOR_UNREGISTERED"
                        | "SCOPE_MISMATCH"
                        | "NO_TIER0_INVENTORY"
                        | "CONTEXT_REQUIRED"
                        | "CONFLICTING_SUPPORT"
                )
            })
    }

    /// Set of nodes degraded by active scoped faults (v4 Defect 3).
    /// Nodes strictly outside faulty producers' scopes retain their exact reachability status.
    pub fn degraded_nodes(&self, trust: &Trust) -> BTreeSet<String> {
        let mut degraded = BTreeSet::new();
        if self.has_global_fault() {
            degraded.extend(trust.nodes.keys().cloned());
            degraded.extend(self.dark_identities.keys().cloned());
            return degraded;
        }
        let faulty_producers: BTreeSet<&str> = self
            .scoped_faults
            .iter()
            .filter_map(|f| f.producer.as_deref())
            .collect();
        if faulty_producers.is_empty() {
            return degraded;
        }
        for sf in &self.scoped_faults {
            if let Some(sub) = &sf.subject_scope {
                degraded.insert(sub.clone());
            }
            if let Some(prod) = &sf.producer {
                if let Some(exp) = trust.expected.get(prod) {
                    for subjects in exp.required.values() {
                        degraded.extend(subjects.iter().cloned());
                    }
                } else if trust.expected.is_empty() {
                    // Single/unscoped legacy trust file without `expected`: degrade all nodes.
                    degraded.extend(trust.nodes.keys().cloned());
                }
            }
        }
        // Any fact or dark identity emitted by a faulty producer also degrades its endpoints.
        for f in self.facts.iter().chain(self.possible.iter()) {
            if faulty_producers.contains(f.producer.as_str()) {
                degraded.insert(f.change.from.clone());
                degraded.insert(f.change.to.clone());
            }
        }
        for (id, d) in &self.dark_identities {
            if faulty_producers.contains(d.producer.as_str()) {
                degraded.insert(id.clone());
            }
        }
        degraded
    }

    /// Returns active faults whose scope intersects the given nodes, producers, OR upstream
    /// dependent producer families (comments.md §1.5 Defect #8 hardening).
    pub fn faults_intersecting(
        &self,
        trust: &Trust,
        affected_nodes: &BTreeSet<String>,
        affected_producers: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if self.has_global_fault() {
            for f in &self.faults {
                if matches!(
                    f.as_str(),
                    "STREAM_FAULT"
                        | "COLLECTOR_UNREGISTERED"
                        | "SCOPE_MISMATCH"
                        | "NO_TIER0_INVENTORY"
                        | "CONTEXT_REQUIRED"
                        | "CONFLICTING_SUPPORT"
                ) {
                    out.insert(f.clone());
                }
            }
        }
        // Collect static upstream families that can emit cross-boundary edges into affected producers.
        let mut required_upstream_families: BTreeSet<Family> = BTreeSet::new();
        for prod in affected_producers {
            if let Some(exp) = trust.expected.get(prod) {
                for &dep in exp.family.dependent_families() {
                    required_upstream_families.insert(dep);
                }
            }
        }
        for sf in &self.scoped_faults {
            let producer_hit = sf
                .producer
                .as_ref()
                .is_some_and(|p| affected_producers.contains(p));
            let subject_hit = sf
                .subject_scope
                .as_ref()
                .is_some_and(|s| affected_nodes.contains(s));
            let expected_hit = sf.producer.as_ref().is_some_and(|p| {
                trust.expected.get(p).is_some_and(|exp| {
                    required_upstream_families.contains(&exp.family)
                        || exp
                            .required
                            .values()
                            .any(|subs| subs.iter().any(|s| affected_nodes.contains(s)))
                })
            });
            if sf.producer.is_none() || producer_hit || subject_hit || expected_hit {
                out.insert(sf.code.clone());
            }
        }
        out
    }

    /// Caller supplies verified journal rows in commit order, bounded by known revision.
    pub fn replay(registry: &Registry, trust: &Trust, rows: &[(i64, Page)], at: i64) -> Self {
        let mut view = Self {
            at,
            ..Default::default()
        };
        let mut current: BTreeMap<(String, String), Fact> = BTreeMap::new();
        // Track transient per-producer assertion faults so they clear on the producer's next
        // clean reconciled checkpoint (v4 Defect 3).
        let mut transient_faults: BTreeMap<String, Vec<ScopedFault>> = BTreeMap::new();

        for (rev, p) in rows {
            view.revision = *rev;
            let Some(producer) = trust.producers.get(&p.producer) else {
                view.faults.insert("COLLECTOR_UNREGISTERED".into());
                view.scoped_faults
                    .insert(ScopedFault::global("COLLECTOR_UNREGISTERED"));
                continue;
            };
            if p.tenant != trust.tenant || p.scope != producer.scope {
                view.faults.insert("SCOPE_MISMATCH".into());
                view.scoped_faults
                    .insert(ScopedFault::global("SCOPE_MISMATCH"));
                continue;
            }
            let mut page_had_fault = false;
            if p.observed_at <= at {
                view.health
                    .insert(p.producer.clone(), (p.observed_at, p.coverage.clone()));
            }
            let producer_family = trust.expected.get(&p.producer).map(|e| e.family);
            for c in &p.changes {
                if c.valid_from > at {
                    continue;
                }
                let fact = Fact {
                    id: c.relation(),
                    producer: p.producer.clone(),
                    sequence: p.sequence,
                    change: c.clone(),
                };
                // v4 Defect 6: unknown endpoints become OBSERVED dark identities (Role::Unclassified)
                // rather than latching a global INVALID_ASSERTION fault.
                let from_node = if let Some(n) = trust.nodes.get(&c.from) {
                    n.clone()
                } else {
                    let entry = view
                        .dark_identities
                        .entry(c.from.clone())
                        .or_insert_with(|| {
                            DarkIdentityCase::new_observed(
                                c.from.clone(),
                                p.producer.clone(),
                                producer_family,
                                Some(p.scope.clone()),
                                c.valid_from,
                                c.evidence.clone(),
                            )
                        });
                    entry.synthetic_node()
                };
                let to_node = if let Some(n) = trust.nodes.get(&c.to) {
                    n.clone()
                } else {
                    let entry = view.dark_identities.entry(c.to.clone()).or_insert_with(|| {
                        DarkIdentityCase::new_observed(
                            c.to.clone(),
                            p.producer.clone(),
                            producer_family,
                            Some(p.scope.clone()),
                            c.valid_from,
                            c.evidence.clone(),
                        )
                    });
                    entry.synthetic_node()
                };

                let Some(rule) = registry.rule(&c.kind) else {
                    page_had_fault = true;
                    transient_faults
                        .entry(p.producer.clone())
                        .or_default()
                        .push(ScopedFault::scoped(
                            "ESR_UNMAPPED_KIND",
                            p.producer.clone(),
                            Some(c.kind.clone()),
                            Some(c.from.clone()),
                        ));
                    view.possible.push(fact);
                    continue;
                };
                if !producer.kinds.contains(&c.kind) {
                    page_had_fault = true;
                    transient_faults
                        .entry(p.producer.clone())
                        .or_default()
                        .push(ScopedFault::scoped(
                            "COLLECTOR_KIND_MISMATCH",
                            p.producer.clone(),
                            Some(c.kind.clone()),
                            Some(c.from.clone()),
                        ));
                    continue;
                }
                if !(rule.from.accepts(from_node.role) && rule.to.accepts(to_node.role))
                    || rule.predicate != c.predicate
                {
                    page_had_fault = true;
                    transient_faults
                        .entry(p.producer.clone())
                        .or_default()
                        .push(ScopedFault::scoped(
                            "INVALID_ASSERTION",
                            p.producer.clone(),
                            Some(c.kind.clone()),
                            Some(c.from.clone()),
                        ));
                    continue;
                }

                // v4 Defect 1: versioned withdrawals & re-observations scoped strictly to this producer.
                let key = (p.producer.clone(), fact.id.clone());
                if let Some(prev) = current.get(&key) {
                    if let (Some(prev_sr), Some(new_sr)) =
                        (prev.change.source_revision, c.source_revision)
                    {
                        if new_sr <= prev_sr {
                            // Stale withdrawal or stale replay cannot override a newer source_revision.
                            continue;
                        }
                    } else if c.decision == Decision::Delete && p.sequence <= prev.sequence {
                        continue;
                    }
                }
                current.insert(key, fact);
            }
            // v4 Defect 3: a clean reconciled checkpoint from this producer at <= `at` clears
            // earlier transient assertion faults for this producer!
            let clean_reconciled = !page_had_fault
                && p.observed_at <= at
                && !p.coverage.is_empty()
                && p.coverage
                    .iter()
                    .all(|c| c.reconciled && c.permissions_ok && c.all_pages && c.canary_at <= at);
            if clean_reconciled {
                transient_faults.remove(&p.producer);
            }
        }

        for faults in transient_faults.into_values() {
            for sf in faults {
                view.faults.insert(sf.code.clone());
                view.scoped_faults.insert(sf);
            }
        }

        for (name, source) in &trust.expected {
            if !trust.producers.get(name).is_some_and(|p| {
                p.scope == source.scope && source.required.keys().all(|k| p.kinds.contains(k))
            }) {
                let code = format!("MISSING_SCOPE:{name}");
                view.faults.insert(code.clone());
                view.scoped_faults
                    .insert(ScopedFault::scoped(code, name.clone(), None, None));
                continue;
            }
            if at < source.verified_since || at >= source.review_expires {
                let code = format!("ADVISORY:{name}");
                view.faults.insert(code.clone());
                view.scoped_faults
                    .insert(ScopedFault::scoped(code, name.clone(), None, None));
            }
            for (kind, subjects) in &source.required {
                for subject in subjects {
                    let p = &trust.producers[name];
                    if !view.health.get(name).is_some_and(|(_, rows)| {
                        rows.iter().any(|c| {
                            c.kind == *kind
                                && c.subject == *subject
                                && c.reconciled
                                && c.permissions_ok
                                && c.all_pages
                                && c.since <= at
                                && c.through >= at
                                && c.canary_at <= at
                                && at - c.canary_at <= p.canary_sla_s.min(86400)
                        })
                    }) {
                        let code = format!("MISSING_CHECKPOINT:{name}:{kind}:{subject}");
                        view.faults.insert(code.clone());
                        view.scoped_faults.insert(ScopedFault::scoped(
                            code,
                            name.clone(),
                            Some(kind.clone()),
                            Some(subject.clone()),
                        ));
                    }
                }
            }
        }
        for (name, p) in &trust.producers {
            if !trust.expected.is_empty() && !trust.expected.contains_key(name) {
                let code = format!("ADVISORY:{name}");
                view.faults.insert(code.clone());
                view.scoped_faults
                    .insert(ScopedFault::scoped(code, name.clone(), None, None));
            }
            if view
                .health
                .get(name)
                .is_none_or(|(last, _)| *last > at || at - *last > p.max_age_s)
            {
                let code = format!("STALE:{name}");
                view.faults.insert(code.clone());
                view.scoped_faults
                    .insert(ScopedFault::scoped(code, name.clone(), None, None));
            }
        }
        // A tombstone withdraws only that producer's support. Conflicting live
        // decisions or remediation costs cannot be resolved by map ordering.
        let mut versions = BTreeMap::new();
        let mut conflicts = BTreeSet::new();
        for f in current.values() {
            let c = &f.change;
            if c.decision == Decision::Delete || c.valid_until.is_some_and(|end| at >= end) {
                continue;
            }
            let claim = (
                c.decision,
                c.cost,
                c.tainted,
                c.public,
                c.guard.as_ref().map(|g| g.verdict),
            );
            if versions
                .insert(f.id.clone(), claim)
                .is_some_and(|prev| prev != claim)
            {
                conflicts.insert(f.id.clone());
            }
        }
        // Collect independent log-witness observations (`CONSUMED_BY`, `CALLED_TOOL`, `ACCESSED_RESOURCE`)
        // to detect cross-witness contradictions (comments.md §1.5: if a compromised inventory producer
        // withdraws an edge while an independent log producer observes active usage at >= withdrawal time,
        // emit `WITNESS_CONTRADICTION` P1 fault and retain the edge in `possible` instead of erasing it!).
        let mut active_log_witnesses: Vec<(String, String, i64)> = Vec::new();
        for f in current.values() {
            let c = &f.change;
            if c.decision == Decision::Verified
                && matches!(
                    c.kind.as_str(),
                    "CONSUMED_BY" | "CALLED_TOOL" | "ACCESSED_RESOURCE"
                )
            {
                active_log_witnesses.push((f.producer.clone(), c.from.clone(), c.valid_from));
            }
        }

        for (_, f) in current {
            let c = &f.change;
            if c.decision == Decision::Delete {
                if matches!(c.kind.as_str(), "AUTHENTICATES_AS" | "CAN_ASSUME_ROLE") {
                    let contradicted = active_log_witnesses.iter().any(|(w_prod, w_subj, w_at)| {
                        w_prod != &f.producer && w_subj == &c.from && *w_at >= c.valid_from
                    });
                    if contradicted {
                        view.faults.insert("WITNESS_CONTRADICTION".into());
                        view.scoped_faults.insert(ScopedFault::scoped(
                            "WITNESS_CONTRADICTION",
                            f.producer.clone(),
                            Some(c.kind.clone()),
                            Some(c.from.clone()),
                        ));
                        let mut retained = f;
                        retained.change.decision = Decision::Unknown;
                        view.possible.push(retained);
                    }
                }
                continue;
            }
            if c.valid_until.is_some_and(|end| at >= end) {
                continue;
            }
            if conflicts.contains(&f.id) {
                view.faults.insert("CONFLICTING_SUPPORT".into());
                view.scoped_faults
                    .insert(ScopedFault::global("CONFLICTING_SUPPORT"));
                view.possible.push(f);
                continue;
            }
            // v4 provider condition / explicit-deny guard handling
            if let Some(guard) = &c.guard {
                match guard.verdict {
                    GuardVerdict::Denied => {
                        let mut denied_fact = f;
                        denied_fact.change.decision = Decision::Denied;
                        view.facts.push(denied_fact);
                        continue;
                    }
                    GuardVerdict::Unevaluable => {
                        view.possible.push(f);
                        continue;
                    }
                    GuardVerdict::Allowed => {}
                }
            }
            if c.decision == Decision::Denied {
                view.facts.push(f);
                continue;
            }
            if c.decision == Decision::Unknown
                || view.faults.contains(&format!("STALE:{}", f.producer))
            {
                view.faults.insert("INCOMPLETE_EVIDENCE".into());
                view.scoped_faults.insert(ScopedFault::scoped(
                    "INCOMPLETE_EVIDENCE",
                    f.producer.clone(),
                    Some(c.kind.clone()),
                    Some(c.from.clone()),
                ));
                view.possible.push(f)
            } else {
                view.facts.push(f)
            }
        }
        view
    }

    /// Require every authoritative source of this relation to cover this exact subject and interval.
    /// Scopes fault checking strictly to global faults and faults belonging to the owning producer(s)
    /// (v4 Defect 3), so an unrelated producer's fault never blinds this subject.
    pub fn complete(&self, trust: &Trust, subject: &str, kind: &str, start: i64, end: i64) -> bool {
        if self.has_global_fault() || start < 0 || end < start || end > self.at {
            return false;
        }
        let mut found = false;
        let has_expected = !trust.expected.is_empty();
        for (name, p) in &trust.producers {
            if !p.kinds.contains(kind) {
                continue;
            }
            if has_expected {
                let owns_subject = trust
                    .expected
                    .get(name)
                    .and_then(|src| src.required.get(kind))
                    .is_some_and(|subs| subs.contains(subject));
                if !owns_subject {
                    continue;
                }
            }
            // Fail closed only if THIS producer has an active fault (not an unrelated producer!).
            if self
                .scoped_faults
                .iter()
                .any(|sf| sf.producer.as_deref() == Some(name.as_str()))
            {
                return false;
            }
            found = true;
            let Some((_, coverage)) = self.health.get(name) else {
                return false;
            };
            if !coverage.iter().any(|c| {
                c.kind == kind
                    && c.subject == subject
                    && c.since <= start
                    && c.through >= end
                    && c.reconciled
                    && c.permissions_ok
                    && c.all_pages
                    && c.canary_at <= self.at
                    && self.at - c.canary_at <= p.canary_sla_s.min(86400)
            }) {
                return false;
            }
        }
        found
    }
    pub fn freshness_deadline(&self, trust: &Trust) -> Option<i64> {
        let mut deadline = i64::MAX;
        for (name, scope) in &trust.expected {
            let (observed, rows) = self.health.get(name)?;
            let producer = trust.producers.get(name)?;
            deadline = deadline
                .min(observed.saturating_add(producer.max_age_s))
                .min(scope.review_expires);
            for (kind, subjects) in &scope.required {
                for subject in subjects {
                    let row = rows
                        .iter()
                        .find(|c| c.kind == *kind && c.subject == *subject)?;
                    deadline = deadline.min(
                        row.canary_at
                            .saturating_add(producer.canary_sla_s.min(86400)),
                    );
                }
            }
        }
        (!trust.expected.is_empty()).then_some(deadline)
    }
    pub fn covered_through(&self, trust: &Trust) -> Option<i64> {
        if trust.expected.is_empty() {
            return None;
        }
        let mut watermark = i64::MAX;
        for (name, scope) in &trust.expected {
            let (_, rows) = self.health.get(name)?;
            for (kind, subjects) in &scope.required {
                for subject in subjects {
                    let row = rows.iter().find(|c| {
                        c.kind == *kind
                            && c.subject == *subject
                            && c.reconciled
                            && c.permissions_ok
                            && c.all_pages
                    })?;
                    watermark = watermark.min(row.through);
                }
            }
        }
        Some(watermark)
    }
    pub fn verified(&self) -> impl Iterator<Item = &Fact> {
        self.facts
            .iter()
            .filter(|f| f.change.decision == Decision::Verified)
    }
}

/// Recursively canonicalize JSON values by sorting object keys deterministically (comments.md §2).
fn canonicalize_json_value(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, val) in map {
                sorted.insert(k, canonicalize_json_value(val));
            }
            let mut out = serde_json::Map::new();
            for (k, val) in sorted {
                out.insert(k, val);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(canonicalize_json_value).collect())
        }
        other => other,
    }
}

/// Per-format secret canonicalizer before `irongraph.fingerprint.v1` HMACing (comments.md §2):
/// eliminates false mismatches from trailing newlines, `Bearer ` prefixes, or JSON SA key ordering.
pub fn canonicalize_secret_material(format: &str, raw: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        matches!(format, "API_KEY" | "PAT" | "OAUTH_REFRESH" | "JSON_SA_KEY"),
        "ineligible fingerprint"
    );
    match format {
        "JSON_SA_KEY" => {
            let parsed: serde_json::Value = serde_json::from_slice(raw)
                .map_err(|_| anyhow::anyhow!("invalid JSON service-account key"))?;
            ensure!(parsed.is_object(), "JSON_SA_KEY must be a JSON object");
            let canon = serde_json::to_vec(&canonicalize_json_value(parsed))?;
            ensure!(canon.len() >= 16, "ineligible fingerprint");
            Ok(canon)
        }
        _ => {
            let trimmed = std::str::from_utf8(raw).map(|s| {
                let s = s.trim();
                let stripped = if s.len() > 7 && s[..7].eq_ignore_ascii_case("bearer ") {
                    s[7..].trim()
                } else {
                    s
                };
                stripped.as_bytes().to_vec()
            });
            let bytes = match trimmed {
                Ok(b) => b,
                Err(_) => raw.to_vec(),
            };
            ensure!(bytes.len() >= 16, "ineligible fingerprint");
            Ok(bytes)
        }
    }
}

/// Local-only exact byte equality for high-entropy material (`v1`, version-scoped).
/// No plaintext or raw hash crosses the wire.
pub fn fingerprint(
    key: &[u8; 32],
    tenant: &str,
    version: u32,
    format: &str,
    material: &[u8],
) -> Result<[u8; 32]> {
    use hmac::{Hmac, Mac};
    ensure!(id(tenant) && version > 0, "ineligible fingerprint");
    let canonical = canonicalize_secret_material(format, material)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
    mac.update(b"irongraph.fingerprint.v1");
    mac.update(&version.to_be_bytes());
    for part in [tenant.as_bytes(), format.as_bytes(), canonical.as_slice()] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

/// Cross-account, format-agnostic Zero-Knowledge secret fingerprint (`irongraph.fingerprint.v2`).
/// Per-format canonicalizers run BEFORE hashing, while `format`, `provider`, `account`, and `version`
/// are deliberately omitted from the HMAC preimage so Vault KV (`API_KEY`) vs. endpoint (`PAT`)
/// format-tag drift never breaks cross-account `COPIED_OUT` equality while preserving tenant isolation.
pub fn fingerprint_v2(
    key: &[u8; 32],
    tenant: &str,
    format: &str,
    material: &[u8],
) -> Result<[u8; 32]> {
    use hmac::{Hmac, Mac};
    ensure!(id(tenant), "ineligible fingerprint");
    let canonical = canonicalize_secret_material(format, material)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
    mac.update(b"irongraph.fingerprint.v2");
    for part in [tenant.as_bytes(), canonical.as_slice()] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

/// Mixed-Version Fleet Guard (Revision I §1.3): during rolling `v1 → v2` collector upgrades,
/// cross-version `COPIED_OUT` equality joins MUST downgrade to `ConnectorAssurance::Advisory`
/// rather than silently reporting zero sprawl.
pub fn fingerprint_join_assurance(observed_versions: &BTreeSet<u8>) -> ConnectorAssurance {
    if observed_versions.len() > 1 {
        ConnectorAssurance::Advisory
    } else {
        ConnectorAssurance::Authoritative
    }
}
