//! Tenant-local, signed metadata ingestion. No credential or arbitrary JSON fields.
pub mod discovery;
use anyhow::{ensure, Context, Result};
use irongraph_esr::{Registry, Role};
use ring::signature::{UnparsedPublicKey, ED25519};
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

/// One trust file per tenant. Keys are Ed25519 public keys in hex, never supplied by events.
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
    pub graph: [u8; 32],
    pub resource: [u8; 32],
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewKeys {
    pub approvers: BTreeSet<[u8; 32]>,
    pub provider: [u8; 32],
    pub workload: [u8; 32],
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

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub public_key: String,
    pub scope: String,
    pub kinds: BTreeSet<String>,
    pub max_age_s: i64,
    pub canary_sla_s: i64,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub role: Role,
    #[serde(default)]
    pub tier0: bool,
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
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub enum Credential {
    C0,
    C0b,
    C1,
    C2,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub enum Mediation {
    M0,
    M1,
    M2,
    M3,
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
                let key: [u8; 32] = hex::decode(&p.public_key)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid public key"))?;
                ensure!(
                    key != keys.provider && key != keys.workload && !keys.approvers.contains(&key),
                    "collector cannot approve or confirm an effect"
                );
            }
        }
        let mut resources = BTreeSet::new();
        for (audience, receiver) in &self.receivers {
            ensure!(
                id(audience) && resources.insert(receiver.resource),
                "invalid or duplicate resource identity"
            );
            for key in [receiver.graph, receiver.resource] {
                ensure!(
                    key != [0; 32]
                        && self
                            .producers
                            .values()
                            .all(|p| !p.public_key.eq_ignore_ascii_case(&hex::encode(key)))
                        && self.review.as_ref().is_none_or(|r| key != r.provider
                            && key != r.workload
                            && !r.approvers.contains(&key)),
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
                    && hex::decode(&p.public_key)?.len() == 32,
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
        UnparsedPublicKey::new(&ED25519, hex::decode(&producer.public_key)?)
            .verify(&payload, &hex::decode(&envelope.signature)?)
            .map_err(|_| anyhow::anyhow!("unverified page"))?;
        self.validate_page(p, now)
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

#[derive(Default)]
pub struct View {
    pub facts: Vec<Fact>,
    pub possible: Vec<Fact>,
    pub faults: BTreeSet<String>,
    pub at: i64,
    pub revision: i64,
    health: BTreeMap<String, (i64, Vec<Coverage>)>,
}

impl View {
    /// Caller supplies verified journal rows in commit order, bounded by known revision.
    pub fn replay(registry: &Registry, trust: &Trust, rows: &[(i64, Page)], at: i64) -> Self {
        let mut view = Self {
            at,
            ..Default::default()
        };
        let mut current = BTreeMap::new();
        for (rev, p) in rows {
            view.revision = *rev;
            let Some(producer) = trust.producers.get(&p.producer) else {
                view.faults.insert("COLLECTOR_UNREGISTERED".into());
                continue;
            };
            if p.tenant != trust.tenant || p.scope != producer.scope {
                view.faults.insert("SCOPE_MISMATCH".into());
                continue;
            }
            if p.observed_at <= at {
                view.health
                    .insert(p.producer.clone(), (p.observed_at, p.coverage.clone()));
            }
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
                let endpoints = trust.nodes.get(&c.from).zip(trust.nodes.get(&c.to));
                let Some(rule) = registry.rule(&c.kind) else {
                    view.faults.insert("ESR_UNMAPPED_KIND".into());
                    if endpoints.is_some() {
                        view.possible.push(fact)
                    }
                    continue;
                };
                if !producer.kinds.contains(&c.kind)
                    || !endpoints
                        .is_some_and(|(a, b)| rule.from.accepts(a.role) && rule.to.accepts(b.role))
                    || rule.predicate != c.predicate
                {
                    view.faults.insert("INVALID_ASSERTION".into());
                    continue;
                }
                current.insert((p.producer.clone(), fact.id.clone()), fact);
            }
        }
        for (name, source) in &trust.expected {
            if !trust.producers.get(name).is_some_and(|p| {
                p.scope == source.scope && source.required.keys().all(|k| p.kinds.contains(k))
            }) {
                view.faults.insert(format!("MISSING_SCOPE:{name}"));
                continue;
            }
            if at < source.verified_since || at >= source.review_expires {
                view.faults.insert(format!("ADVISORY:{name}"));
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
                        view.faults
                            .insert(format!("MISSING_CHECKPOINT:{name}:{kind}:{subject}"));
                    }
                }
            }
        }
        for (name, p) in &trust.producers {
            if !trust.expected.is_empty() && !trust.expected.contains_key(name) {
                view.faults.insert(format!("ADVISORY:{name}"));
            }
            if view
                .health
                .get(name)
                .is_none_or(|(last, _)| *last > at || at - *last > p.max_age_s)
            {
                view.faults.insert(format!("STALE:{name}"));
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
            let claim = (c.decision, c.cost, c.tainted, c.public);
            if versions
                .insert(f.id.clone(), claim)
                .is_some_and(|prev| prev != claim)
            {
                conflicts.insert(f.id.clone());
            }
        }
        for (_, f) in current {
            let c = &f.change;
            if c.decision == Decision::Delete {
                continue;
            }
            if c.valid_until.is_some_and(|end| at >= end) {
                continue;
            }
            if conflicts.contains(&f.id) {
                view.faults.insert("CONFLICTING_SUPPORT".into());
                view.possible.push(f);
                continue;
            }
            if c.decision == Decision::Denied {
                view.facts.push(f);
                continue;
            }
            if c.decision == Decision::Unknown
                || view.faults.contains(&format!("STALE:{}", f.producer))
            {
                view.faults.insert("INCOMPLETE_EVIDENCE".into());
                view.possible.push(f)
            } else {
                view.facts.push(f)
            }
        }
        view
    }

    /// Require every authoritative source of this relation to cover this exact subject and interval.
    /// When `trust.expected` is populated, scopes authoritativeness to the producers whose `required`
    /// matrix actually owns `(kind, subject)` so multi-account/multi-org producers do not deadlock.
    pub fn complete(&self, trust: &Trust, subject: &str, kind: &str, start: i64, end: i64) -> bool {
        if !self.faults.is_empty() || start < 0 || end < start || end > self.at {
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

/// Local-only exact byte equality for high-entropy material. No plaintext or raw hash crosses the wire.
pub fn fingerprint(
    key: &[u8; 32],
    tenant: &str,
    version: u32,
    format: &str,
    material: &[u8],
) -> Result<[u8; 32]> {
    use hmac::{Hmac, Mac};
    ensure!(
        id(tenant)
            && version > 0
            && matches!(format, "API_KEY" | "PAT" | "OAUTH_REFRESH")
            && material.len() >= 16,
        "ineligible fingerprint"
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
    mac.update(b"irongraph.fingerprint.v1");
    mac.update(&version.to_be_bytes());
    for part in [tenant.as_bytes(), format.as_bytes(), material] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}
