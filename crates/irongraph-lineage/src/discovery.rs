//! Offline preparation for a trusted collector. The join happens locally.
//! The issuer index and receiver receipts must be authenticated before preparation.
use super::{id, Change, Coverage, Decision, Page, Registry, Trust};
use anyhow::{ensure, Context, Result};
use irongraph_esr::Role;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Version {
    issuer: String,
    account: String,
    credential_id: String,
    version: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuance {
    key: Version,
    artifact: String,
    principal: String,
    issued: i64,
    retired: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    key: Version,
    request: String,
    session: String,
    actor: String,
    context: Option<String>,
    valid_from: i64,
    valid_until: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    key: Version,
    at: i64,
    evidence: String,
    record: Record,
}
#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Record {
    IssuerState {
        active: bool,
    },
    Placement {
        store: String,
        copy: String,
        present: bool,
        public: bool,
    },
    ConsumerGrant {
        actor: String,
        grant: String,
        approved: bool,
    },
    ProviderUse {
        request: String,
        session: String,
        success: bool,
    },
    Creation {
        actor: String,
    },
    Sponsorship {
        owner: String,
        attestation: String,
        expires: i64,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    tenant: String,
    producer: String,
    scope: String,
    sequence: i64,
    event: String,
    observed_at: i64,
    issuance: Vec<Issuance>,
    receipts: Vec<Receipt>,
    observations: Vec<Observation>,
    coverage: Vec<Coverage>,
}

impl Batch {
    /// No authority to import. The producer must sign the resulting typed page.
    pub fn prepare(self, trust: &Trust, registry: &Registry) -> Result<Page> {
        let producer = trust
            .producers
            .get(&self.producer)
            .context("unknown producer")?;
        ensure!(
            self.scope == producer.scope && self.tenant == trust.tenant,
            "scope mismatch"
        );
        let mut versions = BTreeMap::new();
        let mut artifacts = std::collections::BTreeSet::new();
        for i in &self.issuance {
            let k = &i.key;
            ensure!(
                [&k.issuer, &k.account, &k.credential_id, &k.version]
                    .iter()
                    .all(|s| id(s))
                    && i.issued >= 0
                    && i.retired.is_none_or(|t| t > i.issued)
                    && trust
                        .nodes
                        .get(&i.artifact)
                        .is_some_and(|n| n.role == Role::SecretArtifact)
                    && trust
                        .nodes
                        .get(&i.principal)
                        .is_some_and(|n| Role::Principal.accepts(n.role))
                    && artifacts.insert(&i.artifact)
                    && versions.insert(k, i).is_none(),
                "invalid or ambiguous issuance"
            );
        }
        let mut receipts = BTreeMap::new();
        for r in &self.receipts {
            ensure!(
                id(&r.request)
                    && id(&r.session)
                    && r.valid_from >= 0
                    && r.valid_from < r.valid_until
                    && receipts
                        .insert((&r.key, &r.request, &r.session), r)
                        .is_none(),
                "invalid or ambiguous caller"
            );
        }
        let mut changes = vec![];
        for o in self.observations {
            let i = versions
                .get(&o.key)
                .context("unresolved credential version")?;
            ensure!(o.at >= i.issued, "pre-issuance observation");
            let mut context = None;
            let mut public = false;
            let mut until = None;
            let mut denied = false;
            let (kind, from, to, binding, positive) = match o.record {
                Record::IssuerState { active } => {
                    ensure!(
                        !active || i.retired.is_none_or(|t| o.at < t),
                        "retired version"
                    );
                    if active {
                        until = i.retired
                    }
                    (
                        "AUTHENTICATES_AS",
                        i.artifact.clone(),
                        i.principal.clone(),
                        i.artifact.clone(),
                        active,
                    )
                }
                Record::Placement {
                    store,
                    copy,
                    present,
                    public: visible,
                } => {
                    public = visible;
                    ("CONTAINS_SECRET", store, i.artifact.clone(), copy, present)
                }
                Record::ConsumerGrant {
                    actor,
                    grant,
                    approved,
                } => (
                    "AUTHORIZED_CONSUMER",
                    i.artifact.clone(),
                    actor,
                    grant,
                    approved,
                ),
                Record::ProviderUse {
                    request,
                    session,
                    success,
                } => {
                    let receipt = receipts
                        .get(&(&o.key, &request, &session))
                        .context("unresolved caller")?;
                    ensure!(
                        receipt.valid_from <= o.at && o.at < receipt.valid_until,
                        "caller receipt outside interval"
                    );
                    context = receipt.context.clone();
                    denied = !success;
                    (
                        "CONSUMED_BY",
                        i.artifact.clone(),
                        receipt.actor.clone(),
                        request,
                        true,
                    )
                }
                Record::Creation { actor } => (
                    "CREATED_BY",
                    i.artifact.clone(),
                    actor,
                    o.evidence.clone(),
                    true,
                ),
                Record::Sponsorship {
                    owner,
                    attestation,
                    expires,
                } => {
                    until = Some(expires);
                    ("SPONSORED_BY", i.artifact.clone(), owner, attestation, true)
                }
            };
            let rule = registry.rule(kind).context("unknown mapping")?;
            ensure!(
                producer.kinds.contains(kind)
                    && trust
                        .nodes
                        .get(&from)
                        .is_some_and(|n| rule.from.accepts(n.role))
                    && trust
                        .nodes
                        .get(&to)
                        .is_some_and(|n| rule.to.accepts(n.role)),
                "unsupported scope or endpoint"
            );
            changes.push(Change {
                kind: kind.into(),
                from,
                to,
                binding,
                predicate: rule.predicate.clone(),
                evidence: o.evidence,
                decision: if denied {
                    Decision::Denied
                } else if positive {
                    Decision::Verified
                } else {
                    Decision::Delete
                },
                valid_from: o.at,
                valid_until: until,
                context,
                action: None,
                public,
                tainted: false,
                cost: None,
                source_revision: None,
                guard: None,
                mint_rate_per_hour: None,
                mint_rate_budget: None,
                conjunctive_group: None,
            });
        }
        let page = Page {
            tenant: self.tenant,
            producer: self.producer,
            scope: self.scope,
            sequence: self.sequence,
            event: self.event,
            observed_at: self.observed_at,
            coverage: self.coverage,
            changes,
        };
        trust.validate_page(&page, page.observed_at)?;
        Ok(page)
    }
}
