//! v4 Discovery by Contradiction: Unknown-Identity Lifecycle & Completeness Metrics.
//! An identity observed in authoritative logs or API listings that is absent from inventory
//! becomes a tracked dark-identity case scored immediately by Tier-0 reach — never a global fault.
use super::{Credential, Family, Mediation, Node, Trust};
use anyhow::{ensure, Result};
use irongraph_esr::Role;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Signed lifecycle states for an identity discovered outside curated inventory.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DarkIdentityState {
    /// Identifier appeared in an authoritative log/API listing with no matching inventory node.
    Observed,
    /// Joined to a provider object (key ID, client ID, service principal, token family).
    Correlated,
    /// Creator, deployer, or sponsor resolved from audit logs/HR (or routed to attestation).
    Attributed,
    /// Credential class (C0–C3) and mediation class (M0–M3) derived from provider facts.
    Classified,
    /// Owner attested, review interval set, migration target assigned.
    Governed,
    /// Provider read proved disabled or deleted.
    Retired,
    /// Signed exception (<= 30 days, two distinct authenticated approvers).
    Accepted,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperatorOverride {
    pub credential: Option<Credential>,
    pub mediation: Option<Mediation>,
    pub approver: String,
    pub expires_at: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DarkIdentityCase {
    pub id: String,
    pub state: DarkIdentityState,
    pub eligible: bool,
    pub producer: String,
    pub family: Option<Family>,
    pub account: Option<String>,
    pub first_seen: i64,
    pub evidence: String,
    pub correlated_at: Option<i64>,
    pub provider_object: Option<String>,
    pub attributed_at: Option<i64>,
    pub creator_or_sponsor: Option<String>,
    /// 0..=10000 basis points. Below threshold routes to attestation instead of guessing.
    pub attribution_confidence_bp: u16,
    pub needs_attestation: bool,
    pub credential: Option<Credential>,
    pub mediation: Option<Mediation>,
    pub classified_by_evidence: bool,
    pub operator_override: Option<OperatorOverride>,
    pub owner: Option<String>,
    pub review_interval_days: Option<u16>,
    pub migration_target: Option<Credential>,
    pub tier0_reach: bool,
    /// A dark identity with confirmed Tier-0 reach opens a P1 case immediately at OBSERVED.
    pub priority: String,
    pub accepted_until: Option<i64>,
    pub exception_approvers: Vec<String>,
    pub retired_evidence: Option<String>,
}

impl DarkIdentityCase {
    pub fn new_observed(
        id: String,
        producer: String,
        family: Option<Family>,
        account: Option<String>,
        first_seen: i64,
        evidence: String,
    ) -> Self {
        Self {
            id,
            state: DarkIdentityState::Observed,
            eligible: true,
            producer,
            family,
            account,
            first_seen,
            evidence,
            correlated_at: None,
            provider_object: None,
            attributed_at: None,
            creator_or_sponsor: None,
            attribution_confidence_bp: 0,
            needs_attestation: true,
            credential: None,
            mediation: None,
            classified_by_evidence: false,
            operator_override: None,
            owner: None,
            review_interval_days: None,
            migration_target: None,
            tier0_reach: false,
            priority: "P3".to_string(),
            accepted_until: None,
            exception_approvers: Vec::new(),
            retired_evidence: None,
        }
    }

    /// Synthesize a temporary `Role::Unclassified` node so graph reachability is computed immediately.
    pub fn synthetic_node(&self) -> Node {
        Node {
            role: Role::Unclassified,
            tier0: false,
            sink_tier: None,
            ai_ip_crown_jewel: false,
            enforced_perimeter: None,
            vpc_sc_perimeter: None,
            environment: None,
            vault: false,
            credential: self.effective_credential(i64::MIN),
            mediation: self.effective_mediation(i64::MIN),
            registered: Some(false),
            expires_at: None,
            terminated: false,
        }
    }

    pub fn effective_credential(&self, now: i64) -> Option<Credential> {
        if let Some(ov) = &self.operator_override {
            if now < ov.expires_at {
                if let Some(c) = ov.credential {
                    return Some(c);
                }
            }
        }
        self.credential
    }

    pub fn effective_mediation(&self, now: i64) -> Option<Mediation> {
        if let Some(ov) = &self.operator_override {
            if now < ov.expires_at {
                if let Some(m) = ov.mediation {
                    return Some(m);
                }
            }
        }
        self.mediation
    }

    /// Update Tier-0 reachability; immediately escalates to P1 even at `OBSERVED`.
    pub fn set_tier0_reach(&mut self, reaches_tier0: bool) {
        self.tier0_reach = reaches_tier0;
        if reaches_tier0 && !matches!(self.state, DarkIdentityState::Retired) {
            self.priority = "P1".to_string();
        }
    }

    pub fn correlate(&mut self, provider_object: String, at: i64) -> Result<()> {
        ensure!(
            self.state == DarkIdentityState::Observed && !provider_object.trim().is_empty(),
            "correlate requires OBSERVED state and non-empty provider object"
        );
        ensure!(
            at >= self.first_seen,
            "correlate timestamp precedes first_seen"
        );
        self.provider_object = Some(provider_object);
        self.correlated_at = Some(at);
        self.state = DarkIdentityState::Correlated;
        Ok(())
    }

    /// Resolve creator/deployer/sponsor. Confidence below `min_confidence_bp` (default 8000 = 80%)
    /// routes explicitly to attestation instead of guessing.
    pub fn attribute(
        &mut self,
        actor: String,
        confidence_bp: u16,
        min_confidence_bp: u16,
        at: i64,
    ) -> Result<()> {
        ensure!(
            self.state == DarkIdentityState::Correlated && !actor.trim().is_empty(),
            "attribute requires CORRELATED state"
        );
        ensure!(confidence_bp <= 10000, "confidence_bp out of range");
        self.attribution_confidence_bp = confidence_bp;
        self.attributed_at = Some(at);
        if confidence_bp >= min_confidence_bp {
            self.creator_or_sponsor = Some(actor);
            self.needs_attestation = false;
            self.state = DarkIdentityState::Attributed;
        } else {
            self.creator_or_sponsor = None;
            self.needs_attestation = true;
        }
        Ok(())
    }

    /// Derive credential class (C0–C3) and mediation class (M0–M3) from provider facts.
    pub fn classify_from_evidence(
        &mut self,
        credential: Credential,
        mediation: Mediation,
    ) -> Result<()> {
        ensure!(
            matches!(
                self.state,
                DarkIdentityState::Attributed | DarkIdentityState::Classified
            ),
            "classify requires ATTRIBUTED state"
        );
        self.credential = Some(credential);
        self.mediation = Some(mediation);
        self.classified_by_evidence = true;
        self.state = DarkIdentityState::Classified;
        Ok(())
    }

    /// Apply an expiring operator override (tracked distinctly from evidence-derived classification).
    pub fn apply_override(&mut self, ov: OperatorOverride, now: i64) -> Result<()> {
        ensure!(
            ov.expires_at > now && !ov.approver.trim().is_empty() && !ov.reason.trim().is_empty(),
            "operator override requires future expiry, approver, and reason"
        );
        self.classified_by_evidence = false;
        self.operator_override = Some(ov);
        Ok(())
    }

    pub fn govern(
        &mut self,
        owner: String,
        review_interval_days: u16,
        migration_target: Credential,
    ) -> Result<()> {
        ensure!(
            self.state == DarkIdentityState::Classified
                && !owner.trim().is_empty()
                && review_interval_days > 0,
            "govern requires CLASSIFIED state, owner, and positive review interval"
        );
        self.owner = Some(owner);
        self.review_interval_days = Some(review_interval_days);
        self.migration_target = Some(migration_target);
        self.state = DarkIdentityState::Governed;
        Ok(())
    }

    /// Exit to RETIRED strictly on an independent provider read proving disabled or deleted.
    pub fn retire(&mut self, provider_read_evidence: String) -> Result<()> {
        ensure!(
            !provider_read_evidence.trim().is_empty(),
            "retire requires provider read-back evidence"
        );
        self.retired_evidence = Some(provider_read_evidence);
        self.state = DarkIdentityState::Retired;
        self.priority = "CLOSED".to_string();
        Ok(())
    }

    /// Exit to ACCEPTED strictly with a signed exception <= 30 days and two distinct authenticated approvers.
    pub fn accept_exception(
        &mut self,
        approver_a: String,
        approver_b: String,
        now: i64,
        expires_at: i64,
    ) -> Result<()> {
        ensure!(
            !approver_a.trim().is_empty()
                && !approver_b.trim().is_empty()
                && approver_a != approver_b,
            "accepted exception requires two distinct authenticated approvers"
        );
        ensure!(
            expires_at > now && expires_at - now <= 30 * 86400,
            "accepted exception must be > 0 and <= 30 days"
        );
        self.accepted_until = Some(expires_at);
        self.exception_approvers = vec![approver_a, approver_b];
        self.state = DarkIdentityState::Accepted;
        Ok(())
    }
}

/// Completeness metrics reported per tenant, source family, and account (v4 spec).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompletenessMetrics {
    pub tenant: String,
    pub total_identities_seen_30d: usize,
    pub dark_identities_seen_30d: usize,
    /// Distinct identifiers seen in logs in 30d not in inventory / all distinct identifiers seen.
    pub dark_identity_rate: f64,
    pub dark_tier0_reach_open: usize,
    pub dark_tier0_reach_over_24h: usize,
    pub median_time_to_correlate_s: Option<i64>,
    pub median_time_to_attribute_s: Option<i64>,
    /// Basis points (0..=10000): expected sources with current conformance checkpoint / expected sources.
    pub source_coverage_bp: u16,
    pub unattested_reachers: usize,
    pub unattested_reachers_over_7d: usize,
    /// Basis points (0..=10000): credentials whose C-class came from provider facts, not override.
    pub classification_by_evidence_bp: u16,
    /// comments.md §2: Static C0 secrets discovered in repos/CI/vaults/endpoints with ZERO 30-day
    /// log activity (closes the dormant secret denominator blind spot of log-only dark rate).
    pub dormant_placement_exposure_count: usize,
    pub dormant_placement_exposure_bp: u16,
    pub meets_l4_targets: bool,
}

fn median(mut xs: Vec<i64>) -> Option<i64> {
    if xs.is_empty() {
        return None;
    }
    xs.sort_unstable();
    Some(xs[xs.len() / 2])
}

#[allow(clippy::too_many_arguments)]
pub fn compute_completeness_metrics(
    trust: &Trust,
    dark_cases: &BTreeMap<String, DarkIdentityCase>,
    known_seen_30d: &BTreeSet<String>,
    tier0_reachers: &BTreeSet<String>,
    attested_owners: &BTreeSet<String>,
    reacher_first_seen: &BTreeMap<String, i64>,
    current_conformant_sources: usize,
    now: i64,
) -> CompletenessMetrics {
    let window_start = now.saturating_sub(30 * 86400);
    let dark_30d: Vec<&DarkIdentityCase> = dark_cases
        .values()
        .filter(|c| c.first_seen >= window_start)
        .collect();
    let total_seen = known_seen_30d.len() + dark_30d.len();
    let dark_rate = if total_seen == 0 {
        0.0
    } else {
        dark_30d.len() as f64 / total_seen as f64
    };

    let mut dark_t0_open = 0usize;
    let mut dark_t0_over_24h = 0usize;
    let mut corr_times = Vec::new();
    let mut attr_times = Vec::new();
    let mut classified_total = 0usize;
    let mut classified_evidence = 0usize;

    for c in dark_cases.values() {
        let open = !matches!(c.state, DarkIdentityState::Retired);
        if open && c.tier0_reach {
            dark_t0_open += 1;
            if now.saturating_sub(c.first_seen) > 86400 {
                dark_t0_over_24h += 1;
            }
        }
        if let Some(t) = c.correlated_at {
            corr_times.push(t.saturating_sub(c.first_seen));
        }
        if let (Some(tc), Some(ta)) = (c.correlated_at, c.attributed_at) {
            if !c.needs_attestation {
                attr_times.push(ta.saturating_sub(tc));
            }
        }
        if c.credential.is_some() || c.operator_override.is_some() {
            classified_total += 1;
            if c.classified_by_evidence {
                classified_evidence += 1;
            }
        }
    }

    let mut c0_total = 0usize;
    let mut dormant_c0 = 0usize;
    for (id, n) in &trust.nodes {
        if n.credential.is_some() {
            classified_total += 1;
            classified_evidence += 1;
        }
        if matches!(n.credential, Some(Credential::C0 | Credential::C0b)) {
            c0_total += 1;
            if !known_seen_30d.contains(id) {
                dormant_c0 += 1;
            }
        }
    }
    for (id, c) in dark_cases {
        if matches!(c.credential, Some(Credential::C0 | Credential::C0b)) {
            c0_total += 1;
            if c.first_seen < window_start && !known_seen_30d.contains(id) {
                dormant_c0 += 1;
            }
        }
    }
    let dormant_placement_exposure_bp = if c0_total == 0 {
        0
    } else {
        ((dormant_c0 * 10000) / c0_total) as u16
    };

    let expected_total = trust.expected.len();
    let source_coverage_bp = if expected_total == 0 {
        0
    } else {
        ((current_conformant_sources.min(expected_total) * 10000) / expected_total) as u16
    };

    let mut unattested_reachers = 0usize;
    let mut unattested_over_7d = 0usize;
    for id in tier0_reachers {
        let has_owner =
            attested_owners.contains(id) || dark_cases.get(id).is_some_and(|c| c.owner.is_some());
        if !has_owner {
            unattested_reachers += 1;
            let seen = reacher_first_seen
                .get(id)
                .copied()
                .or_else(|| dark_cases.get(id).map(|c| c.first_seen))
                .unwrap_or(now);
            if now.saturating_sub(seen) > 7 * 86400 {
                unattested_over_7d += 1;
            }
        }
    }

    let classification_by_evidence_bp = if classified_total == 0 {
        10000
    } else {
        ((classified_evidence * 10000) / classified_total) as u16
    };

    let median_corr = median(corr_times);
    let median_attr = median(attr_times);

    let meets_l4_targets = dark_rate < 0.02
        && dark_t0_over_24h == 0
        && median_corr.is_none_or(|s| s < 900)
        && median_attr.is_none_or(|s| s < 7 * 86400)
        && source_coverage_bp == 10000
        && unattested_over_7d == 0
        && classification_by_evidence_bp > 9500;

    CompletenessMetrics {
        tenant: trust.tenant.clone(),
        total_identities_seen_30d: total_seen,
        dark_identities_seen_30d: dark_30d.len(),
        dark_identity_rate: dark_rate,
        dark_tier0_reach_open: dark_t0_open,
        dark_tier0_reach_over_24h: dark_t0_over_24h,
        median_time_to_correlate_s: median_corr,
        median_time_to_attribute_s: median_attr,
        source_coverage_bp,
        unattested_reachers,
        unattested_reachers_over_7d: unattested_over_7d,
        classification_by_evidence_bp,
        dormant_placement_exposure_count: dormant_c0,
        dormant_placement_exposure_bp,
        meets_l4_targets,
    }
}

/// Cloud project, account, or standalone AI testing sandbox discovered via corporate IdP
/// SSO/OAuth federation or cloud organization billing-root enumeration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederatedCloudEnv {
    pub env_id: String,
    pub scope: String,
    pub provider: String,
    /// Authoritative discovery anchor: e.g. `"idp_sso_federation"` or `"cloud_org_billing_root"`.
    pub anchor_source: String,
    /// E.g. `"prod"`, `"staging"`, `"test_sandbox"`.
    pub environment_class: String,
    pub hosts_ai_ip_crown_jewel: bool,
    pub first_seen: i64,
}

/// Discovery-by-Contradiction finding raised whenever an IdP-authenticated or billing-linked
/// cloud environment/sandbox is absent from `trust.expected` / `trust.producers`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnmonitoredSandboxFinding {
    pub code: String,
    pub env_id: String,
    pub scope: String,
    pub anchor_source: String,
    pub environment_class: String,
    pub hosts_ai_ip_crown_jewel: bool,
    pub priority: String,
    pub dark_case: DarkIdentityCase,
}

/// Anchor brownfield discovery to corporate IdP SSO/OAuth federation and cloud org billing roots:
/// any standalone testing environment or cloud project authenticated via corporate IdP that is
/// missing from `trust.expected` / `trust.producers` immediately emits a Discovery-by-Contradiction
/// `DARK_SANDBOX_UNMONITORED` finding (P1 when hosting `AI_IP_CROWN_JEWEL` model/eval assets).
pub fn reconcile_idp_org_sandboxes(
    trust: &Trust,
    observed_envs: &[FederatedCloudEnv],
    now: i64,
) -> Vec<UnmonitoredSandboxFinding> {
    let monitored_scopes: BTreeSet<&str> = trust
        .expected
        .values()
        .map(|e| e.scope.as_str())
        .chain(trust.producers.values().map(|p| p.scope.as_str()))
        .collect();
    let mut findings = Vec::new();
    for env in observed_envs {
        if monitored_scopes.contains(env.scope.as_str())
            || trust.expected.contains_key(&env.env_id)
            || trust.producers.contains_key(&env.env_id)
        {
            continue;
        }
        let mut dark_case = DarkIdentityCase::new_observed(
            env.env_id.clone(),
            env.anchor_source.clone(),
            Some(if env.anchor_source == "idp_sso_federation" {
                Family::Idp
            } else {
                Family::CloudIam
            }),
            Some(env.scope.clone()),
            env.first_seen.min(now),
            format!("unmonitored_federated_env:{}:{}", env.provider, env.scope),
        );
        if env.hosts_ai_ip_crown_jewel {
            dark_case.set_tier0_reach(true);
        }
        findings.push(UnmonitoredSandboxFinding {
            code: "DARK_SANDBOX_UNMONITORED".to_string(),
            env_id: env.env_id.clone(),
            scope: env.scope.clone(),
            anchor_source: env.anchor_source.clone(),
            environment_class: env.environment_class.clone(),
            hosts_ai_ip_crown_jewel: env.hosts_ai_ip_crown_jewel,
            priority: if env.hosts_ai_ip_crown_jewel {
                "P1".to_string()
            } else {
                "P2".to_string()
            },
            dark_case,
        });
    }
    findings
}

/// Passive corporate ZTNA / egress proxy / DNS log observation pointing to a cloud control-plane
/// or API endpoint (`*.googleapis.com`, `*.amazonaws.com`, `*.azure.com`) carrying a project/account ID.
/// Closes the ~20% gap of unfederated credit-card / local-IAM standalone cloud sandboxes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressDnsWitness {
    pub source_principal: String,
    pub cloud_provider: String,
    pub target_host: String,
    pub observed_account_or_project: String,
    pub observed_at: i64,
}

/// Reconcile passive DNS/ZTNA egress witnesses against `trust.expected` / `trust.producers`:
/// any corporate endpoint or CI runner authenticating to an unmonitored cloud account/project ID
/// opens a `DARK_SANDBOX_UNMONITORED` (`Role::Unclassified`) case immediately at `OBSERVED`.
pub fn reconcile_egress_dns_witness(
    trust: &Trust,
    witnesses: &[EgressDnsWitness],
    now: i64,
) -> Vec<UnmonitoredSandboxFinding> {
    let monitored_scopes: BTreeSet<&str> = trust
        .expected
        .values()
        .map(|e| e.scope.as_str())
        .chain(trust.producers.values().map(|p| p.scope.as_str()))
        .collect();
    let mut findings = Vec::new();
    for w in witnesses {
        let is_cloud_api = w.target_host.ends_with(".googleapis.com")
            || w.target_host.ends_with(".amazonaws.com")
            || w.target_host.ends_with(".azure.com")
            || w.target_host.ends_with(".management.azure.com");
        if !is_cloud_api {
            continue;
        }
        let scope = format!("{}:{}", w.cloud_provider, w.observed_account_or_project);
        if monitored_scopes.contains(scope.as_str())
            || monitored_scopes.contains(w.observed_account_or_project.as_str())
            || trust.expected.contains_key(&w.observed_account_or_project)
            || trust.producers.contains_key(&w.observed_account_or_project)
        {
            continue;
        }
        let dark_case = DarkIdentityCase::new_observed(
            w.observed_account_or_project.clone(),
            "egress_dns_witness".to_string(),
            Some(Family::Endpoint),
            Some(scope.clone()),
            w.observed_at.min(now),
            format!(
                "egress_dns_witness:{}:{}->{}",
                w.source_principal, w.target_host, w.observed_account_or_project
            ),
        );
        findings.push(UnmonitoredSandboxFinding {
            code: "DARK_SANDBOX_UNMONITORED".to_string(),
            env_id: w.observed_account_or_project.clone(),
            scope,
            anchor_source: "egress_dns_witness".to_string(),
            environment_class: "unfederated_shadow_sandbox".to_string(),
            hosts_ai_ip_crown_jewel: false,
            priority: "P1".to_string(),
            dark_case,
        });
    }
    findings
}
