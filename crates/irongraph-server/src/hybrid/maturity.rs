//! IronGraph v4 APM Maturity Exit Criteria Evaluator (L3 Defined, L4 Quantitatively Managed, L5 Optimizing).
//! Each level is claimed per tenant strictly when every criterion has live tenant evidence
//! (never WORLDSIM synthetic evidence). Computes the headline L5 metric: Standing-Trust Half-Life.
use irongraph_lineage::Family;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceOrigin {
    LiveTenant,
    WorldsimSynthetic,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApmLevel {
    BelowL3,
    L3Defined,
    L4QuantitativelyManaged,
    L5Optimizing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantMaturityEvidence {
    pub tenant: String,
    pub origin: EvidenceOrigin,
    /// Required L3 families with passing conformance packs (IdP, CloudIam, Cicd, Vault, AiPlatform/Mcp).
    pub conformant_families: BTreeSet<Family>,
    pub dark_identity_cases_live: bool,
    pub costed_cuts_enabled: bool,
    pub coverage_per_scope: bool,
    pub dark_identity_rate: f64,
    pub source_coverage_bp: u16,
    /// L4 criteria
    pub single_journal_sole_source: bool,
    pub cases_delivered_with_receipts_and_dedupe: bool,
    pub closure_with_readback_bp: u16,
    pub provisioning_prs_evaluated_bp: u16,
    pub detector_precision_adjudicated_bp: u16,
    pub choke_point_density: f64,
    pub mean_time_to_close_t0_pair_hours: Option<f64>,
    /// L5 criteria
    pub graph_delta_required_on_protected_paths: bool,
    pub privilege_zones_enforced_by_gateway_cedar: bool,
    pub migration_controller_unattended_reversible: bool,
    pub paths_prevented_per_month: u64,
    pub credentials_at_c2_plus_bp: u16,
    pub agent_calls_at_m2_plus_bp: u16,
    /// Observed survival durations in days for C0 credentials from discovery to retirement/upgrade.
    pub c0_survival_days: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaturityAssessment {
    pub tenant: String,
    pub claimed_level: ApmLevel,
    pub l3_met: bool,
    pub l4_met: bool,
    pub l5_met: bool,
    /// Headline L5 metric: median days a C0 credential survives after discovery.
    pub standing_trust_half_life_days: Option<f64>,
    pub missing_criteria: Vec<String>,
}

/// Compute median survival days of C0 credentials after discovery (headline L5 metric).
pub fn standing_trust_half_life_days(c0_survival_days: &[f64]) -> Option<f64> {
    if c0_survival_days.is_empty() {
        return None;
    }
    let mut vals: Vec<f64> = c0_survival_days
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        Some(vals[mid])
    } else {
        Some((vals[mid - 1] + vals[mid]) / 2.0)
    }
}

pub fn evaluate_apm_maturity(ev: &TenantMaturityEvidence) -> MaturityAssessment {
    let half_life = standing_trust_half_life_days(&ev.c0_survival_days);
    let mut missing = Vec::new();

    if ev.origin != EvidenceOrigin::LiveTenant {
        missing.push("EVIDENCE_MUST_BE_LIVE_TENANT_NOT_WORLDSIM".into());
        return MaturityAssessment {
            tenant: ev.tenant.clone(),
            claimed_level: ApmLevel::BelowL3,
            l3_met: false,
            l4_met: false,
            l5_met: false,
            standing_trust_half_life_days: half_life,
            missing_criteria: missing,
        };
    }

    // L3 Defined: signed intake from IdP, one cloud, CI/CD, vault, and MCP gateway with conformance packs
    let required_l3_families = [
        Family::Idp,
        Family::CloudIam,
        Family::Cicd,
        Family::Vault,
        Family::AiPlatform,
    ];
    let has_l3_families = required_l3_families
        .iter()
        .all(|f| ev.conformant_families.contains(f));
    if !has_l3_families {
        missing.push("L3:MISSING_REQUIRED_CONFORMANT_FAMILIES".into());
    }
    if !ev.dark_identity_cases_live {
        missing.push("L3:DARK_IDENTITY_CASES_NOT_LIVE".into());
    }
    if !ev.costed_cuts_enabled {
        missing.push("L3:COSTED_CUTS_NOT_ENABLED".into());
    }
    if !ev.coverage_per_scope {
        missing.push("L3:COVERAGE_PER_SCOPE_MISSING".into());
    }
    let l3_met = has_l3_families
        && ev.dark_identity_cases_live
        && ev.costed_cuts_enabled
        && ev.coverage_per_scope;

    // L4 Quantitatively Managed
    if !ev.single_journal_sole_source {
        missing.push("L4:SINGLE_JOURNAL_NOT_SOLE_SOURCE".into());
    }
    if !ev.cases_delivered_with_receipts_and_dedupe {
        missing.push("L4:CASES_MISSING_RECEIPTS_OR_DEDUPE".into());
    }
    if ev.closure_with_readback_bp < 10000 {
        missing.push("L4:CLOSURES_REQUIRE_INDEPENDENT_READBACK".into());
    }
    if ev.provisioning_prs_evaluated_bp < 9500 {
        missing.push("L4:PROVISIONING_PRS_BELOW_GRAPH_DELTA_COVERAGE".into());
    }
    if ev.dark_identity_rate >= 0.02 {
        missing.push("L4:DARK_IDENTITY_RATE_EXCEEDS_2PCT".into());
    }
    if ev.source_coverage_bp < 10000 {
        missing.push("L4:SOURCE_COVERAGE_BELOW_100PCT".into());
    }
    let l4_met = l3_met
        && ev.single_journal_sole_source
        && ev.cases_delivered_with_receipts_and_dedupe
        && ev.closure_with_readback_bp == 10000
        && ev.provisioning_prs_evaluated_bp >= 9500
        && ev.dark_identity_rate < 0.02
        && ev.source_coverage_bp == 10000;

    // L5 Optimizing
    if !ev.graph_delta_required_on_protected_paths {
        missing.push("L5:GRAPH_DELTA_NOT_REQUIRED_ON_PROTECTED_PATHS".into());
    }
    if !ev.privilege_zones_enforced_by_gateway_cedar {
        missing.push("L5:PRIVILEGE_ZONES_NOT_ENFORCED_BY_GATEWAY_CEDAR".into());
    }
    if !ev.migration_controller_unattended_reversible {
        missing.push("L5:MIGRATION_CONTROLLER_NOT_ACTIVE".into());
    }
    if half_life.is_none() {
        missing.push("L5:STANDING_TRUST_HALF_LIFE_UNMEASURED".into());
    }
    let l5_met = l4_met
        && ev.graph_delta_required_on_protected_paths
        && ev.privilege_zones_enforced_by_gateway_cedar
        && ev.migration_controller_unattended_reversible
        && half_life.is_some();

    let claimed_level = if l5_met {
        ApmLevel::L5Optimizing
    } else if l4_met {
        ApmLevel::L4QuantitativelyManaged
    } else if l3_met {
        ApmLevel::L3Defined
    } else {
        ApmLevel::BelowL3
    };

    MaturityAssessment {
        tenant: ev.tenant.clone(),
        claimed_level,
        l3_met,
        l4_met,
        l5_met,
        standing_trust_half_life_days: half_life,
        missing_criteria: missing,
    }
}
