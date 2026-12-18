use crate::EndToEndTriageRecord;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Native payload formatters for seamless integration with major enterprise SIEM / SOC / SOAR platforms.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SocSoarConnectorKind {
    SplunkEsHec,
    MicrosoftSentinel,
    GoogleSecOpsChronicle,
    CrowdStrikeNextGenSiem,
    PaloAltoCortexXsoar,
    TinesWebhook,
    TorqWebhook,
    ServiceNowSecOps,
    CaepSharedSignals,
}

impl SocSoarConnectorKind {
    /// Formats a verified `EndToEndTriageRecord` into the native wire contract expected by the target SOC/SOAR platform.
    pub fn format_dispatch_payload(&self, rec: &EndToEndTriageRecord) -> Value {
        let severity = format!("{:?}", rec.verdict.severity);
        let triage = format!("{:?}", rec.verdict.triage_class);
        let reach = &rec.enriched_payload.path_context.tier0_reachability;

        match self {
            Self::SplunkEsHec => json!({
                "sourcetype": "irongraph:soar:decision:v2_1",
                "source": "irongraph-server",
                "index": "notable_identity_graph",
                "event": {
                    "situation_uid": rec.situation_uid,
                    "triage_class": triage,
                    "severity": severity,
                    "calibrator_score_bp": rec.calibration.calibrator_score_bp,
                    "calibrator_ci_width_bp": rec.calibration.calibrator_ci_width_bp,
                    "reach_status": reach.status,
                    "hops_to_tier0": reach.hops,
                    "on_min_cut": reach.on_min_cut,
                    "decisive_evidence": rec.verdict.decisive_evidence_canonical,
                    "executed_actions": rec.executed_actions,
                    "opened_remediations": rec.opened_remediations,
                }
            }),
            Self::MicrosoftSentinel => json!({
                "SchemaVersion": "2.1.0",
                "AlertName": format!("IronGraph Identity Path {} ({})", triage, rec.situation_uid),
                "Severity": severity,
                "Entities": rec.verdict.decisive_evidence_canonical,
                "ExtendedProperties": {
                    "SituationUid": rec.situation_uid,
                    "Tier0ReachabilityStatus": reach.status,
                    "Tier0Hops": reach.hops,
                    "CalibratorScoreBp": rec.calibration.calibrator_score_bp,
                    "CedarDecisions": rec.cedar_decisions,
                    "RemediationPRs": rec.opened_remediations.iter().filter_map(|r| r.pr_url.as_deref()).collect::<Vec<_>>()
                }
            }),
            Self::GoogleSecOpsChronicle => json!({
                "metadata": {
                    "event_type": "SECURITY_DETECTION_OCSF_2004",
                    "product_name": "IronGraph",
                    "product_version": "2.1.0",
                    "product_event_type": triage,
                },
                "security_result": [{
                    "severity": severity,
                    "action_details": rec.executed_actions.join(","),
                    "confidence_details": format!("calibrator_bp={} ci_width_bp={}", rec.calibration.calibrator_score_bp, rec.calibration.calibrator_ci_width_bp),
                    "rule_labels": [
                        {"key": "situation_uid", "value": rec.situation_uid},
                        {"key": "reach_status", "value": format!("{:?}", reach.status)},
                    ]
                }]
            }),
            Self::CrowdStrikeNextGenSiem => json!({
                "ocsf_class_uid": 2004,
                "ocsf_version": irongraph_contracts::PINNED_OCSF_VERSION,
                "finding_info": {
                    "uid": rec.situation_uid,
                    "title": format!("IronGraph Dynamic Identity Path Alert: {}", triage),
                    "types": rec.enriched_payload.trigger_types,
                },
                "severity": severity,
                "evidences": rec.verdict.decisive_evidence_canonical,
                "remediation": rec.opened_remediations,
            }),
            Self::PaloAltoCortexXsoar => json!({
                "name": format!("[IronGraph] {} - {}", severity, rec.situation_uid),
                "type": "Identity Attack Path",
                "severity": match severity.as_str() { "Critical" => 4, "High" => 3, "Medium" => 2, _ => 1 },
                "CustomFields": {
                    "irongraphsituationuid": rec.situation_uid,
                    "irongraphcalibratorbp": rec.calibration.calibrator_score_bp,
                    "irongraphexecutedactions": rec.executed_actions,
                    "irongraphhypotheses": rec.verdict.hypotheses,
                }
            }),
            Self::TinesWebhook | Self::TorqWebhook => json!({
                "source": "irongraph_v2_1",
                "situation_uid": rec.situation_uid,
                "triage_class": triage,
                "severity": severity,
                "calibration": rec.calibration,
                "cedar_decisions": rec.cedar_decisions,
                "executed_actions": rec.executed_actions,
                "remediations": rec.opened_remediations,
                "decisive_evidence": rec.verdict.decisive_evidence_canonical,
            }),
            Self::ServiceNowSecOps => json!({
                "short_description": format!("IronGraph Path Remediation & Triage [{}]: {}", severity, rec.situation_uid),
                "category": "Identity Attack Path",
                "priority": match severity.as_str() { "Critical" => "1", "High" => "2", "Medium" => "3", _ => "4" },
                "work_notes": serde_json::to_string(&rec.verdict.hypotheses).unwrap_or_default(),
                "u_irongraph_situation_uid": rec.situation_uid,
                "u_cdc_closure_required": true,
            }),
            Self::CaepSharedSignals => json!({
                "iss": "https://irongraph.enterprise.internal",
                "iat": chrono::Utc::now().timestamp(),
                "jti": format!("caep_{}", rec.situation_uid),
                "events": {
                    "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
                        "subject": {
                            "format": "opaque",
                            "id": rec.affected_principal_canonical_id
                        },
                        "event_timestamp": chrono::Utc::now().timestamp(),
                        "initiating_entity": "policy",
                        "reason_admin": {
                            "en": format!("IronGraph Cedar SOAR verified Tier-0 path risk ({})", rec.situation_uid)
                        }
                    }
                }
            }),
        }
    }
}
