//! Reconciled permission deltas for the v2 event bridge. Never infer a grant
//! from an audit actor. An activity may map to several independently evaluated rights.
use irongraph_contracts::{ChangeProvenanceState, OcsfEvent};
use irongraph_graph::{OpenGraphEdge, OpenGraphEngine, ReachabilityDeltaEvent};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    subject_native_id: String,
    grant_id: String,
    revision: u64,
    // Complete effective set for the candidate rights on this grant revision.
    effective: BTreeSet<String>,
}

pub fn apply_change(
    graph: &mut OpenGraphEngine,
    event: &OcsfEvent,
) -> Result<Vec<ReachabilityDeltaEvent>, &'static str> {
    let source = &event.metadata.source;
    let collector = graph
        .collectors
        .by_source(source)
        .ok_or("COLLECTOR_UNREGISTERED")?
        .clone();
    let change: Change = serde_json::from_value(
        event
            .unmapped
            .get("permission_change")
            .ok_or("MISSING_GRANT_SUBJECT")?
            .clone(),
    )
    .map_err(|_| "MALFORMED_GRANT")?;
    let account = event
        .metadata
        .source_account_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or("MISSING_ACCOUNT")?;
    let native = event
        .target_native_id
        .as_ref()
        .ok_or("MISSING_GRANT_TARGET")?;
    if change.grant_id.is_empty()
        || change.revision == 0
        || [&change.subject_native_id, native]
            .iter()
            .any(|v| v.is_empty())
        || account.contains(':')
    {
        return Err("MALFORMED_GRANT");
    }
    let start = format!("{source}:{account}:{}", change.subject_native_id);
    let end = format!("{source}:{account}:{native}");
    let candidates: Vec<_> = graph
        .esr
        .edges
        .iter()
        .filter(|s| {
            s.creating_events.contains(&event.activity_name)
                || s.removing_events.contains(&event.activity_name)
        })
        .cloned()
        .collect();
    if candidates.is_empty()
        || candidates
            .iter()
            .any(|s| !collector.emitted_edge_kinds.contains(&s.kind))
        || change.effective.iter().any(|k| {
            !candidates
                .iter()
                .any(|s| s.kind == *k && s.creating_events.contains(&event.activity_name))
        })
    {
        return Err("INVALID_GRANT_MAPPING");
    }
    let mut deltas = vec![];
    for spec in candidates {
        let id = format!(
            "grant_{}",
            hex::encode(Sha256::digest(
                serde_json::to_vec(&(
                    &collector.collector_id,
                    &start,
                    &end,
                    &change.grant_id,
                    &spec.kind
                ))
                .expect("string tuple")
            ))
        );
        if !change.effective.contains(&spec.kind) {
            deltas.extend(graph.delete_versioned(&id, change.revision));
            continue;
        }
        deltas.extend(graph.upsert_edge(OpenGraphEdge {
            edge_id: id,
            start: start.clone(),
            end: end.clone(),
            kind: spec.kind,
            producing_collector: collector.collector_id.clone(),
            created_event_uid: event.metadata.uid.clone(),
            first_observed_at: event.time,
            last_confirmed_at: event.time,
            source_lag_at_commit_s: event.source_lag_seconds().max(0) as u64,
            is_control_edge: spec.is_control_edge,
            lineage_class: spec.lineage_class,
            change_provenance_state: ChangeProvenanceState::ClickopsUnprovenanced,
            registry_version: graph.esr.registry_version.clone(),
            owner_team: "unassigned".into(),
            usage_30d: 0,
            linked_ticket: None,
            linked_pr: None,
            speculative_gate_result: None,
            risk_acceptance_expires_at: None,
            risk_acceptance_signers: vec![],
            is_canary: false,
            vendor_held_grant: false,
            properties: Default::default(),
            event_version: change.revision,
        }));
    }
    Ok(deltas)
}

#[cfg(test)]
mod tests {
    use super::*;
    use irongraph_contracts::ContractBundle;
    use serde_json::json;
    use std::path::Path;
    #[test]
    fn subject_not_administrator_and_multi_right_tombstones() {
        let b = ContractBundle::load_from_dir(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts"),
        )
        .unwrap();
        let mut g = OpenGraphEngine::new(b.esr, b.collectors, b.freshness, b.tier0);
        let ts = "2026-01-01T00:00:00Z";
        let mut event:OcsfEvent=serde_json::from_value(json!({
            "time":ts,"activity_name":"github.repo.collaborator.add","class_uid":6003,
            "metadata":{"source":"github_enterprise","source_account_id":"org","version":"1.10","uid":"e1",
                "extensions":{"raw_sha256":"test","source_event_time":ts,"source_received_at":ts}},
            "actor_native_id":"admin","actor_kind":"Human","target_native_id":"repo","is_mutating":true
        })).unwrap();
        assert_eq!(
            apply_change(&mut g, &event).unwrap_err(),
            "MISSING_GRANT_SUBJECT"
        );
        event.unmapped.insert(
            "permission_change".into(),
            json!({"subject_native_id":"user","revision":1,
            "grant_id":"membership","effective":["CAN_APPROVE_PR","CAN_MODIFY_WORKFLOW"]}),
        );
        apply_change(&mut g, &event).unwrap();
        assert_eq!(g.all_edges().count(), 2);
        assert!(g
            .all_edges()
            .all(|e| e.start == "github_enterprise:org:user"));
        let mut untrusted = g.all_edges().next().unwrap().clone();
        let mut revoke = event.clone();
        revoke.metadata.uid = "e2".into();
        revoke.activity_name = "github.repo.collaborator.remove".into();
        revoke.unmapped.insert(
            "permission_change".into(),
            json!({"subject_native_id":"user","revision":2,
            "grant_id":"membership","effective":[]}),
        );
        apply_change(&mut g, &revoke).unwrap();
        apply_change(&mut g, &event).unwrap();
        assert_eq!(g.all_edges().count(), 0);
        assert_eq!(g.deleted_tombstones().len(), 2);
        untrusted.event_version = 3;
        untrusted.producing_collector = "bogus".into();
        g.upsert_edge(untrusted.clone());
        untrusted.kind = "CAN_APPROVE_PR:unauthorized".into();
        g.upsert_edge(untrusted);
        assert_eq!(g.all_edges().count(), 0);
        assert!(g.admission_faults.contains("ESR_UNMAPPED_KIND"));
        assert!(g.admission_faults.contains("COLLECTOR_UNREGISTERED"));
        assert!(g.verify_adjacency_integrity());
    }
}
