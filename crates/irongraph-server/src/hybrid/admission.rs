//! Read-only evaluation of normalized prospective changes. A candidate cannot
//! advance any health watermark or serve as proof of an actual provider effect.
use super::*;
use irongraph_esr::Role;

impl Journal {
    pub(super) fn coverage(&self, view: &View, graph: &Assessment, findings: &Findings) -> Value {
        let at = view.at;
        let expected = self.trust.expected.len();
        let complete = expected > 0 && graph.faults.is_empty() && graph.covered_through == Some(at);
        let reachable: BTreeSet<_> = self
            .trust
            .nodes
            .iter()
            .filter(|(id, n)| n.role == Role::SecretArtifact && graph.witnesses.contains_key(*id))
            .map(|(id, _)| id)
            .collect();
        let vaulted = reachable
            .iter()
            .filter(|id| findings.placements.get(**id) == Some(&"VAULTED_ONLY"))
            .count();
        let standing: BTreeSet<_> = graph
            .standing
            .static_bindings
            .iter()
            .map(|(s, _)| s)
            .filter(|s| reachable.contains(*s))
            .collect();
        let monitored = standing
            .iter()
            .filter(|id| {
                ["AUTHORIZED_CONSUMER", "CONSUMED_BY", "AUTHENTICATES_AS"]
                    .iter()
                    .all(|k| view.complete(&self.trust, id, k, at, at))
            })
            .count();
        let ratio = |x: usize, n: usize| {
            if complete && n > 0 {
                Some(x * 10000 / n)
            } else {
                None
            }
        };
        json!({"expected_sources":expected,"registered_sources":self.trust.producers.len(),
            "inventory_current":complete,"reachable_secrets":reachable.len(),"vaulted_only":vaulted,
            "vaulted_bp":ratio(vaulted,reachable.len()),"reachable_static":standing.len(),
            "current_consumption_checkpoints":monitored,"checkpoint_coverage_bp":ratio(monitored,standing.len())})
    }

    pub fn preflight(&self, mut candidate: Page, revision: i64, now: i64) -> Result<Value> {
        self.trust.validate_page(&candidate, now)?;
        let mut rows = self.rows(i64::MAX)?;
        let previous = rows
            .iter()
            .rev()
            .find(|(_, p)| p.producer == candidate.producer)
            .context("missing baseline producer")?;
        ensure!(
            candidate.tenant == self.trust.tenant
                && candidate.scope == previous.1.scope
                && candidate.observed_at == now
                && candidate.sequence.checked_sub(1) == Some(previous.1.sequence)
                && candidate.coverage.is_empty()
                && !candidate.changes.is_empty()
                && candidate.changes.iter().all(|c| c.valid_from == now
                    && matches!(c.decision, Decision::Verified | Decision::Delete)),
            "expected current, scoped changes without replacement checkpoints"
        );
        let baseline = View::replay(&self.registry, &self.trust, &rows, now);
        // v4 Defect 8: Scope prevention-gate baseline fault checks strictly to faults whose scope
        // intersects the candidate change's affected subgraph & producer (e.g., a stale Snowflake
        // producer does not block a GitHub repo A change!).
        let mut affected_nodes: BTreeSet<String> = BTreeSet::new();
        for c in &candidate.changes {
            affected_nodes.insert(c.from.clone());
            affected_nodes.insert(c.to.clone());
        }
        let affected_producers: BTreeSet<String> = [candidate.producer.clone()].into();
        let baseline_relevant_faults =
            baseline.faults_intersecting(&self.trust, &affected_nodes, &affected_producers);
        let producer_covered = previous.1.coverage.iter().any(|c| {
            c.reconciled && c.permissions_ok && c.all_pages && c.through >= now && c.since <= now
        });
        ensure!(
            baseline.revision == revision
                && stream_faults(&self.conn)?.is_empty()
                && baseline_relevant_faults.is_empty()
                && (baseline.covered_through(&self.trust) == Some(now) || producer_covered),
            "stale or incomplete baseline"
        );
        for c in &candidate.changes {
            if c.decision == Decision::Delete {
                ensure!(
                    baseline
                        .verified()
                        .any(|f| f.producer == candidate.producer && f.id == c.relation()),
                    "withdrawal has no support"
                );
            }
        }
        let proposal = digest(&candidate);
        candidate.coverage = previous.1.coverage.clone();
        rows.push((
            revision.checked_add(1).context("revision overflow")?,
            candidate,
        ));
        let future = View::replay(&self.registry, &self.trust, &rows, now);
        let future_relevant_faults =
            future.faults_intersecting(&self.trust, &affected_nodes, &affected_producers);
        let mut contexts: BTreeSet<_> = baseline
            .verified()
            .chain(future.verified())
            .map(|f| f.change.context.as_deref())
            .collect();
        if contexts.iter().any(Option::is_some) {
            contexts.remove(&None);
        }
        if contexts.is_empty() {
            contexts.insert(None);
        }
        let mut impacts = vec![];
        let mut admissible = future_relevant_faults.is_empty();
        for ctx in contexts {
            let old = Projection::new(&self.registry, &self.trust, &baseline, ctx);
            let new = Projection::new(&self.registry, &self.trust, &future, ctx);
            let before = old.assess();
            let after = new.assess();
            let delta = ChangeImpact::compare_scoped(
                &before,
                &after,
                &baseline_relevant_faults,
                &future_relevant_faults,
            );
            let mut reduced = vec![];
            for entry in before.witnesses.keys().filter(|k| {
                after.witnesses.contains_key(*k)
                    && baseline
                        .node_for(&self.trust, k)
                        .is_some_and(|n| n.role.eligible())
            }) {
                let entries = [entry.clone()].into();
                let a = old.cut(&entries)?.cost;
                let b = new.cut(&entries)?.cost;
                if b < a {
                    reduced.push((entry.clone(), a, b));
                }
            }
            admissible &= !delta.blocked && reduced.is_empty();
            impacts.push(json!({
                "context": ctx,
                "impact": delta,
                "reduced_cuts": reduced,
                "faults": future_relevant_faults,
            }));
        }
        ensure!(
            self.conn
                .query_row("SELECT max(revision) FROM journal", [], |r| r
                    .get::<_, i64>(0))?
                == revision
                && stream_faults(&self.conn)?.is_empty(),
            "baseline changed during preflight"
        );
        Ok(
            json!({"admissible":admissible,"revision":revision,"candidate_digest":proposal,
            "contexts":impacts,"applied":false}),
        )
    }
}
