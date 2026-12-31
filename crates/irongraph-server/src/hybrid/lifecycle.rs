//! Human-controlled, single-edge change review. A reservation records an
//! approved plan, never credentials or permission to call a remote provider.
use super::*;
use irongraph_wire::{hash, Delta, Key, Outcome, PubKey, Receipt, Signed};
use serde::Deserialize;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub tenant: String,
    pub revision: i64,
    pub at: i64,
    pub context: String,
    pub entry: String,
    pub edge: String,
    pub action: String,
    pub mapping: String,
    pub inventory: String,
    pub required_jobs: BTreeSet<String>,
    pub expected_loss: Vec<String>,
}
impl Plan {
    pub fn delta(&self) -> Result<Delta> {
        Ok(Delta {
            plan: hash(self)?,
            revision: self.revision,
            mapping: self.mapping.clone(),
            context: self.context.clone(),
            target: self.edge.clone(),
            expected_loss: self.expected_loss.clone(),
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub plan: Plan,
    pub signatures: [(PubKey, Signed<Delta>); 2],
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Readback {
    pub provider: Signed<Receipt>,
    pub jobs: Vec<Signed<Receipt>>,
}
impl Journal {
    /// Re-evaluate exactly one proposed change, including effects on workloads
    /// in every observed context. Refuse collateral losses without a named check.
    pub fn plan(&self, entry: &str, edge: &str, context: &str, at: i64) -> Result<Plan> {
        self.plan_as_of(entry, edge, context, at, i64::MAX)
    }
    fn plan_as_of(
        &self,
        entry: &str,
        edge: &str,
        context: &str,
        at: i64,
        revision: i64,
    ) -> Result<Plan> {
        let rows = self.rows(revision)?;
        ensure!(
            at >= 0 && stream_faults(&self.conn)?.is_empty(),
            "unresolved stream health"
        );
        let view = View::replay(&self.registry, &self.trust, &rows, at);
        let mut contexts: BTreeSet<_> = view
            .verified()
            .filter_map(|f| f.change.context.as_deref())
            .collect();
        if contexts.is_empty() {
            contexts.insert("");
        }
        ensure!(contexts.contains(context), "unknown context");
        let fact = view
            .verified()
            .find(|f| f.id == edge)
            .context("missing baseline edge")?;
        ensure!(
            fact.change
                .context
                .as_deref()
                .is_none_or(|scope| scope == context),
            "wrong change context"
        );
        let action = self
            .registry
            .rule(&fact.change.kind)
            .and_then(|r| r.remedy.clone())
            .context("immutable edge")?;
        let mut jobs = BTreeSet::new();
        let mut lost = BTreeSet::new();
        for ctx in contexts {
            if fact.change.context.as_deref().is_some_and(|x| x != ctx) {
                continue;
            }
            let project = || {
                Projection::new(
                    &self.registry,
                    &self.trust,
                    &view,
                    (!ctx.is_empty()).then_some(ctx),
                )
            };
            let before = project().assess();
            let after = project().without(&[edge.to_owned()].into())?.assess();
            ensure!(
                before.faults.is_empty()
                    && after.faults.is_empty()
                    && !after.possible.contains(entry),
                "incomplete coverage or remaining route"
            );
            if ctx == context {
                ensure!(
                    before.confirms_disconnect(&after, entry),
                    "missing fresh baseline or residual authority"
                );
            }
            let diff = ChangeImpact::compare(&before, &after);
            ensure!(!diff.blocked, "unsafe change");
            for (source, _) in diff.lost_pairs {
                if view
                    .node_for(&self.trust, &source)
                    .is_some_and(|n| irongraph_esr::Role::Workload.accepts(n.role))
                {
                    jobs.insert(source.clone());
                }
                lost.insert(source);
            }
            for (source, _, _) in before.impacts.difference(&after.impacts) {
                if view
                    .node_for(&self.trust, source)
                    .is_some_and(|n| irongraph_esr::Role::Workload.accepts(n.role))
                {
                    jobs.insert(source.clone());
                }
            }
        }
        let affected = match fact.change.kind.as_str() {
            "CONTAINS_SECRET" => Some(&fact.change.to),
            "AUTHENTICATES_AS" => Some(&fact.change.from),
            _ => None,
        };
        if let Some(version) = affected {
            ensure!(
                view.complete(&self.trust, version, "AUTHORIZED_CONSUMER", at, at),
                "missing consumer coverage"
            );
            for grant in view
                .verified()
                .filter(|f| f.change.kind == "AUTHORIZED_CONSUMER" && f.change.from == *version)
            {
                jobs.insert(grant.change.to.clone());
            }
        }
        Ok(Plan {
            tenant: self.trust.tenant.clone(),
            revision: view.revision,
            at,
            context: context.into(),
            entry: entry.into(),
            edge: edge.into(),
            action,
            mapping: self.registry.digest.clone(),
            inventory: digest(&self.trust),
            required_jobs: jobs,
            expected_loss: lost.into_iter().collect(),
        })
    }

    pub fn reserve(&mut self, approval: &Approval, now: i64) -> Result<Key> {
        let keys = self.trust.review.as_ref().context("review disabled")?;
        let p = &approval.plan;
        let expected = p.delta()?;
        ensure!(
            p.at >= 0
                && now >= p.at
                && now - p.at <= 60
                && approval.signatures[0].0 != approval.signatures[1].0,
            "expired plan or missing quorum"
        );
        let mut expires = p.at.checked_add(60).context("invalid plan clock")?;
        for (key, msg) in &approval.signatures {
            ensure!(
                keys.approvers.contains(key) && msg.body == expected && msg.issued >= p.at,
                "approval mismatch"
            );
            msg.verify(&self.trust.tenant, "irongraph", now, 60, key)?;
            expires = expires.min(msg.expires);
        }
        ensure!(
            expires > now
                && !self.trust.expected.is_empty()
                && self
                    .plan_as_of(&p.entry, &p.edge, &p.context, p.at, p.revision)?
                    .delta()?
                    == expected,
            "stale approval"
        );
        // Signed coverage-only heartbeats can advance during approval. Refuse
        // changed facts, expired dependencies or changed consequences.
        let mut rechecked = self.plan(&p.entry, &p.edge, &p.context, now)?;
        let checked = rechecked.revision;
        rechecked.revision = p.revision;
        rechecked.at = p.at;
        ensure!(rechecked.delta()? == expected, "plan changed");
        let report = self.explain(
            now,
            None,
            (!p.context.is_empty()).then_some(&p.context),
            &[],
        )?;
        ensure!(
            report.graph.faults.is_empty() && report.graph.covered_through == Some(now),
            "missing current coverage"
        );
        let fact = report
            .facts
            .iter()
            .find(|f| f.id == p.edge && f.change.decision == Decision::Verified)
            .context("edge changed")?;
        let partition = &fact.producer;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: i64 = tx.query_row("SELECT max(revision) FROM journal", [], |r| r.get(0))?;
        let current_rows = sync_rows(&tx, &self.trust, &self.cache, current)?;
        ensure!(
            current == checked
                && current == report.revision
                && stream_faults(&tx)?.is_empty()
                && current_rows
                    .iter()
                    .all(|(rev, page)| *rev <= p.revision || page.changes.is_empty()),
            "revision changed"
        );
        let (total, part): (u32, u32) = tx.query_row(
            "SELECT count(*),count(*) FILTER (WHERE partition=?) FROM plans WHERE reserved>?",
            params![partition, now - 300],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            total < keys.global && part < keys.per_partition,
            "action budget exhausted"
        );
        tx.execute(
            "INSERT INTO plans(id,partition,reserved,expires,approval) VALUES(?,?,?,?,?)",
            params![
                expected.plan.as_slice(),
                partition,
                now,
                expires,
                serde_json::to_vec(approval)?
            ],
        )?;
        tx.commit()?;
        Ok(expected.plan)
    }

    pub fn verify_readback(&mut self, proof: &Readback, now: i64) -> Result<Value> {
        let keys = self.trust.review.as_ref().context("review disabled")?;
        let receipt = &proof.provider;
        receipt.verify(&self.trust.tenant, "irongraph", now, 86400, &keys.provider)?;
        let id = receipt.body.plan;
        let (reserved, expires, bytes): (i64, i64, Vec<u8>) = self.conn.query_row(
            "SELECT reserved,expires,approval FROM plans WHERE id=?",
            [id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let approval: Approval = serde_json::from_slice(&bytes)?;
        let p = &approval.plan;
        ensure!(
            receipt.issued >= reserved
                && receipt.issued < expires
                && receipt.body.outcome == Outcome::Applied
                && receipt.body.subject == p.edge
                && receipt.body.action == p.action
                && receipt.body.revision == p.revision
                && !receipt.body.request_id.is_empty(),
            "provider effect unconfirmed"
        );
        let mut missing = p.required_jobs.clone();
        for job in &proof.jobs {
            job.verify(&p.tenant, "irongraph", now, 86400, &keys.workload)?;
            ensure!(
                job.issued > receipt.issued
                    && job.body.plan == id
                    && job.body.action == "SCHEDULED_RUN"
                    && job.body.outcome == Outcome::Applied
                    && job.body.revision == p.revision
                    && !job.body.request_id.is_empty()
                    && missing.remove(&job.body.subject),
                "invalid workload outcome"
            );
        }
        ensure!(missing.is_empty(), "workload proof missing");
        let rows = self.rows(i64::MAX)?;
        let last = rows.last().context("missing read-back")?.0;
        let check = self.compare(
            (p.revision, p.at),
            (last, now),
            (!p.context.is_empty()).then_some(&p.context),
            Some(&p.entry),
        )?;
        ensure!(
            check["readback"]["observed_disconnect"] == true && check["impact"]["blocked"] == false,
            "unverified path change"
        );
        let report = self.explain(
            now,
            Some(last),
            (!p.context.is_empty()).then_some(&p.context),
            &[],
        )?;
        ensure!(
            report.graph.covered_through == Some(now)
                && !report.facts.iter().any(|f| f.id == p.edge)
                && !report.uncertain.iter().any(|f| f.id == p.edge),
            "edge still supported"
        );
        let before = self.explain(
            p.at,
            Some(p.revision),
            (!p.context.is_empty()).then_some(&p.context),
            &[],
        )?;
        for f in before
            .facts
            .iter()
            .filter(|f| f.id == p.edge && f.change.decision == Decision::Verified)
        {
            let withdrawn = rows
                .iter()
                .rev()
                .filter(|(rev, page)| *rev > p.revision && page.producer == f.producer)
                .find_map(|(_, page)| {
                    page.changes
                        .iter()
                        .find(|c| c.relation() == p.edge && c.valid_from <= now)
                        .map(|c| (page.observed_at, c))
                });
            ensure!(
                withdrawn.is_some_and(|(observed, c)| observed > receipt.issued
                    && observed <= now
                    && c.decision == Decision::Delete
                    && c.valid_from >= receipt.issued
                    && proof.jobs.iter().all(|job| job.issued >= c.valid_from)),
                "independent withdrawal missing"
            );
        }
        let old = View::replay(
            &self.registry,
            &self.trust,
            &rows[..rows.partition_point(|(rev, _)| *rev <= p.revision)],
            p.at,
        );
        let current = View::replay(&self.registry, &self.trust, &rows, now);
        let mut contexts: BTreeSet<_> = old
            .verified()
            .chain(current.verified())
            .map(|f| f.change.context.as_deref())
            .collect();
        if contexts.iter().any(Option::is_some) {
            contexts.remove(&None);
        }
        if contexts.is_empty() {
            contexts.insert(None);
        }
        for ctx in contexts {
            let prior = Projection::new(&self.registry, &self.trust, &old, ctx);
            let a = prior.assess();
            let b = Projection::new(&self.registry, &self.trust, &current, ctx).assess();
            let delta = ChangeImpact::compare(&a, &b);
            ensure!(!delta.blocked, "regression in another context");
            let simulated = if old.verified().any(|f| {
                f.id == p.edge && (f.change.context.is_none() || f.change.context.as_deref() == ctx)
            }) {
                prior.without(&[p.edge.clone()].into())?.assess()
            } else {
                a
            };
            let drift = ChangeImpact::compare(&simulated, &b);
            ensure!(
                drift.lost_pairs.is_empty()
                    && simulated.impacts.is_subset(&b.impacts)
                    && !drift.blocked,
                "observed effects differ from approved simulation"
            );
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: i64 = tx.query_row("SELECT max(revision) FROM journal", [], |r| r.get(0))?;
        ensure!(
            current == last && stream_faults(&tx)?.is_empty(),
            "changed during verification"
        );
        let proof_bytes = serde_json::to_vec(proof)?;
        ensure!(tx.execute("UPDATE plans SET readback=?,verified=? WHERE id=? AND (readback IS NULL OR readback=?)",
            params![proof_bytes,last,id.as_slice(),proof_bytes])?==1,"conflicting verification");
        tx.commit()?;
        Ok(
            json!({"verified_change":p.edge,"revision":last,"entry":p.entry,"context":p.context,
            "remaining_agent_routes":report.graph.tre_a.routes,"standing":report.graph.standing,
            "scope":"specified change and workload checks only","dispatched":false}),
        )
    }
}
