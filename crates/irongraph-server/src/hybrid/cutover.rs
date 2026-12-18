//! Point-in-time cutover proof for a single named workload and identity.
//! A provider independently tests the old credential and renewal controls.
//! The workload runner and discovery journal must agree on the new request.
use super::*;
use irongraph_esr::Role;
use irongraph_lineage::Credential;
use irongraph_wire::{Message, Signed};
use serde::Deserialize;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Cutover {
    pub revision: i64,
    pub inventory: String,
    pub mapping: String,
    pub old: String,
    pub replacement: String,
    pub principal: String,
    pub workload: String,
    pub context: String,
    pub scheduled_request: String,
    pub old_denied_at: i64,
    pub sessions_denied_at: i64,
    pub unrestricted_renewal_denied_at: i64,
    pub run_at: i64,
    pub sender_binding_verified: bool,
}
impl Message for Cutover {
    const DOMAIN: &'static str = "irongraph.cutover.v1";
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutoverProof {
    pub provider: Signed<Cutover>,
    pub workload: Signed<Cutover>,
}

impl Journal {
    pub fn cutover(&mut self, proof: &CutoverProof, now: i64) -> Result<Value> {
        let keys = self.trust.review.as_ref().context("review disabled")?;
        let c = &proof.provider.body;
        ensure!(
            c == &proof.workload.body
                && c.inventory == digest(&self.trust)
                && c.mapping == self.registry.digest
                && c.sender_binding_verified
                && !c.scheduled_request.trim().is_empty(),
            "cutover proof mismatch"
        );
        for (msg, key) in [
            (&proof.provider, &keys.provider),
            (&proof.workload, &keys.workload),
        ] {
            msg.verify(&self.trust.tenant, "irongraph", now, 900, key)?;
            ensure!(msg.issued >= c.run_at, "premature attestation");
        }
        let node = |id: &String| self.trust.nodes.get(id).context("unregistered object");
        ensure!(
            matches!(
                node(&c.old)?.credential,
                Some(Credential::C0 | Credential::C0b)
            ) && node(&c.replacement)?.credential == Some(Credential::C2)
                && Role::Workload.accepts(node(&c.workload)?.role)
                && !node(&c.workload)?.terminated
                && !node(&c.principal)?.terminated
                && [&c.replacement, &c.workload, &c.principal]
                    .iter()
                    .all(|id| self.trust.nodes[*id].expires_at.is_none_or(|end| end > now)),
            "inactive identity or missing C2"
        );
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows = sync_rows(&tx, &self.trust, &self.cache, i64::MAX)?;
        let view = View::replay(&self.registry, &self.trust, &rows, now);
        let graph = Projection::new(&self.registry, &self.trust, &view, Some(&c.context)).assess();
        ensure!(
            c.revision == view.revision
                && stream_faults(&tx)?.is_empty()
                && graph.faults.is_empty()
                && graph.covered_through == Some(now),
            "uncovered cutover"
        );
        let mut retired = None;
        let mut seen = BTreeSet::new();
        for (_, p) in &rows {
            for a in &p.changes {
                if a.kind != "AUTHENTICATES_AS" || a.from != c.old || a.to != c.principal {
                    continue;
                }
                let key = (&p.producer, a.relation());
                match a.decision {
                    Decision::Verified => {
                        seen.insert(key);
                    }
                    Decision::Delete if seen.remove(&key) => {
                        retired = Some(
                            retired.map_or(a.valid_from, |prior: i64| prior.max(a.valid_from)),
                        );
                    }
                    _ => {}
                }
            }
        }
        let retired = retired.context("no confirmed retirement")?;
        ensure!(
            seen.is_empty()
                && [
                    c.old_denied_at,
                    c.sessions_denied_at,
                    c.unrestricted_renewal_denied_at
                ]
                .iter()
                .all(|t| *t >= retired && *t < c.run_at && *t >= now - 900),
            "incomplete negative controls"
        );
        for kind in [
            "CAN_MINT_AS",
            "GRANT_ACTS_AS",
            "TOOL_ACTS_AS",
            "AGENT_RUNS_AS",
            "HAS_LIVE_SESSION",
            "AUTHENTICATES_AS",
            "CONSUMED_BY",
            "AUTHORIZED_CONSUMER",
        ] {
            let rule = self.registry.rule(kind).context("unknown authority kind")?;
            for (id, n) in &self.trust.nodes {
                if rule.from.accepts(n.role) {
                    ensure!(
                        self.trust
                            .expected
                            .values()
                            .any(|src| src.required.get(kind).is_some_and(|set| set.contains(id)))
                            && view.complete(&self.trust, id, kind, retired, now),
                        "missing authority coverage for {kind}"
                    );
                }
            }
        }
        let mut issued = false;
        let mut authorized = false;
        let mut used = false;
        for f in view.verified() {
            let a = &f.change;
            let scoped = a.context.as_ref() == Some(&c.context);
            let affected = |id: &String| id == &c.principal || id == &c.workload;
            match a.kind.as_str() {
                "AUTHENTICATES_AS" if a.from == c.old => {
                    anyhow::bail!("old credential still enabled")
                }
                "AUTHENTICATES_AS" if affected(&a.to) || a.from == c.replacement => {
                    ensure!(
                        a.from == c.replacement
                            && a.to == c.principal
                            && scoped
                            && a.valid_from <= c.run_at
                            && a.valid_until.is_some_and(|t| t - a.valid_from <= 900),
                        "alternate or unbounded credential"
                    );
                    issued = true;
                }
                "HAS_LIVE_SESSION" | "CAN_MINT_AS" | "AGENT_RUNS_AS" | "GRANT_ACTS_AS"
                | "TOOL_ACTS_AS"
                    if affected(&a.to) || affected(&a.from) =>
                {
                    anyhow::bail!("residual standing authority")
                }
                "CONSUMED_BY" if a.from == c.old && a.valid_from >= retired => {
                    anyhow::bail!("old credential reused")
                }
                "AUTHORIZED_CONSUMER" | "CONSUMED_BY" if a.from == c.replacement => {
                    ensure!(
                        a.to == c.workload && scoped,
                        "unapproved replacement consumer"
                    );
                    if a.kind == "AUTHORIZED_CONSUMER" {
                        authorized |= a.valid_from <= c.run_at;
                    } else {
                        used |= a.evidence == c.scheduled_request && a.valid_from == c.run_at;
                    }
                }
                _ => {}
            }
        }
        ensure!(
            issued && authorized && used,
            "missing scoped issuance, grant or use"
        );
        let id = digest(c);
        tx.execute(
            "INSERT OR IGNORE INTO cutovers(id,revision,proof) VALUES(?,?,?)",
            params![id, view.revision, serde_json::to_vec(proof)?],
        )?;
        tx.commit()?;
        Ok(
            json!({"verified_cutover":id,"workload":c.workload,"principal":c.principal,
            "revision":c.revision,"as_of":now,"dispatched":false}),
        )
    }
}
