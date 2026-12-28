//! Issuer-side graph precondition. Independent policy and resource proofs are
//! still required by Gatehouse. No private keys enter the database.
use super::*;
use irongraph_lineage::{Credential, Mediation};
use irongraph_wire::{hash, Authority, Key, Signed, Usage};
use ring::signature::Ed25519KeyPair;

impl Journal {
    /// The caller is a trusted issuer. Check a current, signed, finite
    /// runtime-to-tool-to-service route. No default grant for a missing scope.
    pub fn attest(
        &mut self,
        mut request: Authority,
        audience: &str,
        now: i64,
        signer: &Ed25519KeyPair,
    ) -> Result<Signed<Authority>> {
        if !self.trust.receivers.is_empty() {
            use ring::signature::KeyPair;
            let pin = self
                .trust
                .receivers
                .get(audience)
                .context("unknown receiver")?;
            ensure!(
                signer.public_key().as_ref() == pin.graph
                    && request.sender != pin.graph
                    && request.sender != pin.resource,
                "invalid signer separation"
            );
        }
        let report = self.explain(now, None, Some(&request.context), &[])?;
        let graph = &report.graph;
        ensure!(
            graph.faults.is_empty()
                && graph.covered_through == Some(now)
                && report.revision as u64 == request.graph_revision
                && request.policy_epoch > 0
                && request.nonce != [0; 32],
            "uncovered or stale graph"
        );
        let runtime = self
            .trust
            .nodes
            .get(&request.runtime)
            .context("unknown runtime")?;
        ensure!(
            runtime.registered == Some(true)
                && matches!(runtime.mediation, Some(Mediation::M2 | Mediation::M3)),
            "unregistered or unmediated runtime"
        );
        let ids = [
            &request.runtime,
            &request.downstream,
            &request.subject,
            &request.class,
        ];
        let s = &graph.standing;
        ensure!(
            !s.static_bindings.iter().any(|(_, to)| ids.contains(&to))
                && !s
                    .issuers
                    .iter()
                    .any(|(from, to)| ids.contains(&from) || ids.contains(&to))
                && !s
                    .ambient_agents
                    .iter()
                    .any(|(agent, _)| ids.contains(&agent))
                && !s.sessions.iter().any(|(_, to)| ids.contains(&to)),
            "standing or ambient authority"
        );
        for id in ids {
            let node = self.trust.nodes.get(id).context("unknown principal")?;
            ensure!(
                !node.terminated && node.expires_at.is_none_or(|end| end > now),
                "inactive principal"
            );
        }
        let protected = ids
            .iter()
            .copied()
            .chain([&request.tool, &request.target])
            .any(|k| graph.possible.contains(k) || s.protected_dependencies.contains(k));
        request.protected = protected;
        if protected {
            ensure!(
                runtime.mediation == Some(Mediation::M3),
                "protected operation requires step-up"
            );
        }
        let mut expires = now
            .checked_add(if protected { 60 } else { 180 })
            .context("invalid clock")?;
        for id in ids.iter().copied().chain([&request.tool, &request.target]) {
            if let Some(end) = self
                .trust
                .nodes
                .get(id)
                .context("unknown object")?
                .expires_at
            {
                expires = expires.min(end)
            }
        }
        expires = expires.min(
            report
                .freshness_deadline
                .context("missing freshness horizon")?,
        );
        let manifest = hex::encode(request.manifest);
        // Bind the upstream attestation to this sender, nonce, audience and operation, including arguments.
        let intent = digest(&(
            "irongraph.intent.v1",
            &self.trust.tenant,
            audience,
            &request,
        ));
        let requirements = [
            (
                "INVOKED_BY",
                &request.runtime,
                &request.subject,
                Some(&intent),
            ),
            ("INSTANTIATES_CLASS", &request.runtime, &request.class, None),
            (
                "INVOKES_MCP_TOOL",
                &request.runtime,
                &request.tool,
                Some(&manifest),
            ),
            (
                "TOOL_ACTS_AS",
                &request.tool,
                &request.downstream,
                Some(&manifest),
            ),
            (
                "CAN_ACCESS_RESOURCE",
                &request.downstream,
                &request.target,
                None,
            ),
        ];
        for (kind, from, to, binding) in requirements {
            let supports: Vec<_> = report
                .facts
                .iter()
                .filter(|f| {
                    let c = &f.change;
                    c.kind == kind
                        && &c.from == from
                        && &c.to == to
                        && c.context.as_ref() == Some(&request.context)
                })
                .collect();
            ensure!(!supports.is_empty(), "missing operation proof {kind}");
            for f in supports {
                let c = &f.change;
                ensure!(
                    c.decision == Decision::Verified
                        && binding.is_none_or(|b| b == &c.binding)
                        && !c.tainted
                        && (kind != "CAN_ACCESS_RESOURCE"
                            || c.action.as_ref() == Some(&request.operation))
                        && self
                            .trust
                            .expected
                            .get(&f.producer)
                            .and_then(|p| p.required.get(kind))
                            .is_some_and(|subjects| subjects.contains(from)),
                    "unsupported authority {kind}"
                );
                expires = expires.min(c.valid_until.context("unbounded authority")?);
            }
        }
        for kind in [
            "CAN_MINT_AS",
            "GRANT_ACTS_AS",
            "AGENT_RUNS_AS",
            "HAS_LIVE_SESSION",
            "AUTHENTICATES_AS",
        ] {
            let rule = self.registry.rule(kind).unwrap();
            for (subject, node) in &self.trust.nodes {
                if rule.from.accepts(node.role) {
                    ensure!(
                        self.trust.expected.values().any(|src| src
                            .required
                            .get(kind)
                            .is_some_and(|set| set.contains(subject))),
                        "incomplete standing authority inventory"
                    );
                }
            }
        }
        for f in &report.facts {
            let c = &f.change;
            if c.decision == Decision::Verified {
                ensure!(
                    !match c.kind.as_str() {
                        "AGENT_RUNS_AS" | "CAN_MINT_AS" =>
                            ids.contains(&&c.from) || ids.contains(&&c.to),
                        "HAS_LIVE_SESSION" => ids.contains(&&c.to),
                        "AUTHENTICATES_AS" =>
                            ids.contains(&&c.to)
                                && (c.context.as_ref() != Some(&request.context)
                                    || c.binding != hex::encode(request.sender)),
                        _ => false,
                    },
                    "independent or unbound authority"
                );
                if c.kind == "AUTHENTICATES_AS" && ids.contains(&&c.to) {
                    expires = expires.min(c.valid_until.context("unbounded credential")?);
                }
            }
            if c.context
                .as_ref()
                .is_some_and(|ctx| ctx != &request.context)
                && c.kind != "GRANT_ACTS_AS"
            {
                continue;
            }
            ensure!(
                !(c.kind == "TOOL_ACTS_AS" && c.from == request.tool && c.to != request.downstream),
                "ambiguous downstream identity"
            );
            ensure!(
                !(c.kind == "GRANT_ACTS_AS"
                    && ids.contains(&&c.to)
                    && c.decision == Decision::Verified),
                "residual grant"
            );
            if c.kind == "AUTHENTICATES_AS"
                && ids.contains(&&c.to)
                && c.decision == Decision::Verified
            {
                ensure!(
                    matches!(
                        self.trust.nodes[&c.from].credential,
                        Some(Credential::C2 | Credential::C3)
                    ) && !s.unclassified.contains(&c.from),
                    "unverified sender binding"
                );
            }
        }
        ensure!(expires > now, "expired binding");
        let signed = Signed::sign(&self.trust.tenant, audience, now, expires, request, signer)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: i64 =
            tx.query_row("SELECT COALESCE(max(revision),0) FROM journal", [], |r| {
                r.get(0)
            })?;
        ensure!(
            current == report.revision && stream_faults(&tx)?.is_empty(),
            "graph changed before issuance"
        );
        tx.execute(
            "INSERT INTO attestations(nonce,authority) VALUES (?,?)",
            params![signed.body.nonce.as_slice(), serde_json::to_vec(&signed)?],
        )?;
        tx.commit()?;
        Ok(signed)
    }

    /// Only the resource's configured key may confirm the actual downstream effect.
    pub fn usage(&mut self, msg: &Signed<Usage>, receiver: &Key, now: i64) -> Result<()> {
        msg.verify(&self.trust.tenant, "irongraph", now, 300, receiver)?;
        let b = &msg.body;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let raw: Vec<u8> = tx.query_row(
            "SELECT authority FROM attestations WHERE nonce=?",
            [b.nonce.as_slice()],
            |r| r.get(0),
        )?;
        let auth: Signed<Authority> = serde_json::from_slice(&raw)?;
        if !self.trust.receivers.is_empty() {
            let pin = self
                .trust
                .receivers
                .get(&auth.audience)
                .context("unconfigured receiver")?;
            ensure!(
                receiver == &pin.resource,
                "receipt signed by another receiver"
            );
            auth.verify(
                &self.trust.tenant,
                &auth.audience,
                msg.issued,
                180,
                &pin.graph,
            )?;
        }
        ensure!(
            msg.issued >= auth.issued
                && msg.issued < auth.expires
                && b.authority == hash(&auth.body)?
                && auth.body.context == b.context
                && auth.body.downstream == b.downstream
                && auth.body.operation == b.operation
                && auth.body.target == b.target
                && !b.request_id.trim().is_empty(),
            "unmatched usage receipt"
        );
        let receipt = serde_json::to_vec(msg)?;
        ensure!(tx.execute("UPDATE attestations SET receipt=? WHERE nonce=? AND (receipt IS NULL OR receipt=?)",
            params![receipt,b.nonce.as_slice(),receipt])?==1,"conflicting receipt");
        tx.commit()?;
        Ok(())
    }
}
