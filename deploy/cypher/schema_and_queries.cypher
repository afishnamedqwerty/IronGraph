// IronGraph BloodHound OpenGraph Schema Constraints & Read-Replica Queries (§1.3.4, §1.3.5)
// Compatible with Neo4j Enterprise 5.x and Memgraph 2.x

CREATE CONSTRAINT opengraph_node_id IF NOT EXISTS
FOR (n:OpenGraphNode) REQUIRE n.id IS UNIQUE;

CREATE INDEX tier0_asset_id IF NOT EXISTS
FOR (t:Tier0Asset) ON (t.id);

CREATE INDEX reachability_status_idx IF NOT EXISTS
FOR (n:OpenGraphNode) ON (n.tier0_reachability_status);

// Authoritative Read-Replica Path Explanation Query (§1.3.5)
// Executed by Enricher and `opengraph.check_tier0_chokepoints` MCP tool
// Parameters: $node_id, $k (1..5)
// MATCH (n {id: $node_id})
// MATCH (t:Tier0Asset)
// MATCH p = shortestPath((n)-[*1..5]->(t))
// WHERE ALL(r IN relationships(p) WHERE r.is_control_edge = true)
// RETURN
//   t.id AS tier0_target,
//   length(p) AS hops,
//   [x IN nodes(p) | {id: x.id, kinds: labels(x)}] AS node_chain,
//   [r IN relationships(p) | {
//     edge_id: r.edge_id,
//     kind: type(r),
//     lineage_class: r.lineage_class,
//     producing_collector: r.producing_collector,
//     first_observed_at: r.first_observed_at,
//     last_confirmed_at: r.last_confirmed_at,
//     source_lag_at_commit_s: r.source_lag_at_commit_s,
//     change_provenance_state: r.change_provenance_state
//   }] AS edge_chain
// ORDER BY hops ASC
// LIMIT $k;
