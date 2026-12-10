use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Clone)]
struct FlowEdge {
    to: usize,
    rev: usize,
    cap: i64,
    graph_edge_id: Option<String>,
}

/// Dinic's Max-Flow / Min-Cut solver over directed control-edge subgraphs.
/// Computes the exact minimum edge cut separating a set of source principals from Tier-0 targets (§1.3.4, §1.7).
pub struct DinicMinCut {
    adj: Vec<Vec<FlowEdge>>,
    level: Vec<i32>,
    ptr: Vec<usize>,
}

impl DinicMinCut {
    pub fn new(n: usize) -> Self {
        Self {
            adj: vec![Vec::new(); n],
            level: vec![-1; n],
            ptr: vec![0; n],
        }
    }

    pub fn add_edge(&mut self, from: usize, to: usize, cap: i64, graph_edge_id: Option<String>) {
        let a = FlowEdge {
            to,
            rev: self.adj[to].len(),
            cap,
            graph_edge_id,
        };
        let b = FlowEdge {
            to: from,
            rev: self.adj[from].len(),
            cap: 0,
            graph_edge_id: None,
        };
        self.adj[from].push(a);
        self.adj[to].push(b);
    }

    fn bfs(&mut self, s: usize, t: usize) -> bool {
        self.level.fill(-1);
        self.level[s] = 0;
        let mut q = VecDeque::new();
        q.push_back(s);
        while let Some(v) = q.pop_front() {
            for e in &self.adj[v] {
                if e.cap > 0 && self.level[e.to] < 0 {
                    self.level[e.to] = self.level[v] + 1;
                    q.push_back(e.to);
                }
            }
        }
        self.level[t] >= 0
    }

    fn dfs(&mut self, v: usize, t: usize, pushed: i64) -> i64 {
        if pushed == 0 || v == t {
            return pushed;
        }
        while self.ptr[v] < self.adj[v].len() {
            let cid = self.ptr[v];
            let to = self.adj[v][cid].to;
            let cap = self.adj[v][cid].cap;
            if self.level[to] == self.level[v] + 1 && cap > 0 {
                let tr = self.dfs(to, t, pushed.min(cap));
                if tr > 0 {
                    self.adj[v][cid].cap -= tr;
                    let rev = self.adj[v][cid].rev;
                    self.adj[to][rev].cap += tr;
                    return tr;
                }
            }
            self.ptr[v] += 1;
        }
        0
    }

    pub fn max_flow(&mut self, s: usize, t: usize) -> i64 {
        let mut flow = 0;
        while self.bfs(s, t) {
            self.ptr.fill(0);
            loop {
                let pushed = self.dfs(s, t, i64::MAX / 4);
                if pushed == 0 {
                    break;
                }
                flow += pushed;
            }
        }
        flow
    }

    /// Returns the exact set of original `graph_edge_id`s crossing the S-T minimum edge cut.
    pub fn min_cut_edges(&self, s: usize) -> Vec<String> {
        let mut reachable = vec![false; self.adj.len()];
        let mut q = VecDeque::new();
        reachable[s] = true;
        q.push_back(s);
        while let Some(v) = q.pop_front() {
            for e in &self.adj[v] {
                if e.cap > 0 && !reachable[e.to] {
                    reachable[e.to] = true;
                    q.push_back(e.to);
                }
            }
        }

        let mut cut = Vec::new();
        for (u, edges) in self.adj.iter().enumerate() {
            if !reachable[u] {
                continue;
            }
            for e in edges {
                if !reachable[e.to] {
                    if let Some(id) = &e.graph_edge_id {
                        cut.push(id.clone());
                    }
                }
            }
        }
        cut.sort();
        cut.dedup();
        cut
    }
}

/// Computes the exact minimum edge cut separating `sources` from `sinks` over directed control edges `(edge_id, from, to)`.
/// Returns `(cut_cardinality, cut_edge_ids)`.
pub fn compute_exact_min_cut(
    sources: &[String],
    sinks: &[String],
    edges: &[(String, String, String)],
) -> (usize, HashSet<String>) {
    if sources.is_empty() || sinks.is_empty() || edges.is_empty() {
        return (0, HashSet::new());
    }
    let sink_set: HashSet<&str> = sinks.iter().map(|s| s.as_str()).collect();
    let mut node_to_idx: HashMap<&str, usize> = HashMap::new();
    let super_source = 0usize;
    let super_sink = 1usize;
    let mut next_idx = 2usize;

    for s in sources {
        if !sink_set.contains(s.as_str()) {
            node_to_idx.entry(s.as_str()).or_insert_with(|| {
                let id = next_idx;
                next_idx += 1;
                id
            });
        }
    }
    for t in sinks {
        node_to_idx.entry(t.as_str()).or_insert_with(|| {
            let id = next_idx;
            next_idx += 1;
            id
        });
    }
    for (_, u, v) in edges {
        node_to_idx.entry(u.as_str()).or_insert_with(|| {
            let id = next_idx;
            next_idx += 1;
            id
        });
        node_to_idx.entry(v.as_str()).or_insert_with(|| {
            let id = next_idx;
            next_idx += 1;
            id
        });
    }

    let inf = 1_000_000_000i64;
    let mut dinic = DinicMinCut::new(next_idx);
    for s in sources {
        if !sink_set.contains(s.as_str()) {
            if let Some(&idx) = node_to_idx.get(s.as_str()) {
                dinic.add_edge(super_source, idx, inf, None);
            }
        }
    }
    for t in sinks {
        if let Some(&idx) = node_to_idx.get(t.as_str()) {
            dinic.add_edge(idx, super_sink, inf, None);
        }
    }
    for (edge_id, u, v) in edges {
        let ui = node_to_idx[u.as_str()];
        let vi = node_to_idx[v.as_str()];
        // Unit capacity per control edge gives exact minimum edge-cut cardinality
        dinic.add_edge(ui, vi, 1, Some(edge_id.clone()));
    }

    let flow = dinic.max_flow(super_source, super_sink);
    if flow <= 0 {
        return (0, HashSet::new());
    }
    let cut_edges: HashSet<String> = dinic.min_cut_edges(super_source).into_iter().collect();
    (flow as usize, cut_edges)
}

/// Exact Brandes shortest-path betweenness centrality restricted to paths terminating at `Tier0Asset` targets.
/// Quantifies topological choke-point criticality $w(v) \in [0, 1]$ for every non-Tier-0 principal on
/// Tier-0 attack paths (§2.2 Continuous Topological Risk Computation).
pub fn compute_tier0_betweenness_centrality(
    nodes: &[String],
    sinks: &[String],
    control_edges: &[(String, String, String)], // (edge_id, from, to)
) -> HashMap<String, f64> {
    let mut scores: HashMap<String, f64> = nodes.iter().map(|n| (n.clone(), 0.0)).collect();
    if nodes.is_empty() || sinks.is_empty() || control_edges.is_empty() {
        return scores;
    }

    let sink_set: HashSet<&str> = sinks.iter().map(|s| s.as_str()).collect();
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for (_, u, v) in control_edges {
        adj.entry(u.as_str()).or_default().push(v.as_str());
    }

    let mut total_pairs = 0usize;
    for src in nodes {
        if sink_set.contains(src.as_str()) {
            continue;
        }
        // BFS shortest-path DAG from `src`
        let mut stack: Vec<&str> = Vec::new();
        let mut pred: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut sigma: HashMap<&str, f64> = HashMap::new();
        let mut dist: HashMap<&str, i32> = HashMap::new();
        let mut queue: VecDeque<&str> = VecDeque::new();

        sigma.insert(src.as_str(), 1.0);
        dist.insert(src.as_str(), 0);
        queue.push_back(src.as_str());

        while let Some(v) = queue.pop_front() {
            stack.push(v);
            let dv = dist[v];
            if let Some(nbrs) = adj.get(v) {
                for &w in nbrs {
                    if !dist.contains_key(w) {
                        dist.insert(w, dv + 1);
                        queue.push_back(w);
                    }
                    if dist[w] == dv + 1 {
                        *sigma.entry(w).or_insert(0.0) += sigma[v];
                        pred.entry(w).or_default().push(v);
                    }
                }
            }
        }

        // Accumulate dependencies strictly from reached Tier-0 sinks backward
        let mut delta: HashMap<&str, f64> = HashMap::new();
        let mut reached_any_sink = false;
        for &s in &sink_set {
            if dist.contains_key(s) {
                delta.insert(s, 1.0);
                reached_any_sink = true;
                total_pairs += 1;
            }
        }
        if !reached_any_sink {
            continue;
        }

        while let Some(w) = stack.pop() {
            let dw = *delta.get(w).unwrap_or(&0.0);
            if dw <= 0.0 {
                continue;
            }
            if let Some(preds) = pred.get(w) {
                let sw = *sigma.get(w).unwrap_or(&1.0);
                for &v in preds {
                    let sv = *sigma.get(v).unwrap_or(&0.0);
                    let contrib = (sv / sw) * dw;
                    *delta.entry(v).or_insert(0.0) += contrib;
                }
            }
            if w != src.as_str() && !sink_set.contains(w) {
                if let Some(entry) = scores.get_mut(w) {
                    *entry += dw;
                }
            }
        }
    }

    if total_pairs > 0 {
        let norm = total_pairs as f64;
        for v in scores.values_mut() {
            *v = ((*v / norm) * 10_000.0).round() / 10_000.0;
        }
    }
    scores
}
