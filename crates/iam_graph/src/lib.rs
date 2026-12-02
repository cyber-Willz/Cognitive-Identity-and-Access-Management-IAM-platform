//! The Connectome Knowledge Graph: identities, devices and resources as one NexGraph hypergraph.
//!
//! Conventions (see DESIGN.md §3):
//! * every node carries the label `Entity` plus a kind label (`Identity`, `Device`, `Resource`, `Group`,
//!   `Role`, `Address`) and optional markers (`Entry`, `Crown`, `Honey`);
//! * structural privilege edges all use the single label `ACCESS` (weight = attacker effort) so that
//!   `cyber.attack_paths` / `cyber.chokepoints` / `cyber.reachable` can be restricted to them; a derived
//!   `COMPROMISE` edge (weight = success probability in (0,1)) feeds `cyber.propagate_risk`;
//! * sessions are n-ary `SESSION` hyperedges {identity, device} -> {resources} with `start`/`end`;
//! * observed activity is `TOUCH_<window>` / `AUTHFAIL_<window>` edges so fan-out is computed per window;
//! * decisions are never written here (they would leak into spectral features); see iam_brain.
use anyhow::{anyhow, bail, Result};
use iam_core::*;
use nexgraph::model::Body;
use nexgraph::{Database, Direction, Id, Props, Value};
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};

#[derive(Clone, Debug, Default)]
pub struct NodeMeta {
    pub kind_label: String,
    pub tier: Option<Tier>,
    pub idkind: Option<IdKind>,
    pub honey: bool,
    pub crown: bool,
    pub sensitivity: f64,
    pub managed: bool,
}

pub struct IamGraph {
    pub db: Database,
    ids: HashMap<String, Id>,
    names: HashMap<Id, String>,
    meta: HashMap<String, NodeMeta>,
}

#[derive(Clone, Debug)]
pub struct FanOut {
    pub key: String,
    pub distinct: f64,
    pub robust_z: f64,
}

#[derive(Clone, Debug)]
pub struct AttackPath {
    pub cost: f64,
    pub hops: usize,
    pub path: Vec<String>,
}

/// A bounded, connected neighbourhood extracted for the cognitive layer.
#[derive(Clone, Debug, Default)]
pub struct Case {
    pub entities: Vec<(String, String)>,
    pub relations: Vec<(String, String, String, f64)>,
    pub groups: Vec<(String, Vec<String>, f64)>,
}

#[derive(Clone, Copy, Debug)]
pub struct GraphStats {
    pub nodes: usize,
    pub edges: usize,
    pub ts: u64,
}

const STRUCT_LABEL: &str = "ACCESS";

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 96 && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

impl Default for IamGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl IamGraph {
    pub fn new() -> Self {
        let db = Database::in_memory();
        {
            let mut tx = db.begin();
            tx.create_property_index("Entity", "name");
            let _ = tx.commit();
        }
        Self { db, ids: HashMap::new(), names: HashMap::new(), meta: HashMap::new() }
    }

    // ------------------------------------------------------------------ nodes

    fn node(&mut self, key: &str, labels: &[&str], mut p: Props, meta: NodeMeta) -> Result<Id> {
        if !valid_name(key) {
            bail!("invalid entity name {key:?}");
        }
        if let Some(id) = self.ids.get(key) {
            return Ok(*id);
        }
        p.insert("name".into(), s(key));
        let mut tx = self.db.begin();
        let mut all = vec!["Entity"];
        all.extend_from_slice(labels);
        let id = tx.create_node(&all, p).map_err(|e| anyhow!("{e}"))?;
        tx.commit().map_err(|e| anyhow!("{e}"))?;
        self.ids.insert(key.to_string(), id);
        self.names.insert(id, key.to_string());
        self.meta.insert(key.to_string(), meta);
        Ok(id)
    }

    pub fn add_identity(&mut self, name: &str, kind: IdKind, tier: Tier, honey: bool, entry: bool) -> Result<String> {
        let key = EntityRef::identity(name).key();
        let mut labels = vec!["Identity"];
        if entry {
            labels.push("Entry");
        }
        if honey {
            labels.push("Honey");
        }
        let p = nexgraph::props([("tier", s(&format!("{tier:?}"))), ("honey", Value::Bool(honey))]);
        self.node(&key, &labels, p, NodeMeta { kind_label: "Identity".into(), tier: Some(tier), idkind: Some(kind), honey, ..Default::default() })?;
        Ok(key)
    }

    pub fn add_device(&mut self, name: &str, managed: bool) -> Result<String> {
        let key = EntityRef::device(name).key();
        let p = nexgraph::props([("managed", Value::Bool(managed))]);
        self.node(&key, &["Device"], p, NodeMeta { kind_label: "Device".into(), managed, ..Default::default() })?;
        Ok(key)
    }

    pub fn add_resource(&mut self, name: &str, sensitivity: f64, crown: bool, honey: bool) -> Result<String> {
        let key = EntityRef::resource(name).key();
        let mut labels = vec!["Resource"];
        if crown {
            labels.push("Crown");
        }
        if honey {
            labels.push("Honey");
        }
        let p = nexgraph::props([("sensitivity", Value::Float(sensitivity)), ("crown", Value::Bool(crown))]);
        self.node(&key, &labels, p, NodeMeta { kind_label: "Resource".into(), crown, honey, sensitivity, ..Default::default() })?;
        Ok(key)
    }

    pub fn add_group(&mut self, name: &str) -> Result<String> {
        let key = format!("grp:{name}");
        self.node(&key, &["Group"], Props::new(), NodeMeta { kind_label: "Group".into(), ..Default::default() })?;
        Ok(key)
    }

    pub fn add_role(&mut self, name: &str) -> Result<String> {
        let key = format!("role:{name}");
        self.node(&key, &["Role"], Props::new(), NodeMeta { kind_label: "Role".into(), ..Default::default() })?;
        Ok(key)
    }

    pub fn add_address(&mut self, ip: &str) -> Result<String> {
        let key = EntityRef::address(ip).key();
        let p = nexgraph::props([("ip", s(ip))]);
        self.node(&key, &["Address"], p, NodeMeta { kind_label: "Address".into(), ..Default::default() })?;
        Ok(key)
    }

    pub fn has(&self, key: &str) -> bool {
        self.ids.contains_key(key)
    }
    pub fn id_of(&self, key: &str) -> Option<Id> {
        self.ids.get(key).copied()
    }
    pub fn name_of(&self, id: Id) -> Option<&str> {
        self.names.get(&id).map(|s| s.as_str())
    }
    pub fn meta(&self, key: &str) -> Option<&NodeMeta> {
        self.meta.get(key)
    }
    pub fn is_honey(&self, key: &str) -> bool {
        self.meta.get(key).map(|m| m.honey).unwrap_or(false)
    }
    pub fn is_protected(&self, key: &str) -> bool {
        self.meta.get(key).map(|m| m.tier == Some(Tier::T0)).unwrap_or(false)
    }
    pub fn identities(&self) -> Vec<String> {
        let mut v: Vec<String> = self.meta.iter().filter(|(_, m)| m.kind_label == "Identity").map(|(k, _)| k.clone()).collect();
        v.sort();
        v
    }
    /// How valuable an entity is to an attacker, in [0,1] (used to weigh cognitive candidates).
    pub fn value_of(&self, key: &str) -> f64 {
        match self.meta.get(key) {
            Some(m) if m.crown => 1.0,
            Some(m) if m.tier == Some(Tier::T0) => 0.9,
            Some(m) if m.kind_label == "Resource" => 0.2 + 0.5 * m.sensitivity.clamp(0.0, 1.0),
            Some(m) if m.tier == Some(Tier::T1) => 0.5,
            Some(_) => 0.15,
            None => 0.0,
        }
    }

    // ------------------------------------------------------------------ edges

    fn require(&self, key: &str) -> Result<Id> {
        self.ids.get(key).copied().ok_or_else(|| anyhow!("unknown entity {key}"))
    }

    /// Structural privilege edge (`ACCESS`, weight = attacker effort) plus its derived `COMPROMISE` edge.
    pub fn access(&mut self, from: &str, to: &str, effort: f64, rel: &str) -> Result<()> {
        if !(effort > 0.0 && effort.is_finite()) {
            bail!("effort must be positive");
        }
        let (a, b) = (self.require(from)?, self.require(to)?);
        let p = (-0.5 * effort).exp().clamp(0.05, 0.95);
        let mut tx = self.db.begin();
        tx.create_edge(STRUCT_LABEL, a, b, effort, nexgraph::props([("rel", s(rel))])).map_err(|e| anyhow!("{e}"))?;
        tx.create_edge("COMPROMISE", a, b, p, nexgraph::props([("rel", s(rel))])).map_err(|e| anyhow!("{e}"))?;
        tx.commit().map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    /// Group membership as ONE n-ary hyperedge {members} -> {group}.
    pub fn member_of(&mut self, group: &str, members: &[String]) -> Result<()> {
        let g = self.require(group)?;
        let m: Vec<Id> = members.iter().map(|k| self.require(k)).collect::<Result<_>>()?;
        let mut tx = self.db.begin();
        tx.create_hyperedge(STRUCT_LABEL, &m, &[g], 1.0, nexgraph::props([("rel", s("member_of"))])).map_err(|e| anyhow!("{e}"))?;
        tx.commit().map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    /// Add one identity to an existing group (the privilege-escalation primitive the Path lane watches).
    pub fn add_member(&mut self, group: &str, member: &str) -> Result<()> {
        self.access(member, group, 1.0, "member_of")
    }

    pub fn bind_addr(&mut self, device: &str, ip: &str, from: u64, to: u64) -> Result<()> {
        let d = self.require(device)?;
        let a = self.add_address(ip).and_then(|k| self.require(&k))?;
        let mut tx = self.db.begin();
        tx.create_edge("HAS_ADDR", d, a, 1.0, nexgraph::props([("from", Value::Int(from as i64)), ("to", Value::Int(to as i64))])).map_err(|e| anyhow!("{e}"))?;
        tx.commit().map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    pub fn session(&mut self, identity: &str, device: &str, resources: &[String], start: u64, end: u64) -> Result<()> {
        let (i, d) = (self.require(identity)?, self.require(device)?);
        let r: Vec<Id> = resources.iter().map(|k| self.require(k)).collect::<Result<_>>()?;
        if r.is_empty() {
            return Ok(());
        }
        let mut tx = self.db.begin();
        tx.create_hyperedge("SESSION", &[i, d], &r, 1.0, nexgraph::props([("start", Value::Int(start as i64)), ("end", Value::Int(end as i64))])).map_err(|e| anyhow!("{e}"))?;
        tx.commit().map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    pub fn window_label(prefix: &str, window: u64) -> String {
        format!("{prefix}_{window}")
    }

    pub fn record_touch(&mut self, identity: &str, resource: &str, ts: u64, window: u64) -> Result<()> {
        let (a, b) = (self.require(identity)?, self.require(resource)?);
        let mut tx = self.db.begin();
        tx.create_edge(&Self::window_label("TOUCH", window), a, b, 1.0, nexgraph::props([("ts", Value::Int(ts as i64))])).map_err(|e| anyhow!("{e}"))?;
        tx.commit().map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    pub fn record_authfail(&mut self, addr: &str, identity: &str, ts: u64, window: u64) -> Result<()> {
        let a = self.add_address(addr).and_then(|k| self.require(&k))?;
        let b = self.require(identity)?;
        let mut tx = self.db.begin();
        tx.create_edge(&Self::window_label("AUTHFAIL", window), a, b, 1.0, nexgraph::props([("ts", Value::Int(ts as i64))])).map_err(|e| anyhow!("{e}"))?;
        tx.commit().map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    // --------------------------------------------------------------- temporal resolution

    /// Devices holding `ip` at logical time `at`.
    pub fn resolve_ip(&self, ip: &str, at: u64) -> Vec<String> {
        let Some(&a) = self.ids.get(&EntityRef::address(ip).key()) else { return vec![] };
        self.db.read(|v| {
            let mut out = vec![];
            for (_, b) in v.incident(a) {
                if let Body::Edge { label, tail, props, .. } = b {
                    if label == "HAS_ADDR" {
                        let (f, t) = (geti(props, "from"), geti(props, "to"));
                        if f <= at as i64 && at as i64 <= t {
                            out.extend(tail.iter().filter_map(|d| self.names.get(d).cloned()));
                        }
                    }
                }
            }
            out
        })
    }

    /// Identities with an active session on `device` at `at`.
    pub fn sessions_on(&self, device: &str, at: u64) -> Vec<String> {
        let Some(&d) = self.ids.get(device) else { return vec![] };
        self.db.read(|v| {
            let mut out = BTreeSet::new();
            for (_, b) in v.incident(d) {
                if let Body::Edge { label, tail, props, .. } = b {
                    if label == "SESSION" {
                        let (st, en) = (geti(props, "start"), geti(props, "end"));
                        if st <= at as i64 && at as i64 <= en {
                            for t in tail {
                                if *t != d {
                                    if let Some(n) = self.names.get(t) {
                                        out.insert(n.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            out.into_iter().collect()
        })
    }

    // ------------------------------------------------------------------ analytics (NexGraph procedures)

    fn rows(&self, q: &str) -> Result<Vec<Vec<Value>>> {
        self.db.query(q).map(|r| r.rows).map_err(|e| anyhow!("{e}"))
    }

    fn key_of(&self, v: &Value) -> Option<String> {
        match v {
            Value::Node(id) => self.names.get(id).cloned(),
            _ => None,
        }
    }

    /// `cyber.fanout(label)`: sources touching unusually many distinct targets (robust z-score).
    pub fn fanout(&self, label: &str) -> Vec<FanOut> {
        let q = format!("CALL cyber.fanout('{label}') YIELD node, distinct_targets, events, robust_z RETURN node, distinct_targets, robust_z");
        self.rows(&q)
            .unwrap_or_default()
            .iter()
            .filter_map(|r| Some(FanOut { key: self.key_of(&r[0])?, distinct: r[1].as_f64()?, robust_z: r[2].as_f64()? }))
            .collect()
    }

    /// `cyber.chokepoints('Entry','Crown')` restricted to structural edges.
    pub fn chokepoints(&self) -> Vec<(String, f64)> {
        let q = "CALL cyber.chokepoints('Entry', 'Crown', 'ACCESS') YIELD node, score RETURN node, score ORDER BY score DESC";
        self.rows(q).unwrap_or_default().iter().filter_map(|r| Some((self.key_of(&r[0])?, r[1].as_f64()?))).collect()
    }

    /// `cyber.attack_paths(src, dst, k)` over structural edges: the k cheapest simple paths.
    pub fn attack_paths(&self, src: &str, dst: &str, k: usize) -> Vec<AttackPath> {
        if !valid_name(src) || !valid_name(dst) {
            return vec![];
        }
        let q = format!("MATCH (a:Entity {{name:'{src}'}}), (b:Entity {{name:'{dst}'}}) CALL cyber.attack_paths(a, b, {k}, 8, 'ACCESS') YIELD rank, cost, hops, path RETURN rank, cost, hops, path ORDER BY rank");
        self.rows(&q)
            .unwrap_or_default()
            .iter()
            .filter_map(|r| {
                let Value::List(p) = &r[3] else { return None };
                Some(AttackPath { cost: r[1].as_f64()?, hops: r[2].as_i64()? as usize, path: p.iter().filter_map(|x| self.key_of(x)).collect() })
            })
            .collect()
    }

    /// `cyber.reachable(src, hops)`: blast radius over structural edges.
    pub fn reachable(&self, src: &str, hops: usize) -> Vec<(String, usize)> {
        if !valid_name(src) {
            return vec![];
        }
        let q = format!("MATCH (x:Entity {{name:'{src}'}}) CALL cyber.reachable(x, {hops}, 'ACCESS') YIELD node, hops RETURN node, hops");
        self.rows(&q).unwrap_or_default().iter().filter_map(|r| Some((self.key_of(&r[0])?, r[1].as_i64()? as usize))).collect()
    }

    /// `cyber.propagate_risk(prop)`: likelihood each asset is compromised given seeded identities.
    pub fn propagate_risk(&mut self, seeds: &[(String, f64)]) -> Result<Vec<(String, f64)>> {
        for (k, p) in seeds {
            let id = self.require(k)?;
            let mut tx = self.db.begin();
            tx.set_prop(id, "p", Value::Float(p.clamp(0.001, 1.0))).map_err(|e| anyhow!("{e}"))?;
            tx.commit().map_err(|e| anyhow!("{e}"))?;
        }
        let rows = self.rows("CALL cyber.propagate_risk('p', 'COMPROMISE') YIELD node, risk, seed RETURN node, risk, seed")?;
        Ok(rows.iter().filter_map(|r| Some((self.key_of(&r[0])?, r[1].as_f64()?))).collect())
    }

    /// `cyber.ioc`: indicator matches and what sits within `hops`.
    pub fn ioc(&self, ips: &[String], hops: usize) -> Vec<(String, usize)> {
        let list: Vec<String> = ips.iter().filter(|i| valid_name(i)).map(|i| format!("'{i}'")).collect();
        if list.is_empty() {
            return vec![];
        }
        let q = format!("CALL cyber.ioc('Address', 'ip', [{}], {hops}) YIELD node, hops, ioc, via RETURN node, hops", list.join(","));
        self.rows(&q).unwrap_or_default().iter().filter_map(|r| Some((self.key_of(&r[0])?, r[1].as_i64()? as usize))).collect()
    }

    // ------------------------------------------------------------------ time-travel exposure

    pub fn last_ts(&self) -> u64 {
        self.db.last_ts()
    }

    /// Cheapest structural path cost from `identity` to any crown jewel, at snapshot `at`
    /// (`None` = now). Uses an MVCC snapshot, so it answers "what could this identity reach back then".
    pub fn exposure(&self, identity: &str, at: Option<u64>) -> Option<f64> {
        let src = *self.ids.get(identity)?;
        let crowns: HashSet<Id> = self.meta.iter().filter(|(_, m)| m.crown).filter_map(|(k, _)| self.ids.get(k).copied()).collect();
        let f = |v: &nexgraph::View| -> Option<f64> {
            let mut adj: HashMap<Id, Vec<(Id, f64)>> = HashMap::new();
            for e in v.edge_ids() {
                if let Some(Body::Edge { label, tail, head, weight, .. }) = v.edge(e) {
                    if label == STRUCT_LABEL {
                        for t in tail {
                            for h in head {
                                adj.entry(*t).or_default().push((*h, *weight));
                            }
                        }
                    }
                }
            }
            dijkstra(&adj, src, &crowns)
        };
        match at {
            None => self.db.read(|v| f(v)),
            Some(ts) => self.db.read_at(ts, |v| f(v)).ok().flatten(),
        }
    }

    /// Links created between pre-existing nodes since `ts_old` (NexGraph `drift`).
    pub fn novel_links(&self, ts_old: u64) -> Vec<(String, Vec<String>, Vec<String>)> {
        let now = self.db.last_ts();
        match nexgraph::drift(&self.db, ts_old, now) {
            Ok(d) => d
                .novel_links
                .into_iter()
                .map(|(l, t, h)| (l, t.iter().filter_map(|i| self.names.get(i).cloned()).collect(), h.iter().filter_map(|i| self.names.get(i).cloned()).collect()))
                .collect(),
            Err(_) => vec![],
        }
    }

    pub fn stats(&self) -> GraphStats {
        let st = self.db.stats();
        GraphStats { nodes: st.live_nodes as usize, edges: st.live_edges as usize, ts: self.db.last_ts() }
    }

    // ------------------------------------------------------------------ case subgraph for the cognitive layer

    /// Bounded, connected k-hop neighbourhood around `seeds` (structural, session, address and observed
    /// touch edges). Hyperedges with more than two members become groups. Only the component containing
    /// the first seed is returned (NexCortex's spectral stages need a connected graph).
    pub fn case_subgraph(&self, seeds: &[String], hops: usize, max_nodes: usize) -> Case {
        let Some(first) = seeds.iter().find(|k| self.ids.contains_key(*k)) else { return Case::default() };
        // 1. relevant edges
        struct E {
            members: Vec<Id>,
            w: f64,
            rel: String,
        }
        let edges: Vec<E> = self.db.read(|v| {
            let mut out = vec![];
            for e in v.edge_ids() {
                if let Some(Body::Edge { label, tail, head, weight, props, .. }) = v.edge(e) {
                    let rel = match label.as_str() {
                        "ACCESS" => match props.get("rel") {
                            Some(Value::Str(r)) => r.clone(),
                            _ => "access".into(),
                        },
                        "SESSION" => "session".into(),
                        "HAS_ADDR" => "has_addr".into(),
                        l if l.starts_with("TOUCH_") => "touched".into(),
                        _ => continue,
                    };
                    let w = if label == "ACCESS" { 1.0 / weight.max(0.2) } else if label.starts_with("TOUCH_") { 0.3 } else { 0.8 };
                    let mut m: Vec<Id> = tail.iter().chain(head.iter()).copied().collect();
                    m.sort_unstable();
                    m.dedup();
                    if m.len() >= 2 {
                        out.push(E { members: m, w, rel });
                    }
                }
            }
            out
        });
        let mut adj: HashMap<Id, Vec<usize>> = HashMap::new();
        for (i, e) in edges.iter().enumerate() {
            for m in &e.members {
                adj.entry(*m).or_default().push(i);
            }
        }
        // 2. BFS (nearest first, capped)
        let start = self.ids[first];
        let mut dist: HashMap<Id, usize> = HashMap::new();
        let mut order = vec![];
        let mut q = VecDeque::new();
        dist.insert(start, 0);
        q.push_back(start);
        for sd in seeds.iter().filter_map(|k| self.ids.get(k)) {
            if !dist.contains_key(sd) {
                dist.insert(*sd, 0);
                q.push_back(*sd);
            }
        }
        while let Some(u) = q.pop_front() {
            order.push(u);
            if order.len() >= max_nodes {
                break;
            }
            let d = dist[&u];
            if d >= hops {
                continue;
            }
            if let Some(es) = adj.get(&u) {
                for &ei in es {
                    if edges[ei].members.len() > 40 {
                        continue; // very large hyperedges would flood the case
                    }
                    for m in &edges[ei].members {
                        if !dist.contains_key(m) {
                            dist.insert(*m, d + 1);
                            q.push_back(*m);
                        }
                    }
                }
            }
        }
        let set: HashSet<Id> = order.iter().copied().collect();
        // 3. relations among included nodes
        let mut pair: HashMap<(Id, Id), (String, f64)> = HashMap::new();
        let mut groups = vec![];
        for e in &edges {
            if !e.members.iter().all(|m| set.contains(m)) {
                continue;
            }
            if e.members.len() == 2 {
                let k = (e.members[0], e.members[1]);
                let ent = pair.entry(k).or_insert((e.rel.clone(), 0.0));
                if e.w > ent.1 {
                    *ent = (e.rel.clone(), e.w);
                }
            } else {
                let names: Vec<String> = e.members.iter().filter_map(|m| self.names.get(m).cloned()).collect();
                groups.push((format!("{}#{}", e.rel, groups.len()), names, e.w));
            }
        }
        // 4. keep the component of the first seed
        let mut parent: HashMap<Id, Id> = set.iter().map(|i| (*i, *i)).collect();
        fn find(p: &mut HashMap<Id, Id>, x: Id) -> Id {
            let mut r = x;
            while p[&r] != r {
                r = p[&r];
            }
            let mut c = x;
            while p[&c] != r {
                let n = p[&c];
                p.insert(c, r);
                c = n;
            }
            r
        }
        for (a, b) in pair.keys() {
            let (ra, rb) = (find(&mut parent, *a), find(&mut parent, *b));
            parent.insert(ra, rb);
        }
        for (_, g, _) in &groups {
            let ids: Vec<Id> = g.iter().filter_map(|n| self.ids.get(n).copied()).collect();
            for w in ids.windows(2) {
                let (ra, rb) = (find(&mut parent, w[0]), find(&mut parent, w[1]));
                parent.insert(ra, rb);
            }
        }
        let root = find(&mut parent, start);
        let keep: HashSet<Id> = set.iter().copied().filter(|i| find(&mut parent, *i) == root).collect();
        let mut case = Case::default();
        for id in &order {
            if keep.contains(id) {
                let n = self.names[id].clone();
                let kind = self.meta.get(&n).map(|m| m.kind_label.clone()).unwrap_or_else(|| "Entity".into());
                case.entities.push((n, kind));
            }
        }
        for ((a, b), (rel, w)) in pair {
            if keep.contains(&a) && keep.contains(&b) {
                case.relations.push((self.names[&a].clone(), self.names[&b].clone(), rel, w));
            }
        }
        case.relations.sort_by(|x, y| (&x.0, &x.1).cmp(&(&y.0, &y.1)));
        for (n, g, w) in groups {
            if g.iter().all(|m| case.entities.iter().any(|e| &e.0 == m)) {
                case.groups.push((n, g, w));
            }
        }
        case
    }

    /// Direction-agnostic neighbour names (used by tests and the API).
    pub fn neighbors(&self, key: &str) -> Vec<String> {
        let Some(&id) = self.ids.get(key) else { return vec![] };
        self.db.read(|v| v.neighbors(id, Direction::Any).iter().filter_map(|n| self.names.get(n).cloned()).collect())
    }
}

fn geti(p: &Props, k: &str) -> i64 {
    match p.get(k) {
        Some(Value::Int(i)) => *i,
        Some(Value::Float(f)) => *f as i64,
        _ => 0,
    }
}

#[derive(PartialEq)]
struct St(f64, Id);
impl Eq for St {}
impl PartialOrd for St {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for St {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        o.0.total_cmp(&self.0).then(self.1.cmp(&o.1))
    }
}

fn dijkstra(adj: &HashMap<Id, Vec<(Id, f64)>>, src: Id, targets: &HashSet<Id>) -> Option<f64> {
    let mut best: HashMap<Id, f64> = HashMap::new();
    let mut h = BinaryHeap::new();
    best.insert(src, 0.0);
    h.push(St(0.0, src));
    while let Some(St(d, u)) = h.pop() {
        if d > *best.get(&u).unwrap_or(&f64::INFINITY) {
            continue;
        }
        if targets.contains(&u) {
            return Some(d);
        }
        for (v, w) in adj.get(&u).into_iter().flatten() {
            let nd = d + w;
            if nd < *best.get(v).unwrap_or(&f64::INFINITY) {
                best.insert(*v, nd);
                h.push(St(nd, *v));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> IamGraph {
        let mut g = IamGraph::new();
        let alice = g.add_identity("alice", IdKind::Human, Tier::T2, false, true).unwrap();
        let bob = g.add_identity("bob", IdKind::Human, Tier::T1, false, false).unwrap();
        let admins = g.add_group("admins").unwrap();
        let staff = g.add_group("staff").unwrap();
        let r_admin = g.add_role("db-admin").unwrap();
        let r_read = g.add_role("wiki-read").unwrap();
        let db = g.add_resource("payroll-db", 1.0, true, false).unwrap();
        let wiki = g.add_resource("wiki", 0.1, false, false).unwrap();
        g.access(&alice, &staff, 1.0, "member_of").unwrap();
        g.access(&bob, &admins, 1.0, "member_of").unwrap();
        g.access(&staff, &r_read, 1.0, "has_role").unwrap();
        g.access(&admins, &r_admin, 1.0, "has_role").unwrap();
        g.access(&r_read, &wiki, 1.0, "grants").unwrap();
        g.access(&r_admin, &db, 1.0, "grants").unwrap();
        g
    }

    #[test]
    fn rejects_hostile_names() {
        let mut g = IamGraph::new();
        assert!(g.add_group("x'}) DETACH DELETE n //").is_err());
    }

    #[test]
    fn exposure_changes_after_escalation_and_is_time_travelable() {
        let mut g = sample();
        let before = g.last_ts();
        assert_eq!(g.exposure("id:alice", None), None, "alice cannot reach the crown jewel");
        g.add_member("grp:admins", "id:alice").unwrap();
        let now = g.exposure("id:alice", None).unwrap();
        assert!((now - 3.0).abs() < 1e-9, "alice -> admins -> db-admin -> payroll-db = 3, got {now}");
        assert_eq!(g.exposure("id:alice", Some(before)), None, "AS OF the earlier snapshot she still could not");
        let novel = g.novel_links(before);
        assert!(novel.iter().any(|(l, t, h)| l == "ACCESS" && t == &vec!["id:alice".to_string()] && h == &vec!["grp:admins".to_string()]));
    }

    #[test]
    fn attack_paths_and_chokepoints_use_nexgraph_procedures() {
        let mut g = sample();
        g.add_member("grp:admins", "id:alice").unwrap();
        let p = g.attack_paths("id:alice", "res:payroll-db", 2);
        assert!(!p.is_empty(), "attack path expected");
        assert_eq!(p[0].path.first().map(String::as_str), Some("id:alice"));
        assert_eq!(p[0].path.last().map(String::as_str), Some("res:payroll-db"));
        let ck = g.chokepoints();
        assert!(ck.iter().any(|(k, _)| k == "role:db-admin"), "chokepoints: {ck:?}");
    }

    #[test]
    fn temporal_resolution_ip_to_device_to_identity() {
        let mut g = sample();
        let d = g.add_device("lt-01", true).unwrap();
        g.bind_addr(&d, "10.1.1.5", 100, 200).unwrap();
        g.session("id:alice", &d, &["res:wiki".to_string()], 150, 180).unwrap();
        assert_eq!(g.resolve_ip("10.1.1.5", 150), vec![d.clone()]);
        assert!(g.resolve_ip("10.1.1.5", 250).is_empty(), "lease expired");
        assert_eq!(g.sessions_on(&d, 160), vec!["id:alice".to_string()]);
        assert!(g.sessions_on(&d, 190).is_empty());
    }

    #[test]
    fn case_subgraph_is_connected_and_bounded() {
        let mut g = sample();
        g.add_member("grp:admins", "id:alice").unwrap();
        let c = g.case_subgraph(&["id:alice".to_string()], 4, 50);
        assert!(c.entities.len() >= 6, "{:?}", c.entities);
        assert!(!c.relations.is_empty());
        let c2 = g.case_subgraph(&["id:alice".to_string()], 4, 3);
        assert!(c2.entities.len() <= 3);
    }

    #[test]
    fn fanout_flags_the_enumerator() {
        let mut g = IamGraph::new();
        let mut res = vec![];
        for i in 0..30 {
            res.push(g.add_resource(&format!("r{i}"), 0.3, false, false).unwrap());
        }
        for i in 0..12 {
            let id = g.add_identity(&format!("u{i}"), IdKind::Human, Tier::T2, false, false).unwrap();
            for r in res.iter().take(2 + (i % 2)) {
                g.record_touch(&id, r, 10, 0).unwrap();
            }
        }
        let bad = g.add_identity("svc-x", IdKind::Workload, Tier::T2, false, false).unwrap();
        for r in &res {
            g.record_touch(&bad, r, 11, 0).unwrap();
        }
        let f = g.fanout("TOUCH_0");
        let top = f.iter().max_by(|a, b| a.robust_z.total_cmp(&b.robust_z)).unwrap();
        assert_eq!(top.key, bad);
        assert!(top.robust_z > 3.0, "z = {}", top.robust_z);
    }
}
