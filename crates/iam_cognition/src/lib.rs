//! Cognitive reasoning over bounded case subgraphs using NexCortex
//! (multi-scale heat diffusion + spectral structure + `human_connectome_rnn` working memory).
//!
//! The question answered for each verdict is: *given this evidence, which other identities, devices and
//! resources deserve attention next?* The answer feeds (a) the decision layer as an `exposure` score and
//! (b) analysts as a grounded brief. It never grants anything.
use iam_core::*;
use iam_graph::IamGraph;
use nexcortex::{EventSpec, Explainer, KbBuilder, Pipeline, PipelineConfig, Query, TemplateExplainer};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Candidate {
    pub entity: String,
    pub kind: String,
    pub salience: f64,
    pub diffusion: f64,
    pub value: f64,
    pub path: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CognitionOut {
    pub candidates: Vec<Candidate>,
    /// max over top candidates of salience * attacker value, in [0,1]. Proactive-hardening signal.
    pub exposure: f64,
    /// NexCortex heuristic confidence (NOT a probability).
    pub confidence: f64,
    pub n_entities: usize,
    pub explanation: String,
    pub flags: Vec<String>,
    pub error: Option<String>,
}

pub struct CognitionCfg {
    pub hops: usize,
    pub max_nodes: usize,
    pub min_entities: usize,
    pub top: usize,
}

impl Default for CognitionCfg {
    fn default() -> Self {
        Self { hops: 3, max_nodes: 220, min_entities: 8, top: 5 }
    }
}

pub struct Cognition {
    pub cfg: CognitionCfg,
}

impl Default for Cognition {
    fn default() -> Self {
        Self { cfg: CognitionCfg::default() }
    }
}

fn sev_weight(s: Sev) -> f64 {
    match s {
        Sev::Low => 0.3,
        Sev::Medium => 0.5,
        Sev::High => 0.8,
        Sev::Critical => 1.0,
    }
}

impl Cognition {
    pub fn analyze(&self, g: &IamGraph, v: &Verdict) -> CognitionOut {
        // seeds: the verdict entity plus resources/entities named in the evidence details are not parsed;
        // the entity itself anchors the case, its neighbourhood supplies the rest.
        let seed = v.entity.key();
        let case = g.case_subgraph(&[seed.clone()], self.cfg.hops, self.cfg.max_nodes);
        if case.entities.len() < self.cfg.min_entities {
            return CognitionOut { error: Some(format!("case too small for spectral reasoning ({} entities)", case.entities.len())), ..Default::default() };
        }
        let mut b = KbBuilder::new();
        for (n, k) in &case.entities {
            b = b.entity(n, k);
        }
        for (x, y, rel, w) in &case.relations {
            b = b.relate(x, y, rel, *w);
        }
        // NexCortex checks connectivity over binary REL edges only, so every hyperedge is also expanded
        // into a star around its last member (the head: group, role...) in addition to the GROUP itself.
        let mut have: std::collections::HashSet<(String, String)> = case.relations.iter().flat_map(|r| [(r.0.clone(), r.1.clone()), (r.1.clone(), r.0.clone())]).collect();
        for (name, members, w) in &case.groups {
            let m: Vec<&str> = members.iter().map(|s| s.as_str()).collect();
            b = b.group(name, &m, *w);
            if let Some(hub) = members.last() {
                for x in members.iter().take(members.len() - 1) {
                    if have.insert((x.clone(), hub.clone())) {
                        have.insert((hub.clone(), x.clone()));
                        b = b.relate(x, hub, name.split('#').next().unwrap_or("group"), *w);
                    }
                }
            }
        }
        let run = || -> anyhow::Result<CognitionOut> {
            let kb = b.build()?;
            let pipe = Pipeline::new(kb, PipelineConfig::default())?;
            let events: Vec<EventSpec> = v
                .evidence
                .iter()
                .map(|e| EventSpec { entity: seed.clone(), severity: (sev_weight(e.sev) * e.confidence.max(0.2)).clamp(0.05, 1.0), note: format!("{:?}: {}", e.lane, e.detail) })
                .collect();
            let q = Query { question: format!("Which entities near {} deserve attention next?", seed), events };
            let a = pipe.analyze(&q)?;
            let expl = TemplateExplainer.explain(&a.brief).map(|e| e.text).unwrap_or_default();
            let cands: Vec<Candidate> = a
                .brief
                .candidates
                .iter()
                .take(self.cfg.top)
                .map(|c| Candidate { entity: c.entity.clone(), kind: c.kind.clone(), salience: c.salience, diffusion: c.diffusion, value: g.value_of(&c.entity), path: c.path.clone() })
                .collect();
            let exposure = cands.iter().map(|c| c.salience.clamp(0.0, 1.0) * c.value).fold(0.0, f64::max);
            Ok(CognitionOut { candidates: cands, exposure, confidence: a.brief.confidence, n_entities: a.brief.n_entities, explanation: expl, flags: a.brief.flags.clone(), error: None })
        };
        run().unwrap_or_else(|e| CognitionOut { error: Some(e.to_string()), ..Default::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_the_crown_jewel_path_after_a_privilege_grant() {
        let mut g = IamGraph::new();
        // 3 groups x 4 humans, roles, resources
        let mut users = vec![];
        for i in 0..12 {
            users.push(g.add_identity(&format!("u{i}"), IdKind::Human, Tier::T2, false, i == 0).unwrap());
        }
        let adm = g.add_identity("root-admin", IdKind::Human, Tier::T0, false, false).unwrap();
        for (gi, name) in ["eng", "fin", "ops", "admins"].iter().enumerate() {
            let grp = g.add_group(name).unwrap();
            let role = g.add_role(&format!("{name}-role")).unwrap();
            let res = g.add_resource(&format!("{name}-store"), 0.4 + gi as f64 * 0.2, *name == "admins", false).unwrap();
            if *name == "admins" {
                g.access(&adm, &grp, 1.0, "member_of").unwrap();
            } else {
                let m: Vec<String> = users[gi * 4..gi * 4 + 4].to_vec();
                g.member_of(&grp, &m).unwrap();
            }
            g.access(&grp, &role, 1.0, "has_role").unwrap();
            g.access(&role, &res, 1.0, "grants").unwrap();
        }
        g.add_member("grp:admins", "id:u0").unwrap();
        let v = Verdict {
            id: "v1".into(),
            entity: EntityRef::identity("u0"),
            sev: Sev::High,
            confidence: 0.8,
            lanes: vec![Lane::Path, Lane::GraphShape],
            evidence: vec![LaneEvent { entity: EntityRef::identity("u0"), lane: Lane::Path, sev: Sev::High, confidence: 0.8, detail: "grant".into(), at: 1 }],
            honey: false,
            at: 1,
        };
        let out = Cognition::default().analyze(&g, &v);
        assert!(out.error.is_none(), "{:?}", out.error);
        assert!(!out.candidates.is_empty());
        assert!(out.exposure > 0.0 && out.exposure <= 1.0);
        assert!(out.candidates.iter().any(|c| c.entity.contains("admins") || c.entity == "id:root-admin"), "{:?}", out.candidates.iter().map(|c| &c.entity).collect::<Vec<_>>());
    }
}
