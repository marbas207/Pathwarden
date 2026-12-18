//! Privilege Zones: named sets of objects to protect besides Tier Zero, such as
//! Tier 1 servers or the systems holding sensitive data. A zone is defined by
//! explicit objects, groups (with nested members) and OUs (with everything
//! below them, and the GPOs linked to them). Tier Zero objects are never zone members: they already sit
//! above every zone. A member can be a name pattern (`*`, `?`), matched again
//! at every analysis as a Tier Zero pattern is ([`member_matches`]).

use std::collections::{BTreeSet, HashSet, VecDeque};

use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use petgraph::Direction;
use serde::{Deserialize, Serialize};

use crate::analysis;
use crate::graph::AdGraph;
use crate::model::{EdgeKind, NodeKind};
use crate::object_index::{is_pattern, pattern_matches};
use crate::tierzero::PatternPreview;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ZoneConfig {
    pub name: String,
    /// Object IDs or names, and name patterns (an entry with `*` or `?`):
    /// every user, computer and group whose name or distinguished name
    /// matches ([`member_matches`]).
    pub members: Vec<String>,
    /// Groups whose (nested) members belong to the zone, as do the groups.
    pub groups: Vec<String>,
    /// OUs (distinguished name or name) whose contents belong to the zone.
    pub ous: Vec<String>,
    /// Keys this version doesn't know (a newer one wrote them): such a zone
    /// is listed but not applied ([`resolve`] leaves it out).
    #[serde(skip)]
    pub unknown_keys: Vec<String>,
}

/// Whether two zone names name the same zone (`--zone`, saves, loading a
/// file): trimmed, in any case, accents included.
pub fn same_name(a: &str, b: &str) -> bool {
    name_key(a) == name_key(b)
}

/// A zone name as [`same_name`] compares it.
pub fn name_key(name: &str) -> String {
    name.trim().to_lowercase()
}

#[derive(Debug, Clone, Serialize)]
pub struct Zone {
    pub name: String,
    #[serde(skip)]
    pub members: Vec<NodeIndex>,
    /// Config entries that matched nothing in the data.
    pub unresolved: Vec<String>,
}

impl Zone {
    pub fn contains(&self, ix: NodeIndex) -> bool {
        self.members.binary_search(&ix).is_ok()
    }

    /// What reaching this zone means: the zone itself, or Tier Zero, which
    /// controls every zone.
    pub fn targets(&self, g: &AdGraph) -> Vec<NodeIndex> {
        let mut t = self.members.clone();
        t.extend(analysis::tier_zero(g));
        t.sort_unstable();
        t.dedup();
        t
    }
}

fn lookup(g: &AdGraph, query: &str) -> Vec<NodeIndex> {
    if let Some(ix) = g.lookup(query) {
        return vec![ix];
    }
    let q = query.trim().to_ascii_uppercase();
    g.nodes()
        .filter(|(_, n)| n.name == q || n.props.distinguishedname.as_deref() == Some(q.as_str()))
        .map(|(ix, _)| ix)
        .collect()
}

/// What a zone's member entry names: the object with that ID, name or
/// distinguished name, or, for a name pattern, every user, computer and
/// group whose name or distinguished name matches it
/// ([`crate::object_index::pattern_matches`]). An entry with `*` or `?`
/// that is an object's exact name keeps meaning that object, as a Tier
/// Zero entry does.
pub fn member_matches(g: &AdGraph, entry: &str) -> Vec<NodeIndex> {
    let found = lookup(g, entry);
    if !found.is_empty() || !is_pattern(entry) {
        return found;
    }
    let pattern = entry.trim();
    g.nodes()
        .filter(|(_, n)| pattern_matches(pattern, n))
        .map(|(ix, _)| ix)
        .collect()
}

/// Whether a zone's member entry is a name pattern in `g` ([`member_matches`]).
pub fn acts_as_pattern(g: &AdGraph, entry: &str) -> bool {
    is_pattern(entry) && lookup(g, entry).is_empty()
}

fn contents(g: &AdGraph, ou: NodeIndex) -> Vec<NodeIndex> {
    let mut seen = HashSet::from([ou]);
    let mut queue = VecDeque::from([ou]);
    while let Some(v) = queue.pop_front() {
        for e in g.inner().edges_directed(v, Direction::Outgoing) {
            if *e.weight() == EdgeKind::Contains && seen.insert(e.target()) {
                queue.push_back(e.target());
            }
        }
    }
    seen.into_iter().collect()
}

pub fn resolve(g: &AdGraph, configs: &[ZoneConfig]) -> Vec<Zone> {
    configs
        .iter()
        // A newer version's zone: a key this one doesn't know could narrow it.
        .filter(|c| c.unknown_keys.is_empty())
        .map(|c| {
            let mut members = BTreeSet::new();
            let mut unresolved = Vec::new();
            for m in &c.members {
                let found = member_matches(g, m);
                if found.is_empty() {
                    unresolved.push(format!("member {m}"));
                }
                members.extend(found);
            }
            for grp in &c.groups {
                let found: Vec<NodeIndex> = lookup(g, grp)
                    .into_iter()
                    .filter(|&ix| g.node(ix).kind == NodeKind::Group)
                    .collect();
                if found.is_empty() {
                    unresolved.push(format!("group {grp}"));
                }
                for ix in found {
                    members.insert(ix);
                    members.extend(g.transitive_members(ix));
                }
            }
            for ou in &c.ous {
                let found: Vec<NodeIndex> = lookup(g, ou)
                    .into_iter()
                    .filter(|&ix| matches!(g.node(ix).kind, NodeKind::Ou | NodeKind::Container))
                    .collect();
                if found.is_empty() {
                    unresolved.push(format!("ou {ou}"));
                }
                for ix in found {
                    members.extend(contents(g, ix));
                }
            }
            // GPOs linked to a zone OU run code on everything below it.
            let linked: Vec<NodeIndex> = members
                .iter()
                .filter(|&&ix| matches!(g.node(ix).kind, NodeKind::Ou | NodeKind::Domain))
                .flat_map(|&ix| {
                    g.inner()
                        .edges_directed(ix, Direction::Incoming)
                        .filter(|e| *e.weight() == EdgeKind::GpLink)
                        .map(|e| e.source())
                        .collect::<Vec<_>>()
                })
                .collect();
            members.extend(linked);
            Zone {
                name: c.name.clone(),
                members: members
                    .into_iter()
                    .filter(|&ix| !g.node(ix).tier_zero)
                    .collect(),
                unresolved,
            }
        })
        .collect()
}

/// What a zone definition resolves to, for checking it while editing.
#[derive(Debug, Clone, Serialize)]
pub struct ZonePreview {
    /// Objects in the zone (Tier Zero excluded, as in the analysis).
    pub total: usize,
    /// Objects per kind, most common first.
    pub kinds: Vec<(&'static str, usize)>,
    /// A sample of member names: groups and OUs first, then the rest.
    pub sample: Vec<String>,
    /// Entries that matched nothing in the data.
    pub unresolved: Vec<String>,
    /// Entries that matched only Tier Zero objects, which are never zone members.
    pub tier_zero: Vec<String>,
    /// Share of all enabled users and computers that are in the zone.
    pub population_percent: f64,
}

/// Members named in a preview: the app's live preview and `pathwarden
/// zones preview` show this many.
pub const PREVIEW_SAMPLE: usize = 12;

impl ZonePreview {
    /// What to check before saving, in words: entries that match nothing
    /// in `source` ("the latest analysis"), entries left out because they
    /// are Tier Zero, and a zone holding most of the domain.
    pub fn warnings(&self, source: &str) -> Vec<String> {
        let mut out = Vec::new();
        for u in &self.unresolved {
            // A pattern that matches nothing yet isn't a typo to fix: it
            // applies when matching objects appear.
            if let Some(p) = u.strip_prefix("member ").filter(|p| is_pattern(p)) {
                out.push(format!(
                    "Nothing in {source} matches the pattern {p} yet. It will apply when matching objects appear."
                ));
                continue;
            }
            let entry = ["member ", "group ", "ou "]
                .iter()
                .find_map(|p| u.strip_prefix(p))
                .unwrap_or(u);
            out.push(format!(
                "No object in {source} matches {entry}. Check the spelling, or that it was collected."
            ));
        }
        for t in &self.tier_zero {
            if is_pattern(t) {
                out.push(format!(
                    "Everything {t} matches is Tier Zero, so it is left out."
                ));
            } else {
                out.push(format!("{t} is Tier Zero, so it is left out."));
            }
        }
        if self.population_percent > 50.0 {
            out.push(format!(
                "This zone holds {}% of all users and computers. A group in it may nest Domain Users or Domain Computers.",
                self.population_percent.round()
            ));
        }
        out
    }
}

/// Resolves one zone exactly as the analysis does ([`resolve`]) and
/// summarizes the result.
pub fn preview(g: &AdGraph, config: &ZoneConfig, sample: usize) -> ZonePreview {
    let zone = resolve(g, std::slice::from_ref(config))
        .pop()
        .unwrap_or_else(|| Zone {
            name: config.name.clone(),
            members: Vec::new(),
            unresolved: Vec::new(),
        });
    let mut kinds: Vec<(&'static str, usize)> = Vec::new();
    for &ix in &zone.members {
        let k = g.node(ix).kind.as_str();
        match kinds.iter_mut().find(|(n, _)| *n == k) {
            Some((_, c)) => *c += 1,
            None => kinds.push((k, 1)),
        }
    }
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let rank = |k: NodeKind| -> u8 {
        match k {
            NodeKind::Group => 0,
            NodeKind::Ou | NodeKind::Container => 1,
            NodeKind::Gpo => 2,
            NodeKind::Computer => 3,
            NodeKind::User => 4,
            _ => 5,
        }
    };
    let mut named: Vec<(u8, &str)> = zone
        .members
        .iter()
        .map(|&ix| (rank(g.node(ix).kind), g.node(ix).name.as_str()))
        .collect();
    named.sort_unstable();
    let only_tier_zero =
        |found: Vec<NodeIndex>| !found.is_empty() && found.iter().all(|&ix| g.node(ix).tier_zero);
    let tier_zero = config
        .members
        .iter()
        .filter(|q| only_tier_zero(member_matches(g, q)))
        .chain(
            config
                .groups
                .iter()
                .chain(&config.ous)
                .filter(|q| only_tier_zero(lookup(g, q))),
        )
        .cloned()
        .collect();
    let people = |ix: NodeIndex| {
        let n = g.node(ix);
        matches!(n.kind, NodeKind::User | NodeKind::Computer) && !n.placeholder && n.is_enabled()
    };
    let population = g.nodes().filter(|&(ix, _)| people(ix)).count();
    let inside = zone.members.iter().filter(|&&ix| people(ix)).count();
    ZonePreview {
        total: zone.members.len(),
        kinds,
        sample: named
            .into_iter()
            .take(sample)
            .map(|(_, n)| n.to_string())
            .collect(),
        unresolved: zone.unresolved,
        tier_zero,
        population_percent: if population == 0 {
            0.0
        } else {
            100.0 * inside as f64 / population as f64
        },
    }
}

/// What a zone member pattern matches in a run's objects: the zone
/// wizard's preview and `pathwarden zones add`/`edit`, in the same words.
/// `already` counts the matches that are Tier Zero, which a zone leaves
/// out; the sentences are [`pattern_detail`], [`pattern_more`] and
/// [`pattern_broad_words`] (the headline is [`PatternPreview::headline`]).
pub fn pattern_preview(g: &AdGraph, pattern: &str) -> PatternPreview {
    crate::tierzero::preview(g, pattern, &[])
}

/// After the headline: how much of what a pattern matches joins the zone.
pub fn pattern_detail(p: &PatternPreview) -> String {
    let num = crate::text::num;
    let joins = |n: usize| match n {
        1 => "1 joins the zone".to_string(),
        n => format!("{} join the zone", num(n)),
    };
    match (p.matched, p.already) {
        (0, _) => "It will apply when matching objects appear.".to_string(),
        (1, 1) => "It is Tier Zero, so it is left out.".to_string(),
        (1, _) => "It isn't Tier Zero, so it joins the zone.".to_string(),
        (2, 0) => "Neither of them is Tier Zero, so both join the zone.".to_string(),
        (2, 2) => "Both of them are Tier Zero, so neither joins the zone.".to_string(),
        (n, 0) => format!(
            "None of them is Tier Zero, so all {} join the zone.",
            num(n)
        ),
        (n, a) if a == n => "All of them are Tier Zero, so none joins the zone.".into(),
        (_, 1) => format!(
            "One of them is Tier Zero and is left out, so {}.",
            joins(p.adds())
        ),
        (_, a) => format!(
            "{} of them are Tier Zero and are left out, so {}.",
            num(a),
            joins(p.adds())
        ),
    }
}

/// Under the objects: how many are shown, and that new matches join too.
/// Empty when it matches nothing.
pub fn pattern_more(p: &PatternPreview) -> String {
    let later = "New objects that match join the zone at every analysis.";
    match p.matched {
        0 => String::new(),
        m if p.samples.len() < m => format!(
            "Showing {} of {}. {later}",
            crate::text::num(p.samples.len()),
            crate::text::num(m)
        ),
        _ => later.to_string(),
    }
}

/// When [`PatternPreview::too_broad`] (more than a tenth of the run's
/// objects): how much it matches, and why that is a problem. The question
/// that follows is the caller's.
pub fn pattern_broad_words(p: &PatternPreview) -> (String, String) {
    let (head, _) = p.broad_words();
    (
        head,
        "With that much in one zone, Pathwarden can't show which paths matter most.".to_string(),
    )
}

#[cfg(test)]
mod pattern_tests {
    use super::*;
    use crate::{load, LoadOptions};

    fn forest() -> AdGraph {
        let dir =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/forest");
        load(&[dir], &LoadOptions::default()).unwrap().0
    }

    fn zone(members: &[&str]) -> ZoneConfig {
        ZoneConfig {
            name: "Z".into(),
            members: members.iter().map(|m| m.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_member_pattern_matches_by_name_and_leaves_tier_zero_out() {
        let g = forest();
        let pattern = "*admin*@*";
        let p = pattern_preview(&g, pattern);
        assert!(p.matched >= 3 && p.already >= 1 && p.adds() >= 1, "{p:?}");
        let z = resolve(&g, &[zone(&[pattern])]).pop().unwrap();
        // Exactly what the pattern matches outside Tier Zero, nothing else.
        assert_eq!(z.members.len(), p.adds(), "{z:?}");
        assert!(z.unresolved.is_empty());
        assert!(z
            .members
            .iter()
            .all(|&ix| !g.node(ix).tier_zero && pattern_matches(pattern, g.node(ix))));
        // Matched in any case.
        let upper = resolve(&g, &[zone(&["*ADMIN*@*"])]).pop().unwrap();
        assert_eq!(upper.members, z.members);
        // The preview counts the same.
        let pv = preview(&g, &zone(&[pattern]), PREVIEW_SAMPLE);
        assert_eq!(pv.total, p.adds());
    }

    #[test]
    fn a_pattern_that_matches_nothing_or_only_tier_zero_says_so() {
        let g = forest();
        let none = preview(&g, &zone(&["NOPE-*"]), PREVIEW_SAMPLE);
        assert_eq!(none.total, 0);
        assert_eq!(none.unresolved, ["member NOPE-*"]);
        let w = none.warnings("the latest run");
        assert_eq!(
            w,
            ["Nothing in the latest run matches the pattern NOPE-* yet. It will apply when matching objects appear."]
        );
        // ADMINISTRATOR@ and the Domain Admins are all Tier Zero.
        let t0 = preview(&g, &zone(&["DOMAIN ADMINS@*"]), PREVIEW_SAMPLE);
        assert_eq!(t0.total, 0);
        assert_eq!(t0.tier_zero, ["DOMAIN ADMINS@*"]);
        assert_eq!(
            t0.warnings("the latest run"),
            ["Everything DOMAIN ADMINS@* matches is Tier Zero, so it is left out."]
        );
    }

    #[test]
    fn pattern_words_say_what_joins_the_zone() {
        let p = |matched, already| PatternPreview {
            pattern: "X*".into(),
            matched,
            already,
            objects: 100,
            samples: Vec::new(),
        };
        assert_eq!(
            pattern_detail(&p(2, 0)),
            "Neither of them is Tier Zero, so both join the zone."
        );
        assert_eq!(
            pattern_detail(&p(3, 2)),
            "2 of them are Tier Zero and are left out, so 1 joins the zone."
        );
        assert_eq!(
            pattern_detail(&p(5, 1)),
            "One of them is Tier Zero and is left out, so 4 join the zone."
        );
        assert_eq!(
            pattern_detail(&p(1, 1)),
            "It is Tier Zero, so it is left out."
        );
        assert_eq!(pattern_more(&p(0, 0)), "");
        assert_eq!(
            pattern_more(&p(3, 0)),
            "Showing 0 of 3. New objects that match join the zone at every analysis."
        );
        let broad = p(11, 0);
        assert!(broad.too_broad());
        let (head, why) = pattern_broad_words(&broad);
        assert_eq!(
            head,
            "This pattern matches 11 of the 100 objects in the latest run."
        );
        assert!(why.contains("one zone"));
    }
}
