//! Tier Zero: objects whose compromise means compromise of the domain or forest.
//! Every attack path analysis is "who outside Tier Zero can reach it".

use std::collections::VecDeque;

use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use petgraph::Direction;

use crate::graph::AdGraph;
use crate::model::{EdgeKind, Node, NodeKind};
use crate::object_index::{is_pattern, pattern_matches};
use crate::{mgmt, sid};

/// Marks Tier Zero objects. `extra` holds object IDs or names the organization
/// also treats as Tier Zero (PAM servers, backup systems, Entra Connect, ...),
/// and name patterns: an entry with `*` or `?` makes every collected object
/// whose name or distinguished name matches it Tier Zero
/// ([`crate::object_index::glob_match`]).
///
/// OpenGraph data never makes anything Tier Zero (the one exception is the
/// Entra side of AzureHound data, see [`crate::entra`]): objects only an OpenGraph
/// file has are Tier Zero only when configured, and edges an OpenGraph file
/// added (even native kinds a pack accepts) don't propagate it.
pub fn mark(g: &mut AdGraph, extra: &[String]) {
    mark_with(g, extra, &[]);
}

/// The configured Tier Zero entries (IDs, names or patterns, as [`mark`]
/// matches them) that match no object in the graph: usually a typo, which
/// would otherwise leave Tier Zero silently unchanged.
pub fn unmatched(g: &AdGraph, extra: &[String]) -> Vec<String> {
    extra
        .iter()
        .filter(|e| {
            if acts_as_pattern(g, e) {
                return !g.nodes().any(|(_, n)| pattern_matches(e, n));
            }
            let e = e.trim().to_ascii_uppercase();
            !g.nodes().any(|(_, n)| n.id == e || n.name == e)
        })
        .cloned()
        .collect()
}

/// Whether `entry` is an object's own ID or name in `g` (case aside).
fn names_an_object(g: &AdGraph, entry: &str) -> bool {
    let e = entry.trim().to_ascii_uppercase();
    g.lookup(&e).is_some() || g.nodes().any(|(_, n)| !n.placeholder && n.name == e)
}

/// Whether Tier Zero entry `entry` is a pattern in `g`: it has `*` or `?`,
/// and isn't an object's exact ID or name there. A name with `*` or `?`
/// in it, written before patterns (format 1), keeps meaning that object.
pub fn acts_as_pattern(g: &AdGraph, entry: &str) -> bool {
    is_pattern(entry) && !names_an_object(g, entry)
}

/// What a Tier Zero entry that is a pattern makes an object's reason.
pub fn pattern_reason(pattern: &str) -> String {
    format!("{PATTERN_REASON}{}", pattern.trim())
}

/// The reason of an object configured as Tier Zero by its ID or name.
pub const CONFIGURED_REASON: &str = "Configured as Tier Zero";

const PATTERN_REASON: &str = "Matches the Tier Zero pattern ";

/// The pattern a [`pattern_reason`] names, if `reason` is one.
pub fn pattern_of_reason(reason: &str) -> Option<&str> {
    reason
        .strip_prefix(PATTERN_REASON)
        .filter(|p| is_pattern(p))
}

/// [`mark`], except that the management planes named in `not_planes` (IDs
/// or names) are not made Tier Zero: systems the organization has checked
/// and found not to manage Tier Zero after all.
pub fn mark_with(g: &mut AdGraph, extra: &[String], not_planes: &[String]) {
    let upper = |list: &[String]| -> Vec<String> {
        list.iter().map(|e| e.trim().to_ascii_uppercase()).collect()
    };
    let (patterns, extra): (Vec<String>, Vec<String>) = upper(extra)
        .into_iter()
        .partition(|e| acts_as_pattern(g, e));
    let not_planes = upper(not_planes);
    let seeds: Vec<(NodeIndex, String)> = g
        .nodes()
        .filter_map(|(ix, n)| Some((ix, seed_reason(n, &extra, &patterns)?)))
        .collect();
    for (ix, reason) in seeds {
        set(g, ix, reason);
    }

    // Whoever controls a CA's server holds its private key and can forge any
    // certificate (golden certificate).
    let ca_hosts: Vec<(NodeIndex, String)> = g
        .inner()
        .edge_references()
        .filter(|e| *e.weight() == EdgeKind::HostsCaService && !g.node(e.source()).tier_zero)
        .filter(|e| g.edge_origin(e.id()).is_none())
        .map(|e| {
            (
                e.source(),
                format!("Hosts Enterprise CA {}", g.node(e.target()).name),
            )
        })
        .collect();
    for (ix, reason) in ca_hosts {
        set(g, ix, reason);
    }

    // Management planes: systems that control Tier Zero from outside the
    // directory's permissions (Entra Connect, Seamless SSO, the SCOM server
    // of a DC, ...), then anything else that manages a Tier Zero host.
    let excluded = |n: &Node| not_planes.iter().any(|e| *e == n.id || *e == n.name);
    // A group that administers management servers (ADSyncAdmins) is Tier
    // Zero only while one of those servers is, so it waits for them.
    let (groups, detections): (Vec<mgmt::Detection>, Vec<mgmt::Detection>) = mgmt::detect(g)
        .into_iter()
        .filter(|d| d.tier_zero.is_some())
        .partition(|d| d.role == mgmt::Role::Group && !d.manages.is_empty());
    let mut planes: Vec<(NodeIndex, String)> = detections
        .into_iter()
        .filter_map(|d| Some((d.object, d.tier_zero?)))
        .collect();
    planes.extend(
        g.inner()
            .edge_references()
            .filter(|e| *e.weight() == EdgeKind::ManagesHost && g.node(e.target()).tier_zero)
            .filter(|e| g.edge_origin(e.id()).is_none())
            .map(|e| {
                (
                    e.source(),
                    format!("manages Tier Zero host {}", g.node(e.target()).name),
                )
            }),
    );
    for (ix, reason) in planes {
        let n = g.node(ix);
        if !n.tier_zero && !n.og_created() && !excluded(n) {
            set(g, ix, format!("{}{reason}", mgmt::REASON_PREFIX));
        }
    }
    for d in groups {
        let n = g.node(d.object);
        if n.tier_zero || n.og_created() || excluded(n) {
            continue;
        }
        if d.manages.iter().any(|&s| g.node(s).tier_zero) {
            let reason = d.tier_zero.unwrap_or_default();
            set(g, d.object, format!("{}{reason}", mgmt::REASON_PREFIX));
        }
    }

    // Group Policy linked to a Tier Zero domain or OU applies code to Tier Zero.
    let gpos: Vec<(NodeIndex, String)> = g
        .nodes()
        .filter(|(_, n)| n.kind == NodeKind::Gpo && !n.tier_zero)
        .filter_map(|(ix, _)| {
            g.inner()
                .edges_directed(ix, Direction::Outgoing)
                .find(|e| {
                    *e.weight() == EdgeKind::GpLink
                        && g.node(e.target()).tier_zero
                        && g.edge_origin(e.id()).is_none()
                })
                .map(|e| {
                    (
                        ix,
                        format!("GPO linked to Tier Zero {}", g.node(e.target()).name),
                    )
                })
        })
        .collect();
    for (ix, reason) in gpos {
        set(g, ix, reason);
    }

    // Entra ID: the tenant, the Tier Zero roles and their holders (AzureHound
    // data; never an AD object).
    crate::entra::mark_tier_zero(g);

    // Members of Tier Zero groups are Tier Zero, however deeply nested. Broad
    // groups (Domain Users, Authenticated Users, ...) are the exception: if one is
    // nested into Tier Zero, that is the finding, not a reason to call every user
    // Tier Zero and hide the exposure.
    let mut queue: VecDeque<NodeIndex> = g
        .nodes()
        .filter(|(_, n)| n.tier_zero)
        .map(|(ix, _)| ix)
        .collect();
    while let Some(v) = queue.pop_front() {
        let group = g.node(v).name.clone();
        let members: Vec<NodeIndex> = g
            .inner()
            .edges_directed(v, Direction::Incoming)
            .filter(|e| *e.weight() == EdgeKind::MemberOf && !g.node(e.source()).tier_zero)
            .filter(|e| g.edge_origin(e.id()).is_none())
            .filter(|e| !sid::is_broad_group(&g.node(e.source()).id))
            .map(|e| e.source())
            .collect();
        for m in members {
            if !g.node(m).tier_zero {
                set(g, m, format!("Member of {group}"));
                queue.push_back(m);
            }
        }
    }
}

fn seed_reason(n: &Node, extra: &[String], patterns: &[String]) -> Option<String> {
    let configured = || {
        if extra.iter().any(|e| *e == n.id || *e == n.name) {
            return Some(CONFIGURED_REASON.to_string());
        }
        patterns
            .iter()
            .find(|p| pattern_matches(p, n))
            .map(|p| pattern_reason(p))
    };
    if n.og_created() {
        return configured();
    }
    let reason = match n.kind {
        NodeKind::Domain => Some("Domain object".to_string()),
        NodeKind::EnterpriseCa | NodeKind::RootCa | NodeKind::AiaCa | NodeKind::NtAuthStore => {
            Some("AD CS trust anchor".to_string())
        }
        NodeKind::Computer if n.is_dc => Some("Domain controller".to_string()),
        NodeKind::Ou if n.name.starts_with("DOMAIN CONTROLLERS@") => {
            Some("Domain Controllers OU".to_string())
        }
        NodeKind::Container
            if n.props
                .distinguishedname
                .as_deref()
                .is_some_and(|dn| dn.starts_with("CN=ADMINSDHOLDER,CN=SYSTEM,")) =>
        {
            Some("AdminSDHolder".to_string())
        }
        _ => sid::tier_zero_reason(&n.id).map(str::to_string),
    };
    reason.or_else(configured)
}

fn set(g: &mut AdGraph, ix: NodeIndex, reason: String) {
    let n = g.node_mut(ix);
    n.tier_zero = true;
    n.tier_zero_reason = Some(reason);
}

/// At most this many objects are shown in a pattern's preview.
pub const PREVIEW_SAMPLES: usize = 20;

/// What the app and `pathwarden config tier-zero add` say when there is no
/// run to preview a pattern against.
pub const NO_RUN_TO_PREVIEW: &str = "There is no run yet to preview this pattern against. \
It will apply from the first analysis.";

/// What a Tier Zero pattern matches in a run's objects: the Settings
/// page's preview and `pathwarden config tier-zero add`, in the same words.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PatternPreview {
    pub pattern: String,
    /// The run's objects the pattern matches.
    pub matched: usize,
    /// Of those, the ones that are Tier Zero already: built in, or by the
    /// other additions.
    pub already: usize,
    /// The run's objects (placeholders left out), of every kind.
    pub objects: usize,
    /// Up to [`PREVIEW_SAMPLES`] of the matches, the ones new to Tier Zero
    /// first.
    pub samples: Vec<PreviewObject>,
}

/// One object of a [`PatternPreview`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct PreviewObject {
    pub kind: String,
    pub name: String,
    pub dn: Option<String>,
    pub already: bool,
}

/// What `pattern` matches among `g`'s objects; `configured` is the Tier
/// Zero additions already saved (IDs, names and other patterns), whose
/// objects count as Tier Zero already.
pub fn preview(g: &AdGraph, pattern: &str, configured: &[String]) -> PatternPreview {
    let pattern = pattern.trim();
    let upper = |e: &String| e.trim().to_ascii_uppercase();
    let (others, exact): (Vec<String>, Vec<String>) = configured
        .iter()
        .map(upper)
        .filter(|e| !e.eq_ignore_ascii_case(pattern))
        .partition(|e| acts_as_pattern(g, e));
    let (mut objects, mut matched, mut already) = (0, 0, 0);
    // Every match is counted; only the first of each kind are kept to
    // show, so a broad pattern costs one pass and no more memory.
    let mut new: Vec<&Node> = Vec::new();
    let mut old: Vec<&Node> = Vec::new();
    for (_, n) in g.nodes() {
        if n.placeholder {
            continue;
        }
        // Every object counts toward the tenth; only users, computers and
        // groups are matched ([`pattern_matches`]).
        objects += 1;
        if pattern_matches(pattern, n) {
            matched += 1;
            let is_t0 = n.tier_zero
                || exact.iter().any(|e| *e == n.id || *e == n.name)
                || others.iter().any(|p| pattern_matches(p, n));
            let keep = if is_t0 {
                already += 1;
                &mut old
            } else {
                &mut new
            };
            if keep.len() < PREVIEW_SAMPLES {
                keep.push(n);
            }
        }
    }
    new.sort_by(|a, b| a.name.cmp(&b.name));
    old.sort_by(|a, b| a.name.cmp(&b.name));
    let samples = new
        .into_iter()
        .map(|n| (false, n))
        .chain(old.into_iter().map(|n| (true, n)))
        .take(PREVIEW_SAMPLES)
        .map(|(already, n)| PreviewObject {
            kind: n.kind.as_str().to_string(),
            name: n.name.clone(),
            dn: n.props.distinguishedname.clone(),
            already,
        })
        .collect();
    PatternPreview {
        pattern: pattern.to_string(),
        matched,
        already,
        objects,
        samples,
    }
}

/// How many of `g`'s objects each of `patterns` matches, in one pass over
/// them: the counts on the Settings page's pattern chips.
pub fn count_matches(g: &AdGraph, patterns: &[String]) -> Vec<usize> {
    let mut counts = vec![0; patterns.len()];
    for (_, n) in g.nodes().filter(|(_, n)| !n.placeholder) {
        for (c, p) in counts.iter_mut().zip(patterns) {
            if pattern_matches(p, n) {
                *c += 1;
            }
        }
    }
    counts
}

impl PatternPreview {
    /// The objects it makes Tier Zero that aren't yet.
    pub fn adds(&self) -> usize {
        self.matched - self.already
    }

    /// It matches more than a tenth of the run's objects: so much of the
    /// directory in Tier Zero hides the paths to it, so adding it is
    /// confirmed first.
    pub fn too_broad(&self) -> bool {
        self.matched > 0 && self.matched * 10 > self.objects
    }

    /// The first sentence: how much it matches.
    pub fn headline(&self) -> String {
        match self.matched {
            0 => "This pattern matches nothing in the latest run yet.".to_string(),
            n => format!(
                "This pattern matches {} in the latest run.",
                crate::text::count(n, "object", "objects")
            ),
        }
    }

    /// The second: how much of that is new to Tier Zero.
    pub fn detail(&self) -> String {
        let num = crate::text::num;
        match (self.matched, self.already) {
            (0, _) => "It will apply when matching objects appear.".to_string(),
            (1, 1) => "It is already Tier Zero, so the pattern adds nothing.".to_string(),
            (1, _) => "It isn't Tier Zero yet, so the pattern adds it.".to_string(),
            (2, 0) => "Neither of them is Tier Zero yet, so it adds both.".to_string(),
            (2, 2) => "Both of them are already Tier Zero, so it adds nothing.".to_string(),
            (n, 0) => format!("None of them is Tier Zero yet, so it adds all {}.", num(n)),
            (n, a) if a == n => "All of them are already Tier Zero, so it adds nothing.".into(),
            (_, 1) => format!(
                "One of them is already Tier Zero, so it adds {}.",
                num(self.adds())
            ),
            (_, a) => format!(
                "{} of them are already Tier Zero, so it adds {}.",
                num(a),
                num(self.adds())
            ),
        }
    }

    /// Under the objects: how many are shown, and that new matches are
    /// added too. Empty when it matches nothing.
    pub fn more(&self) -> String {
        let later = "New objects that match are added at every analysis.";
        match self.matched {
            0 => String::new(),
            m if self.samples.len() < m => format!(
                "Showing {} of {}. {later}",
                crate::text::num(self.samples.len()),
                crate::text::num(m)
            ),
            _ => later.to_string(),
        }
    }

    /// When [`PatternPreview::too_broad`]: how much it matches, and why
    /// that is a problem. The question that follows is the caller's.
    pub fn broad_words(&self) -> (String, String) {
        if self.matched >= self.objects {
            (
                format!(
                    "This pattern matches all {} in the latest run.",
                    crate::text::count(self.objects, "object", "objects")
                ),
                "If everything is Tier Zero, Pathwarden can't show which paths lead to it."
                    .to_string(),
            )
        } else {
            (
                format!(
                    "This pattern matches {} of the {} objects in the latest run.",
                    crate::text::num(self.matched),
                    crate::text::num(self.objects)
                ),
                "With that much in Tier Zero, Pathwarden can't show which paths lead to it."
                    .to_string(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{load, LoadOptions};

    fn forest() -> AdGraph {
        let dir =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/forest");
        load(&[dir], &LoadOptions::default()).unwrap().0
    }

    #[test]
    fn previews_count_what_is_new_to_tier_zero() {
        let g = forest();
        // ADMINISTRATOR (built in), DA_ALICE (a member of Domain Admins),
        // OLD_ADMIN, and the child domain's ADMINISTRATOR.
        let p = preview(&g, "*admin*@*", &[]);
        assert!(p.matched >= 3, "{p:?}");
        assert!(p.already >= 1 && p.already < p.matched, "{p:?}");
        assert_eq!(p.adds(), p.matched - p.already);
        // New ones first.
        let firsts: Vec<bool> = p.samples.iter().map(|s| s.already).collect();
        let mut sorted = firsts.clone();
        sorted.sort();
        assert_eq!(firsts, sorted);
        assert!(p.samples.iter().all(|s| !s.kind.is_empty()));
        assert!(p
            .more()
            .ends_with("New objects that match are added at every analysis."));
        // The other additions count as Tier Zero already.
        let with = preview(&g, "*admin*@*", &["OLD_ADMIN@CONTOSO.LOCAL".into()]);
        assert_eq!(with.already, p.already + 1);
        let by_pattern = preview(&g, "*admin*@*", &["OLD_*".into(), "*ADMIN*@*".into()]);
        assert_eq!(by_pattern.already, p.already + 1, "itself never counts");
        // Nothing.
        let none = preview(&g, "T0-*", &[]);
        assert_eq!((none.matched, none.already, none.samples.len()), (0, 0, 0));
        assert_eq!(
            format!("{} {}", none.headline(), none.detail()),
            "This pattern matches nothing in the latest run yet. It will apply when matching \
             objects appear."
        );
        assert_eq!(none.more(), "");
        assert!(!none.too_broad());
        // Everything.
        let all = preview(&g, "*", &[]);
        assert!(
            all.matched < all.objects,
            "users, computers and groups only"
        );
        assert!(all.too_broad());
        assert_eq!(all.samples.len(), PREVIEW_SAMPLES);
        let (head, why) = all.broad_words();
        assert_eq!(
            head,
            format!(
                "This pattern matches {} of the {} objects in the latest run.",
                all.matched, all.objects
            )
        );
        assert!(why.starts_with("With that much in Tier Zero"));
        assert!(all
            .more()
            .starts_with(&format!("Showing 20 of {}.", all.matched)));
    }

    /// A name with `*` in it, written before patterns: still that object
    /// when an object has that exact name; a pattern otherwise.
    #[test]
    fn literal_names_with_wildcards_stay_exact() {
        let mut g = forest();
        let bob = g.lookup("S-1-5-21-1000-1000-1000-1105").unwrap_or_else(|| {
            g.nodes()
                .find(|(_, n)| n.name == "BOB@CONTOSO.LOCAL")
                .unwrap()
                .0
        });
        g.node_mut(bob).name = "BOB*@CONTOSO.LOCAL".into();
        assert!(!acts_as_pattern(&g, "bob*@contoso.local"));
        assert!(acts_as_pattern(&g, "BOB*"));
        mark(&mut g, &["BOB*@CONTOSO.LOCAL".into()]);
        let exact = &g;
        let t0: Vec<&str> = exact
            .nodes()
            .filter(|(_, n)| n.tier_zero_reason.as_deref() == Some(CONFIGURED_REASON))
            .map(|(_, n)| n.name.as_str())
            .collect();
        assert_eq!(t0, ["BOB*@CONTOSO.LOCAL"]);
        assert!(unmatched(exact, &["BOB*@CONTOSO.LOCAL".into()]).is_empty());
    }

    #[test]
    fn counts_match_in_one_pass() {
        let g = forest();
        let pats = ["SVC_*".to_string(), "T0-*".to_string(), "*".to_string()];
        let counts = count_matches(&g, &pats);
        assert_eq!(counts[0], 2);
        assert_eq!(counts[1], 0);
        assert_eq!(counts[2], preview(&g, "*", &[]).matched);
    }

    #[test]
    fn preview_words_read_as_sentences() {
        let p = |matched, already, objects| PatternPreview {
            pattern: "X*".into(),
            matched,
            already,
            objects,
            samples: Vec::new(),
        };
        assert_eq!(
            p(1, 0, 100).headline(),
            "This pattern matches 1 object in the latest run."
        );
        assert_eq!(
            p(1, 0, 100).detail(),
            "It isn't Tier Zero yet, so the pattern adds it."
        );
        assert_eq!(
            p(1, 1, 100).detail(),
            "It is already Tier Zero, so the pattern adds nothing."
        );
        assert_eq!(
            p(10, 7, 100).detail(),
            "7 of them are already Tier Zero, so it adds 3."
        );
        assert_eq!(
            p(10, 1, 100).detail(),
            "One of them is already Tier Zero, so it adds 9."
        );
        assert_eq!(
            p(4, 0, 100).detail(),
            "None of them is Tier Zero yet, so it adds all 4."
        );
        assert_eq!(
            p(4, 4, 100).detail(),
            "All of them are already Tier Zero, so it adds nothing."
        );
        assert_eq!(
            p(2, 0, 100).detail(),
            "Neither of them is Tier Zero yet, so it adds both."
        );
        assert_eq!(
            p(2, 2, 100).detail(),
            "Both of them are already Tier Zero, so it adds nothing."
        );
        // More than a tenth: confirmed first.
        assert!(!p(10, 0, 100).too_broad());
        assert!(p(11, 0, 100).too_broad());
        assert_eq!(
            p(120, 0, 211).broad_words().0,
            "This pattern matches 120 of the 211 objects in the latest run."
        );
        assert_eq!(
            p(3, 0, 3).broad_words().0,
            "This pattern matches all 3 objects in the latest run."
        );
        let mut shown = p(3, 0, 3);
        shown.samples = vec![
            PreviewObject {
                kind: "User".into(),
                name: "X1".into(),
                dn: None,
                already: false,
            };
            3
        ];
        assert_eq!(
            shown.more(),
            "New objects that match are added at every analysis."
        );
    }
}
