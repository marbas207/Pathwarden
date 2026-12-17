//! The Collect wizard's Trusted domains step, and `pathwarden collect
//! --trusted`: the domain's trusts, read from its own directory just now
//! (the connection check's [`ConnectionCheck::trusts`]), offered by
//! [`pathwarden_core::forest::trusted_in_directory`] with the rules a run's
//! forest map follows. The step then signs in to each domain it would tick,
//! so the page can say which ones work before anything is collected.
//!
//! An earlier run of the domain on this computer ([`super::trusted_for`])
//! only says which domains were chosen last time and which trusts are new.

use pathwarden_collect::{CollectRequest, ConnectionCheck, ConnectionError, Problem};
use pathwarden_core::forest::{trusted_in_directory, Pick, TrustedDomain};
use serde::Serialize;

use crate::workspace::{RunSummary, Workspace};

/// What runs the step's connection checks, as
/// [`pathwarden_collect::test_domains_then`] does: the domain itself once
/// (reading its trusts when asked), then the trusted domains the given
/// function picks from that check. [`live_checks`], or a stand-in in tests.
pub type TrustChecks = fn(
    &CollectRequest,
    bool,
    &dyn Fn(&ConnectionCheck) -> Vec<String>,
) -> Vec<(String, anyhow::Result<ConnectionCheck>)>;

/// Trusted domains signed in to at once.
const SIGN_IN_WORKERS: usize = 4;
/// How long the step waits for its sign-ins in all.
const SIGN_IN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// The step's checks against the domain controllers: at most
/// [`SIGN_IN_WORKERS`] trusted domains at a time, for a minute at most.
pub fn live_checks(
    req: &CollectRequest,
    read_trusts: bool,
    pick: &dyn Fn(&ConnectionCheck) -> Vec<String>,
) -> Vec<(String, anyhow::Result<ConnectionCheck>)> {
    pathwarden_collect::test_domains_then(req, read_trusts, pick, SIGN_IN_WORKERS, SIGN_IN_DEADLINE)
}

/// What the step says when more domains could be ticked than one run
/// collects.
pub fn over_cap_words(could: usize) -> String {
    let max = super::MAX_TRUSTED;
    format!(
        "Pathwarden ticked the first {max} of the {could} domains it could, because one run \
         collects at most {max} trusted domains."
    )
}

/// The line under a domain the account may not be allowed into.
pub const MAYBE_LINE: &str =
    "Your account may not be allowed to sign in here. Tick it and Pathwarden will try.";

/// The line under a domain Pathwarden signed in to.
pub fn signed_in_line(server: Option<&str>) -> String {
    match server {
        Some(s) => format!("Pathwarden signed in through {s}."),
        None => "Pathwarden signed in.".into(),
    }
}

/// What the step says when the domain's trusts couldn't be read.
pub fn unread_words(domain: &str, why: &str) -> String {
    format!(
        "Pathwarden couldn't read this domain's trusts, so it will collect only {domain}. {why}"
    )
}

/// Why the trusts weren't read in a build without the built-in collector.
pub const NO_READER: &str =
    "This version of Pathwarden doesn't include the built-in collector, which reads them.";

/// One trusted domain as the step shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Offered {
    pub name: String,
    pub chip: String,
    pub pick: Pick,
    /// The sentence under it: how the sign-in went, that the account may
    /// not be allowed in, or why it can't be collected.
    pub line: Option<String>,
    /// Whether Pathwarden signed in to it; `None` when it didn't try.
    pub signed_in: Option<bool>,
    /// The technical detail behind a sign-in that failed.
    pub detail: Option<String>,
    pub ticked: bool,
    /// The last run of the domain didn't know this trust.
    pub new: bool,
}

/// The last run of the domain on this computer: the domains its forest
/// map had, and the trusted domains it collected (chosen then).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LastRun {
    pub known: Vec<String>,
    pub chosen: Vec<String>,
}

impl LastRun {
    fn knows(&self, name: &str) -> bool {
        self.known.iter().any(|k| k.eq_ignore_ascii_case(name))
    }

    fn chose(&self, name: &str) -> bool {
        self.chosen.iter().any(|k| k.eq_ignore_ascii_case(name))
    }
}

/// The last run of `domain` among `runs` (newest first) that kept its
/// forest map, as [`super::trusted_for`] finds it.
pub fn last_run(ws: &Workspace, runs: &[RunSummary], domain: &str) -> Option<LastRun> {
    let from = super::trusted_for(ws, runs, domain)?;
    let chosen = runs
        .iter()
        .find(|r| r.id == from.run)
        .and_then(|r| r.collection.as_ref())
        .map(|c| c.domains.iter().skip(1).map(|d| d.domain.clone()).collect())
        .unwrap_or_default();
    Some(LastRun {
        known: from.domains.into_iter().map(|d| d.name).collect(),
        chosen,
    })
}

/// What the step shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustsAnswer {
    /// The domain, lower case, as the page names it.
    pub domain: String,
    /// The domain controller that answered.
    pub server: Option<String>,
    /// Why the trusts couldn't be read, as the step says it.
    pub unread: Option<String>,
    /// An earlier run of the domain is on this computer.
    pub again: bool,
    /// More could be ticked than one run collects: said in a sentence.
    pub note: Option<String>,
    pub domains: Vec<Offered>,
}

impl TrustsAnswer {
    /// The domains a request may tick: every one that isn't off.
    pub fn offered_names(&self) -> Vec<String> {
        self.domains
            .iter()
            .filter(|d| d.pick != Pick::Off)
            .map(|d| d.name.to_ascii_lowercase())
            .collect()
    }

    /// The ticked domains.
    pub fn ticked(&self) -> Vec<String> {
        self.domains
            .iter()
            .filter(|d| d.ticked)
            .map(|d| d.name.to_ascii_lowercase())
            .collect()
    }
}

/// The step's rows for `list`, before any sign-in.
fn rows(list: Vec<TrustedDomain>, last: Option<&LastRun>) -> Vec<Offered> {
    list.into_iter()
        .map(|t| Offered {
            line: match t.pick {
                Pick::On => None,
                Pick::Maybe => Some(MAYBE_LINE.into()),
                Pick::Off => t.why.clone(),
            },
            new: last.is_some_and(|l| !l.knows(&t.name)),
            name: t.name,
            chip: t.chip,
            pick: t.pick,
            signed_in: None,
            detail: None,
            ticked: false,
        })
        .collect()
}

/// Whether `name` is among `names` (any case).
fn among(names: &[String], name: &str) -> bool {
    names
        .iter()
        .any(|n| n.trim_end_matches('.').eq_ignore_ascii_case(name))
}

/// The domains to sign in to: the ones ticked by default, and the ones to
/// tick again that are still offered (`keep`, else the ones chosen last
/// time).
fn to_sign_in(rows: &[Offered], last: Option<&LastRun>, keep: Option<&[String]>) -> Vec<String> {
    rows.iter()
        .filter(|r| {
            r.pick == Pick::On
                || (r.pick == Pick::Maybe
                    && match keep {
                        Some(k) => among(k, &r.name),
                        None => last.is_some_and(|l| l.chose(&r.name)),
                    })
        })
        .map(|r| r.name.clone())
        .collect()
}

/// A sign-in's outcome for a row: whether it worked, its line, and the
/// detail behind a failure.
pub fn sign_in_outcome(r: &anyhow::Result<ConnectionCheck>) -> (bool, String, Option<String>) {
    match r {
        Ok(c) => (true, signed_in_line(c.server.as_deref()), None),
        Err(e) => {
            let (line, detail) = sign_in_failed(e);
            (false, line, Some(detail).filter(|d| !d.is_empty()))
        }
    }
}

/// Why Pathwarden couldn't sign in to a trusted domain, in a sentence,
/// and the detail behind it.
pub fn sign_in_failed(e: &anyhow::Error) -> (String, String) {
    let (short, detail) = pathwarden_collect::short_reason(e);
    let problem = match e.downcast_ref::<ConnectionError>() {
        Some(ce) => ce.problem,
        None => Problem::classify(&format!("{e:#}")),
    };
    let line = match problem {
        Problem::Dns | Problem::NotLocated => {
            "Pathwarden couldn't find a domain controller of this domain.".to_string()
        }
        Problem::Refused | Problem::Unreachable | Problem::Timeout | Problem::Stalled => {
            "Pathwarden couldn't reach a domain controller of this domain.".to_string()
        }
        Problem::Credentials | Problem::Kerberos => {
            "The domain controller refused the sign-in.".to_string()
        }
        Problem::WrongDomain => {
            "A domain controller of another domain answered, so Pathwarden stopped.".to_string()
        }
        Problem::CertificateUntrusted
        | Problem::CertificateName
        | Problem::CertificateExpired
        | Problem::Tls => {
            "Pathwarden didn't accept the domain controller's certificate.".to_string()
        }
        Problem::SigningRequired => {
            "The domain controller requires LDAP signing, which needs LDAPS.".to_string()
        }
        Problem::NoTicket => {
            "Kerberos didn't work, so Pathwarden couldn't sign in here.".to_string()
        }
        // Already a sentence ("The first domain gave no Kerberos ticket.").
        Problem::Settings => short,
        Problem::NoBuiltin | Problem::Other => "Pathwarden couldn't sign in here.".to_string(),
    };
    (line, detail)
}

/// Fills in the sign-ins' outcomes (`results`: trusted domain, check).
fn apply(rows: &mut [Offered], results: &[(String, anyhow::Result<ConnectionCheck>)]) {
    for (name, r) in results {
        let Some(row) = rows.iter_mut().find(|o| o.name.eq_ignore_ascii_case(name)) else {
            continue;
        };
        let (ok, line, detail) = sign_in_outcome(r);
        row.signed_in = Some(ok);
        row.line = Some(line);
        row.detail = detail;
    }
}

/// Which rows are ticked: the ones the page had ticked (`keep`, when the
/// trusts are read again), else after an earlier run the ones chosen then,
/// else the ones ticked by default; each only when still offered and
/// Pathwarden signed in to it. Without sign-ins (the command line), the
/// ones ticked by default.
fn tick(rows: &mut [Offered], last: Option<&LastRun>, signed: bool, keep: Option<&[String]>) {
    for r in rows {
        let wanted = match (keep, last) {
            _ if !signed => r.pick == Pick::On,
            (Some(k), _) => among(k, &r.name),
            (None, Some(l)) => l.chose(&r.name),
            (None, None) => r.pick == Pick::On,
        };
        r.ticked = wanted && r.pick != Pick::Off && (!signed || r.signed_in == Some(true));
    }
}

/// The step's rows for the domain's own check: its trusts, or why they
/// couldn't be read.
fn rows_of(
    home: &ConnectionCheck,
    domain: &str,
    last: Option<&LastRun>,
) -> (Vec<Offered>, Option<String>) {
    match &home.trusts {
        Some(Ok(t)) => (rows(trusted_in_directory(t), last), None),
        Some(Err(why)) => (Vec::new(), Some(unread_words(domain, why))),
        None => (Vec::new(), Some(unread_words(domain, NO_READER))),
    }
}

/// Reads `req`'s domain's trusts with `checks` and, with `sign_in`, signs
/// in to the domains to tick, the domain itself once. `keep`: the domains
/// the page had ticked, when it reads them again (or a link's). The error
/// is the domain's own check's ([`pathwarden_collect::ConnectionError`]).
/// At most [`super::MAX_TRUSTED`] are ticked; [`TrustsAnswer::note`] says
/// when more could be.
pub fn read(
    req: &CollectRequest,
    checks: TrustChecks,
    last: Option<&LastRun>,
    sign_in: bool,
    keep: Option<&[String]>,
) -> anyhow::Result<TrustsAnswer> {
    let domain = req.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let pick = |home: &ConnectionCheck| -> Vec<String> {
        if !sign_in {
            return Vec::new();
        }
        let (list, _) = rows_of(home, &domain, last);
        to_sign_in(&list, last, keep)
    };
    let mut results = checks(req, true, &pick);
    if results.is_empty() {
        anyhow::bail!("the check gave no answer");
    }
    let home = results.remove(0).1?;
    let (mut list, unread) = rows_of(&home, &domain, last);
    apply(&mut list, &results);
    tick(&mut list, last, sign_in, keep);
    // One run collects at most so many: the first ones stay ticked.
    let could = list.iter().filter(|r| r.ticked).count();
    let mut note = None;
    if could > super::MAX_TRUSTED {
        for r in list
            .iter_mut()
            .filter(|r| r.ticked)
            .skip(super::MAX_TRUSTED)
        {
            r.ticked = false;
        }
        note = Some(over_cap_words(could));
    }
    Ok(TrustsAnswer {
        domain,
        server: home.server.clone(),
        unread,
        again: last.is_some(),
        note,
        domains: list,
    })
}

/// Signs in to the trusted domain `name` after `req`'s domain, as a run
/// does: whether it worked, its line, and the detail behind a failure.
pub fn sign_in_to(
    req: &CollectRequest,
    checks: TrustChecks,
    name: &str,
) -> (bool, String, Option<String>) {
    let one = |_: &ConnectionCheck| vec![name.to_string()];
    let mut results = checks(req, false, &one);
    match results.len() {
        0 => (false, "Pathwarden couldn't sign in here.".into(), None),
        1 => match results.remove(0).1 {
            // The domain itself failed first: why.
            Err(e) => sign_in_outcome(&Err(e)),
            Ok(_) => (false, "Pathwarden couldn't sign in here.".into(), None),
        },
        _ => sign_in_outcome(&results.remove(1).1),
    }
}

/// The command line's list ([`read`] without sign-ins): each domain with
/// its chip and what happens to it.
pub fn cli_lines(a: &TrustsAnswer) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(why) = &a.unread {
        out.push(why.clone());
        return out;
    }
    if a.domains.is_empty() {
        out.push(format!(
            "Pathwarden found no trusts on {} just now, so it will collect only {}.",
            a.domain, a.domain
        ));
        return out;
    }
    out.push(format!(
        "Pathwarden found these trusts on {} just now:",
        a.domain
    ));
    for d in &a.domains {
        let new = if d.new {
            " · New since your last run"
        } else {
            ""
        };
        out.push(format!(
            "  {}  {}{new}",
            d.name.to_ascii_lowercase(),
            d.chip
        ));
        let line = match d.pick {
            Pick::On if d.ticked => "Pathwarden collects it in this run.".to_string(),
            Pick::On => "Pathwarden leaves it out of this run.".to_string(),
            Pick::Maybe => "Your account may not be allowed to sign in there. Name it with \
                            --domain and Pathwarden will try."
                .to_string(),
            Pick::Off => d.line.clone().unwrap_or_default(),
        };
        out.push(format!("    {line}"));
    }
    out.extend(a.note.clone());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pathwarden_core::forest::DirectoryTrusts;
    use pathwarden_core::ingest::TrustInfo;

    fn record(target: &str, sid: &str, kind: &str, direction: &str, attrs: u64) -> TrustInfo {
        TrustInfo {
            source: "SEVENKINGDOMS.LOCAL".into(),
            target: target.into(),
            trust_type: kind.into(),
            direction: direction.into(),
            transitive: true,
            sid_filtering: false,
            selective_auth: Some(attrs & 0x10 != 0),
            source_sid: "S-1-5-21-1-1-1".into(),
            target_sid: sid.into(),
            trust_attributes: Some(attrs),
        }
    }

    /// GOAD's trusts: the child domain, and a forest trust to ESSOS whose
    /// own side isn't read.
    pub(crate) fn goad() -> DirectoryTrusts {
        DirectoryTrusts {
            domain: "SEVENKINGDOMS.LOCAL".into(),
            sid: "S-1-5-21-1-1-1".into(),
            forest: vec![
                "sevenkingdoms.local".into(),
                "north.sevenkingdoms.local".into(),
            ],
            records: vec![
                record(
                    "NORTH.SEVENKINGDOMS.LOCAL",
                    "S-1-5-21-2-2-2",
                    "ParentChild",
                    "Bidirectional",
                    0x20,
                ),
                record(
                    "ESSOS.LOCAL",
                    "S-1-5-21-3-3-3",
                    "Forest",
                    "Bidirectional",
                    0x8,
                ),
                record(
                    "BRAAVOS.LOCAL",
                    "S-1-5-21-4-4-4",
                    "External",
                    "Outbound",
                    0x4,
                ),
            ],
        }
    }

    fn req() -> CollectRequest {
        CollectRequest::new("sevenkingdoms.local", "connection-check")
    }

    fn ok(server: &str, trusts: Option<Result<DirectoryTrusts, String>>) -> ConnectionCheck {
        ConnectionCheck {
            server: Some(server.into()),
            trusts,
            ..ConnectionCheck::default()
        }
    }

    /// The domain reads GOAD's trusts; ESSOS refuses the sign-in.
    fn lab(
        req: &CollectRequest,
        _: bool,
        pick: &dyn Fn(&ConnectionCheck) -> Vec<String>,
    ) -> Vec<(String, anyhow::Result<ConnectionCheck>)> {
        let home = ok("kingslanding.sevenkingdoms.local", Some(Ok(goad())));
        let trusted = pick(&home);
        let mut out = vec![(req.domain.clone(), Ok(home))];
        for t in &trusted {
            let r = if t.eq_ignore_ascii_case("essos.local") {
                Err(ConnectionError::new("NTLM bind failed: rc=49 (invalidCredentials)").into())
            } else {
                Ok(ok(&format!("winterfell.{}", t.to_ascii_lowercase()), None))
            };
            out.push((t.clone(), r));
        }
        out
    }

    #[test]
    fn the_first_time_ticks_what_pathwarden_signed_in_to() {
        let a = read(&req(), lab, None, true, None).unwrap();
        assert!(!a.again && a.unread.is_none());
        assert_eq!(
            a.server.as_deref(),
            Some("kingslanding.sevenkingdoms.local")
        );
        let row = |n: &str| a.domains.iter().find(|d| d.name == n).unwrap().clone();
        let north = row("NORTH.SEVENKINGDOMS.LOCAL");
        assert_eq!(north.pick, Pick::On);
        assert!(north.ticked && north.signed_in == Some(true));
        assert_eq!(
            north.line.as_deref(),
            Some("Pathwarden signed in through winterfell.north.sevenkingdoms.local.")
        );
        let essos = row("ESSOS.LOCAL");
        assert_eq!(essos.pick, Pick::Maybe);
        assert_eq!((essos.ticked, essos.signed_in), (false, None));
        assert_eq!(essos.line.as_deref(), Some(MAYBE_LINE));
        let braavos = row("BRAAVOS.LOCAL");
        assert_eq!(braavos.pick, Pick::Off);
        assert_eq!(
            braavos.line.as_deref(),
            Some("This trust doesn't let accounts from your domain in.")
        );
        assert!(!a.domains.iter().any(|d| d.new));
        assert_eq!(
            a.offered_names(),
            ["north.sevenkingdoms.local", "essos.local"]
        );
        assert_eq!(a.ticked(), ["north.sevenkingdoms.local"]);
    }

    /// After an earlier run: its choices are ticked again where the
    /// sign-in works, and a trust it didn't know says so, unticked.
    #[test]
    fn the_second_time_ticks_last_times_choices() {
        let last = LastRun {
            known: vec!["NORTH.SEVENKINGDOMS.LOCAL".into(), "ESSOS.LOCAL".into()],
            chosen: vec!["NORTH.SEVENKINGDOMS.LOCAL".into(), "ESSOS.LOCAL".into()],
        };
        let a = read(&req(), lab, Some(&last), true, None).unwrap();
        assert!(a.again);
        let row = |n: &str| a.domains.iter().find(|d| d.name == n).unwrap().clone();
        assert!(row("NORTH.SEVENKINGDOMS.LOCAL").ticked);
        // Chosen last time and offered: signed in to, and it was refused.
        let essos = row("ESSOS.LOCAL");
        assert_eq!((essos.ticked, essos.signed_in), (false, Some(false)));
        assert_eq!(
            essos.line.as_deref(),
            Some("The domain controller refused the sign-in.")
        );
        assert!(essos.detail.as_deref().unwrap().contains("rc=49"));
        assert!(row("BRAAVOS.LOCAL").new);
        assert!(!row("ESSOS.LOCAL").new);
        // Not chosen last time: not ticked, though signed in to.
        let fresh = LastRun {
            known: vec![],
            chosen: vec![],
        };
        let a = read(&req(), lab, Some(&fresh), true, None).unwrap();
        let north = a
            .domains
            .iter()
            .find(|d| d.name.starts_with("NORTH"))
            .unwrap();
        assert!(north.new && !north.ticked && north.signed_in == Some(true));
    }

    #[test]
    fn trusts_that_couldnt_be_read_or_none_at_all() {
        fn unread(
            req: &CollectRequest,
            _: bool,
            _: &dyn Fn(&ConnectionCheck) -> Vec<String>,
        ) -> Vec<(String, anyhow::Result<ConnectionCheck>)> {
            vec![(
                req.domain.clone(),
                Ok(ok(
                    "kingslanding.sevenkingdoms.local",
                    Some(Err(
                        "The account isn't allowed to read the CN=System container.".into(),
                    )),
                )),
            )]
        }
        let a = read(&req(), unread, None, true, None).unwrap();
        assert!(a.domains.is_empty());
        assert_eq!(
            a.unread.as_deref(),
            Some(
                "Pathwarden couldn't read this domain's trusts, so it will collect only \
                 sevenkingdoms.local. The account isn't allowed to read the CN=System container."
            )
        );
        fn none(
            req: &CollectRequest,
            _: bool,
            _: &dyn Fn(&ConnectionCheck) -> Vec<String>,
        ) -> Vec<(String, anyhow::Result<ConnectionCheck>)> {
            let alone = DirectoryTrusts {
                domain: "SEVENKINGDOMS.LOCAL".into(),
                forest: vec!["sevenkingdoms.local".into()],
                ..DirectoryTrusts::default()
            };
            vec![(req.domain.clone(), Ok(ok("dc", Some(Ok(alone)))))]
        }
        let a = read(&req(), none, None, true, None).unwrap();
        assert!(a.domains.is_empty() && a.unread.is_none());
        assert_eq!(
            cli_lines(&a),
            ["Pathwarden found no trusts on sevenkingdoms.local just now, so it will collect only sevenkingdoms.local."]
        );
        // The domain itself failing is the error.
        fn refused(
            req: &CollectRequest,
            _: bool,
            _: &dyn Fn(&ConnectionCheck) -> Vec<String>,
        ) -> Vec<(String, anyhow::Result<ConnectionCheck>)> {
            vec![(
                req.domain.clone(),
                Err(ConnectionError::new("rc=49 (invalidCredentials)").into()),
            )]
        }
        let e = read(&req(), refused, None, true, None).unwrap_err();
        assert_eq!(
            e.downcast_ref::<ConnectionError>().unwrap().problem,
            Problem::Credentials
        );
    }

    #[test]
    fn one_domain_signed_in_to_on_its_own() {
        let (ok_, line, _) = sign_in_to(&req(), lab, "north.sevenkingdoms.local");
        assert!(ok_);
        assert_eq!(
            line,
            "Pathwarden signed in through winterfell.north.sevenkingdoms.local."
        );
        let (ok_, line, detail) = sign_in_to(&req(), lab, "essos.local");
        assert!(!ok_);
        assert_eq!(line, "The domain controller refused the sign-in.");
        assert!(detail.is_some());
    }

    /// Read again from the page: its own ticks are kept where the sign-in
    /// works, a Maybe one included, whatever the last run chose.
    #[test]
    fn the_pages_ticks_are_kept_when_read_again() {
        let keep = vec!["essos.local".to_string()];
        let a = read(&req(), lab, None, true, Some(&keep)).unwrap();
        // ESSOS was signed in to (and refused); NORTH is not ticked.
        let essos = a.domains.iter().find(|d| d.name == "ESSOS.LOCAL").unwrap();
        assert_eq!(essos.signed_in, Some(false));
        assert!(a.ticked().is_empty());
        let keep = vec!["north.sevenkingdoms.local".to_string()];
        let a = read(&req(), lab, None, true, Some(&keep)).unwrap();
        assert_eq!(a.ticked(), ["north.sevenkingdoms.local"]);
    }

    static HOME_CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Every sign-in works; a forest of 60 child domains besides GOAD's.
    fn welcoming(
        req: &CollectRequest,
        read: bool,
        pick: &dyn Fn(&ConnectionCheck) -> Vec<String>,
    ) -> Vec<(String, anyhow::Result<ConnectionCheck>)> {
        // Only sevenkingdoms.local's checks count: the other test that uses
        // this stub reads big.sevenkingdoms.local at the same time.
        if req.domain.eq_ignore_ascii_case("sevenkingdoms.local") {
            HOME_CHECKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let mut t = goad();
        if req.domain.starts_with("big.") {
            t.forest = (0..60)
                .map(|i| format!("c{i:02}.sevenkingdoms.local"))
                .collect();
        }
        let home = ok("kingslanding.sevenkingdoms.local", read.then_some(Ok(t)));
        let trusted = pick(&home);
        let mut out = vec![(req.domain.clone(), Ok(home))];
        for n in trusted {
            out.push((
                n.clone(),
                Ok(ok(&format!("dc.{}", n.to_ascii_lowercase()), None)),
            ));
        }
        out
    }

    /// A run's "Collect them" link names a domain across a forest trust:
    /// the read can only offer it as Maybe, so it is signed in to, and
    /// ticked once that works. The domain itself is signed in to once.
    #[test]
    fn a_links_cross_forest_pick_is_ticked_once_signed_in() {
        let before = HOME_CHECKS.load(std::sync::atomic::Ordering::SeqCst);
        let keep = vec!["essos.local".to_string()];
        let a = read(&req(), welcoming, None, true, Some(&keep)).unwrap();
        assert_eq!(
            HOME_CHECKS.load(std::sync::atomic::Ordering::SeqCst) - before,
            1
        );
        let essos = a.domains.iter().find(|d| d.name == "ESSOS.LOCAL").unwrap();
        assert_eq!(essos.pick, Pick::Maybe);
        assert_eq!(
            (essos.signed_in, essos.ticked),
            (Some(true), true),
            "{essos:?}"
        );
        assert_eq!(
            essos.line.as_deref(),
            Some("Pathwarden signed in through dc.essos.local.")
        );
    }

    /// More domains than one run collects: the first ones are ticked, and
    /// the step says why the others aren't.
    #[test]
    fn no_more_than_one_run_collects_are_ticked() {
        let mut r = req();
        r.domain = "big.sevenkingdoms.local".into();
        let a = read(&r, welcoming, None, true, None).unwrap();
        let could = a
            .domains
            .iter()
            .filter(|d| d.pick == Pick::On && d.signed_in == Some(true))
            .count();
        assert!(could > crate::collect::MAX_TRUSTED, "{could}");
        assert_eq!(a.ticked().len(), crate::collect::MAX_TRUSTED);
        assert_eq!(a.note, Some(over_cap_words(could)));
        assert!(cli_lines(&a).contains(&over_cap_words(could)));
    }

    /// The command line lists the same domains with the same reasons,
    /// without signing in first.
    #[test]
    fn the_command_line_lists_them() {
        let a = read(&req(), lab, None, false, None).unwrap();
        assert_eq!(a.ticked(), ["north.sevenkingdoms.local"]);
        assert!(a.domains.iter().all(|d| d.signed_in.is_none()));
        assert_eq!(
            cli_lines(&a),
            [
                "Pathwarden found these trusts on sevenkingdoms.local just now:",
                "  north.sevenkingdoms.local  Child domain · same forest · two-way",
                "    Pathwarden collects it in this run.",
                "  essos.local  Forest trust · two-way",
                "    Your account may not be allowed to sign in there. Name it with --domain and \
                 Pathwarden will try.",
                "  braavos.local  External trust · one-way",
                "    This trust doesn't let accounts from your domain in.",
            ]
        );
    }

    #[test]
    fn sign_in_failures_are_sentences() {
        for (msg, want) in [
            (
                "no such host is known. (os error 11001)",
                "Pathwarden couldn't find a domain controller of this domain.",
            ),
            (
                "timed out",
                "Pathwarden couldn't reach a domain controller of this domain.",
            ),
            (
                "rustls error: invalid peer certificate: UnknownIssuer",
                "Pathwarden didn't accept the domain controller's certificate.",
            ),
        ] {
            let e: anyhow::Error = ConnectionError::new(msg).into();
            assert_eq!(sign_in_failed(&e).0, want, "{msg}");
        }
    }
}
