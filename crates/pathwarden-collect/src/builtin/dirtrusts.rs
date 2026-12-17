//! A domain's own trusts, read from its directory at the connection check
//! ([`super::check`]): its `trustedDomain` objects under `CN=System`, parsed
//! by RustHound-CE as a collection parses them, and its forest's domains
//! from the partitions container. The Collect page's Trusted domains step
//! and `pathwarden collect --trusted` offer what
//! [`pathwarden_core::forest::trusted_in_directory`] makes of it, with no
//! earlier run.

use std::time::Duration;

use ldap3::{Scope as LdapScope, SearchEntry};
use pathwarden_core::forest::DirectoryTrusts;
use pathwarden_core::ingest::raw::RawTrust;
use pathwarden_core::ingest::TrustInfo;
use rusthound_ce::enums::secdesc::LdapSid;
use rusthound_ce::enums::sid::sid_maker;

/// How long each of the small reads may wait for the domain controller.
const READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Most trusts read (real domains: a handful).
const MAX_TRUSTS: usize = 4096;

/// The trusts of `domain` (naming context `base`), or why they couldn't be
/// read, in one sentence. `configuration`: the configuration naming
/// context, for the forest's domains.
pub(crate) async fn read(
    ldap: &mut ldap3::Ldap,
    domain: &str,
    base: &str,
    configuration: Option<&str>,
) -> Result<DirectoryTrusts, String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_uppercase();
    let sid = domain_sid(ldap, base, &domain).await.unwrap_or_default();
    let found = ldap
        .with_timeout(READ_TIMEOUT)
        .with_search_options(ldap3::SearchOptions::new().sizelimit(MAX_TRUSTS as i32))
        .search(
            &format!("CN=System,{base}"),
            LdapScope::OneLevel,
            "(objectClass=trustedDomain)",
            vec![
                "name",
                "trustPartner",
                "trustDirection",
                "trustAttributes",
                "trustType",
                "securityIdentifier",
            ],
        )
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.success().map_err(|e| e.to_string()));
    let entries = match found {
        Ok((entries, _)) => entries,
        Err(e) => return Err(why_not(&e)),
    };
    let records = entries
        .into_iter()
        .take(MAX_TRUSTS)
        .filter_map(|e| record(SearchEntry::construct(e), &domain, &sid))
        .collect();
    let forest = match configuration {
        Some(config) => super::forest_netbios(ldap, config)
            .await
            .into_iter()
            .map(|n| n.dns)
            .collect(),
        None => Vec::new(),
    };
    Ok(DirectoryTrusts {
        domain,
        sid,
        forest,
        records,
    })
}

/// Why the trusts couldn't be read, from the search's error.
pub(crate) fn why_not(error: &str) -> String {
    let e = error.to_ascii_lowercase();
    if e.contains("rc=50") || e.contains("insufficientaccessrights") {
        "The account isn't allowed to read the CN=System container.".into()
    } else if e.contains("rc=32") || e.contains("nosuchobject") {
        "The domain controller says the domain has no CN=System container.".into()
    } else if e.contains("timeout") || e.contains("timed out") {
        "The domain controller didn't answer in time.".into()
    } else {
        "The domain controller refused to list them.".into()
    }
}

/// The domain's SID, from its head object's `objectSid`.
async fn domain_sid(ldap: &mut ldap3::Ldap, base: &str, domain: &str) -> Option<String> {
    let (entries, _) = ldap
        .with_timeout(READ_TIMEOUT)
        .search(base, LdapScope::Base, "(objectClass=*)", vec!["objectSid"])
        .await
        .ok()?
        .success()
        .ok()?;
    let entry = SearchEntry::construct(entries.into_iter().next()?);
    let bytes = entry.bin_attrs.get("objectSid")?.first()?;
    let (_, sid) = LdapSid::parse(bytes).ok()?;
    Some(sid_maker(sid, domain))
}

/// One `trustedDomain` object as a collection of `domain` (SID `sid`)
/// records it: RustHound-CE's parse, then the ingest's
/// ([`TrustInfo::from_raw`]). `None` without the other domain's SID.
pub(crate) fn record(mut entry: SearchEntry, domain: &str, sid: &str) -> Option<TrustInfo> {
    // RustHound-CE's parse panics on a SID it can't read: such an
    // object has no SID to key the trust by, so it is left out.
    let sid_ok = entry
        .bin_attrs
        .get("securityIdentifier")
        .and_then(|v| v.first())
        .is_some_and(|b| LdapSid::parse(b).is_ok());
    if !sid_ok {
        return None;
    }
    // Only what the parse reads.
    entry.attrs.retain(|k, _| {
        matches!(
            k.as_str(),
            "name" | "trustDirection" | "trustAttributes" | "trustPartner"
        )
    });
    let mut trust = rusthound_ce::objects::trust::Trust::new();
    trust.parse(entry, domain).ok()?;
    let raw: RawTrust = serde_json::from_value(serde_json::to_value(&trust).ok()?).ok()?;
    TrustInfo::from_raw(domain, sid, &raw)
}

/// A `trustedDomain` entry as the directory returns it, for tests.
#[cfg(test)]
pub(crate) fn entry(
    name: &str,
    direction: u32,
    attributes: u32,
    sid: Option<&[u8]>,
) -> SearchEntry {
    use std::collections::HashMap;
    let mut attrs: HashMap<String, Vec<String>> = HashMap::new();
    attrs.insert("name".into(), vec![name.into()]);
    attrs.insert("trustPartner".into(), vec![name.to_ascii_lowercase()]);
    attrs.insert("trustDirection".into(), vec![direction.to_string()]);
    attrs.insert("trustAttributes".into(), vec![attributes.to_string()]);
    let mut bin_attrs: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
    if let Some(s) = sid {
        bin_attrs.insert("securityIdentifier".into(), vec![s.to_vec()]);
    }
    SearchEntry {
        dn: format!("CN={name},CN=System,DC=contoso,DC=local"),
        attrs,
        bin_attrs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pathwarden_core::forest::{trusted_in_directory, Pick, MAYBE_SELECTIVE};

    /// `S-1-5-21-a-b-c` as the directory stores a SID.
    fn sid_bytes(a: u32, b: u32, c: u32) -> Vec<u8> {
        let mut v = vec![1u8, 4, 0, 0, 0, 0, 0, 5];
        for x in [21, a, b, c] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v
    }

    /// Each trust object, as a collection would record it, and the trusted
    /// domains the Collect page offers from it with no run.
    #[test]
    fn trust_objects_become_the_offered_domains() {
        let entries = [
            // Two-way, within the forest.
            entry(
                "CHILD.CONTOSO.LOCAL",
                3,
                0x20,
                Some(&sid_bytes(2000, 2000, 2000)),
            ),
            // A two-way forest trust whose other side wasn't read.
            entry("FABRIKAM.COM", 3, 0x8, Some(&sid_bytes(3000, 3000, 3000))),
            // CONTOSO trusts NORTHWIND, so only NORTHWIND's accounts come in.
            entry("NORTHWIND.COM", 2, 0x4, Some(&sid_bytes(6000, 6000, 6000))),
            // A SID the parse can't read: left out.
            entry("BROKEN.COM", 3, 0x4, Some(&[1, 2])),
        ];
        let records: Vec<TrustInfo> = entries
            .into_iter()
            .filter_map(|e| record(e, "CONTOSO.LOCAL", "S-1-5-21-1000-1000-1000"))
            .collect();
        assert_eq!(records.len(), 3, "{records:#?}");
        assert_eq!(records[0].trust_type, "ParentChild");
        assert_eq!(records[0].target, "CHILD.CONTOSO.LOCAL");
        assert_eq!(records[0].target_sid, "S-1-5-21-2000-2000-2000");
        assert_eq!(records[1].trust_type, "Forest");
        assert_eq!(records[2].direction, "Outbound");
        let offered = trusted_in_directory(&DirectoryTrusts {
            domain: "CONTOSO.LOCAL".into(),
            sid: "S-1-5-21-1000-1000-1000".into(),
            forest: vec!["contoso.local".into(), "child.contoso.local".into()],
            records,
        });
        let got: Vec<(&str, &str, Pick)> = offered
            .iter()
            .map(|t| (t.name.as_str(), t.chip.as_str(), t.pick))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "CHILD.CONTOSO.LOCAL",
                    "Child domain · same forest · two-way",
                    Pick::On
                ),
                ("FABRIKAM.COM", "Forest trust · two-way", Pick::Maybe),
                // RustHound-CE types a trust with only QUARANTINED_DOMAIN
                // as Unknown, so a run of the domain says "Trust" too.
                ("NORTHWIND.COM", "Trust · one-way", Pick::Off),
            ]
        );
        assert_eq!(offered[1].why.as_deref(), Some(MAYBE_SELECTIVE));
    }

    #[test]
    fn why_the_trusts_couldnt_be_read() {
        assert_eq!(
            why_not("rc=50 (insufficientAccessRights)"),
            "The account isn't allowed to read the CN=System container."
        );
        assert_eq!(
            why_not("LDAP operation result: rc=32 (noSuchObject)"),
            "The domain controller says the domain has no CN=System container."
        );
        assert_eq!(
            why_not("timeout"),
            "The domain controller didn't answer in time."
        );
        assert_eq!(why_not("x"), "The domain controller refused to list them.");
    }
}
