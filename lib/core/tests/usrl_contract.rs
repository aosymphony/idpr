//! THE CONTRACT with op/usrl: its back-channel logout handler writes the
//! revocation list in this shape (usrl-lib `token_revocations`, whose test
//! `the_line_is_idprs_revocation` holds the same text as the fixture) —
//! the list reads it, a token of that person or session is ended by it, and
//! an entry of idpr's own beside it survives usrl's rewrite rules (same
//! lock, same file).

use idpr_core::{Revocation, RevocationList};

const FIXTURE: &str = include_str!("fixtures/revoked-by-usrl.jsonl");

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// The fixture with its `until` moved into the future (the list drops what was kept long enough).
fn live_fixture() -> String {
    FIXTURE.replace("\"until\":87400", &format!("\"until\":{}", now() + 3600))
}

#[test]
fn the_list_reads_what_usrl_writes() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("idpr").join("revoked.jsonl");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, live_fixture()).unwrap();
    let list = RevocationList::open(&p);
    let e = list.entries().unwrap();
    assert_eq!(e.len(), 2);
    assert_eq!((e[0].iss.as_str(), e[0].sub.as_deref(), e[0].sid.as_deref(), e[0].at, e[0].reason.as_str()), ("https://kc/realms/ao", Some("u-1"), Some("s-1"), 1000, "back-channel logout j-1"));
    assert_eq!((e[1].sub.as_deref(), e[1].sid.as_deref(), e[1].at), (Some("u-2"), None, 2000));
    let iss = "https://kc/realms/ao";
    // the provider session's token ends, whenever it was issued
    assert!(list.ended(iss, Some("u-1"), Some("s-1"), Some(5000)).unwrap().is_some());
    // the person's token issued before the end is refused, one issued after a new login passes
    assert!(list.ended(iss, Some("u-2"), None, Some(1999)).unwrap().is_some());
    assert!(list.ended(iss, Some("u-2"), None, Some(2001)).unwrap().is_none());
    // another issuer's token of the same subject is not touched
    assert!(list.ended("https://other", Some("u-2"), None, Some(1)).unwrap().is_none());
}

#[test]
fn the_fixture_as_written_has_ended_and_is_dropped() {
    // the fixture's own `until` (87400) is long past: the list holds nothing of it
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("revoked.jsonl");
    std::fs::write(&p, FIXTURE).unwrap();
    assert!(RevocationList::open(&p).entries().unwrap().is_empty());
}

#[test]
fn idprs_own_entry_and_usrls_stand_in_one_list() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("revoked.jsonl");
    std::fs::write(&p, live_fixture()).unwrap();
    let list = RevocationList::open(&p);
    let n = now();
    list.record(Revocation { iss: "https://kc/realms/ao".into(), sub: Some("u-3".into()), sid: None, at: n, until: n + 3600, reason: "revoked by an operator".into() }).unwrap();
    let e = list.entries().unwrap();
    assert_eq!(e.len(), 3);
    assert!(e.iter().any(|r| r.reason == "back-channel logout j-1") && e.iter().any(|r| r.sub.as_deref() == Some("u-3")));
    // the key order idpr writes is the one usrl writes: a line of usrl's reads back byte for byte
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.starts_with(live_fixture().lines().next().unwrap()), "{text}");
}
