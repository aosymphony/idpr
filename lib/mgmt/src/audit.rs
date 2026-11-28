//! THE AUDIT of the management plane: every diff and apply, one JSON line
//! in `$AO_DATA/idnt/audit.jsonl` (0600), chained — each line names the
//! SHA-256 of the line before (`prev`), so a removed or changed line breaks
//! the chain ([`verify`]). A line names the action, the caller, the
//! provider, the manifest's hash, what drifted (paths) and what was
//! changed; never a secret, never a token. The file is the fleet's
//! hash-chained journal (`fndn_prim::journal`, `Chain::AUDIT`): an append
//! takes the file's exclusive lock and reads only its tail, so concurrent
//! writers keep the chain whole.

use std::path::{Path, PathBuf};

use fndn_prim::journal::{Chain, Journal};
use idnt_core::{IdntError, Result};
use serde_json::json;

/// The audit file under an AO_DATA.
pub fn path(ao_data: &Path) -> PathBuf {
    ao_data.join(idnt_core::FAMILY).join("audit.jsonl")
}

/// One record.
#[derive(Debug, Clone, Default)]
pub struct Record<'a> {
    /// `diff manifest`, `apply manifest`, `apply manifest (dry run)`, `apply manifest refused`
    pub action: &'a str,
    pub caller: &'a str,
    pub provider: &'a str,
    pub manifest_hash: &'a str,
    pub drift: Vec<String>,
    pub applied: Vec<String>,
    /// the approval a four-eyes apply ran with
    pub approval: Option<&'a str>,
    pub note: &'a str,
}

fn line(r: &Record, time: &str, prev: &str) -> String {
    json!({
        "time": time,
        "action": r.action, "caller": r.caller, "provider": r.provider, "manifest": r.manifest_hash,
        "drift": r.drift, "applied": r.applied, "approval": r.approval, "note": r.note, "prev": prev,
    })
    .to_string()
}

/// Append a record (the file and its directory created private; the link
/// read under the journal's lock).
pub fn append(file: &Path, r: &Record) -> Result<()> {
    // the directory as before (the family's, not the journal's 0700)
    if let Some(d) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d).map_err(|e| IdntError::Config(format!("{}: {e}", d.display())))?;
    }
    let time = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    Journal::open(file, Chain::AUDIT).append_with(|prev| line(r, &time, prev)).map(|_| ()).map_err(|e| IdntError::Config(format!("{}: {e}", file.display())))
}

/// Check the chain: the number of records, or the first line that breaks it.
pub fn verify(file: &Path) -> Result<usize> {
    let v = Journal::open(file, Chain::AUDIT).verify().map_err(|e| IdntError::Config(format!("{}: {e}", file.display())))?;
    match v.breaks.first() {
        Some(n) => Err(IdntError::Config(format!("{} line {n}: the chain is broken (a line before it was changed or removed)", file.display()))),
        None => Ok(v.records as usize),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_chain_holds_and_breaks() {
        let d = tempfile::tempdir().unwrap();
        let f = path(d.path());
        for a in ["diff manifest", "apply manifest"] {
            append(&f, &Record { action: a, caller: "anna", provider: "kc", manifest_hash: "abc", drift: vec!["roles.ao-viewer".into()], ..Default::default() }).unwrap();
        }
        assert_eq!(verify(&f).unwrap(), 2);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        let t = std::fs::read_to_string(&f).unwrap().replacen("anna", "eve", 1);
        std::fs::write(&f, t).unwrap();
        assert!(verify(&f).unwrap_err().to_string().contains("line 2"));
    }

    /// THE APPEND THE JOURNAL REPLACED (unlocked, the whole file read).
    fn old_append(file: &Path, r: &Record, time: &str) {
        use sha2::{Digest, Sha256};
        use std::io::Write;
        let prev = std::fs::read_to_string(file).ok().and_then(|t| t.lines().last().map(|l| Sha256::digest(l.as_bytes()).iter().map(|x| format!("{x:02x}")).collect::<String>())).unwrap_or_default();
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(file).unwrap();
        writeln!(f, "{}", line(r, time, &prev)).unwrap();
    }

    #[test]
    fn the_journal_writes_the_bytes_the_old_append_wrote() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a.jsonl"), d.path().join("b.jsonl"));
        let j = Journal::open(&b, Chain::AUDIT);
        for i in 0..40 {
            let note = format!("n{i}");
            let r = Record { action: "apply manifest", caller: "anna", provider: "kc", manifest_hash: "abc", drift: vec![format!("roles.r{i}")], note: &note, ..Default::default() };
            old_append(&a, &r, "2026-11-28T10:00:00Z");
            j.append_with(|prev| line(&r, "2026-11-28T10:00:00Z", prev)).unwrap();
        }
        assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap(), "the same file, byte for byte");
        assert_eq!(verify(&a).unwrap(), 40, "a file the old append wrote verifies");
    }

    #[test]
    fn concurrent_writers_keep_the_chain_whole() {
        let d = tempfile::tempdir().unwrap();
        let f = path(d.path());
        let (n, m) = (8, 40);
        let hs: Vec<_> = (0..n)
            .map(|w| {
                let f = f.clone();
                std::thread::spawn(move || {
                    for i in 0..m {
                        let note = format!("w{w} i{i}");
                        append(&f, &Record { action: "diff manifest", caller: "anna", provider: "kc", note: &note, ..Default::default() }).unwrap();
                    }
                })
            })
            .collect();
        hs.into_iter().for_each(|h| h.join().unwrap());
        assert_eq!(verify(&f).unwrap(), n * m);
    }
}
