//! THE AUDIT of the management plane: every diff and apply, one JSON line
//! in `$AO_DATA/idnt/audit.jsonl` (0600), chained — each line names the
//! SHA-256 of the line before (`prev`), so a removed or changed line breaks
//! the chain ([`verify`]). A line names the action, the caller, the
//! provider, the manifest's hash, what drifted (paths) and what was
//! changed; never a secret, never a token.

use std::io::Write;
use std::path::{Path, PathBuf};

use idnt_core::{IdntError, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The audit file under an AO_DATA.
pub fn path(ao_data: &Path) -> PathBuf {
    ao_data.join(idnt_core::FAMILY).join("audit.jsonl")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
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

/// Append a record (the file and its directory created private).
pub fn append(file: &Path, r: &Record) -> Result<()> {
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d).map_err(|e| IdntError::Config(format!("{}: {e}", d.display())))?;
    }
    let prev = std::fs::read_to_string(file).ok().and_then(|t| t.lines().last().map(|l| hex(&Sha256::digest(l.as_bytes())))).unwrap_or_default();
    let line = json!({
        "time": time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
        "action": r.action, "caller": r.caller, "provider": r.provider, "manifest": r.manifest_hash,
        "drift": r.drift, "applied": r.applied, "approval": r.approval, "note": r.note, "prev": prev,
    })
    .to_string();
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(file).map_err(|e| IdntError::Config(format!("{}: {e}", file.display())))?;
    writeln!(f, "{line}").map_err(|e| IdntError::Config(format!("{}: {e}", file.display())))
}

/// Check the chain: the number of records, or the first line that breaks it.
pub fn verify(file: &Path) -> Result<usize> {
    let t = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(IdntError::Config(format!("{}: {e}", file.display()))),
    };
    let mut prev = String::new();
    for (i, l) in t.lines().enumerate() {
        let v: Value = serde_json::from_str(l).map_err(|_| IdntError::Config(format!("{} line {}: no JSON", file.display(), i + 1)))?;
        if v.get("prev").and_then(Value::as_str).unwrap_or_default() != prev {
            return Err(IdntError::Config(format!("{} line {}: the chain is broken (a line before it was changed or removed)", file.display(), i + 1)));
        }
        prev = hex(&Sha256::digest(l.as_bytes()));
    }
    Ok(t.lines().count())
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
}
