//! THE REVOCATIONS of the token path: the people and sessions a provider
//! ended (OpenID Connect Back-Channel Logout 1.0, or an operator) — a token
//! of theirs issued before the end is refused by every AO service, though
//! its `exp` has not come.
//!
//! - one entry per line of `$AO_DATA/idpr/revoked.jsonl` (0600): the
//!   issuer, the subject and/or the provider's session id (`sid`), when it
//!   ended (`at`), until when it is kept (`until`: the longest life a token
//!   of the provider has, by default 24 h), why;
//! - a token is refused when its issuer is the entry's and its `sid` is the
//!   entry's, or its `sub` is the entry's and it was issued (`iat`) at or
//!   before the end — a token issued after a new login passes;
//! - the list is read again when the file changed (its length and time),
//!   so a service sees a revocation another process recorded;
//! - writes take a lock file beside it and rewrite the list without the
//!   entries kept long enough.
//!
//! No transport here: the estate's back-channel logout route (op/usrl's
//! account plane behind the GUI daemon) records what it verified in this
//! list, in this shape and by this lock (usrl-lib `token_revocations`; the
//! contract is tested on both sides: `tests/usrl_contract.rs`); `aoex idpr
//! revoke session` records by a logout token or by hand.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{IdprError, Result};

/// How long an entry is kept by default: the longest life of a token.
pub const DEFAULT_KEEP_SECS: i64 = 24 * 3600;

/// One revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    /// the provider's issuer
    pub iss: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// when the session ended (unix seconds)
    pub at: i64,
    /// kept until (unix seconds)
    pub until: i64,
    /// a back-channel logout (its `jti`), or the operator's words
    #[serde(default)]
    pub reason: String,
}

impl Revocation {
    /// Whether a token of `iss` with `sub`, `sid`, issued at `iat` is ended by this.
    pub fn ends(&self, iss: &str, sub: Option<&str>, sid: Option<&str>, iat: Option<i64>) -> bool {
        if self.iss != iss {
            return false;
        }
        if let (Some(a), Some(b)) = (self.sid.as_deref(), sid) {
            if a == b {
                return true;
            }
        }
        match (self.sub.as_deref(), sub) {
            // a token without iat cannot prove it came after the end
            (Some(a), Some(b)) if a == b && self.sid.is_none() => iat.is_none_or(|t| t <= self.at),
            (Some(a), Some(b)) if a == b => sid.is_none() && iat.is_none_or(|t| t <= self.at),
            _ => false,
        }
    }
}

/// The file's size and change time when it was read, and its entries.
type Cached = (Option<(u64, SystemTime)>, Vec<Revocation>);

/// The list in its file, read again when the file changes.
pub struct RevocationList {
    path: PathBuf,
    cache: Mutex<Cached>,
}

/// The list's file under AO_DATA.
pub fn default_path() -> PathBuf {
    fndn_prim::place::Roots::now().data().to_path_buf().join(crate::FAMILY).join("revoked.jsonl")
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

impl RevocationList {
    pub fn open(path: &Path) -> Self {
        RevocationList { path: path.to_path_buf(), cache: Mutex::new((None, Vec::new())) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_file(&self) -> Result<Vec<Revocation>> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(IdprError::Config(format!("{}: {e}", self.path.display()))),
        };
        let n = now();
        // a line that does not read is skipped, never a reason to let a token pass: it is said
        let mut out = Vec::new();
        for (i, l) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
            match serde_json::from_str::<Revocation>(l) {
                Ok(r) if r.until > n => out.push(r),
                Ok(_) => {}
                Err(e) => return Err(IdprError::Config(format!("{} line {}: {e} — the revocation list does not read", self.path.display(), i + 1))),
            }
        }
        Ok(out)
    }

    /// The live entries (read again when the file changed).
    pub fn entries(&self) -> Result<Vec<Revocation>> {
        let stamp = std::fs::metadata(&self.path).ok().map(|m| (m.len(), m.modified().unwrap_or(SystemTime::UNIX_EPOCH)));
        let mut c = self.cache.lock().map_err(|_| IdprError::Config("the revocation list's lock is poisoned".into()))?;
        if c.0 != stamp || stamp.is_none() {
            c.1 = self.read_file()?;
            c.0 = stamp;
        }
        let n = now();
        Ok(c.1.iter().filter(|r| r.until > n).cloned().collect())
    }

    /// The entry that ends a token, if one does.
    pub fn ended(&self, iss: &str, sub: Option<&str>, sid: Option<&str>, iat: Option<i64>) -> Result<Option<Revocation>> {
        Ok(self.entries()?.into_iter().find(|r| r.ends(iss, sub, sid, iat)))
    }

    /// The entry that ends a token of these verified claims, if one does.
    pub fn ended_claims(&self, iss: &str, claims: &Value) -> Result<Option<Revocation>> {
        let s = |k: &str| claims.get(k).and_then(Value::as_str);
        self.ended(iss, s("sub"), s("sid"), claims.get("iat").and_then(Value::as_i64))
    }

    /// RECORD a revocation: the list rewritten (0600) without the entries
    /// kept long enough, under a lock file beside it.
    pub fn record(&self, r: Revocation) -> Result<()> {
        if r.sub.as_deref().is_none_or(str::is_empty) && r.sid.as_deref().is_none_or(str::is_empty) {
            return Err(IdprError::Claim("a revocation names a subject or a session (sub, sid)".into()));
        }
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d).map_err(|e| IdprError::Config(format!("{}: {e}", d.display())))?;
        }
        use std::os::unix::fs::OpenOptionsExt;
        let lock_path = self.path.with_extension("lock");
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(&lock_path).map_err(|e| IdprError::Config(format!("{}: {e}", lock_path.display())))?;
        lock_file(&lock)?;
        let mut all = self.read_file()?;
        if !all.iter().any(|x| x.iss == r.iss && x.sub == r.sub && x.sid == r.sid && x.at >= r.at) {
            all.retain(|x| !(x.iss == r.iss && x.sub == r.sub && x.sid == r.sid));
            all.push(r);
        }
        let body: String = all.iter().map(|x| format!("{}\n", serde_json::to_string(x).unwrap_or_default())).collect();
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp).map_err(|e| IdprError::Config(format!("{}: {e}", tmp.display())))?;
            f.write_all(body.as_bytes()).map_err(|e| IdprError::Config(e.to_string()))?;
            f.sync_all().map_err(|e| IdprError::Config(e.to_string()))?;
        }
        std::fs::rename(&tmp, &self.path).map_err(|e| IdprError::Config(format!("{}: {e}", self.path.display())))?;
        if let Ok(mut c) = self.cache.lock() {
            c.0 = None;
        }
        Ok(())
    }
}

fn lock_file(f: &std::fs::File) -> Result<()> {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    // LOCK_EX = 2; released when the file is closed
    if unsafe { flock(f.as_raw_fd(), 2) } != 0 {
        return Err(IdprError::Config(format!("the revocation list's lock: {}", std::io::Error::last_os_error())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(sub: Option<&str>, sid: Option<&str>, at: i64) -> Revocation {
        Revocation { iss: "https://kc/realms/ao".into(), sub: sub.map(str::to_string), sid: sid.map(str::to_string), at, until: now() + 3600, reason: "test".into() }
    }

    #[test]
    fn a_subjects_end_refuses_the_tokens_issued_before_it() {
        let e = r(Some("u-1"), None, 1000);
        let iss = "https://kc/realms/ao";
        assert!(e.ends(iss, Some("u-1"), None, Some(999)));
        assert!(e.ends(iss, Some("u-1"), Some("s-9"), Some(1000)));
        assert!(e.ends(iss, Some("u-1"), None, None), "no iat: cannot prove it came after");
        assert!(!e.ends(iss, Some("u-1"), None, Some(1001)), "a new login after the end passes");
        assert!(!e.ends(iss, Some("u-2"), None, Some(999)));
        assert!(!e.ends("https://other", Some("u-1"), None, Some(999)));
    }

    #[test]
    fn a_sessions_end_refuses_that_session_only() {
        let iss = "https://kc/realms/ao";
        let e = r(None, Some("s-1"), 1000);
        assert!(e.ends(iss, Some("u-1"), Some("s-1"), Some(5000)), "the session's every token");
        assert!(!e.ends(iss, Some("u-1"), Some("s-2"), Some(10)));
        let both = r(Some("u-1"), Some("s-1"), 1000);
        assert!(both.ends(iss, Some("u-1"), Some("s-1"), Some(5000)));
        assert!(!both.ends(iss, Some("u-1"), Some("s-2"), Some(10)), "sub and sid: only that session");
        assert!(both.ends(iss, Some("u-1"), None, Some(10)), "a token without sid of the subject, issued before");
    }

    #[test]
    fn the_list_is_kept_shared_and_pruned() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("idpr/revoked.jsonl");
        let a = RevocationList::open(&p);
        let b = RevocationList::open(&p);
        assert!(a.entries().unwrap().is_empty());
        a.record(r(Some("u-1"), None, now())).unwrap();
        // another process's list sees it
        assert!(b.ended("https://kc/realms/ao", Some("u-1"), None, Some(now() - 10)).unwrap().is_some());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        // an ended entry is dropped at the next write
        let mut old = r(Some("u-2"), None, 1);
        old.until = now() - 1;
        let line = format!("{}\n", serde_json::to_string(&old).unwrap());
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(line.as_bytes()).unwrap();
        a.record(r(None, Some("s-1"), now())).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("u-2") && text.contains("s-1") && text.contains("u-1"));
        assert!(a.record(r(None, None, now())).is_err(), "names a subject or a session");
        // a line that does not read refuses (never lets a token pass in silence)
        std::fs::write(&p, "not json\n").unwrap();
        assert!(b.entries().is_err());
    }
}
