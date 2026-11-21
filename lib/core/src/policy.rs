//! PER-ACTION REQUIREMENTS: an AO action names the least level and the
//! longest time since the person authenticated; a session that falls
//! short gets the step-up answer (RFC 9470: 401 with
//! `WWW-Authenticate: Bearer error="insufficient_user_authentication"`).
//!
//! An action is matched exactly first, then by the patterns (`*` stands for
//! any run of characters, dots included); of several matching patterns the
//! most specific (fewest `*`, then longest) wins; else `default`.
//! An estate's policy may only RAISE the built-in requirements
//! ([`ActionPolicy::raise_only`]).

use std::collections::BTreeMap;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::{IdntError, Result};
use crate::model::{Assurance, AssuranceLevel};

/// What an action needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requirement {
    pub min: AssuranceLevel,
    /// the longest time since the authentication (`15m`, `1h`, `30s`)
    #[serde(default, skip_serializing_if = "Option::is_none", with = "dur")]
    pub max_age: Option<Duration>,
}

impl Requirement {
    pub const fn min(level: AssuranceLevel) -> Self {
        Requirement { min: level, max_age: None }
    }

    /// At least as strict as `other` in both parts.
    pub fn at_least(&self, other: &Requirement) -> bool {
        self.min >= other.min
            && match (self.max_age, other.max_age) {
                (_, None) => true,
                (Some(a), Some(b)) => a <= b,
                (None, Some(_)) => false,
            }
    }
}

/// `15m` · `1h` · `30s` · `2d` → a duration.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n.parse().map_err(|_| IdntError::Config(format!("duration {s:?}: a number with s, m, h or d (15m)")))?;
    let mul = match unit {
        "s" | "" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(IdntError::Config(format!("duration {s:?}: the unit is s, m, h or d"))),
    };
    Ok(Duration::from_secs(n * mul))
}

/// A duration in the policy's words (`900` s → `15m`).
pub fn format_duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        s if s > 0 && s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s > 0 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s > 0 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

mod dur {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(d: &Option<Duration>, s: S) -> std::result::Result<S::Ok, S::Error> {
        match d {
            Some(d) => s.serialize_str(&format_duration(*d)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<Duration>, D::Error> {
        let v: Option<String> = Option::deserialize(d)?;
        v.map(|s| parse_duration(&s).map_err(serde::de::Error::custom)).transpose()
    }
}

/// The requirements of every action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionPolicy {
    /// action or pattern → requirement
    pub actions: BTreeMap<String, Requirement>,
    pub default: Requirement,
}

impl Default for ActionPolicy {
    /// The built-in requirements (the design's starting table).
    fn default() -> Self {
        let r = |min, m: Option<u64>| Requirement { min, max_age: m.map(|m| Duration::from_secs(m * 60)) };
        use AssuranceLevel::*;
        let actions = BTreeMap::from([
            ("prot.restore.execute".to_string(), r(Aal3, Some(15))),
            ("prot.backup.delete".to_string(), r(Aal3, Some(15))),
            ("prot.keys.rotate".to_string(), r(Aal3, Some(5))),
            ("migr.cutover.execute".to_string(), r(Aal3, Some(30))),
            ("proj.read".to_string(), r(Aal1, None)),
            ("*.admin.*".to_string(), r(Aal3, Some(60))),
        ]);
        ActionPolicy { actions, default: Requirement::min(Aal2) }
    }
}

/// Why a session falls short.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShortBy {
    /// the level is too low
    Level,
    /// the authentication is too old
    Age,
    /// the authentication time is not known (a maximum age cannot hold)
    UnknownAuthTime,
}

/// THE STEP-UP ANSWER.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUp {
    pub action: String,
    pub required: Requirement,
    pub have: AssuranceLevel,
    pub short_by: ShortBy,
}

impl StepUp {
    /// The `WWW-Authenticate` value (RFC 9470 §3): the error, the AO URN of
    /// the level as `acr_values`, the `max_age` in seconds.
    pub fn www_authenticate(&self) -> String {
        let mut h = format!(
            "Bearer error=\"insufficient_user_authentication\", error_description=\"{} needs {}{}\", acr_values=\"{}\"",
            self.action,
            self.required.min,
            self.required.max_age.map(|d| format!(" within {}", format_duration(d))).unwrap_or_default(),
            self.required.min.urn()
        );
        if let Some(d) = self.required.max_age {
            h.push_str(&format!(", max_age={}", d.as_secs()));
        }
        h
    }
}

/// The decision for one action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "kebab-case")]
pub enum Decision {
    Allow,
    StepUp(StepUp),
}

fn pattern(p: &str) -> Option<Regex> {
    p.contains('*').then(|| Regex::new(&format!("^{}$", regex::escape(p).replace("\\*", ".*"))).ok()).flatten()
}

impl ActionPolicy {
    /// The requirement of an action and the entry that gave it.
    pub fn requirement_for(&self, action: &str) -> (Requirement, String) {
        if let Some(r) = self.actions.get(action) {
            return (*r, action.to_string());
        }
        let best = self
            .actions
            .iter()
            .filter(|(p, _)| pattern(p).is_some_and(|re| re.is_match(action)))
            .min_by_key(|(p, _)| (p.matches('*').count(), std::cmp::Reverse(p.len())));
        match best {
            Some((p, r)) => (*r, p.clone()),
            None => (self.default, "default".into()),
        }
    }

    /// Does the assurance meet the action's requirement at `now`?
    pub fn check(&self, action: &str, a: &Assurance, now: OffsetDateTime) -> Decision {
        let (req, _) = self.requirement_for(action);
        let step = |short_by| Decision::StepUp(StepUp { action: action.to_string(), required: req, have: a.level, short_by });
        if a.level < req.min {
            return step(ShortBy::Level);
        }
        if let Some(max) = req.max_age {
            let Some(at) = a.auth_time else { return step(ShortBy::UnknownAuthTime) };
            let age = now - at;
            if age.is_negative() || age.unsigned_abs() > max {
                return step(ShortBy::Age);
            }
        }
        Decision::Allow
    }

    /// An estate's policy over this one: every entry may only raise —
    /// a weaker requirement for an action (or the default) is refused.
    pub fn raise_only(&self, estate: &ActionPolicy) -> Result<ActionPolicy> {
        let mut weaker = Vec::new();
        if !estate.default.at_least(&self.default) {
            weaker.push("default".to_string());
        }
        for (k, r) in &estate.actions {
            let (base, _) = self.requirement_for(k);
            if !r.at_least(&base) {
                weaker.push(k.clone());
            }
        }
        if !weaker.is_empty() {
            return Err(IdntError::Config(format!("the estate's policy may only raise the built-in requirements — weaker: {}", weaker.join(", "))));
        }
        let mut out = self.clone();
        out.default = estate.default;
        out.actions.extend(estate.actions.iter().map(|(k, v)| (k.clone(), *v)));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RawAssurance;

    fn at(level: AssuranceLevel, mins_ago: Option<i64>, now: OffsetDateTime) -> Assurance {
        Assurance { level, methods: vec![], auth_time: mins_ago.map(|m| now - time::Duration::minutes(m)), raw: RawAssurance::default() }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("1h").unwrap(), Duration::from_secs(3600));
        assert!(parse_duration("1y").is_err());
        assert!(parse_duration("m").is_err());
        assert_eq!(format_duration(Duration::from_secs(300)), "5m");
    }

    #[test]
    fn exact_then_pattern_then_default() {
        let p = ActionPolicy::default();
        assert_eq!(p.requirement_for("prot.keys.rotate").0.max_age, Some(Duration::from_secs(300)));
        assert_eq!(p.requirement_for("user.admin.roles").1, "*.admin.*");
        assert_eq!(p.requirement_for("disc.list.assets").1, "default");
    }

    #[test]
    fn the_most_specific_pattern_wins() {
        let mut p = ActionPolicy::default();
        p.actions.insert("prot.admin.*".into(), Requirement::min(AssuranceLevel::Aal2));
        assert_eq!(p.requirement_for("prot.admin.keys").1, "prot.admin.*");
    }

    #[test]
    fn decisions() {
        let p = ActionPolicy::default();
        let now = OffsetDateTime::now_utc();
        assert_eq!(p.check("proj.read", &at(AssuranceLevel::Aal1, None, now), now), Decision::Allow);
        assert!(matches!(p.check("disc.list", &at(AssuranceLevel::Aal1, Some(1), now), now), Decision::StepUp(StepUp { short_by: ShortBy::Level, .. })));
        assert_eq!(p.check("prot.backup.delete", &at(AssuranceLevel::Aal3, Some(5), now), now), Decision::Allow);
        assert!(matches!(p.check("prot.backup.delete", &at(AssuranceLevel::Aal3, Some(20), now), now), Decision::StepUp(StepUp { short_by: ShortBy::Age, .. })));
        assert!(matches!(p.check("prot.backup.delete", &at(AssuranceLevel::Aal3, None, now), now), Decision::StepUp(StepUp { short_by: ShortBy::UnknownAuthTime, .. })));
        // an authentication time in the future is no fresh login
        assert!(matches!(p.check("prot.backup.delete", &at(AssuranceLevel::Aal3, Some(-10), now), now), Decision::StepUp(StepUp { short_by: ShortBy::Age, .. })));
    }

    #[test]
    fn the_step_up_header() {
        let p = ActionPolicy::default();
        let now = OffsetDateTime::now_utc();
        let Decision::StepUp(s) = p.check("prot.keys.rotate", &at(AssuranceLevel::Aal2, Some(1), now), now) else { panic!() };
        let h = s.www_authenticate();
        assert!(h.starts_with("Bearer error=\"insufficient_user_authentication\""), "{h}");
        assert!(h.contains("acr_values=\"urn:ao:acr:aal3\""), "{h}");
        assert!(h.contains("max_age=300"), "{h}");
    }

    #[test]
    fn an_estate_may_only_raise() {
        let base = ActionPolicy::default();
        let mut up = ActionPolicy { actions: BTreeMap::new(), default: Requirement::min(AssuranceLevel::Aal2) };
        up.actions.insert("proj.read".into(), Requirement::min(AssuranceLevel::Aal2));
        let merged = base.raise_only(&up).unwrap();
        assert_eq!(merged.requirement_for("proj.read").0.min, AssuranceLevel::Aal2);
        let down = ActionPolicy { actions: BTreeMap::from([("prot.keys.rotate".to_string(), Requirement::min(AssuranceLevel::Aal3))]), default: Requirement::min(AssuranceLevel::Aal1) };
        let e = base.raise_only(&down).unwrap_err().to_string();
        assert!(e.contains("default") && e.contains("prot.keys.rotate"), "{e}");
    }

    #[test]
    fn yaml_round_trip() {
        let y = "actions:\n  prot.keys.rotate: { min: aal3, max_age: 5m }\ndefault: { min: aal2 }\n";
        let p: ActionPolicy = serde_yaml::from_str(y).unwrap();
        assert_eq!(p.requirement_for("prot.keys.rotate").0.max_age, Some(Duration::from_secs(300)));
        let back = serde_yaml::to_string(&p).unwrap();
        assert!(back.contains("max_age: 5m"), "{back}");
    }
}
