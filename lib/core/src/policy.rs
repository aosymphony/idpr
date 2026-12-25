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
//!
//! THE GUIDELINE'S REAUTHENTICATION LIMITS (NIST SP 800-63B-4 §2.1.3,
//! §2.2.3, §2.3.3) are held beside the requirements ([`ReauthLimit`]): the
//! one limit the guideline makes binding — an AAL3 authentication is at most
//! 12 hours old — holds for every AAL3 requirement that names no shorter
//! age ([`Requirement::effective_max_age`]); the recommended limits (AAL1
//! 30 days, AAL2 24 hours) are reported, not enforced
//! ([`ActionPolicy::guideline_findings`]).

use std::collections::BTreeMap;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::{IdprError, Result};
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

    /// The age that holds: the requirement's own, cut to the guideline's
    /// limit where that is binding (AAL3: 12 hours); a recommended limit
    /// cuts nothing.
    pub fn effective_max_age(&self) -> Option<Duration> {
        let l = ReauthLimit::of(self.min);
        match (self.max_age, l.overall_binding) {
            (Some(d), Binding::Shall) => Some(d.min(l.overall)),
            (None, Binding::Shall) => Some(l.overall),
            (own, Binding::Should) => own,
        }
    }

    /// Where the requirement stands against the guideline's overall limit.
    pub fn guideline_verdict(&self) -> GuidelineVerdict {
        let l = ReauthLimit::of(self.min);
        match (self.max_age, l.overall_binding) {
            (Some(d), _) if d <= l.overall => GuidelineVerdict::Within,
            (_, Binding::Shall) => GuidelineVerdict::Held,
            (_, Binding::Should) => GuidelineVerdict::Longer,
        }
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

/// How binding a limit of the guideline is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Binding {
    /// the guideline's SHALL
    Shall,
    /// the guideline's SHOULD
    Should,
}

/// THE REAUTHENTICATION LIMITS OF ONE LEVEL (NIST SP 800-63B-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReauthLimit {
    pub level: AssuranceLevel,
    /// the section of SP 800-63B-4 that states the limits
    pub section: &'static str,
    /// the longest time since the authentication (the overall timeout)
    #[serde(serialize_with = "ser_dur")]
    pub overall: Duration,
    pub overall_binding: Binding,
    /// the longest time without activity; AAL1 names none
    #[serde(serialize_with = "ser_opt_dur")]
    pub inactivity: Option<Duration>,
}

fn ser_dur<S: serde::Serializer>(d: &Duration, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&format_duration(*d))
}

fn ser_opt_dur<S: serde::Serializer>(d: &Option<Duration>, s: S) -> std::result::Result<S::Ok, S::Error> {
    match d {
        Some(d) => s.serialize_str(&format_duration(*d)),
        None => s.serialize_none(),
    }
}

impl ReauthLimit {
    /// The limits of a level: AAL1 — overall SHOULD be at most 30 days, no
    /// inactivity limit required; AAL2 — overall SHOULD be at most 24 hours,
    /// inactivity SHOULD be at most 1 hour; AAL3 — overall SHALL be at most
    /// 12 hours, inactivity SHOULD be at most 15 minutes.
    pub const fn of(level: AssuranceLevel) -> ReauthLimit {
        const H: u64 = 3600;
        match level {
            AssuranceLevel::Aal1 => ReauthLimit { level, section: "2.1.3", overall: Duration::from_secs(30 * 24 * H), overall_binding: Binding::Should, inactivity: None },
            AssuranceLevel::Aal2 => ReauthLimit { level, section: "2.2.3", overall: Duration::from_secs(24 * H), overall_binding: Binding::Should, inactivity: Some(Duration::from_secs(H)) },
            AssuranceLevel::Aal3 => ReauthLimit { level, section: "2.3.3", overall: Duration::from_secs(12 * H), overall_binding: Binding::Shall, inactivity: Some(Duration::from_secs(15 * 60)) },
        }
    }

    pub const fn all() -> [ReauthLimit; 3] {
        [ReauthLimit::of(AssuranceLevel::Aal1), ReauthLimit::of(AssuranceLevel::Aal2), ReauthLimit::of(AssuranceLevel::Aal3)]
    }
}

/// How one requirement stands against the guideline's overall limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuidelineVerdict {
    /// the requirement's own age is within the limit
    Within,
    /// no own age (or a longer one), the limit is binding: idpr holds the limit
    Held,
    /// no own age (or a longer one), the limit is a recommendation: reported
    Longer,
}

impl GuidelineVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            GuidelineVerdict::Within => "within",
            GuidelineVerdict::Held => "held",
            GuidelineVerdict::Longer => "longer",
        }
    }
}

/// One line of [`ActionPolicy::guideline_findings`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuidelineFinding {
    /// the action, the pattern, or `default`
    pub entry: String,
    pub requirement: Requirement,
    pub limit: ReauthLimit,
    pub verdict: GuidelineVerdict,
}

/// `15m` · `1h` · `30s` · `2d` · `8h30m` → a duration (fndn_prim::value::Duration).
pub fn parse_duration(s: &str) -> Result<Duration> {
    // the parameter registry's duration (fndn_prim::value::Duration: a bare
    // number = seconds, ms…w units, compounds)
    fndn_prim::value::Duration::parse(s)
        .map(|d| d.as_std())
        .map_err(|e| IdprError::Config(format!("duration {:?}: {} (15m, 1h, 8h30m)", s.trim(), e.message)))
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
        // the answer names the age that holds (a binding limit of the guideline included)
        let asked = Requirement { min: req.min, max_age: req.effective_max_age() };
        let step = |short_by| Decision::StepUp(StepUp { action: action.to_string(), required: asked, have: a.level, short_by });
        if a.level < req.min {
            return step(ShortBy::Level);
        }
        if let Some(max) = req.effective_max_age() {
            let Some(at) = a.auth_time else { return step(ShortBy::UnknownAuthTime) };
            let age = now - at;
            if age.is_negative() || age.unsigned_abs() > max {
                return step(ShortBy::Age);
            }
        }
        Decision::Allow
    }

    /// Every entry and the default against the guideline's overall
    /// reauthentication limit of its level (SP 800-63B-4).
    pub fn guideline_findings(&self) -> Vec<GuidelineFinding> {
        let line = |entry: &str, r: &Requirement| GuidelineFinding { entry: entry.to_string(), requirement: *r, limit: ReauthLimit::of(r.min), verdict: r.guideline_verdict() };
        let mut out: Vec<GuidelineFinding> = self.actions.iter().map(|(k, r)| line(k, r)).collect();
        out.push(line("default", &self.default));
        out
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
            return Err(IdprError::Config(format!("the estate's policy may only raise the built-in requirements — weaker: {}", weaker.join(", "))));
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

    // SP 800-63B-4 §2.1.3, §2.2.3, §2.3.3: the limits as the final text states them
    #[test]
    fn the_guidelines_reauthentication_limits_per_level() {
        use AssuranceLevel::*;
        let h = |n: u64| Duration::from_secs(n * 3600);
        let (l1, l2, l3) = (ReauthLimit::of(Aal1), ReauthLimit::of(Aal2), ReauthLimit::of(Aal3));
        assert_eq!((l1.overall, l1.overall_binding, l1.inactivity, l1.section), (h(720), Binding::Should, None, "2.1.3"));
        assert_eq!((l2.overall, l2.overall_binding, l2.inactivity, l2.section), (h(24), Binding::Should, Some(h(1)), "2.2.3"));
        assert_eq!((l3.overall, l3.overall_binding, l3.inactivity, l3.section), (h(12), Binding::Shall, Some(Duration::from_secs(900)), "2.3.3"));
        assert_eq!(ReauthLimit::all().map(|l| l.level), [Aal1, Aal2, Aal3]);
    }

    // the built-in table: no AAL3 entry beyond the binding 12 hours, each AAL3 age within the 15 minutes … 1 hour AO chose
    #[test]
    fn the_built_in_requirements_stand_within_the_binding_limit() {
        let p = ActionPolicy::default();
        let f = p.guideline_findings();
        assert_eq!(f.len(), p.actions.len() + 1);
        for l in &f {
            if l.requirement.min == AssuranceLevel::Aal3 {
                assert_eq!(l.verdict, GuidelineVerdict::Within, "{}", l.entry);
                assert_eq!(l.requirement.effective_max_age(), l.requirement.max_age, "{}", l.entry);
            }
            assert_ne!(l.verdict, GuidelineVerdict::Held, "{}: a built-in entry needs no cut", l.entry);
        }
        // the entries without an age stand on a recommendation only: reported
        let longer: Vec<&str> = f.iter().filter(|l| l.verdict == GuidelineVerdict::Longer).map(|l| l.entry.as_str()).collect();
        assert_eq!(longer, ["proj.read", "default"]);
    }

    // an estate's AAL3 requirement without an age, or with a longer one: 12 hours hold
    #[test]
    fn an_aal3_requirement_never_outlives_twelve_hours() {
        let now = OffsetDateTime::now_utc();
        let h12 = Duration::from_secs(12 * 3600);
        let mut p = ActionPolicy::default();
        p.actions.insert("lab.vault.open".into(), Requirement::min(AssuranceLevel::Aal3));
        p.actions.insert("lab.vault.list".into(), Requirement { min: AssuranceLevel::Aal3, max_age: Some(Duration::from_secs(48 * 3600)) });
        p.actions.insert("lab.note.write".into(), Requirement::min(AssuranceLevel::Aal2));
        for a in ["lab.vault.open", "lab.vault.list"] {
            assert_eq!(p.requirement_for(a).0.effective_max_age(), Some(h12));
            assert_eq!(p.requirement_for(a).0.guideline_verdict(), GuidelineVerdict::Held);
            assert_eq!(p.check(a, &at(AssuranceLevel::Aal3, Some(11 * 60), now), now), Decision::Allow, "{a}: 11 hours");
            let Decision::StepUp(s) = p.check(a, &at(AssuranceLevel::Aal3, Some(12 * 60 + 1), now), now) else { panic!("{a}: 12 h 1 min must ask again") };
            assert_eq!((s.short_by, s.required.max_age), (ShortBy::Age, Some(h12)));
            assert!(s.www_authenticate().contains("max_age=43200"), "{}", s.www_authenticate());
            let Decision::StepUp(s) = p.check(a, &at(AssuranceLevel::Aal3, None, now), now) else { panic!("{a}: an unknown time fails the limit") };
            assert_eq!(s.short_by, ShortBy::UnknownAuthTime);
        }
        // a recommended limit cuts nothing: an AAL2 requirement without an age stays without one
        assert_eq!(p.requirement_for("lab.note.write").0.effective_max_age(), None);
        assert_eq!(p.requirement_for("lab.note.write").0.guideline_verdict(), GuidelineVerdict::Longer);
        assert_eq!(p.check("lab.note.write", &at(AssuranceLevel::Aal2, Some(72 * 60), now), now), Decision::Allow);
        assert_eq!(p.check("lab.note.write", &at(AssuranceLevel::Aal2, None, now), now), Decision::Allow);
        // a shorter own age wins over the limit
        assert_eq!(p.requirement_for("prot.keys.rotate").0.effective_max_age(), Some(Duration::from_secs(300)));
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
