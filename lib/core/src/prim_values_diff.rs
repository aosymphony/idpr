//! THE DIFFERENTIAL TEST of the duration move (class `duration`): the copy
//! this crate carried (module `legacy`, verbatim) against the reader on
//! `fndn_prim::value::Duration`, over `fndn_prim::fixtures::duration_inputs()`.
//! They may differ only by the expected divergences of op/fndn
//! `fixtures/expected-divergences.tsv` (class duration, copy `op/idnt lib/core policy.rs parse_duration`).

#[allow(dead_code, clippy::all)]
mod legacy {
    use std::time::Duration;
    use crate::error::{IdntError, Result};
pub(super) fn parse_duration(s: &str) -> Result<Duration> {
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
}

#[test]
fn parse_duration_old_vs_new() {
    fndn_prim::fixtures::assert_duration_divergences(
        "op/idnt lib/core policy.rs parse_duration",
        |s| legacy::parse_duration(s).ok(),
        |s| crate::policy::parse_duration(s).ok(),
        &[("week", "w is no unit"), ("blank", "a blank inside"), ("case", "upper-case unit"), ("fraction", "a fraction is refused"), ("millis", "ms is no unit"), ("compound", "one unit only")],
    );
}
