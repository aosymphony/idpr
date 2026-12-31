//! THE OLD-VERSUS-NEW DIFFERENTIAL TESTS (hand-written) of the roots copies this crate carried that moved to
//! `fndn_prim::place`: each runs the copy as it stood and its replacement over the same worlds; they may differ
//! only by the expected divergences of their class (fndn-prim fixtures/expected-divergences.tsv).

use fndn_prim::fixtures::assert_divergences;
use fndn_prim::place_kit::roots;

#[test]
fn binary_is_the_family_command() {
    // lib/core/src/lib.rs binary: format!("aoex-{FAMILY}") before
    assert_divergences("roots", "op/idpr lib/core lib.rs binary", &[crate::FAMILY.to_string()], |f| format!("aoex-{f}"), |_| crate::binary(), &[]);
}
