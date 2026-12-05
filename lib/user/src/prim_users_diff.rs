//! OLD VS NEW: idpr-user's own path of op/user's account store (kept here
//! only as the old side) against op/user's (`user_lib::users_file`) it
//! delegates to now. No expected divergence: both take `AO_USERS_FILE`
//! (an empty value not given), else `<data root>/ao/users.toml`.
use std::path::PathBuf;

fn old_users_file() -> PathBuf {
    std::env::var("AO_USERS_FILE").ok().filter(|p| !p.is_empty()).map(PathBuf::from).unwrap_or_else(|| fndn_prim::place::Roots::now().data().to_path_buf().join("ao").join("users.toml"))
}

#[test]
fn the_store_path_is_the_same() {
    let saved = std::env::var_os("AO_USERS_FILE");
    for v in [None, Some(""), Some("/srv/estate/accounts.toml")] {
        match v {
            Some(v) => std::env::set_var("AO_USERS_FILE", v),
            None => std::env::remove_var("AO_USERS_FILE"),
        }
        assert_eq!(crate::users_file(), old_users_file(), "AO_USERS_FILE={v:?}");
    }
    match saved {
        Some(v) => std::env::set_var("AO_USERS_FILE", v),
        None => std::env::remove_var("AO_USERS_FILE"),
    }
}
