#[macro_use]
mod macros;

#[macro_use]
extern crate log;

#[macro_use]
extern crate serde;

#[cfg(test)]
#[macro_use]
extern crate serde_json;

#[doc(hidden)]
pub use anoncreds_clsignatures as cl;

#[macro_use]
mod error;
#[doc(hidden)]
pub use self::error::Result;
pub use self::error::{Error, ErrorKind};

mod services;
pub use services::*;

mod utils;

#[cfg(feature = "ffi")]
mod ffi;

pub mod data_types;

#[cfg(feature = "vca")]
use version_specific_imports::*;
#[cfg(feature = "vca")]
mod version_specific_imports {
    pub use once_cell::sync::Lazy;
    pub use std::sync::Mutex;
    pub use std::sync::MutexGuard;
    pub use std::collections::HashMap;
    pub use credx::vca::api::VcaApi;
    pub use crate::services::types::CredentialRevocationState;
    pub use credx::vca::api::AccumulatorPublicData;
}

#[cfg(feature = "vca")]
pub(crate) static VCA_API: Lazy<VcaApi> = Lazy::new(crate::cl::vca_api_for_backend);

// REVOCATION_BOOTSTRAP_INFO is used to enable storing and looking up the initial
// CredentialRevocationState provided by the Issuer for credentials that support revocation using
// only the AccumulatorPublicData and the revocation registry index.  This avoids the need to change
// the interface of create_or_update_revocation_state.  Otherwise, this would be necessary because,
// unlike V1, VCA cannot generate an accumulator witness without knowing its original witness
// (because VCA does not use a Tails file like V1 does).

#[cfg(feature = "vca")]
type VcaBootstrapInfoType = HashMap<(AccumulatorPublicData,u32),CredentialRevocationState>;

#[cfg(feature = "vca")]
static REVOCATION_BOOTSTRAP_INFO: Lazy<Mutex<VcaBootstrapInfoType>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

#[cfg(feature = "vca")]
pub fn insert_revocation_bootstrap_info(
    msg: &str, apd: &AccumulatorPublicData, rev_reg_idx: u32, x: CredentialRevocationState
) -> Result<()> {
    let mut m = get_bootstrap_map(msg, "insert_revocation_bootstrap_info")?;
    m.insert((apd.clone(), rev_reg_idx), x);
    Ok(())
}

#[cfg(feature = "vca")]
pub fn get_revocation_bootstrap_info(
    msg: &str, apd: &AccumulatorPublicData, rev_reg_idx: u32
) -> Result<CredentialRevocationState> {
    let m = get_bootstrap_map(msg, "get_revocation_bootstrap_info")?;
    (*m).get(&(apd.clone(), rev_reg_idx))
        .cloned()
        .ok_or_else(|| err_msg!(
            VcaError,
            "{}: get_revocation_bootstrap_info: ({:?}, {}): not found",
            msg, apd, rev_reg_idx))
}

#[cfg(feature = "vca")]
fn get_bootstrap_map(
    msg1: &str, msg2: &str,
) -> Result<MutexGuard<'static, VcaBootstrapInfoType>> {
    REVOCATION_BOOTSTRAP_INFO.lock().map_err(|e| err_msg!(
        Unexpected, "{} {} {}", msg1, msg2, &e.to_string()))
}
