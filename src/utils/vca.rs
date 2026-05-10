use credx::vca::api::{CredentialLabel, RawIndex, SharedParamKey};

use crate::data_types::{cred_def::CredentialDefinitionId, presentation::SubProofReferent};

/// Create credential label given an integer ID, unique for each credential.
/// This integer ID has no special meaning, and thus can be assigned arbitrarily,
/// such as with a loop variable.
pub fn make_credential_label(id: u32) -> CredentialLabel {
    format!("CredentialLabel-{id}")
}

pub fn make_accumulator_public_data_shared_param_key(id: u32) -> SharedParamKey {
    format!("RevocationAccumulatorPublicDataLabel-{id}")
}

pub fn make_membership_proving_key_shared_param_key(id: u32) -> SharedParamKey {
    format!("MembershipProvingKeyLabel-{id}")
}

pub fn make_accumulator_shared_param_key(id: u32) -> SharedParamKey {
    format!("RevocationAccumulatorLabel-{id}")
}

pub fn make_accumulator_seq_num_label(id: u32) -> SharedParamKey {
    format!("AccumulatorSeqNumLabel-{id}")
}

/// Create `SharedParamKey` for signer public data, unique for each credential definition.
pub(crate) fn make_signer_public_data_shared_param_key(cred_def_id: &CredentialDefinitionId) -> SharedParamKey {
    format!("SignerLabel-{}", cred_def_id.0)
}

pub(crate) fn make_range_proof_shared_param_key(
    spr: &SubProofReferent, idx: RawIndex, tag: &str
) -> String {
    format!("RangeProof-{}[{}]:{}", spr.sub_proof_index, idx, tag)
}
