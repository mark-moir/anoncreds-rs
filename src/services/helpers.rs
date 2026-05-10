pub use version_specific_imports::*;

#[cfg(not(feature = "vca"))]
mod version_specific_imports {
    pub use crate::cl::{SubProofRequest, Verifier};
}

#[cfg(feature = "vca")]
mod version_specific_imports {
    pub use crate::cl::{accumulator_member_from_rev_reg_index, LINK_SECRET_INDEX, LINK_SECRET_OFFSET};
    pub use crate::data_types::cred_def::CredentialDefinition;
    pub use crate::error::{Error, ErrorKind};
    pub use crate::types::AttributeValues;
    pub use credx::vca::api::{ClaimType, ClaimType::*, CredAttrIndexAndDataValue, DataValue, DataValue::*};
}

use crate::cl::{
    CredentialSchema, CredentialValues as CLCredentialValues, Issuer, NonCredentialSchema,
    bn::BigNumber,
};

use crate::data_types::presentation::RequestedProof;
use crate::data_types::rev_reg_def::RevocationRegistryDefinitionId;
use crate::data_types::schema::Schema;
use crate::data_types::{
    credential::CredentialValues,
    link_secret::LinkSecret,
    nonce::Nonce,
    pres_request::{NonRevokedInterval, PresentationRequestPayload},
};
use crate::error::Result;
use anoncreds_clsignatures::Predicate;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[cfg(feature = "vca")]
use crate::VCA_API;

pub fn attr_common_view(attr: &str) -> String {
    attr.replace(' ', "").to_lowercase()
}

pub fn build_credential_schema(schema: &Schema) -> Result<CredentialSchema> {
    trace!("build_credential_schema >>> schema: {:?}", schema);

    let mut credential_schema_builder = Issuer::new_credential_schema_builder()?;
    for attr in schema.attr_names.0.iter() {
        credential_schema_builder.add_attr(&attr_common_view(attr))?;
    }

    let res = credential_schema_builder.finalize()?;

    trace!("build_credential_schema <<< res: {:?}", res);

    Ok(res)
}

pub fn build_non_credential_schema() -> Result<NonCredentialSchema> {
    trace!("build_non_credential_schema");

    let mut non_credential_schema_builder = Issuer::new_non_credential_schema_builder()?;
    // value is master_secret as that's what's historically been used in published credential definitions
    non_credential_schema_builder.add_attr("master_secret")?;
    let res = non_credential_schema_builder.finalize()?;

    trace!("build_non_credential_schema <<< res: {:?}", res);
    Ok(res)
}

#[cfg(not(feature = "vca"))]
pub fn build_credential_values(
    credential_values: &CredentialValues,
    link_secret: Option<&LinkSecret>,
) -> Result<CLCredentialValues> {
    trace!(
        "build_credential_values >>> credential_values: {:?}",
        credential_values
    );

    let mut credential_values_builder = Issuer::new_credential_values_builder()?;
    for (attr, values) in credential_values.0.iter() {
        credential_values_builder.add_dec_known(&attr_common_view(attr), &values.encoded)?;
    }
    if let Some(ls) = link_secret {
        // value is master_secret as that's what's historically been used in published credential definitions
        credential_values_builder.add_value_hidden("master_secret", &ls.0)?;
    }

    let res = credential_values_builder.finalize()?;

    trace!("build_credential_values <<< res: {:?}", res);

    Ok(res)
}

#[cfg(feature = "vca")]
pub fn build_credential_values(
    cred_def: &CredentialDefinition,
    revocation_index: Option<&u32>,
    vals: &CredentialValues,
    link_secret: Option<&LinkSecret>,
) -> Result<CLCredentialValues> {
    trace!("build_credential_values >>>>>>\n{cred_def:?}\n\n{vals:?}");
    let vca_schema = &cred_def.value.primary.signer_public_data.signer_public_schema;

    // Determine indices for each value provided, matching attribute names to cred_def attribute names
    let mut pairs: Vec<(usize, AttributeValues)> = vals
        .0
        .clone()
        .into_iter()
        .map(|(name, value)| {
            let idx = cred_def.get_attr_index(&name)
                .ok_or_else(|| {
                    err_msg!(
                        Unexpected,
                        "Attribute with name \"{}\" not found in CredentialDefinition",
                        name)
                })?;
            Ok((idx, value))
        })
        .collect::<Result<Vec<_>>>()?;

    if let Some(ls) = link_secret {
        let v = AttributeValues {raw: ls.0.clone(), encoded: ls.0.clone()};
        // value is master_secret as that's what's historically been used in published credential definitions
        pairs.push((LINK_SECRET_INDEX, v));
    }

    if let Some(registry_idx) = revocation_index {
        let vca_schema = &cred_def.value.primary.signer_public_data.signer_public_schema;
        // NOTE: assumes CTAccumulatorMember is last in schema
        if Some(&CTAccumulatorMember) != vca_schema.last() {
                return Err(err_msg!(Input,
                                    "Revocation config provided, but schema does not contain CTAccumulatorMember"))
        }
        let am = accumulator_member_from_rev_reg_index(*registry_idx);
        let v = AttributeValues {raw: am.clone(), encoded: am.clone()};
        pairs.push((vca_schema.len() - 1, v))
    }

    // If link secret is not included (called by Issuer), one fewer pair is expected
    let account_for_link_secret = link_secret.is_none() as usize;
    // Make sure we found exactly one value for each expected attribute (minus one for link secret)
    if pairs.len() + account_for_link_secret != vca_schema.len() {
        return Err(Error::from_msg(ErrorKind::Input,
        format!("Mismatched lengths for provided values and VCA schema ({} vs {}): {pairs:?} {vca_schema:?}",
                pairs.len(), vca_schema.len())));
    }

    pairs.sort_unstable_by_key(|&(index, _)| index);
    // Redundant because attribute names in vals are distinct (keys of a HashMap) and attribute
    // names in cred_def attribute names should be distinct.  Check just in case.
    assert!(
        pairs
            .iter()
            .enumerate()
            .all(|(i, &(index, _))| i + LINK_SECRET_OFFSET == index),
        "Provided attribute names do not match expected ones"
    );

    let attrs_values: Vec<CredAttrIndexAndDataValue> = pairs
        .iter()
        .map(|(i, val)| {
            // Look up ClaimType
            let ct = vca_schema.get(*i).ok_or_else(|| {
                Error::from_msg(
                    ErrorKind::Input,
                    format!("Index {i} out of range for VCA schema {vca_schema:?}"),
                )
            })?;
            // Produce DataValue from ClaimType and provided value
            Ok(CredAttrIndexAndDataValue {
                index: *i as u64,
                value: data_val_from_claim_type_and_val(ct, val)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(CLCredentialValues {attrs_values})
}

#[cfg(feature = "vca")]
fn data_val_from_claim_type_and_val(
    ct: &ClaimType,
    val: &AttributeValues,
) -> Result<DataValue> {
    match ct {
        CTInt => {
            let parsed = val.encoded.parse::<i32>().map_err(|e| {
                Error::from_msg(
                    ErrorKind::Input,
                    format!("Failed to parse i32: {e}, {val:?}"),
                )
            })?;
            // Values to be signed are offset (biased) to be non-negative because VCA backend range
            // checks are on non-negative values.  Range check bounds are similarly biased before
            // being provided to the backend; see validate_predicate_info.
            let biased = bias_ctint(parsed)?;
            Ok(DVInt(biased))
        }
        _ => Ok(DVText(val.encoded.clone())),
    }
}

#[cfg(feature = "vca")]
pub(crate) fn bias_ctint(value: i32) -> Result<u64> {
    // Shift i32 domain to start at 0.
    let bias = -(i32::MIN as i128);
    let required_max = i32::MAX as i128 + bias;
    let max_value = (VCA_API.get_range_proof_max_value)() as i128;
    if max_value < required_max {
        return Err(Error::from_msg(
            ErrorKind::VcaError,
            format!(
                "bias_ctint: Backend max ({max_value}) too small to support full i32 range (needs {required_max})"
            ),
        ));
    }
    let biased = bias + value as i128;
    if biased < 0 || biased > max_value {
        return Err(Error::from_msg(
            ErrorKind::VcaError,
            format!(
                "bias_ctint: CTInt value {} is out of supported range for this backend (bias {}, max {})",
                value, bias, max_value
            ),
        ));
    }
    Ok(biased as u64)
}

/// Returns the index of the accumulator member attribute in a VCA schema.
/// Convention: link secret is at index 0, normal attributes follow, and the accumulator
/// member (if present) is appended last. Errors if the schema does not end with CTAccumulatorMember.
#[cfg(feature = "vca")]
pub(crate) fn accumulator_member_index(vca_schema: &[ClaimType]) -> Result<u64> {
    if vca_schema.last() != Some(CTAccumulatorMember).as_ref() {
        return Err(Error::from_msg(
            ErrorKind::VcaError,
            format!("Expected CTAccumulatorMember as last entry in schema, got {:?}", vca_schema),
        ));
    }
    Ok(vca_schema.len() as u64 - 1)
}

pub fn encode_credential_attribute(raw_value: &str) -> Result<String> {
    if let Ok(val) = raw_value.parse::<i32>() {
        Ok(val.to_string())
    } else {
        let digest = Sha256::digest(raw_value.as_bytes());
        #[cfg(target_endian = "big")]
        let digest = {
            let mut d = digest;
            d.reverse();
            d
        };
        Ok(BigNumber::from_bytes(&digest)?.to_dec()?)
    }
}

#[cfg(not(feature = "vca"))]
pub fn build_sub_proof_request(
    attrs_for_credential: &Vec<String>,
    predicates_for_credential: &Vec<Predicate>,
) -> Result<SubProofRequest> {
    trace!(
        "build_sub_proof_request >>> attrs_for_credential: {:?}, predicates_for_credential: {:?}",
        attrs_for_credential, predicates_for_credential
    );

    let mut sub_proof_request_builder = Verifier::new_sub_proof_request_builder()?;

    for attr in attrs_for_credential {
        sub_proof_request_builder.add_revealed_attr(&attr_common_view(attr))?;
    }

    for predicate in predicates_for_credential {
        let p_type = format!("{:?}", predicate.p_type);

        sub_proof_request_builder.add_predicate(
            &attr_common_view(&predicate.attr_name),
            &p_type,
            predicate.value,
        )?;
    }

    let res = sub_proof_request_builder.finalize()?;

    trace!("build_sub_proof_request <<< res: {:?}", res);

    Ok(res)
}

pub fn new_nonce() -> Result<Nonce> {
    Nonce::new().map_err(err_map!(Unexpected))
}

#[cfg(not(feature = "vca"))]
pub fn get_non_revoked_interval(
    attrs_nonrevoked_interval: Option<NonRevokedInterval>,
    pred_nonrevoked_interval: Option<NonRevokedInterval>,
    pres_req: &PresentationRequestPayload,
    rev_reg_id: Option<&RevocationRegistryDefinitionId>,
    nonrevoke_interval_override: Option<
        &HashMap<RevocationRegistryDefinitionId, HashMap<u64, u64>>,
    >,
) -> Option<NonRevokedInterval> {
    let mut interval: Option<NonRevokedInterval> = None;

    if let Some(rev_reg_id) = rev_reg_id {
        // Collapse to the most stringent local interval for the attributes / predicates,
        // we can do this because there is only 1 revocation status list for this credential
        // if it satisfies the most stringent interval, it will satisfy all intervals
        interval = match (attrs_nonrevoked_interval, pred_nonrevoked_interval) {
            (Some(attr), None) => Some(attr),
            (None, Some(pred)) => Some(pred),
            (Some(mut attr), Some(pred)) => {
                attr.compare_and_set(&pred);
                Some(attr)
            }
            _ => None,
        };

        // Global interval is override by the local one,
        // we only need to update if local is None and Global is Some,
        // do not need to update if global is more stringent
        if let (Some(global), None) = (pres_req.non_revoked.clone(), interval.as_mut()) {
            interval = Some(global);
        };

        // Override Interval if an earlier `from` value is accepted by the verifier
        nonrevoke_interval_override.map(|maps| {
            maps.get(rev_reg_id)
                .map(|map| interval.as_mut().map(|int| int.update_with_override(map)))
        });
    }

    interval
}

pub fn get_requested_non_revoked_interval(
    rev_reg_id: Option<&RevocationRegistryDefinitionId>,
    local_nonrevoked_interval: Option<&NonRevokedInterval>,
    global_nonrevoked_interval: Option<&NonRevokedInterval>,
    nonrevoke_interval_override: Option<
        &HashMap<RevocationRegistryDefinitionId, HashMap<u64, u64>>,
    >,
) -> Option<NonRevokedInterval> {
    let mut interval: Option<NonRevokedInterval> = local_nonrevoked_interval.cloned();

    if let Some(rev_reg_id) = rev_reg_id {
        // Global interval is override by the local one,
        // we only need to update if local is None and Global is Some,
        // do not need to update if global is more stringent
        if let (Some(global), None) = (global_nonrevoked_interval, interval.as_mut()) {
            interval = Some(global.clone());
        };

        // Override Interval if an earlier `from` value is accepted by the verifier
        nonrevoke_interval_override.map(|maps| {
            maps.get(rev_reg_id)
                .map(|map| interval.as_mut().map(|int| int.update_with_override(map)))
        });
    }

    interval
}

impl PresentationRequestPayload {
    pub(crate) fn get_requested_attributes(
        &self,
        referents: &HashSet<String>,
    ) -> Result<(Vec<String>, Option<NonRevokedInterval>)> {
        trace!("get_requested_attributes >>> referents: {:?}", referents);
        let mut non_revoked_interval: Option<NonRevokedInterval> = None;
        let mut attributes: Vec<String> = Vec::new();

        for referent in referents {
            let requested = self
                .requested_attributes
                .get(referent)
                .cloned()
                .ok_or_else(|| err_msg!("Requested Attribute {} not found in request", referent))?;

            if let Some(int) = &requested.non_revoked {
                match non_revoked_interval.as_mut() {
                    Some(ni) => {
                        ni.compare_and_set(int);
                    }
                    None => non_revoked_interval = Some(int.clone()),
                }
            }
            if let Some(name) = requested.name {
                attributes.push(name);
            }
            if let Some(names) = requested.names {
                names
                    .iter()
                    .for_each(|name| attributes.push(name.to_string()))
            }
        }

        trace!(
            "get_requested_attributes <<< revealed_attrs_for_credential: {:?}",
            attributes
        );
        Ok((attributes, non_revoked_interval))
    }

    pub(crate) fn get_requested_predicates(
        &self,
        referents: &HashSet<String>,
    ) -> Result<(Vec<Predicate>, Option<NonRevokedInterval>)> {
        trace!("get_requested_predicates >>> referents: {:?}", referents);
        let mut non_revoked_interval: Option<NonRevokedInterval> = None;
        let mut predicates: Vec<Predicate> = Vec::with_capacity(self.requested_predicates.len());

        for referent in referents {
            let requested = self
                .requested_predicates
                .get(referent)
                .cloned()
                .ok_or_else(|| err_msg!("Requested Predicate {} not found in request", referent))?;

            if let Some(int) = &requested.non_revoked {
                match non_revoked_interval.as_mut() {
                    Some(ni) => {
                        ni.compare_and_set(int);
                    }
                    None => non_revoked_interval = Some(int.clone()),
                }
            }
            predicates.push(Predicate {
                attr_name: requested.name,
                p_type: requested.p_type.into(),
                value: requested.p_value,
            });
        }

        trace!(
            "get_requested_predicates <<< revealed_predicates_for_credential: {:?}",
            predicates
        );
        Ok((predicates, non_revoked_interval))
    }
}

impl RequestedProof {
    // get list of revealed attributes per credential
    pub(crate) fn get_attributes_for_credential(&self, index: u32) -> HashSet<String> {
        let mut referents = HashSet::new();
        for (referent, into) in self.revealed_attrs.iter() {
            if into.sub_proof_index == index {
                referents.insert(referent.to_string());
            }
        }
        for (referent, into) in self.revealed_attr_groups.iter() {
            if into.sub_proof_index == index {
                referents.insert(referent.to_string());
            }
        }
        referents
    }

    // get list of revealed predicates per credential
    pub(crate) fn get_predicates_for_credential(&self, index: u32) -> HashSet<String> {
        let mut referents = HashSet::new();
        for (referent, info) in self.predicates.iter() {
            if info.sub_proof_index == index {
                referents.insert(referent.to_string());
            }
        }
        referents
    }
}

#[cfg(all(test, feature = "vca"))]
mod tests {
    use super::*;

    #[test]
    fn accumulator_member_index_finds_last() {
        let schema = vec![ClaimType::CTInt, ClaimType::CTText, ClaimType::CTAccumulatorMember];
        assert_eq!(accumulator_member_index(&schema).unwrap(), 2);
    }

    #[test]
    fn accumulator_member_index_errors_if_missing() {
        let schema = vec![ClaimType::CTInt, ClaimType::CTText];
        assert!(accumulator_member_index(&schema).is_err());
    }

    #[test]
    fn link_secret_index_constant_matches_convention() {
        // Link secret is fixed at position 0, so the first normal attribute follows immediately.
        assert_eq!(LINK_SECRET_INDEX, 0);
        assert_eq!(LINK_SECRET_OFFSET, LINK_SECRET_INDEX + 1);
    }
}
