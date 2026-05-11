use std::collections::HashMap;

use version_specific_imports::*;

#[cfg(not(feature = "vca"))]
mod version_specific_imports {
    pub(crate) use crate::cl::Proof;
    pub(crate) use crate::error::ValidationError;
    pub(crate) use crate::utils::validation::Validatable;
}

#[cfg(feature = "vca")]
mod version_specific_imports {
    // V1's Proof, defined in anoncreds-clsignatures-rs, comprises multiple
    // subproofs.  For VCA, we use DataForVerifier, which contains a single
    // proof for all requirements.  Nonetheless, the RequestedProof structure
    // used to relate requirements to presented credentials has a notion of
    // "SubProof indexes" (in SubProofReferent, RevealedAttributeInfo, and
    // RevealedAttributeGroupInfo); these are simply indexes in to the list of
    // presented credentials, and do not refer to actual SubProofs for VCA.
    pub type Proof = credx::vca::types::DataForVerifier;
}

use super::{
    cred_def::CredentialDefinitionId, rev_reg_def::RevocationRegistryDefinitionId, schema::SchemaId,
};

#[derive(Debug, Deserialize, Serialize)]
pub struct Presentation {
    pub proof: Proof,
    pub requested_proof: RequestedProof,
    pub identifiers: Vec<Identifier>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct RequestedProof {
    pub revealed_attrs: HashMap<String, RevealedAttributeInfo>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    #[serde(default)]
    pub revealed_attr_groups: HashMap<String, RevealedAttributeGroupInfo>,
    #[serde(default)]
    pub self_attested_attrs: HashMap<String, String>,
    #[serde(default)]
    pub unrevealed_attrs: HashMap<String, SubProofReferent>,
    #[serde(default)]
    pub predicates: HashMap<String, SubProofReferent>,
}

// VCA does not have SubProofs as such, but still needs to identify the
// presented credential associated with various requirements.  This is the "sub
// proof index" stored in various parts of RequestedProof, and this function
// searches those parts to find the "sub proof index" associated with a given
// referent.  See also comment in VCA's version_specific_imports in
// src/data_types/presentation.rs.
#[cfg(feature = "vca")]
pub fn get_sub_proof_referent_for_referent(
    req_prf: &RequestedProof,
    referent: &String
) -> Option<SubProofReferent> {
    if let Some(spi) = req_prf.revealed_attrs.get(referent).map(|x| x.sub_proof_index) {
        return Some(SubProofReferent{sub_proof_index:spi})
    };
    if let Some(spi) = req_prf.revealed_attr_groups.get(referent).map(|x| x.sub_proof_index) {
        return Some(SubProofReferent{sub_proof_index:spi})
    };
    if let Some(spi) = req_prf.predicates.get(referent).map(|x| x.sub_proof_index) {
        return Some(SubProofReferent{sub_proof_index:spi})
    };
    None
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct SubProofReferent {
    pub sub_proof_index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct RevealedAttributeInfo {
    pub sub_proof_index: u32,
    pub raw: String,
    pub encoded: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct RevealedAttributeGroupInfo {
    pub sub_proof_index: u32,
    pub values: HashMap<String /* attribute name */, AttributeValue>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct AttributeValue {
    pub raw: String,
    pub encoded: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub struct Identifier {
    pub schema_id: SchemaId,
    pub cred_def_id: CredentialDefinitionId,
    pub rev_reg_id: Option<RevocationRegistryDefinitionId>,
    pub timestamp: Option<u64>,
}

#[cfg(not(feature = "vca"))]
impl Validatable for Presentation {
    fn validate(&self) -> Result<(), ValidationError> {
        for identifier in &self.identifiers {
            identifier.schema_id.validate()?;
            identifier.cred_def_id.validate()?;
            identifier
                .rev_reg_id
                .as_ref()
                .map(Validatable::validate)
                .transpose()?;
        }
        Ok(())
    }
}

#[cfg(feature = "vca")]
pub use vca::*;
#[cfg(feature = "vca")]
mod vca {
    /// Referent ID provided by verifier.
    #[derive(Debug, Deserialize, Serialize, Clone, Hash, PartialEq, Eq)]
    pub struct V1AttrReferent(pub String);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_requested_proof_with_empty_revealed_attr_groups() {
        let mut req_proof_old: RequestedProof = Default::default();
        req_proof_old.revealed_attrs.insert(
            "attr1".to_string(),
            RevealedAttributeInfo {
                sub_proof_index: 0,
                raw: "123".to_string(),
                encoded: "123".to_string(),
            },
        );
        let json = json!(req_proof_old).to_string();
        let req_proof: RequestedProof = serde_json::from_str(&json).unwrap();
        assert!(req_proof.revealed_attr_groups.is_empty())
    }
}
