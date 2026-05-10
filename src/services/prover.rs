pub use version_specific_imports::*;

#[cfg(not(feature = "vca"))]
mod version_specific_imports {
    pub use super::super::tails::TailsFileReader;
    pub use super::super::types::{
        Credential, CredentialOffer, CredentialRequest, CredentialRequestMetadata,
        Presentation, PresentationRequest, RevocationRegistryDefinition,
    };
    pub use crate::cl::{CredentialPublicKey, Issuer, RevocationRegistryDelta};
    pub use crate::cl::{Prover, ProofBuilder};
    pub use crate::data_types::cred_def::{CredentialDefinition, CredentialDefinitionId};
    pub use crate::data_types::pres_request::PresentationRequestPayload;
    pub use crate::data_types::presentation::{
        AttributeValue, Identifier, RequestedProof, RevealedAttributeGroupInfo,
        RevealedAttributeInfo, SubProofReferent
    };
    pub use crate::data_types::schema::{Schema, SchemaId};
    pub use crate::error::Error;
    pub use crate::services::helpers::{
        build_credential_schema, build_credential_values, build_non_credential_schema,
        build_sub_proof_request, get_non_revoked_interval, new_nonce,
    };
    pub use crate::types::{CredentialValues, PresentCredentials};
    pub(crate) use crate::types::PresentCredential;
    pub use crate::utils::validation::Validatable;
    pub use anoncreds_clsignatures::{NonCredentialSchema, Proof, SignatureCorrectnessProof};
    pub use bitvec::bitvec;
    pub use std::collections::HashSet;
    pub use std::convert::TryFrom;
    pub use std::ops::BitXor;
}

#[cfg(feature = "vca")]
mod version_specific_imports {
    pub use crate::types::RevocationInfo;
    pub use credx::vca::api::AccumulatorWitnessUpdateInfo;
    pub use credx::vca::api::ClaimType::*;
    pub use anoncreds_clsignatures::{blind_credential_secrets, NonRevocationCredentialSignature};
    pub use crate::cl::accumulator_element_from_rev_reg_index;
    pub use crate::cl::{
        BlindedOrUnblindedSignature, BlindedCredentialSecrets, BlindedCredentialSecretsCorrectnessProof,
        CredentialSecretsBlindingFactors,
    };
}

use crate::data_types::credential::AttributeValues;
use crate::data_types::rev_reg_def::RevocationRegistryDefinitionId;
use crate::data_types::rev_status_list::RevocationStatusList;
use crate::error::Result;
use crate::services::helpers::attr_common_view;
use crate::types::{CredentialRevocationState, LinkSecret};
use crate::cl::{CredentialSignature as CLCredentialSignature, RevocationRegistry, Witness};
use std::collections::HashMap;

/// Create a new random link secret which is cryptographically strong and pseudo-random
///
/// # Example
///
/// ```rust
/// use anoncreds::prover;
///
/// let link_secret = prover::create_link_secret()
///     .expect("Unable to create link secret");
///
/// ```
pub fn create_link_secret() -> Result<LinkSecret> {
    LinkSecret::new().map_err(err_map!(Unexpected))
}

/// Create an Anoncreds credential request according to the [Anoncreds v1.0 specification -
/// Credential Request](https://hyperledger.github.io/anoncreds-spec/#credential-request)
///
/// This object can be send as a response to a [`crate::types::CredentialOffer`] received from an
/// isuer
///
/// # Example
///
/// ```rust
/// use anoncreds::issuer;
/// use anoncreds::prover;
///
/// use anoncreds::types::CredentialDefinitionConfig;
/// use anoncreds::types::SignatureType;
/// use anoncreds::data_types::issuer_id::IssuerId;
/// use anoncreds::data_types::schema::SchemaId;
/// use anoncreds::data_types::cred_def::CredentialDefinitionId;
///
/// let attribute_names: &[&str] = &["name", "age"];
/// let issuer_id = IssuerId::new("did:web:xyz").expect("Invalid issuer ID");
/// let schema_id = SchemaId::new("did:web:xyz/resource/schema").expect("Invalid schema ID");
/// let cred_def_id = CredentialDefinitionId::new("did:web:xyz/resource/cred-def",).expect("Invalid credential definition ID");
///
/// let schema = issuer::create_schema("schema name",
///                                    "1.0",
///                                    issuer_id.clone(),
///                                    attribute_names.into()
///                                    ).expect("Unable to create schema");
///
/// let (cred_def, cred_def_priv, key_correctness_proof) =
///     issuer::create_credential_definition(schema_id.clone(),
///                                          &schema,
///                                          issuer_id,
///                                          "default-tag",
///                                          SignatureType::CL,
///                                          CredentialDefinitionConfig::default()
///                                          ).expect("Unable to create Credential Definition");
///
/// let credential_offer =
///     issuer::create_credential_offer(schema_id,
///                                     cred_def_id,
///                                     &key_correctness_proof,
///                                     ).expect("Unable to create Credential Offer");
///
/// let link_secret =
///     prover::create_link_secret().expect("Unable to create link secret");
///
/// let (credential_request, credential_request_metadata) =
///     prover::create_credential_request(Some("entropy"),
///                                       None,
///                                       &cred_def,
///                                       &link_secret,
///                                       "my-secret-id",
///                                       &credential_offer,
///                                       ).expect("Unable to create credential request");
/// ```
#[cfg(not(feature = "vca"))]
pub fn create_credential_request(
    entropy: Option<&str>,
    prover_did: Option<&str>,
    cred_def: &CredentialDefinition,
    link_secret: &LinkSecret,
    link_secret_id: &str,
    credential_offer: &CredentialOffer,
) -> Result<(CredentialRequest, CredentialRequestMetadata)> {
    trace!(
        "create_credential_request >>> entropy {:?}, prover_did {:?}, cred_def: {:?}, link_secret: {:?}, credential_offer: {:?}",
        entropy,
        prover_did,
        cred_def,
        secret!(&link_secret),
        credential_offer
    );

    let credential_pub_key = CredentialPublicKey::build_from_parts(
        &cred_def.value.primary,
        cred_def.value.revocation.as_ref(),
    )?;

    let mut credential_values_builder = Issuer::new_credential_values_builder()?;
    credential_values_builder.add_value_hidden("master_secret", &link_secret.0)?;
    let cred_values = credential_values_builder.finalize()?;

    let nonce = new_nonce()?;

    let (blinded_ms, link_secret_blinding_data, blinded_ms_correctness_proof) =
        Prover::blind_credential_secrets(
            &credential_pub_key,
            &credential_offer.key_correctness_proof,
            &cred_values,
            credential_offer.nonce.as_native(),
        )?;

    let credential_request = CredentialRequest::new(
        entropy,
        prover_did,
        credential_offer.cred_def_id.clone(),
        blinded_ms,
        blinded_ms_correctness_proof,
        nonce.clone(),
    )?;

    let credential_request_metadata = CredentialRequestMetadata {
        link_secret_blinding_data,
        nonce,
        link_secret_name: link_secret_id.to_string(),
    };

    trace!(
        "create_credential_request <<< credential_request: {:?}, credential_request_metadata: {:?}",
        credential_request, credential_request_metadata
    );

    Ok((credential_request, credential_request_metadata))
}

/// Process an incoming credential as received from the issuer.
///
/// # Example
///
/// ```rust
/// use anoncreds::issuer;
/// use anoncreds::prover;
/// use anoncreds::types::MakeCredentialValues;
///
/// use anoncreds::types::CredentialDefinitionConfig;
/// use anoncreds::types::SignatureType;
/// use anoncreds::data_types::issuer_id::IssuerId;
/// use anoncreds::data_types::schema::SchemaId;
/// use anoncreds::data_types::cred_def::CredentialDefinitionId;
///
/// let attribute_names: &[&str] = &["name", "age"];
/// let issuer_id = IssuerId::new("did:web:xyz").expect("Invalid issuer ID");
/// let schema_id = SchemaId::new("did:web:xyz/resource/schema").expect("Invalid schema ID");
/// let cred_def_id = CredentialDefinitionId::new("did:web:xyz/resource/cred-def",).expect("Invalid credential definition ID");
///
/// let schema = issuer::create_schema("schema name",
///                                    "1.0",
///                                    issuer_id.clone(),
///                                    attribute_names.into()
///                                    ).expect("Unable to create schema");
///
/// let (cred_def, cred_def_priv, key_correctness_proof) =
///     issuer::create_credential_definition(schema_id.clone(),
///                                          &schema,
///                                          issuer_id,
///                                          "default-tag",
///                                          SignatureType::CL,
///                                          CredentialDefinitionConfig::default()
///                                          ).expect("Unable to create Credential Definition");
///
/// let credential_offer =
///     issuer::create_credential_offer(schema_id,
///                                     cred_def_id,
///                                     &key_correctness_proof,
///                                     ).expect("Unable to create Credential Offer");
///
/// let link_secret =
///     prover::create_link_secret().expect("Unable to create link secret");
///
/// let (credential_request, credential_request_metadata) =
///     prover::create_credential_request(Some("entropy"),
///                                       None,
///                                       &cred_def,
///                                       &link_secret,
///                                       "my-secret-id",
///                                       &credential_offer,
///                                       ).expect("Unable to create credential request");
///
/// let mut credential_values = MakeCredentialValues::default();
/// credential_values.add_raw("name", "john").expect("Unable to add credential value");
/// credential_values.add_raw("age", "28").expect("Unable to add credential value");
///
/// let mut credential =
///     issuer::create_credential(&cred_def,
///                               &cred_def_priv,
///                               &credential_offer,
///                               &credential_request,
///                               credential_values.into(),
///                               None
///                               ).expect("Unable to create credential");
///
/// prover::process_credential(&mut credential,
///                            &credential_request_metadata,
///                            &link_secret,
///                            &cred_def,
///                            None
///                            ).expect("Unable to process the credential");
/// ```
#[cfg(not(feature = "vca"))]
pub fn process_credential(
    credential: &mut Credential,
    cred_request_metadata: &CredentialRequestMetadata,
    link_secret: &LinkSecret,
    cred_def: &CredentialDefinition,
    rev_reg_def: Option<&RevocationRegistryDefinition>,
) -> Result<()> {
    trace!(
        "process_credential >>> credential: {:?}, cred_request_metadata: {:?}, link_secret: {:?}, cred_def: {:?}, rev_reg_def: {:?}",
        credential,
        cred_request_metadata,
        secret!(&link_secret),
        cred_def,
        rev_reg_def
    );

    CLCredentialProver::new(link_secret).process_credential(
        &mut credential.signature,
        &credential.signature_correctness_proof,
        &credential.values,
        cred_request_metadata,
        cred_def,
        rev_reg_def,
        credential.rev_reg.as_ref(),
        credential.witness.as_ref(),
    )?;

    trace!("process_credential <<< ");

    Ok(())
}

/// Process an incoming credential as received from the issuer.
///
/// # Example
///
/// ```rust
/// use std::collections::HashMap;
///
/// use anoncreds::issuer;
/// use anoncreds::prover;
/// use anoncreds::verifier;
/// use anoncreds::types::MakeCredentialValues;
/// use anoncreds::types::PresentCredentials;
/// use anoncreds::types::CredentialDefinitionConfig;
/// use anoncreds::types::SignatureType;
/// use anoncreds::data_types::issuer_id::IssuerId;
/// use anoncreds::data_types::schema::SchemaId;
/// use anoncreds::data_types::cred_def::CredentialDefinitionId;
///
/// let attribute_names: &[&str] = &["name", "age"];
/// let issuer_id = IssuerId::new("did:web:xyz").expect("Invalid issuer ID");
/// let schema_id = SchemaId::new("did:web:xyz/resource/schema").expect("Invalid schema ID");
/// let cred_def_id = CredentialDefinitionId::new("did:web:xyz/resource/cred-def",).expect("Invalid credential definition ID");
///
/// let schema = issuer::create_schema("schema name",
///                                    "1.0",
///                                    issuer_id.clone(),
///                                    attribute_names.into()
///                                    ).expect("Unable to create schema");
///
/// let (cred_def, cred_def_priv, key_correctness_proof) =
///     issuer::create_credential_definition(schema_id.clone(),
///                                          &schema,
///                                          issuer_id,
///                                          "default-tag",
///                                          SignatureType::CL,
///                                          CredentialDefinitionConfig::default()
///                                          ).expect("Unable to create Credential Definition");
///
/// let credential_offer =
///     issuer::create_credential_offer(schema_id,
///                                     cred_def_id,
///                                     &key_correctness_proof,
///                                     ).expect("Unable to create Credential Offer");
///
/// let link_secret =
///     prover::create_link_secret().expect("Unable to create link secret");
///
/// let (credential_request, credential_request_metadata) =
///     prover::create_credential_request(Some("entropy"),
///                                       None,
///                                       &cred_def,
///                                       &link_secret,
///                                       "my-secret-id",
///                                       &credential_offer,
///                                       ).expect("Unable to create credential request");
///
/// let mut credential_values = MakeCredentialValues::default();
/// credential_values.add_raw("name", "john").expect("Unable to add credential value");
/// credential_values.add_raw("age", "28").expect("Unable to add credential value");
///
/// let mut credential =
///     issuer::create_credential(&cred_def,
///                               &cred_def_priv,
///                               &credential_offer,
///                               &credential_request,
///                               credential_values.into(),
///                               None
///                               ).expect("Unable to create credential");
///
/// prover::process_credential(&mut credential,
///                            &credential_request_metadata,
///                            &link_secret,
///                            &cred_def,
///                            None
///                            ).expect("Unable to process the credential");
///
/// let nonce = verifier::generate_nonce().expect("Unable to generate nonce");
/// let pres_request = serde_json::from_value(serde_json::json!({
///     "nonce": nonce,
///     "name":"example_presentation_request",
///     "version":"0.1",
///     "requested_attributes":{
///         "attr1_referent":{
///             "name":"name",
///             "restrictions": {
///                 "cred_def_id": "did:web:xyz/resource/cred-def"
///             }
///         },
///     },
///     "requested_predicates":{
///         "predicate1_referent":{"name":"age","p_type":">=","p_value":18}
///     }
/// }))
/// .expect("Unable to create presentation request");
///
/// let mut schemas = HashMap::new();
/// let schema_id = SchemaId::new_unchecked("did:web:xyz/resource/schema");
/// schemas.insert(schema_id, schema);
///
/// let mut cred_defs = HashMap::new();
/// let cred_def_id = CredentialDefinitionId::new_unchecked("did:web:xyz/resource/cred-def");
/// cred_defs.insert(cred_def_id, cred_def);
///
/// let mut present = PresentCredentials::default();
/// let mut cred1 = present.add_credential(
///     &credential,
///     None,
///     None,
/// );
/// cred1.add_requested_attribute("attr1_referent", true);
/// cred1.add_requested_predicate("predicate1_referent");
///
/// let presentation =
///     prover::create_presentation(&pres_request,
///                                 present,
///                                 None,
///                                 &link_secret,
///                                 &schemas,
///                                 &cred_defs
///                                 ).expect("Unable to create presentation");
/// ```
#[cfg(not(feature = "vca"))]
pub fn create_presentation(
    pres_req: &PresentationRequest,
    credentials: PresentCredentials<Credential>,
    self_attested: Option<HashMap<String, String>>,
    link_secret: &LinkSecret,
    schemas: &HashMap<SchemaId, Schema>,
    cred_defs: &HashMap<CredentialDefinitionId, CredentialDefinition>,
) -> Result<Presentation> {
    trace!(
        "create_presentation >>> credentials: {:?}, pres_req: {:?}, credentials: {:?}, self_attested: {:?}, link_secret: {:?}, schemas: {:?}, cred_defs: {:?}",
        credentials,
        pres_req,
        credentials,
        &self_attested,
        secret!(&link_secret),
        schemas,
        cred_defs
    );

    if credentials.is_empty() && self_attested.as_ref().map_or(true, HashMap::is_empty) {
        return Err(err_msg!(
            "No credential mapping or self-attested attributes presented"
        ));
    }
    // check for duplicate referents
    credentials.validate()?;

    let mut requested_proof = RequestedProof {
        self_attested_attrs: self_attested.unwrap_or_default(),
        ..Default::default()
    };

    let pres_req_val = pres_req.value();
    let mut sub_proof_index = 0;
    let mut identifiers: Vec<Identifier> = Vec::with_capacity(credentials.len());

    let mut proof_builder = CLProofBuilder::new(pres_req_val, schemas, cred_defs)?;

    for present in &credentials.0 {
        if present.is_empty() {
            continue;
        }
        let credential = present.cred;

        update_requested_proof(present, pres_req_val, sub_proof_index, &mut requested_proof)?;

        let proof_link_secret = present.link_secret.unwrap_or(link_secret);
        proof_builder.add_sub_proof(
            &credential.values,
            &credential.signature,
            proof_link_secret,
            &present,
            &credential.schema_id,
            &credential.cred_def_id,
            credential.rev_reg_id.as_ref(),
        )?;

        let identifier = Identifier {
            schema_id: credential.schema_id.clone(),
            cred_def_id: credential.cred_def_id.clone(),
            rev_reg_id: credential.rev_reg_id.clone(),
            timestamp: present.timestamp,
        };
        identifiers.push(identifier);

        sub_proof_index += 1;
    }

    let proof = proof_builder.build()?;

    let full_proof = Presentation {
        proof,
        requested_proof,
        identifiers,
    };

    trace!(
        "create_presentation <<< full_proof: {:?}",
        secret!(&full_proof)
    );

    Ok(full_proof)
}

/// Create a [`CredentialRevocationState`] based on a [`Witness`], [`RevocationStatusList`] and
/// timestamp.
pub fn create_revocation_state_with_witness(
    witness: Witness,
    revocation_status_list: &RevocationStatusList,
    timestamp: u64,
) -> Result<CredentialRevocationState> {
    let rev_reg = Option::<RevocationRegistry>::from(revocation_status_list)
        .ok_or_else(|| err_msg!(Unexpected, "Revocation Status List must have accum value"))?;

    Ok(CredentialRevocationState {
        witness,
        rev_reg,
        timestamp,
    })
}

/// Create or update the revocation state. If both the `rev_state` and `old_rev_status_list` are
/// supplied, it will update it. Otherwise it will create a new [`CredentialRevocationState`]
///
/// This can be done by anyone, allowing prover to offload this task The `tails_path` here is used
/// instead of `tails_location` in `revoc_reg_def` so prover can provide it
///
/// # Example
///
/// ```rust
/// use std::collections::BTreeSet;
/// use anoncreds::prover;
/// use anoncreds::issuer;
/// use anoncreds::types::CredentialDefinitionConfig;
/// use anoncreds::types::SignatureType;
/// use anoncreds::types::RegistryType;
/// use anoncreds::tails::TailsFileWriter;
/// use anoncreds::data_types::issuer_id::IssuerId;
/// use anoncreds::data_types::schema::SchemaId;
/// use anoncreds::data_types::cred_def::CredentialDefinitionId;
/// use anoncreds::data_types::rev_reg_def::RevocationRegistryDefinitionId;
///
/// let attribute_names: &[&str] = &["name", "age"];
/// let issuer_id = IssuerId::new("did:web:xyz").expect("Invalid issuer ID");
/// let schema_id = SchemaId::new("did:web:xyz/resource/schema").expect("Invalid schema ID");
/// let cred_def_id = CredentialDefinitionId::new("did:web:xyz/resource/cred-def",).expect("Invalid credential definition ID");
/// let rev_reg_def_id = RevocationRegistryDefinitionId::new("did:web:xyz/resource/rev-reg-def").expect("Invalid revocation registry definition ID");
///
/// let schema = issuer::create_schema("schema name",
///                                    "1.0",
///                                    issuer_id.clone(),
///                                    attribute_names.into()
///                                    ).expect("Unable to create schema");
///
/// let (cred_def, cred_def_priv, key_correctness_proof) =
///     issuer::create_credential_definition(schema_id.clone(),
///                                          &schema,
///                                          issuer_id.clone(),
///                                          "default-tag",
///                                          SignatureType::CL,
///                                          CredentialDefinitionConfig {
///                                             support_revocation: true
///                                          },
///                                          ).expect("Unable to create Credential Definition");
///
/// let mut tw = TailsFileWriter::new(None);
/// let (rev_reg_def, rev_reg_def_priv) =
///     issuer::create_revocation_registry_def(&cred_def,
///                                            cred_def_id,
///                                            "default-tag",
///                                            RegistryType::CL_ACCUM,
///                                            1000,
///                                            &mut tw
///                                            ).expect("Unable to create revocation registry");
///
/// let rev_status_list =
///     issuer::create_revocation_status_list(&cred_def,
///                                           rev_reg_def_id,
///                                           &rev_reg_def,
///                                           &rev_reg_def_priv,
///                                           true,
///                                           Some(10),
///                                           ).expect("Unable to create revocation status list");
///
/// let rev_status_list =
///     issuer::update_revocation_status_list(&cred_def,
///                                           &rev_reg_def,
///                                           &rev_reg_def_priv,
///                                           &rev_status_list,
///                                           Some(BTreeSet::from([1])),
///                                           None,
///                                           None,
///                                           ).expect("Unable to update revocation status list");
///
/// let rev_state =
///     prover::create_or_update_revocation_state(&rev_reg_def.value.tails_location,
///                                               &rev_reg_def,
///                                               &rev_status_list,
///                                               1,
///                                               None,
///                                               None
///                                               ).expect("Unable to create or update the revocation state");
/// ```
#[cfg(not(feature = "vca"))]
pub fn create_or_update_revocation_state(
    tails_path: &str,
    rev_reg_def: &RevocationRegistryDefinition,
    rev_status_list: &RevocationStatusList,
    rev_reg_idx: u32,
    rev_state: Option<&CredentialRevocationState>, // for witness update
    old_rev_status_list: Option<&RevocationStatusList>, // for witness update
) -> Result<CredentialRevocationState> {
    trace!(
        "create_or_update_revocation_state >>> revoc_reg_def: {:?}, \
    rev_status_list: {:?}, rev_reg_idx: {},  rev_state: {:?}, old_rev_status_list {:?}",
        rev_reg_def, rev_status_list, rev_reg_idx, rev_state, old_rev_status_list,
    );

    let rev_reg: Option<RevocationRegistry> = rev_status_list.into();
    let rev_reg = rev_reg.ok_or_else(|| {
        err_msg!("revocation registry is required to create or update the revocation state")
    })?;

    let timestamp = rev_status_list.timestamp().ok_or_else(|| {
        err_msg!("Timestamp is required to create or update the revocation state")
    })?;

    let mut issued = HashSet::<u32>::new();
    let mut revoked = HashSet::<u32>::new();
    let tails_reader = TailsFileReader::new(tails_path)?;
    let witness = if let (Some(source_rev_state), Some(source_rev_list)) =
        (rev_state, old_rev_status_list)
    {
        create_index_deltas(
            &rev_status_list
                .state_owned()
                .bitxor(source_rev_list.state()),
            rev_status_list.state(),
            &mut issued,
            &mut revoked,
        );

        let rev_reg_delta = RevocationRegistryDelta::from_parts(None, &rev_reg, &issued, &revoked);

        let mut witness = source_rev_state.witness.clone();
        witness.update(
            rev_reg_idx,
            rev_reg_def.value.max_cred_num,
            &rev_reg_delta,
            &tails_reader,
        )?;
        witness
    } else {
        let list_size = usize::try_from(rev_reg_def.value.max_cred_num)
            .map_err(|e| Error::from_msg(crate::ErrorKind::InvalidState, e.to_string()))?;
        // Issuance by default
        let bit: usize = 0;
        let list = bitvec![bit; list_size];
        create_index_deltas(
            &rev_status_list.state_owned().bitxor(list),
            rev_status_list.state(),
            &mut issued,
            &mut revoked,
        );
        let rev_reg_delta = RevocationRegistryDelta::from_parts(None, &rev_reg, &issued, &revoked);
        Witness::new(
            rev_reg_idx,
            rev_reg_def.value.max_cred_num,
            // issuance by default
            true,
            &rev_reg_delta,
            &tails_reader,
        )?
    };

    Ok(CredentialRevocationState {
        witness,
        rev_reg,
        timestamp,
    })
}

#[cfg(not(feature = "vca"))]
fn create_index_deltas(
    delta: &bitvec::vec::BitVec,
    list: &bitvec::vec::BitVec,
    issued: &mut HashSet<u32>,
    revoked: &mut HashSet<u32>,
) {
    for i in delta.iter_ones() {
        if list[i] {
            // true means cred has been revoked
            revoked.insert(i as u32);
        } else {
            // false means cred has not been
            issued.insert(i as u32);
        }
    }
}

fn get_credential_values_for_attribute(
    credential_attrs: &HashMap<String, AttributeValues>,
    requested_attr: &str,
) -> Option<AttributeValues> {
    trace!(
        "get_credential_values_for_attribute >>> credential_attrs: {:?}, requested_attr: {:?}",
        secret!(credential_attrs),
        requested_attr
    );

    let res = credential_attrs
        .iter()
        .find(|(key, _)| attr_common_view(key) == attr_common_view(requested_attr))
        .map(|(_, values)| values.clone());

    trace!(
        "get_credential_values_for_attribute <<< res: {:?}",
        secret!(&res)
    );

    res
}

#[cfg(not(feature = "vca"))]
fn update_requested_proof(
    present: &PresentCredential<'_, Credential>,
    proof_req: &PresentationRequestPayload,
    sub_proof_index: u32,
    requested_proof: &mut RequestedProof,
) -> Result<()> {
    trace!(
        "_update_requested_proof >>> presented: {:?}, sub_proof_index: {:?}, requested_proof: {:?}",
        secret!(&present),
        sub_proof_index,
        secret!(&requested_proof)
    );

    let credential = present.cred;
    let req_attrs_for_credential = &present.requested_attributes;
    let req_predicates_for_credential = &present.requested_predicates;

    for (attr_referent, revealed) in req_attrs_for_credential {
        if *revealed {
            let attribute = &proof_req.requested_attributes[attr_referent];

            if let Some(name) = &attribute.name {
                let attribute_values =
                    get_credential_values_for_attribute(&credential.values.0, name).ok_or_else(
                        || err_msg!("Credential value not found for attribute {:?}", name),
                    )?;

                requested_proof.revealed_attrs.insert(
                    attr_referent.clone(),
                    RevealedAttributeInfo {
                        sub_proof_index,
                        raw: attribute_values.raw,
                        encoded: attribute_values.encoded,
                    },
                );
            } else if let Some(names) = &attribute.names {
                let mut value_map: HashMap<String, AttributeValue> = HashMap::new();
                for name in names {
                    let attr_value =
                        get_credential_values_for_attribute(&credential.values.0, name)
                            .ok_or_else(|| {
                                err_msg!("Credential value not found for attribute {:?}", name)
                            })?;
                    value_map.insert(
                        name.clone(),
                        AttributeValue {
                            raw: attr_value.raw,
                            encoded: attr_value.encoded,
                        },
                    );
                }
                requested_proof.revealed_attr_groups.insert(
                    attr_referent.clone(),
                    RevealedAttributeGroupInfo {
                        sub_proof_index,
                        values: value_map,
                    },
                );
            }
        } else {
            requested_proof
                .unrevealed_attrs
                .insert(attr_referent.clone(), SubProofReferent { sub_proof_index });
        }
    }

    for predicate_referent in req_predicates_for_credential {
        requested_proof.predicates.insert(
            predicate_referent.clone(),
            SubProofReferent { sub_proof_index },
        );
    }

    trace!("_update_requested_proof <<<");

    Ok(())
}

#[cfg(not(feature = "vca"))]
pub(crate) struct CLCredentialProver<'a> {
    link_secret: &'a LinkSecret,
}

#[cfg(not(feature = "vca"))]
impl<'a> CLCredentialProver<'a> {
    pub(crate) fn new(link_secret: &'a LinkSecret) -> CLCredentialProver<'a> {
        CLCredentialProver { link_secret }
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn process_credential(
        &self,
        signature: &mut CLCredentialSignature,
        signature_correctness_proof: &SignatureCorrectnessProof,
        credential_values: &CredentialValues,
        cred_request_metadata: &CredentialRequestMetadata,
        cred_def: &CredentialDefinition,
        rev_reg_def: Option<&RevocationRegistryDefinition>,
        rev_reg: Option<&RevocationRegistry>,
        witness: Option<&Witness>,
    ) -> Result<()> {
        let credential_pub_key = CredentialPublicKey::build_from_parts(
            &cred_def.value.primary,
            cred_def.value.revocation.as_ref(),
        )?;
        let credential_values = build_credential_values(credential_values, Some(self.link_secret))?;
        let rev_pub_key = rev_reg_def.map(|d| &d.value.public_keys.accum_key);

        Prover::process_credential_signature(
            signature,
            &credential_values,
            signature_correctness_proof,
            &cred_request_metadata.link_secret_blinding_data,
            &credential_pub_key,
            cred_request_metadata.nonce.as_native(),
            rev_pub_key,
            rev_reg,
            witness,
        )?;

        trace!("process_credential <<< ");

        Ok(())
    }
}

#[cfg(not(feature = "vca"))]
pub(crate) struct CLProofBuilder<'a> {
    proof_builder: ProofBuilder,
    non_credential_schema: NonCredentialSchema,
    presentation_request: &'a PresentationRequestPayload,
    schemas: &'a HashMap<SchemaId, Schema>,
    cred_defs: &'a HashMap<CredentialDefinitionId, CredentialDefinition>,
}

#[cfg(not(feature = "vca"))]
impl<'a> CLProofBuilder<'a> {
    pub(crate) fn new(
        presentation_request: &'a PresentationRequestPayload,
        schemas: &'a HashMap<SchemaId, Schema>,
        cred_defs: &'a HashMap<CredentialDefinitionId, CredentialDefinition>,
    ) -> Result<CLProofBuilder<'a>> {
        let mut proof_builder = Prover::new_proof_builder()?;
        proof_builder.add_common_attribute("master_secret")?;
        let non_credential_schema = build_non_credential_schema()?;
        Ok(CLProofBuilder {
            proof_builder,
            non_credential_schema,
            presentation_request,
            schemas,
            cred_defs,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_sub_proof<T>(
        &mut self,
        credential_values: &CredentialValues,
        credential_signature: &anoncreds_clsignatures::CredentialSignature,
        link_secret: &LinkSecret,
        present: &PresentCredential<T>,
        schema_id: &SchemaId,
        cred_def_id: &CredentialDefinitionId,
        rev_reg_id: Option<&RevocationRegistryDefinitionId>,
    ) -> Result<()> {
        let schema = self.get_schema(schema_id)?;
        let cred_def = self.get_credential_definition(cred_def_id)?;

        let credential_pub_key = CredentialPublicKey::build_from_parts(
            &cred_def.value.primary,
            cred_def.value.revocation.as_ref(),
        )?;

        let credential_schema = build_credential_schema(schema)?;
        let credential_values = build_credential_values(credential_values, Some(link_secret))?;

        let attributes = present.get_revealed_attributes();
        let predicates = &present.requested_predicates;

        let (attrs_for_credential, attrs_nonrevoked_interval) = self
            .presentation_request
            .get_requested_attributes(&attributes)?;
        let (predicates_for_credential, pred_nonrevoked_interval) = self
            .presentation_request
            .get_requested_predicates(predicates)?;

        let non_revoked_interval = get_non_revoked_interval(
            attrs_nonrevoked_interval,
            pred_nonrevoked_interval,
            self.presentation_request,
            rev_reg_id,
            None,
        );

        let sub_proof_request =
            build_sub_proof_request(&attrs_for_credential, &predicates_for_credential)?;

        // Checks conditions to add revocation proof
        let (rev_reg, witness) = match non_revoked_interval {
            Some(_interval) => (
                present.rev_state.as_ref().map(|r_info| &r_info.rev_reg),
                present.rev_state.as_ref().map(|r_info| &r_info.witness),
            ),
            None => (None, None),
        };

        // if `present.rev_state` is available,
        // then it will create an init_proof that contains NRP.
        //
        // Therefore, this will have to be part of the finalised `aggregated_proof`.
        // Regardless if nonrevoke_interval is requested by the verifier
        self.proof_builder.add_sub_proof_request(
            &sub_proof_request,
            &credential_schema,
            &self.non_credential_schema,
            credential_signature,
            &credential_values,
            &credential_pub_key,
            rev_reg,
            witness,
        )?;

        Ok(())
    }

    pub(crate) fn build(&mut self) -> Result<Proof> {
        let proof = self
            .proof_builder
            .finalize(self.presentation_request.nonce.as_native())?;
        Ok(proof)
    }

    pub(crate) fn get_schema(&self, schema_id: &SchemaId) -> Result<&'a Schema> {
        self.schemas
            .get(schema_id)
            .ok_or_else(|| err_msg!("Schema not provided for ID: {:?}", schema_id))
    }

    pub(crate) fn get_credential_definition(
        &self,
        cred_def_id: &CredentialDefinitionId,
    ) -> Result<&'a CredentialDefinition> {
        self.cred_defs.get(cred_def_id).ok_or_else(|| {
            err_msg!(
                "Credential Definition not provided for ID: {:?}",
                cred_def_id
            )
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    macro_rules! hashmap {
        ($( $key: expr => $val: expr ),*) => {
            {
                let mut map = ::std::collections::HashMap::new();
                $(
                    map.insert($key, $val);
                )*
                map
            }
        }
    }

    mod get_credential_values_for_attribute {
        use super::*;

        fn _attr_values() -> AttributeValues {
            AttributeValues {
                raw: "Alex".to_string(),
                encoded: "123".to_string(),
            }
        }

        fn _cred_values() -> HashMap<String, AttributeValues> {
            hashmap!("name".to_string() => _attr_values())
        }

        #[test]
        fn get_credential_values_for_attribute_works() {
            let res = get_credential_values_for_attribute(&_cred_values(), "name").unwrap();
            assert_eq!(_attr_values(), res);
        }

        #[test]
        fn get_credential_values_for_attribute_works_for_requested_attr_different_case() {
            let res = get_credential_values_for_attribute(&_cred_values(), "NAme").unwrap();
            assert_eq!(_attr_values(), res);
        }

        #[test]
        fn get_credential_values_for_attribute_works_for_requested_attr_contains_spaces() {
            let res = get_credential_values_for_attribute(&_cred_values(), "   na me  ").unwrap();
            assert_eq!(_attr_values(), res);
        }

        #[test]
        fn get_credential_values_for_attribute_works_for_cred_values_different_case() {
            let cred_values = hashmap!("NAME".to_string() => _attr_values());

            let res = get_credential_values_for_attribute(&cred_values, "name").unwrap();
            assert_eq!(_attr_values(), res);
        }

        #[test]
        fn get_credential_values_for_attribute_works_for_cred_values_contains_spaces() {
            let cred_values = hashmap!("    name    ".to_string() => _attr_values());

            let res = get_credential_values_for_attribute(&cred_values, "name").unwrap();
            assert_eq!(_attr_values(), res);
        }

        #[test]
        fn get_credential_values_for_attribute_works_for_cred_values_and_requested_attr_contains_spaces()
         {
            let cred_values = hashmap!("    name    ".to_string() => _attr_values());

            let res =
                get_credential_values_for_attribute(&cred_values, "            name            ")
                    .unwrap();
            assert_eq!(_attr_values(), res);
        }
    }

    mod using_prover_did_with_new_and_legacy_identifiers {
        use crate::{
            data_types::cred_def::{CredentialDefinition, CredentialKeyCorrectnessProof, SignatureType},
            data_types::schema::Schema,
            issuer::{create_credential_definition, create_credential_offer, create_schema},
            types::{CredentialDefinitionConfig, CredentialOffer, LinkSecret},
        };

        use super::*;

        const SCHEMA_ID: &str = "mock:uri";
        const ISSUER_ID: &str = "mock:uri";
        const CRED_DEF_ID: &str = "mock:uri";

        const LEGACY_DID_IDENTIFIER: &str = "DXoTtQJNtXtiwWaZAK3rB1";
        const LEGACY_SCHEMA_IDENTIFIER: &str = "DXoTtQJNtXtiwWaZAK3rB1:2:example:1.0";
        const LEGACY_CRED_DEF_IDENTIFIER: &str = "DXoTtQJNtXtiwWaZAK3rB1:3:CL:98153:default";

        fn _link_secret() -> LinkSecret {
            LinkSecret::new().expect("Error creating prover link secret")
        }

        fn _schema() -> Schema {
            create_schema(
                "test",
                "1.0",
                ISSUER_ID.try_into().unwrap(),
                ["a", "b", "c"][..].into(),
            )
            .unwrap()
        }

        fn _cred_def_and_key_correctness_proof()
        -> (CredentialDefinition, CredentialKeyCorrectnessProof) {
            let (cred_def, _, key_correctness_proof) = create_credential_definition(
                SCHEMA_ID.try_into().unwrap(),
                &_schema(),
                ISSUER_ID.try_into().unwrap(),
                "tag",
                SignatureType::CL,
                CredentialDefinitionConfig {
                    support_revocation: false,
                },
            )
            .unwrap();
            (cred_def, key_correctness_proof)
        }

        fn _cred_offer(key_correctness_proof: CredentialKeyCorrectnessProof) -> CredentialOffer {
            create_credential_offer(
                SCHEMA_ID.try_into().unwrap(),
                CRED_DEF_ID.try_into().unwrap(),
                &key_correctness_proof,
            )
            .unwrap()
        }

        fn _legacy_schema() -> Schema {
            create_schema(
                "test",
                "1.0",
                LEGACY_DID_IDENTIFIER.try_into().unwrap(),
                ["a", "b", "c"][..].into(),
            )
            .unwrap()
        }

        fn _legacy_cred_def_and_key_correctness_proof()
        -> (CredentialDefinition, CredentialKeyCorrectnessProof) {
            let (cred_def, _, key_correctness_proof) = create_credential_definition(
                LEGACY_SCHEMA_IDENTIFIER.try_into().unwrap(),
                &_legacy_schema(),
                LEGACY_DID_IDENTIFIER.try_into().unwrap(),
                "tag",
                SignatureType::CL,
                CredentialDefinitionConfig {
                    support_revocation: false,
                },
            )
            .unwrap();
            (cred_def, key_correctness_proof)
        }

        fn _legacy_cred_offer(
            key_correctness_proof: CredentialKeyCorrectnessProof,
        ) -> CredentialOffer {
            create_credential_offer(
                LEGACY_SCHEMA_IDENTIFIER.try_into().unwrap(),
                LEGACY_CRED_DEF_IDENTIFIER.try_into().unwrap(),
                &key_correctness_proof,
            )
            .unwrap()
        }

        #[test]
        fn create_credential_request_with_new_identifiers_and_no_prover_did() {
            let (cred_def, key_correctness_proof) = _cred_def_and_key_correctness_proof();
            let link_secret = _link_secret();
            let cred_offer = _cred_offer(key_correctness_proof);
            let resp = create_credential_request(
                Some("entropy"),
                None,
                &cred_def,
                &link_secret,
                "default",
                &cred_offer,
            );
            assert!(resp.is_ok())
        }

        #[test]
        fn create_credential_request_with_legacy_identifiers_and_a_prover_did() {
            let (cred_def, key_correctness_proof) = _legacy_cred_def_and_key_correctness_proof();
            let link_secret = _link_secret();
            let cred_offer = _legacy_cred_offer(key_correctness_proof);
            let resp = create_credential_request(
                Some("entropy"),
                None,
                &cred_def,
                &link_secret,
                "default",
                &cred_offer,
            );
            assert!(resp.is_ok())
        }

        #[test]
        fn create_credential_request_with_legacy_identifiers_and_no_prover_did() {
            let (cred_def, key_correctness_proof) = _legacy_cred_def_and_key_correctness_proof();
            let link_secret = _link_secret();
            let cred_offer = _legacy_cred_offer(key_correctness_proof);
            let resp = create_credential_request(
                Some("entropy"),
                None,
                &cred_def,
                &link_secret,
                "default",
                &cred_offer,
            );
            assert!(resp.is_ok())
        }

        #[test]
        fn create_credential_request_with_new_identifiers_and_a_prover_did() {
            let (cred_def, key_correctness_proof) = _cred_def_and_key_correctness_proof();
            let link_secret = _link_secret();
            let cred_offer = _cred_offer(key_correctness_proof);
            let resp = create_credential_request(
                Some("entropy"),
                None,
                &cred_def,
                &link_secret,
                "default",
                &cred_offer,
            );
            assert!(resp.is_ok())
        }

        #[test]
        fn create_credential_request_with_new_and_legacy_identifiers_and_a_prover_did() {
            let (cred_def, key_correctness_proof) = _cred_def_and_key_correctness_proof();
            let link_secret = _link_secret();
            let cred_offer = _legacy_cred_offer(key_correctness_proof);
            let resp = create_credential_request(
                Some("entropy"),
                None,
                &cred_def,
                &link_secret,
                "default",
                &cred_offer,
            );
            assert!(resp.is_ok())
        }
    }
}

#[cfg(feature = "vca")]
pub use vca::*;
#[cfg(feature = "vca")]
pub(crate) mod vca {
    use super::*;
    use crate::cl::{BlindedOrUnblindedSignature::*, LINK_SECRET_INDEX};
    use crate::utils::vca::{make_accumulator_public_data_shared_param_key, make_accumulator_seq_num_label, make_accumulator_shared_param_key, make_membership_proving_key_shared_param_key, make_range_proof_shared_param_key};
    use crate::{get_revocation_bootstrap_info, insert_revocation_bootstrap_info,
        data_types::{
            cred_def::{CredentialDefinition, CredentialDefinitionId},
            pres_request::{AttributeInfo, PredicateInfo, PredicateTypes::*, PresentationRequestPayload},
            presentation::{
                get_sub_proof_referent_for_referent,
                AttributeValue, Identifier, Presentation, RequestedProof,
                RevealedAttributeGroupInfo, RevealedAttributeInfo, SubProofReferent, V1AttrReferent
            },
            schema::{claim_type_from_suffix, Schema, SchemaId},
        },
        error::{Error, Result},
        services::{
            helpers::{accumulator_member_index, bias_ctint, build_credential_values},
            types::{
                Credential, CredentialOffer, CredentialRequest, CredentialRequestMetadata,
                LinkSecret, PresentationRequest, RevocationRegistryDefinition,
            },
        },
        types::{CredentialRevocationState, PresentCredentials, RevocationStatusList},
        utils::{validation::Validatable, vca::{make_credential_label, make_signer_public_data_shared_param_key}},
        ErrorKind, VCA_API,
    };

    use credx::vca::api::InAccumInfo;
    use credx::vca::api::{
        Accumulator as CryptoAccumulator, AccumulatorPublicData, BlindSigningInfo, CredAttrIndexAndDataValue,
        CredentialLabel, CredentialReqs, DataValue::{self, *},
        Disclosed, EncryptedFor, EqualTo, InAccum, InRange, InRangeInfo, MembershipProvingKey, NotInAccum,
        EqInfo,
        ProofMode::{self, *},
        RawIndex,
        SharedParamKey, SharedParamValue, SignatureAndRelatedData,
    };
    use std::collections::{HashMap, HashSet};

    pub fn create_credential_request(
        entropy: Option<&str>,
        prover_did: Option<&str>,
        cred_def: &CredentialDefinition,
        link_secret: &LinkSecret,
        link_secret_id: &str,
        credential_offer: &CredentialOffer,
    ) -> Result<(CredentialRequest, CredentialRequestMetadata)> {
        trace!(
        "create_credential_request >>> entropy {:?}, prover_did {:?}, cred_def: {:?}, link_secret: {:?}, credential_offer: {:?}",
        entropy,
        prover_did,
        cred_def,
        secret!(&link_secret),
        credential_offer
        );

        let blind_attr = CredAttrIndexAndDataValue {
            // Convention: link secret is always encoded at LINK_SECRET_INDEX (0).
            index: LINK_SECRET_INDEX as u64,
            value: DVText(link_secret.0.clone()),
        };

        // We could support blind signing for additional attributes here, but that is not allowed in v1
        let blind_attrs = [blind_attr];

        // Create two owned copies of the nonce without re-parsing its decimal string.
        let nonce_copy = credential_offer.nonce.clone();

        let BlindSigningInfo {
            blind_info_for_signer,
            blinded_attributes,
            info_for_unblinding,
        } = blind_credential_secrets(
            &cred_def.value.primary.signer_public_data,
            &blind_attrs,
            credential_offer.nonce.as_native()
        )?;

        let blinded_credential_secrets = BlindedCredentialSecrets { blind_info_for_signer };
        // NOTE: proof of knowledge of blinding factors is handled by VCA backend, see comment
        // at definition of BlindedCredentialSecretsCorrectnessProof.
        let blinded_ms_correctness_proof =
            BlindedCredentialSecretsCorrectnessProof {
                not_used: "BOGUS BlindedCredentialSecretsCorrectnessProof".to_string()
            };

        let credential_request = CredentialRequest::new(
            entropy,
            prover_did,
            credential_offer.cred_def_id.clone(),
            blinded_credential_secrets,
            blinded_ms_correctness_proof,
            nonce_copy.clone(),
        )?;

        let credential_request_metadata = CredentialRequestMetadata {
            link_secret_blinding_data: CredentialSecretsBlindingFactors {
                blinded_attributes,
                info_for_unblinding,
            },
            nonce: nonce_copy,
            link_secret_name: link_secret_id.to_string(),
        };

        trace!(
        "create_credential_request <<< credential_request: {:?}, credential_request_metadata: {:?}",
        credential_request,
        credential_request_metadata
    );

        Ok((credential_request, credential_request_metadata))
    }

    /// Create or update the revocation state. If both the `rev_state` and `old_rev_status_list` are
    /// supplied, it will update it. Otherwise it will create a new [`CredentialRevocationState`]
    ///
    /// This can be done by anyone, allowing prover to offload this task The `tails_path` here is used
    /// instead of `tails_location` in `revoc_reg_def` so prover can provide it
    ///
    /// # Example
    ///
    /// ```rust
    /// use std::collections::BTreeSet;
    /// use anoncreds::prover;
    /// use anoncreds::insert_revocation_bootstrap_info;
    /// use anoncreds::issuer;
    /// use anoncreds::types::CredentialDefinitionConfig;
    /// use anoncreds::types::CredentialRevocationState;
    /// use anoncreds::types::SignatureType;
    /// use anoncreds::types::RegistryType;
    /// use anoncreds::tails::TailsFileWriter;
    /// use anoncreds::data_types::issuer_id::IssuerId;
    /// use anoncreds::data_types::schema::SchemaId;
    /// use anoncreds::data_types::cred_def::CredentialDefinitionId;
    /// use anoncreds::data_types::rev_reg_def::RevocationRegistryDefinitionId;
    /// use anoncreds_clsignatures::Accumulator;
    /// use anoncreds_clsignatures::AccumulatorMembershipWitness;
    /// use anoncreds_clsignatures::AccumulatorPublicData;
    /// use anoncreds_clsignatures::AccumulatorWitnessUpdateInfo;
    /// use anoncreds_clsignatures::CryptoAccumulator;
    /// use anoncreds_clsignatures::RevocationRegistry;
    /// use anoncreds_clsignatures::Witness;
    ///
    /// let attribute_names: &[&str] = &["name", "age"];
    /// let issuer_id = IssuerId::new("did:web:xyz").expect("Invalid issuer ID");
    /// let schema_id = SchemaId::new("did:web:xyz/resource/schema").expect("Invalid schema ID");
    /// let cred_def_id = CredentialDefinitionId::new("did:web:xyz/resource/cred-def",).expect("Invalid credential definition ID");
    /// let rev_reg_def_id = RevocationRegistryDefinitionId::new("did:web:xyz/resource/rev-reg-def").expect("Invalid revocation registry definition ID");
    ///
    /// let schema = issuer::create_schema("schema name",
    ///                                    "1.0",
    ///                                    issuer_id.clone(),
    ///                                    attribute_names.into()
    ///                                    ).expect("Unable to create schema");
    ///
    /// let (cred_def, cred_def_priv, key_correctness_proof) =
    ///     issuer::create_credential_definition(schema_id.clone(),
    ///                                          &schema,
    ///                                          issuer_id.clone(),
    ///                                          "default-tag",
    ///                                          SignatureType::CL,
    ///                                          CredentialDefinitionConfig {
    ///                                             support_revocation: true
    ///                                          },
    ///                                          ).expect("Unable to create Credential Definition");
    ///
    /// let mut tw = TailsFileWriter::new(None);
    /// let (rev_reg_def, rev_reg_def_priv) =
    ///     issuer::create_revocation_registry_def(&cred_def,
    ///                                            cred_def_id,
    ///                                            "default-tag",
    ///                                            RegistryType::CL_ACCUM,
    ///                                            1000,
    ///                                            &mut tw
    ///                                            ).expect("Unable to create revocation registry");
    ///
    /// let rev_status_list =
    ///     issuer::create_revocation_status_list(&cred_def,
    ///                                           rev_reg_def_id,
    ///                                           &rev_reg_def,
    ///                                           &rev_reg_def_priv,
    ///                                           true,
    ///                                           Some(10),
    ///                                           ).expect("Unable to create revocation status list");
    ///
    /// let rev_status_list =
    ///     issuer::update_revocation_status_list(&cred_def,
    ///                                           &rev_reg_def,
    ///                                           &rev_reg_def_priv,
    ///                                           &rev_status_list,
    ///                                           Some(BTreeSet::from([1])),
    ///                                           None,
    ///                                           None,
    ///                                           ).expect("Unable to update revocation status list");
    ///
    /// // Need to register revocation bootstrap info, see comments with definition of
    /// // REVOCATION_BOOTSTRAP_INFO
    /// let cred_rev_state = CredentialRevocationState {
    ///     rev_reg: RevocationRegistry{
    ///                 accum: Accumulator{accumulator: CryptoAccumulator("BOGUS".to_string()),
    ///                                    accum_witness_update_info:
    ///                                        Some(AccumulatorWitnessUpdateInfo("BOGUS".to_string())),
    ///                                    sequence_number: 0}},
    ///     witness: Witness{witness: AccumulatorMembershipWitness("BOGUS".to_string())},
    ///     timestamp: 10
    /// };
    ///
    /// insert_revocation_bootstrap_info(
    ///     "process_credential",
    ///     &rev_reg_def.value.public_keys.accum_key.accumulator_public_data,
    ///     1,
    ///     cred_rev_state);
    ///
    /// let rev_state =
    ///     prover::create_or_update_revocation_state(&rev_reg_def.value.tails_location,
    ///                                               &rev_reg_def,
    ///                                               &rev_status_list,
    ///                                               1,
    ///                                               None,
    ///                                               None
    ///     ).expect("Unable to create or update the revocation state");
    ///
    /// let mut rev_status_list = rev_status_list.clone();
    /// rev_status_list.timestamp = None;
    /// match
    ///     prover::create_or_update_revocation_state(&rev_reg_def.value.tails_location,
    ///                                               &rev_reg_def,
    ///                                               &rev_status_list,
    ///                                               1,
    ///                                               None,
    ///                                               None ) {
    ///         Ok(_) => panic!("Expected failure due to missing timestamp"),
    ///         Err(e) => assert_eq!(e.to_string(),
    ///                              "Initial CredentialRevocationState can be requested only \
    ///                               for RevocationStatusList with issuance timestamp 10, but \
    ///                               requested for None" )
    ///     }
    ///
    /// rev_status_list.timestamp = Some(20);
    /// match
    ///     prover::create_or_update_revocation_state(&rev_reg_def.value.tails_location,
    ///                                               &rev_reg_def,
    ///                                               &rev_status_list,
    ///                                               1,
    ///                                               None,
    ///                                               None ) {
    ///         Ok(_) => panic!("Expected failure due to incorrect timestamp"),
    ///         Err(e) => assert_eq!(e.to_string(),
    ///                              "Initial CredentialRevocationState can be requested only \
    ///                               for RevocationStatusList with issuance timestamp 10, but \
    ///                               requested for Some(20)" )
    ///     }
    /// ```
    pub fn create_or_update_revocation_state(
        _tails_path: &str,
        rev_reg_def: &RevocationRegistryDefinition,
        rev_status_list: &RevocationStatusList,
        rev_reg_idx: u32,
        rev_state: Option<&CredentialRevocationState>, // for witness update
        old_rev_status_list: Option<&RevocationStatusList>, // for witness update
    ) -> Result<CredentialRevocationState> {
        trace!(
            "create_or_update_revocation_state >>> revoc_reg_def: {:?}, \
        rev_status_list: {:?}, rev_reg_idx {},  rev_state: {:?}, old_rev_status_list {:?}",
            rev_reg_def,
            rev_status_list,
            rev_reg_idx,
            rev_state,
            old_rev_status_list,
        );

        let (witness, accum, timestamp) =
            match (rev_state, old_rev_status_list) {
                (None, None) => {
                    let apd = &rev_reg_def.value.public_keys.accum_key.accumulator_public_data;
                    let revocation_bootstrap_info = get_revocation_bootstrap_info(
                        "create_or_update_revocation_state", apd, rev_reg_idx)?;
                    if Some(revocation_bootstrap_info.timestamp) != rev_status_list.timestamp {
                        return Err(err_msg!("Initial CredentialRevocationState can be requested only for \
                                             RevocationStatusList with issuance timestamp {}, but \
                                             requested for {:?}",
                                            revocation_bootstrap_info.timestamp, rev_status_list.timestamp
                        ))
                    }
                    (revocation_bootstrap_info.witness.clone(),
                     revocation_bootstrap_info.rev_reg.accum.clone(),
                     revocation_bootstrap_info.timestamp)
                },
                (Some (rev_state), Some(old_rev_status_list)) => {
                    let prev_sequence_number = old_rev_status_list.accum.clone().ok_or_else(|| err_msg!(VcaError, "old_rev_status_list.accum should not be None"))?.sequence_number;
                    let new_sequence_number  = rev_status_list.clone().accum.ok_or_else(|| err_msg!(VcaError, "rev_status_list.accum should not be None"))?.sequence_number;
                    // This limitation avoids the need to keep all AccumulatorPublicUpdateInfo
                    // in RevocationStatusList at the cost of stronger requirements on user code
                    if prev_sequence_number + 1 != new_sequence_number {
                        return Err(err_msg!(
                            "create_or_update_revocation_state: revocation status lists not \
                             in sequence {prev_sequence_number} {new_sequence_number}"))
                    };
                    let accum_element = accumulator_element_from_rev_reg_index(rev_reg_idx)?;
                    let apui_opt: Option<AccumulatorWitnessUpdateInfo> =
                        rev_status_list.accum.as_ref().map(|x| x.accum_witness_update_info.clone()).ok_or_else(|| err_msg!(VcaError, "accum_witness_update_info should not be None"))?; // TODO clone
                    let witness = if let Some(apui) = apui_opt {
                        (VCA_API.update_accumulator_witness)(&rev_state.witness.witness, &accum_element, &apui)
                            .map_err(|e| err_msg!(
                                "create_or_update_revocation_state: update_accumulator_witness {e:?}"))?
                    } else {
                        rev_state.witness.witness.clone()
                    };
                    let new_accum = rev_status_list.accum.clone().ok_or_else(|| err_msg!(VcaError, "rev_status_list.accum should not be None"))?; // TODO clone
                    let new_timestamp = rev_status_list.timestamp().ok_or_else(|| err_msg!(VcaError, "rev_status_list.timestamp should not be None"))?;
                    (Witness{witness}, new_accum, new_timestamp)
                },
                (rev_state_opt, old_rev_status_list_opt) =>
                    return Err(err_msg!("create_or_update_revocation_state: inconsistent arguments; \
                                         rev_state: {rev_state_opt:?}; \
                                         old_rev_state: {old_rev_status_list_opt:?}"))
            };
        let rev_reg = RevocationRegistry{accum};
        Ok(CredentialRevocationState {
            witness,
            rev_reg,
            timestamp,
        })
    }

    pub fn process_credential(
        credential: &mut Credential,
        cred_request_metadata: &CredentialRequestMetadata,
        link_secret: &LinkSecret,
        cred_def: &CredentialDefinition,
        rev_reg_def: Option<&RevocationRegistryDefinition>,
    ) -> Result<()> {
        trace!("process_credential >>> credential: {:?}, cred_request_metadata: {:?}, link_secret: {:?}, cred_def: {:?}, rev_reg_def: {:?}",
            credential, cred_request_metadata, secret!(&link_secret), cred_def, rev_reg_def);

        let sig = unblind_blinded_signature(
            "prover.process_credential",
            credential.signature.p_credential.signature.clone(),
            cred_request_metadata,
            cred_def,
            credential.signature.r_credential.clone())?;

        credential.signature.p_credential.signature = sig;

        trace!("process_credential <<< ");

        Ok(())
    }

    pub fn unblind_blinded_signature(
        ctx: &str,
        signature: BlindedOrUnblindedSignature,
        cred_request_metadata: &CredentialRequestMetadata,
        cred_def: &CredentialDefinition,
        r_credential: Option<NonRevocationCredentialSignature>,
    ) -> Result<BlindedOrUnblindedSignature> {
        let ctx = format!("{ctx}.unblind_blinded_signature");
        let sig = match signature {
            Unblinded(_) => {
                return Err(Error::from_msg(
                    ErrorKind::VcaError,
                    format!("{ctx}: signature is not blinded"),
                ))
            }
            Blinded(bsig) => {
                let signature = (VCA_API.unblind_blinded_signature)(
                    &cred_def.value.primary.signer_public_data.signer_public_schema,
                    &cred_request_metadata.link_secret_blinding_data.blinded_attributes,
                    &bsig,
                    &cred_request_metadata.link_secret_blinding_data.info_for_unblinding,
                    Strict,
                ).map_err(|e| err_msg!("{ctx}: unblinding failed: {e:?}"))?;
                Unblinded(signature)
            }
        };

        // Store the original CredentialRevocationState provided by the Issuer in a way that
        // create_or_update_revocation_state can look it up with only the information its interface
        // provides; see notes in lib.rs.
        //
        // IMPORTANT NOTE: currently, this depends on the call to process_credential and the first
        // call to create_or_update_revocation_state for this credential being run in the same
        // process.  If this were not the case, for example because of load balancing across
        // multiple processes or because the machine restarts between the calls, the necessary
        // information would not be found by the call to get_revocation_bootstrap_info in
        // create_or_update_revocation_state.  A robust solution would require persisting
        // REVOCATION_BOOTSTRAP_INFO before returning successfully from process_credential.
        if let Some(r_sig) = r_credential.clone() {
            let cred_rev_state = CredentialRevocationState {
                rev_reg: RevocationRegistry{accum: r_sig.accum},
                witness: Witness{witness: r_sig.witness.witness},
                timestamp: r_sig.timestamp.ok_or_else(|| err_msg!(VcaError, "{ctx}: r_sig.timestamp should not be None"))?
            };
            insert_revocation_bootstrap_info(
                "process_credential",
                &r_sig.accumulator_public_data,
                r_sig.i,
                cred_rev_state)?;
        };
        Ok(sig)
    }

    pub fn create_presentation(
        pres_req: &PresentationRequest,
        credentials: PresentCredentials<Credential>,
        self_attested: Option<HashMap<String, String>>,
        link_secret: &LinkSecret,
        schemas: &HashMap<SchemaId, Schema>,
        cred_defs: &HashMap<CredentialDefinitionId, CredentialDefinition>,
    ) -> Result<Presentation> {
        trace!("create_presentation_vca >>> credentials: {:?}, pres_req: {:?}, self_attested: {:?}, link_secret: {:?}, schemas: {:?}, cred_defs: {:?}",
               credentials, pres_req, &self_attested, secret!(&link_secret), schemas, cred_defs);

        if credentials.is_empty() && self_attested.as_ref().map_or(true, HashMap::is_empty) {
            return Err(err_msg!(
                "No credential mapping or self-attested attributes presented"
            ));
        }
        // check for duplicate referents
        credentials.validate()?;

        let proof_mode = ProofMode::TestBackend;
        let payload = pres_req.value();
        let nonce = Some(payload.nonce.as_ref().to_owned());

        let (requested_proof, args) = prepare_proof_arguments_vca(
            "prover.create_presentation",
            pres_req,
            cred_defs,
            link_secret,
            credentials,
            self_attested,
        )?;

        let (cred_reqs, shared_params) = create_cred_reqs_and_shared_params(
            "prover.create_presentation",
            pres_req.value(),
            cred_defs,
            &args.identifiers,
            &args.revocation_info,
            &requested_proof,
        )?;

        let warnings_and_data = (VCA_API.create_proof)(
            &cred_reqs,
            &shared_params,
            &args.signatures_and_data,
            proof_mode,
            nonce,
        )
        .map_err(|e| Error::from_msg(ErrorKind::VcaError, format!("create_presentation.create_proof: {e:?}")))?;

        trace!(
            "create_presentation <<< warnings_and_data: {:?}",
            secret!(&warnings_and_data)
        );

        Ok(Presentation {
            proof: warnings_and_data.data_for_verifier,
            identifiers: args.identifiers,
            requested_proof,
        })
    }

    #[derive(Debug)]
    pub(crate) struct PreparedProofArguments {
        /// Identifiers for V1.
        /// Index of this vector MUST correspond to the subproof referent (index),
        /// as required by V1 spec (Section 9.6.3).
        /// These identifiers are used by verifier.
        pub(crate) identifiers: Vec<Identifier>,
        /// VCA SARD corresponding to each credential.
        /// Label is arbitrarily chosen for each proof, but unique.
        pub(crate) signatures_and_data: HashMap<CredentialLabel, SignatureAndRelatedData>,
        pub(crate) revocation_info: HashMap<RevocationRegistryDefinitionId,
                                            HashMap<u64,RevocationInfo>>
    }

    /// Step 1 of creating a VCA presentation.
    /// Prepare intermediate structure to generate the final proof arguments.
    pub(crate) fn prepare_proof_arguments_vca(
        ctx: &str,
        pres_req: &PresentationRequest,
        cred_defs: &HashMap<CredentialDefinitionId, CredentialDefinition>,
        link_secret: &LinkSecret,
        credentials: PresentCredentials<Credential>,
        self_attested: Option<HashMap<String, String>>,
    ) -> Result<(RequestedProof, PreparedProofArguments)> {
        let ctx = format!("{ctx}.prepare_proof_arguments_vca");
        // Intermediate builder required for Step 2
        let mut pres_component_builder = VcaPresentationComponentBuilder { ctx: ctx.clone(), ..Default::default() };
        // Extract presentation request payload
        let payload = pres_req.value();
        // Requested proof is used directly by the verifier to obtain disclosed values
        let mut requested_proof = RequestedProof {
            self_attested_attrs: self_attested.unwrap_or_default(),
            ..Default::default()
        };
        // Iterate over presentation credentials to construct requested proof as required by V1.
        // Index enables verifier to look up relevant entry in Presentation.identifiers
        for (index, present) in credentials.0.iter().enumerate() {
            // Get meta
            let credential = present.cred;
            let cred_def_id = &credential.cred_def_id;
            let cred_def = cred_defs
                .get(cred_def_id)
                .ok_or(err_msg!("missing credential definition"))?;

            // If we have revocation state, use it to update the credential
            let revocation_info = present.rev_state.map(|rev_state|
                                                        (&rev_state.witness, &rev_state.rev_reg));
            // Update
            update_requested_proof_vca(
                &ctx,
                &present.requested_attributes,
                &present.requested_predicates,
                present.timestamp,
                payload,
                cred_def,
                link_secret,
                credential,
                revocation_info,
                index,
                &mut pres_component_builder,
                &mut requested_proof,
            )?;
        }

        // With all presentation requests process, we can finally create credential labels.
        let args = pres_component_builder.build()?;
        Ok((requested_proof, args))
    }

    /// An intermediate struct containing metadata for VCA proof API.
    /// Used to prepare call for VCA vca `create_proof``.
    #[derive(Debug, Default)]
    struct VcaPresentationComponentBuilder {
        ctx: String,
        /// An associative vector that maps CredentialSignature to credential info.
        /// CredentialSignature is chosen as key because it is a one-to-one mapping to credentials.
        cred_infos: Vec<(
            CLCredentialSignature,
            VcaPresentationComponentBuilderCredentialInfo,
        )>,
        revocation_info: HashMap<RevocationRegistryDefinitionId,
                                 HashMap<u64,RevocationInfo>>,
        /// A mapping between V1 attribute referent and VCA CredentialReqs
        /// to be translated from V1 `CredentialRequest`.
        v1_cred_reqs: HashMap<V1AttrReferent, V1CredentialReqs>,
    }

    /// Credential information required to construct a VCA proof.
    #[derive(Clone, Debug)]
    struct VcaPresentationComponentBuilderCredentialInfo {
        /// V1's `Presentation` struct's `identifier` field.
        /// Will be used by verifier to retrieve schemas and credentials.
        identifier: Identifier,
        /// SARD required for VCA.
        sard: SignatureAndRelatedData,
        /// Set of V1 referents covered by this credential.
        /// Note that VCA aggregates all proofs about all credentials into one proof.
        referents: HashSet<V1AttrReferent>,
    }

    /// A V1 referent may refer to a sub part of a VCA `CredentialReqs`
    /// (one CredentialReqs per credential; one or more V1 referents per credential).
    /// This type encapsulates the subtype of VCA `CredentialReqs` which V1 can map to.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    enum V1CredentialReqs {
        Reveal(Disclosed),
        InRange(PredicateInfo)
    }

    impl VcaPresentationComponentBuilder {
        fn get_info(
            &self,
            signature: &CLCredentialSignature,
        ) -> Option<&VcaPresentationComponentBuilderCredentialInfo> {
            self.cred_infos
                .iter()
                .find(|(s, _)| s == signature)
                .map(|(_, info)| info)
        }

        fn get_info_mut(
            &mut self,
            signature: &CLCredentialSignature,
        ) -> Option<&mut VcaPresentationComponentBuilderCredentialInfo> {
            self.cred_infos
                .iter_mut()
                .find(|(s, _)| s == signature)
                .map(|(_, info)| info)
        }

        /// Add a credential if it doesn't exist already.
        fn add_credential(
            &mut self,
            link_secret: &LinkSecret,
            credential: &Credential,
            witness_opt: Option<&Witness>,
            timestamp: Option<u64>,
            cred_def: &CredentialDefinition,
        ) -> Result<()> {
            let ctx = format!("{}::add_credential", self.ctx);
            let sig = &credential.signature;
            // If already exists, return
            if self.get_info(sig).is_some() {
                return Ok(());
            }
            let signature = match credential.signature.p_credential.signature.clone() {
                Blinded(_) => Err(err_msg!("{ctx}: Blinded signature received")),
                Unblinded(sig) => Ok(sig),
            }?;
            let mut values = build_credential_values(cred_def,
                                                     credential.signature.r_credential.clone().map(|r| r.i).as_ref(),
                                                     &credential.values,
                                                     None)?
                .attrs_values
                .into_iter()
                .map(|v| v.value)
                .collect::<Vec<_>>();
            values.insert(LINK_SECRET_INDEX, DVText(link_secret.0.clone()));
            let mut accumulator_witnesses = HashMap::new();
            if let Some(witness) = witness_opt {
                // This is the witness from the CredentialRevocationState provided in PresentCredential
                // Below we insert it into SignatureAndRelatedData associated with the index
                // for the CTAccumulator attribute, so VCA can use it.
                let acc_index = accumulator_member_index(
                    &cred_def.value.primary.signer_public_data.signer_public_schema,
                )?;
                accumulator_witnesses.insert(acc_index, witness.witness.clone());
            }
            let cred_info = VcaPresentationComponentBuilderCredentialInfo {
                identifier: Identifier {
                    schema_id: cred_def.schema_id.clone(),
                    cred_def_id: credential.cred_def_id.clone(),
                    rev_reg_id: credential.rev_reg_id.clone(),
                    timestamp,
                },
                sard: SignatureAndRelatedData {
                    signature,
                    values,
                    accumulator_witnesses
                },
                referents: HashSet::new(),
            };
            self.cred_infos.push((sig.clone(), cred_info));
            Ok(())
        }

        /// Add a list of attributes.
        /// Unlike V1, VCA does not distinguish between disclosing single attribute or attribute groups.
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn add_attributes(
            &mut self,
            referent: V1AttrReferent,
            link_secret: &LinkSecret,
            credential: &Credential,
            witness: Option<&Witness>,
            timestamp: Option<u64>,
            cred_def: &CredentialDefinition,
            attr_names: &[impl AsRef<str>],
        ) -> Result<()> {
            let ctx = format!("{}::add_attributes", self.ctx);
            // Add credential, doesn't matter if already added.
            self.add_credential(link_secret, credential, witness, timestamp, cred_def)?;
            let sig = &credential.signature;
            if self.v1_cred_reqs.contains_key(&referent) {
                return Err(Error::from_msg(
                    ErrorKind::VcaError,
                    format!("{ctx}: Duplicate referent"),
                ));
            }
            // V1 "attribute" request maps to "disclose" in VCA.
            // V1 uses attribute name to refer to attributes, while VCA uses index.
            let reveal =
                V1CredentialReqs::Reveal(Disclosed(
                    attr_names.iter().map(|attr_name| {
                    let attr_name = attr_name.as_ref();
                    cred_def
                        .get_attr_index(attr_name)
                        .map(|x| x as u64)
                        .ok_or_else(|| err_msg!("{ctx}: Credential definition has no attribute {}", attr_name))
                }).collect::<Result<Vec<_>>>()?));

            self.v1_cred_reqs.insert(referent.clone(),reveal);
            // Append referent mapping to intermediate builder.
            let info = self
                .get_info_mut(sig)
                .ok_or_else(|| err_msg!(Unexpected, "{ctx}: VCA BUG: missing credential info in add_attributes()"))?;
            info.referents.insert(referent);
            Ok(())
        }

        /// Add a predicate
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn add_predicate(
            &mut self,
            ctx: &str,
            referent: V1AttrReferent,
            link_secret: &LinkSecret,
            credential: &Credential,
            witness: Option<&Witness>,
            timestamp: Option<u64>,
            cred_def: &CredentialDefinition,
            predicate_info: PredicateInfo,
        ) -> Result<()> {
            // Add credential; doesn't matter if already added.
            self.add_credential(link_secret, credential, witness, timestamp, cred_def)?;
            let sig = &credential.signature;
            if self.v1_cred_reqs.contains_key(&referent) {
                return Err(err_msg!(Unexpected, "{ctx}: Duplicate referent"));
            }
            // V1 "predicate" maps to VCA "in range".
            self.v1_cred_reqs.insert(
                referent.clone(),
                V1CredentialReqs::InRange(predicate_info)
            );
            // Add predicate to intermediate builder.
            let info = self
                .get_info_mut(sig)
                .expect("VCA BUG: missing credential info");
            info.referents.insert(referent);
            Ok(())
        }

        /// Add RevocationRegistry and Witness if needed
        pub(crate) fn add_revocation_registry_if_present(
            &mut self,
            credential: &Credential,
            rev_reg_opt: Option<&RevocationRegistry>,
            timestamp: Option<u64>,
        ) -> Result<()> {
            let ctx = format!("{}::add_revocation_registry_if_present", self.ctx);
            match (credential.rev_reg_id.clone(), rev_reg_opt, timestamp) {
                (Some(rev_reg_id), Some(rev_reg), Some(timestamp)) => {
                    if self.revocation_info.entry(rev_reg_id.clone())
                        .or_default()
                        .insert(timestamp, (rev_reg.clone(),
                                            credential.signature.clone()
                                            .r_credential.ok_or_else(|| err_msg!(VcaError, "{ctx}: r_credential should not be None"))?.accumulator_public_data))
                        .is_some() {
                            return Err(err_msg!("{ctx}: RevocationRegistry already present"));
                        };
                },
                (None, None, None) => (),
                (rev_reg_id_opt, revocation_info_opt, timestamp_opt) =>
                    return Err(err_msg!("{ctx}: Inconsistent revocation info \
                                         {rev_reg_id_opt:?}, {revocation_info_opt:?}, {timestamp_opt:?}"))
            }
            Ok(())
        }

        /// Build the prepared proof arguments.
        pub(crate) fn build(self) -> Result<PreparedProofArguments> {
            let mut identifiers = Vec::new();
            let mut signatures_and_data = HashMap::new();
            for (count, (_, info)) in self.cred_infos.clone().into_iter().enumerate() {
                // Add identifiers so verifier can retrieve them.
                identifiers.push(info.identifier.clone());
                // Create credential label with an arbitrary but unique order.
                let cred_label = make_credential_label(count as u32);
                // SARD map, one SARD per credential
                signatures_and_data.insert(cred_label.clone(), info.sard);
            }
            Ok(PreparedProofArguments {
                identifiers,
                signatures_and_data,
                revocation_info: self.revocation_info,
            })
        }
    }

    /// Given a credential to be presented, requested attributes, and requested predicates, update:
    /// * The intermediate proof builder.
    ///     * Insert revealed attributes and referent mappings into the builder.
    ///     * Insert predicates into the builder.
    ///     * Insert accumulator witness, if non-revocation proof is needed.
    /// * The V1 `requested_proof` structure. This is identical to V1.
    #[allow(clippy::too_many_arguments)]
    fn update_requested_proof_vca<'a>(
        ctx: &str,
        req_attrs_for_credential: &HashSet<(String, bool)>,
        req_predicates_for_credential: &HashSet<String>,
        timestamp: Option<u64>,
        proof_req: &PresentationRequestPayload,
        cred_def: &'a CredentialDefinition,
        link_secret: &'a LinkSecret,
        credential: &'a Credential,
        revocation_info: Option<(&'a Witness, &'a RevocationRegistry)>,
        index: usize,
        pres_component_builder: &mut VcaPresentationComponentBuilder,
        requested_proof: &mut RequestedProof,
    ) -> Result<()> {
        let ctx = format!("{ctx}.update_requested_proof_vca");
        // Process requested attributes
        let sub_proof_referent = SubProofReferent {
            sub_proof_index: index as u32,
        };
        for (attr_referent, revealed) in req_attrs_for_credential {
            if *revealed {
                // If holder reveals the attribute, add it.
                let attr = &proof_req.requested_attributes.get(attr_referent)
                    .ok_or_else(|| err_msg!("{ctx}: requested_attributes {:?} missing", attr_referent))?;
                if attr.name.is_some() && attr.names.is_some() {
                    return Err(err_msg!(
                        "{ctx}: The spec does not allow both name {:?} and names {:?} to be set.",
                        attr.name, attr.names))
                }
                if let Some(name) = &attr.name {
                    // If request asks for one attribute, add it to disclose
                    let attribute_values =
                        get_credential_values_for_attribute(&credential.values.0, name)
                            .ok_or_else(|| {
                                err_msg!("{ctx}: Credential value not found for attribute {:?}", name)
                            })?;
                    pres_component_builder.add_attributes(
                        V1AttrReferent(attr_referent.clone()),
                        link_secret,
                        credential,
                        revocation_info.map(|(witness,_)| witness),
                        timestamp,
                        cred_def,
                        &[name],
                    )?;
                    requested_proof.revealed_attrs.insert(
                        attr_referent.clone(),
                        RevealedAttributeInfo {
                            sub_proof_index: index as u32,
                            raw: attribute_values.raw,
                            encoded: attribute_values.encoded,
                        },
                    );
                } else if let Some(names) = &attr.names {
                    // If request asks for multiple attrs, add all of them
                    let mut value_map: HashMap<String, AttributeValue> = HashMap::new();
                    pres_component_builder.add_attributes(
                        V1AttrReferent(attr_referent.clone()),
                        link_secret,
                        credential,
                        revocation_info.map(|(witness,_)| witness),
                        timestamp,
                        cred_def,
                        names.as_ref(),
                    )?;
                    for name in names {
                            let attr_values =
                                get_credential_values_for_attribute(&credential.values.0, name)
                                    .ok_or_else(|| {
                                        err_msg!("{ctx}: Credential value not found for attribute {:?}", name)
                                    })?;
                            value_map.insert(
                                name.clone(),
                                AttributeValue {
                                    raw: attr_values.raw,
                                encoded: attr_values.encoded,
                            },
                        );
                    }
                    requested_proof.revealed_attr_groups.insert(
                        attr_referent.clone(),
                        RevealedAttributeGroupInfo {
                            sub_proof_index: index as u32,
                            values: value_map,
                        },
                    );
                }
            } else {
                // If holder doesn't reveal attribute.
                requested_proof.unrevealed_attrs.insert(
                    attr_referent.clone(),
                    sub_proof_referent.clone(),
                );
            }
        }
        // Add predicates
        for predicate_referent in req_predicates_for_credential {
            let predicate_info = proof_req.requested_predicates[predicate_referent].clone();
            pres_component_builder.add_predicate(
                &ctx,
                V1AttrReferent(predicate_referent.clone()),
                link_secret,
                credential,
                revocation_info.map(|(witness,_)| witness),
                timestamp,
                cred_def,
                predicate_info
            )?;
            requested_proof.predicates.insert(
                predicate_referent.clone(),
                sub_proof_referent.clone(),
            );
        }
        // Add accumulator, if present
        pres_component_builder
            .add_revocation_registry_if_present(credential,
                                                revocation_info.map(|(_,rev_reg)| rev_reg),
                                                timestamp)?;
        Ok(())
    }

    /// Step 2 of creating presentation. Generate `CredentialReqs` and `SharedParamValue` tables.
    /// This is a separate step because we need to collect information about the
    /// entire request before generating them.
    ///
    /// Note:
    /// * Prover and Verifier both call this function.
    /// * Verifier extracts information from `Presentation`'s `requested_proof` field to construct arguments.
    /// * Verifier retrieves credential defenitions from trusted source.
    pub(crate) fn create_cred_reqs_and_shared_params(
        ctx: &str,
        payload: &PresentationRequestPayload,
        cred_defs: &HashMap<CredentialDefinitionId, CredentialDefinition>,
        identifiers: &[Identifier],
        revocation_info: &HashMap<RevocationRegistryDefinitionId,
                                  HashMap<u64,RevocationInfo>>,
        requested_proof: &RequestedProof
    ) -> Result<(HashMap<CredentialLabel,CredentialReqs>,
                   HashMap<SharedParamKey,SharedParamValue>)> {
            let ctx = format!("{ctx}.create_cred_reqs_and_shared_params");
            trace!("VCA {ctx} >>>>>>:\npayload={payload:?},\n\ncred_defs={cred_defs:?},\n\nidentifiers={identifiers:?},\n\nrequested_proof={requested_proof:?}");
            // Builders
            let mut cred_reqs_builder = VcaCredentialReqsBuilder {
                ctx: ctx.clone(),
                cred_infos: HashMap::default(),
                shared_params: HashMap::default(),
                revocation_info
            };

            // Go over RequestedProof and create credential_reqs needed
            for sub_proof_referent in all_indexes(requested_proof) {
                cred_reqs_builder.add_credential_reqs(
                    cred_defs,
                    identifiers,
                    &sub_proof_referent)?;
            }

            // Requested proof is used directly by the verifier to obtain disclosed values.
            // Insert revealed attribute requirements into the relevant CredentialReqs.
            for (referent, attr_info) in payload.requested_attributes.iter() {
                let Some((sub_proof_referent, cred_def)) =
                    resolve_attr_referent(&format!("{ctx}.attributes"), requested_proof, referent, identifiers, cred_defs)?
                else {
                    continue;
                };
                cred_reqs_builder.add_revealed_attributes(cred_def, attr_info, &sub_proof_referent)?;
            }

            // Same for predicates, adding to shared params as needed
            for (referent, predicate_info) in payload.requested_predicates.iter() {

                if claim_type_from_suffix(predicate_info.name.as_ref()) != CTInt {
                    return Err(err_msg!("{ctx}: Predicates can be requested only for attributes that end in _dateint or _ctint"))
                };

                let (sub_proof_referent, cred_def) =
                    resolve_predicate_referent(&format!("{ctx}.predicates"), requested_proof, referent, identifiers, cred_defs)?;

                cred_reqs_builder.add_predicate(cred_def, predicate_info, &sub_proof_referent)?

            }

            cred_reqs_builder.build()
    }

    // Get all SubProofReferents the RequestedProof refers to
    fn all_indexes(requested_proof: &RequestedProof) -> Vec<SubProofReferent> {
        let mut distinct_values = HashSet::new();
        for idx in requested_proof.revealed_attrs.values() {
            distinct_values.insert(SubProofReferent {sub_proof_index: idx.sub_proof_index});
        }
        for idx in requested_proof.revealed_attr_groups.values() {
            distinct_values.insert(SubProofReferent {sub_proof_index: idx.sub_proof_index});
        }
        for idx in requested_proof.unrevealed_attrs.values() {
            distinct_values.insert(SubProofReferent {sub_proof_index: idx.sub_proof_index});
        }
        for idx in requested_proof.predicates.values() {
            distinct_values.insert(SubProofReferent {sub_proof_index: idx.sub_proof_index});
        }
        distinct_values.into_iter().collect()
    }

    /// For building VCA SharedParams and CredentialReqs.
    #[derive(Debug)]
    struct VcaCredentialReqsBuilder<'a> {
        ctx: String,
        cred_infos: HashMap<SubProofReferent,VcaCredentialReqsBuilderCredentialInfo<'a>>,
        shared_params: HashMap<SharedParamKey,SharedParamValue>,
        revocation_info: &'a HashMap<RevocationRegistryDefinitionId,
                                     HashMap<u64,(RevocationRegistry,AccumulatorPublicData)>>
    }

    #[derive(Clone, Debug)]
    struct VcaCredentialReqsBuilderCredentialInfo<'a> {
        cred_def: &'a CredentialDefinition,
        cred_reqs: CredentialReqs,
        rev_reg_id: Option<&'a RevocationRegistryDefinitionId>,
        timestamp: Option<u64>,
    }

    impl<'a> VcaCredentialReqsBuilder<'a> {
        fn get_info(
            &self,
            spr: &SubProofReferent,
        ) -> Option<&VcaCredentialReqsBuilderCredentialInfo<'a>> {
            self.cred_infos.get(spr)
        }

        fn get_info_mut(
            &mut self,
            spr: &SubProofReferent,
        ) -> Option<&mut VcaCredentialReqsBuilderCredentialInfo<'a>> {
            self.cred_infos.get_mut(spr)
        }

        /// Add a CredentialReqs if it doesn't exist already.
        fn add_credential_reqs(
            &mut self,
            cred_defs: &'a HashMap<CredentialDefinitionId, CredentialDefinition>,
            identifiers: &'a [Identifier],
            spr: &SubProofReferent,
        ) -> Result<()> {
            let ctx = format!("{}::add_credential_reqs", self.ctx);
            // If already exists, return
            if self.get_info(spr).is_some() {
                return Ok(());
            }
            let SubProofReferent { sub_proof_index } = spr;
            // Identifiers' index is the same as subproof index.
            let identifier = identifiers
                .get(*sub_proof_index as usize)
                .ok_or_else(|| Error::from_msg(
                    ErrorKind::Unexpected,
                    format!("{ctx}: No Identifier for sub_proof_index {sub_proof_index}")))?;
            let cred_def_id = &identifier.cred_def_id;
            let cred_def = cred_defs
                .get(cred_def_id)
                .ok_or_else(|| Error::from_msg(
                    ErrorKind::Unexpected,
                    format!("{ctx}: No CredentialDefinition found for CredentialDefinitionId {cred_def_id}")))?;

            let rev_reg_id = identifier.rev_reg_id.as_ref();
            let timestamp = identifier.timestamp;

            let cred_info = VcaCredentialReqsBuilderCredentialInfo {
                cred_def,
                cred_reqs: CredentialReqs {
                    signer_label: make_signer_public_data_shared_param_key(
                        cred_def_id,
                    ),
                    disclosed: Disclosed(vec![]),
                    in_accum: InAccum(vec![]),
                    not_in_accum: NotInAccum(vec![]),
                    in_range: InRange(vec![]),
                    encrypted_for: EncryptedFor(vec![]),
                    equal_to: EqualTo(vec![]),
                },
                rev_reg_id,
                timestamp
            };
            self.cred_infos.insert(spr.clone(), cred_info.clone());

            // Now add SignerPublicData to SharedParams
            self.add_shared_params_for_signer(cred_def_id, &cred_info)?;

            Ok(())
        }

        /// Add a predicate
        pub(crate) fn add_predicate(
            &mut self,
            cred_def: &'a CredentialDefinition,
            predicate_info: &PredicateInfo,
            sub_proof_referent: &SubProofReferent
        ) -> Result<()> {
            let ctx = format!("{}::add_predicate", self.ctx);
            let predicate_index = cred_def
                .get_attr_index(&predicate_info.name)
                .ok_or_else(
                    || err_msg!(Unexpected, "{ctx}: attribute not found")
                )? as u64;
            let in_range_info = InRangeInfo {
                index: predicate_index as RawIndex,
                min_label: make_range_proof_shared_param_key(
                    sub_proof_referent, predicate_index, "min-val"
                ),
                max_label: make_range_proof_shared_param_key(
                    sub_proof_referent, predicate_index, "max-val"
                ),
                range_proving_key_label: make_range_proof_shared_param_key(
                    sub_proof_referent, predicate_index, "range-proving-key"
                ),
            };
            let info = self
                .get_info_mut(sub_proof_referent)
                .expect("VCA BUG: missing credential info");
            info.cred_reqs.in_range.0.push(in_range_info.clone());
            let (min_val, max_val) = Self::validate_predicate_info(&ctx, predicate_info)?;
            let mut shared_params_needed : HashMap<SharedParamKey,SharedParamValue> = HashMap::from([
                (in_range_info.min_label.clone(), min_val),
                (in_range_info.max_label.clone(), max_val),
            ]);
            if let Some(rpk) = &cred_def.value.primary.range_proof_proving_key {
                let _ = shared_params_needed.insert(
                    in_range_info.range_proving_key_label,
                    SharedParamValue::SPVOne(DVText(serde_json::to_string(rpk)?))
                );
            };
            // Add needed SharedParams
            self.shared_params.extend(shared_params_needed);

            Ok(())
        }

        pub(crate) fn add_revealed_attributes(
            &mut self,
            cred_def: &'a CredentialDefinition,
            attr_info: &AttributeInfo,
            sub_proof_referent: &SubProofReferent,
        ) -> Result<()> {
            let ctx = format!("{}::add_revealed_attributes", self.ctx);
            let indexes_to_add = attr_info
                .get_all_attr_indexes(cred_def)
                .map_err(|s| Error::from_msg(ErrorKind::VcaError, s))?;

            let cred_info = self
                .get_info_mut(sub_proof_referent)
                .ok_or_else(|| err_msg!(
                    "{ctx}: No CredentialReqs in builder for {sub_proof_referent:?}")
                )?;

            cred_info.cred_reqs.disclosed.0.extend(indexes_to_add);
            Ok(())
        }

        pub(crate) fn validate_predicate_info(
            ctx: &str,
            PredicateInfo{p_type, p_value, ..}: &PredicateInfo
        ) -> Result<(SharedParamValue,SharedParamValue)> {
            let max_possible_value = (VCA_API.get_range_proof_max_value)();
            // Bias signed i32 values into the backend's unsigned domain.
            let bias_and_check = |v: i32| -> Result<u64> { bias_ctint(v) };

            let min_val = match p_type {
                GE => bias_and_check(*p_value)?,
                GT => {
                    let v = (*p_value as i64)
                        .checked_add(1)
                        .ok_or_else(|| err_msg!(VcaError, "{ctx}: Predicate lower bound overflow"))?
                        as i32;
                    bias_and_check(v)?
                }
                LE | LT => 0,
            };
            let max_val = match p_type {
                LE => bias_and_check(*p_value)?,
                LT => {
                    let v = (*p_value as i64)
                        .checked_sub(1)
                        .ok_or_else(|| err_msg!(VcaError, "{ctx}: Predicate upper bound underflow"))?
                        as i32;
                    bias_and_check(v)?
                }
                GE | GT => max_possible_value,
            };
            Ok((SharedParamValue::SPVOne(DVInt(min_val)),
                SharedParamValue::SPVOne(DVInt(max_val))))
        }

        pub(crate) fn add_shared_params_for_signer(
            &mut self,
            cred_def_id: &CredentialDefinitionId,
            info: &VcaCredentialReqsBuilderCredentialInfo
        ) -> Result<()> {
            let public_key = serde_json::to_string(&info.cred_def.value.primary.signer_public_data)?;
            self.shared_params.insert(
                make_signer_public_data_shared_param_key(cred_def_id),
                SharedParamValue::SPVOne(DataValue::DVText(public_key)),
            );
            Ok(())
        }

        fn get_in_accum_index(cred_def: &CredentialDefinition) -> Result<u64> {
            let vca_schema = &cred_def.value.primary.signer_public_data.signer_public_schema;
            accumulator_member_index(vca_schema)
        }

        fn get_accumulator_public_data(ad: &AccumulatorPublicData) -> Result<SharedParamValue> {
            serde_json::to_string(ad)
                .map_err(|e| err_msg!("get_accumulator_public_data: {e:?}"))
                .map(|x| SharedParamValue::SPVOne(DataValue::DVText(x)))
        }

        fn get_membership_proving_key(mpk: &MembershipProvingKey) -> Result<SharedParamValue> {
            serde_json::to_string(mpk)
                .map_err(|e| err_msg!("get_membership_proving_key: {e:?}"))
                .map(|x| SharedParamValue::SPVOne(DataValue::DVText(x)))
        }

        fn get_accumulator(acc: &CryptoAccumulator) -> Result<SharedParamValue> {
            serde_json::to_string(acc)
                .map_err(|e| err_msg!("get_accumulator: {e:?}"))
                .map(|x| SharedParamValue::SPVOne(DataValue::DVText(x)))
        }

        /// Adds non-revocation proof to all `CredentialReqs`, if needed.
        ///
        /// DO NOT use this externally. This is called in `build()`.
        fn add_revocation_in_accum(&mut self) -> Result<()> {
            let ctx = format!("{}::add_revocation_in_accum", self.ctx);
            for (sub_proof_referent, cred_info) in self.cred_infos.iter_mut() {
                let SubProofReferent { sub_proof_index } = sub_proof_referent;
                if let Some(key) = &cred_info.cred_def.value.revocation {
                    let (rev_reg_id, timestamp) =
                        match (cred_info.rev_reg_id, cred_info.timestamp) {
                            (Some(rev_reg_id), Some(timestamp)) => (rev_reg_id, timestamp),
                            (rev_reg_id_opt, timestamp_opt) =>
                                return Err(err_msg!("{ctx}: Inconsistent revocation info\
                                                     {rev_reg_id_opt:?}, {timestamp_opt:?}"))
                        };
                    trace!("VCA: revocation proof being added.");
                    let index = Self::get_in_accum_index(cred_info.cred_def)?;
                    let accumulator_public_data_label =
                        make_accumulator_public_data_shared_param_key(*sub_proof_index);
                    let accumulator_public_data = self
                        .revocation_info
                        .get(rev_reg_id)
                        .ok_or_else(|| err_msg!(VcaError, "{ctx}: revocation_info missing for rev_reg_id {}", rev_reg_id))?
                        .get(&timestamp)
                        .ok_or_else(|| err_msg!(VcaError, "{ctx}: revocation_info missing for timestamp {}", timestamp))?
                        .1
                        .clone();
                    self.shared_params
                        .insert(accumulator_public_data_label.clone(),
                                Self::get_accumulator_public_data(
                                    &accumulator_public_data)
                                ?);
                    let membership_proving_key_label =
                        make_membership_proving_key_shared_param_key(*sub_proof_index);
                    self.shared_params
                        .insert(membership_proving_key_label.clone(),
                                Self::get_membership_proving_key(
                                    &key.accumulator_membership_proving_key)
                                ?);
                    let accumulator_label =
                        make_accumulator_shared_param_key(*sub_proof_index);

                    let (rev_reg, _) = self.revocation_info
                        .get(rev_reg_id)
                        .ok_or_else(|| err_msg!(VcaError, "{ctx}: revocation_info missing for rev_reg_id {}", rev_reg_id))?
                        .get(&timestamp)
                        .ok_or_else(|| err_msg!(VcaError, "{ctx}: revocation_info missing for timestamp {}", timestamp))?;

                    self.shared_params
                        .insert(accumulator_label.clone(),
                                Self::get_accumulator(&rev_reg.accum.accumulator)?);
                    let accumulator_seq_num_label =
                        make_accumulator_seq_num_label(*sub_proof_index);

                    // NOTE: The sequence numbers aren't actually important.  We just need the
                    // Prover and Verifier to provide the same seqeuence nuber values, but the key
                    // requirement is that the Witness provided by the Prover corresponds to the
                    // Accumulator provided by the Verifier.  Using the timestamp as sequence number
                    // is as good a choice as any.
                    self.shared_params
                        .insert(accumulator_seq_num_label.clone(),
                                SharedParamValue::SPVOne(DataValue::DVInt(timestamp)));

                    let in_accum_info = InAccumInfo {
                        index,
                        accumulator_public_data_label,
                        membership_proving_key_label,
                        accumulator_label,
                        accumulator_seq_num_label,
                    };
                    cred_info.cred_reqs.in_accum.0.push(in_accum_info);
                }
            };
            Ok(())
        }

        /// Adds equality check for link secrets. Ensures that all `CredentialReqs` have the same link secret.
        /// Equality check is done by appending an `EqInfo` to existing `CredentialReqs`.
        ///
        /// This function runs _after_ the `CredentialReqs` table has been built, because it refers other credentials' `CredentialLabel`.
        fn add_link_secret_equality(
            cred_reqs: &mut HashMap<CredentialLabel,CredentialReqs>
        ) {
            if cred_reqs.len() > 1 {
                let mut keys = cred_reqs.keys();
                let first_key = keys.next().expect("should not happen, len > 1").clone();
                // This maps over the remaining keys (i.e., first key is now removed).
                let eqs: Vec<EqInfo> = keys.map(|k| EqInfo {
                    from_index: LINK_SECRET_INDEX as u64,
                    to_label: k.clone(),
                    to_index: LINK_SECRET_INDEX as u64
                }).collect();
                let first = cred_reqs.get_mut(&first_key).expect("should not happen, len > 1");
                first.equal_to = EqualTo(eqs);
            }
        }

        pub(crate) fn build(
            mut self
        ) -> Result<(HashMap<CredentialLabel,CredentialReqs>,
                     HashMap<SharedParamKey,SharedParamValue>)>
        {
            let mut cred_reqs = HashMap::<CredentialLabel, CredentialReqs>::new();
            self.add_revocation_in_accum()?;
            for (SubProofReferent { sub_proof_index }, info) in self.cred_infos.into_iter() {
                let cred_label = make_credential_label(sub_proof_index);
                cred_reqs.insert(cred_label, info.cred_reqs);
            };
            Self::add_link_secret_equality(&mut cred_reqs);
            Ok((cred_reqs, self.shared_params))
        }
    }

    // Resolve an attribute referent to its sub-proof and credential definition.
    // Returns Ok(None) when the referent is unrevealed or self-attested (skip).
    fn resolve_attr_referent<'a>(
        ctx: &str,
        requested_proof: &RequestedProof,
        referent: &String,
        identifiers: &'a [Identifier],
        cred_defs: &'a HashMap<CredentialDefinitionId, CredentialDefinition>,
    ) -> Result<Option<(SubProofReferent, &'a CredentialDefinition)>> {
        let sub_proof_referent = match get_sub_proof_referent_for_referent(requested_proof, referent) {
            Some(sp) => sp,
            None if requested_proof.unrevealed_attrs.contains_key(referent)
                || requested_proof.self_attested_attrs.contains_key(referent) =>
                return Ok(None),
            None => return Err(err_msg!("{ctx}: No proof for referent {}", referent)),
        };
        let identifier = identifiers
            .get(sub_proof_referent.sub_proof_index as usize)
            .ok_or_else(|| err_msg!("{ctx}: No Identifier for {:?}", sub_proof_referent))?;
        let cred_def = cred_defs
            .get(&identifier.cred_def_id)
            .ok_or_else(|| err_msg!("{ctx}: No CredentialDefinition for {}", identifier.cred_def_id))?;
        Ok(Some((sub_proof_referent, cred_def)))
    }

    // Resolve a predicate referent to its sub-proof and credential definition.
    fn resolve_predicate_referent<'a>(
        ctx: &str,
        requested_proof: &RequestedProof,
        referent: &String,
        identifiers: &'a [Identifier],
        cred_defs: &'a HashMap<CredentialDefinitionId, CredentialDefinition>,
    ) -> Result<(SubProofReferent, &'a CredentialDefinition)> {
        let sub_proof_referent = get_sub_proof_referent_for_referent(requested_proof, referent)
            .ok_or_else(|| Error::from_msg(ErrorKind::VcaError,
                                           format!("{ctx}: No proof for referent {referent}")))?;
        let identifier = identifiers
            .get(sub_proof_referent.sub_proof_index as usize)
            .ok_or_else(|| Error::from_msg(ErrorKind::VcaError,
                                           format!("{ctx}: No Identifier for {:?}", sub_proof_referent)))?;
        let cred_def = cred_defs
            .get(&identifier.cred_def_id)
            .ok_or_else(|| Error::from_msg(ErrorKind::VcaError,
                                           format!("{ctx}: No CredentialDefinition for {}", identifier.cred_def_id)))?;
        Ok((sub_proof_referent, cred_def))
    }

    #[cfg(test)]
    pub(crate) mod tests {
        use super::*;

        #[cfg(not(feature = "vca"))]
        pub use version_specific_imports::*;

        #[cfg(not(feature = "vca"))]
        mod version_specific_imports {
            pub use crate::cl::hash_credential_attribute;
            pub use crate::data_types::AttributeInfo;
            pub use crate::data_types::cred_def::CredentialDefinition;
            pub use crate::data_types::schema::{Schema, SchemaId};
            pub use crate::issuer::{
                create_credential, create_credential_definition,
                create_credential_offer, create_schema
            };
            pub use crate::prover::{
                create_credential_request, create_presentation, process_credential,
                vca::prepare_proof_arguments_vca
            };
            pub use crate::types::{
                AttributeNames, AttributeValues, Credential, CredentialDefinitionConfig,
                CredentialDefinitionPrivate, CredentialKeyCorrectnessProof, CredentialOffer,
                CredentialRevocationConfig, CredentialValues, SignatureType};

            pub use crate::services::verifier::verify_presentation;
        }

        use std::collections::{HashMap, HashSet};

        pub(crate) const DID_ID_1: &str = "DXoTtQJNtXtiwWaZAK3rB1";
        pub(crate) const DID_ID_2: &str = "LjgpST2rDriversLicense";
        pub(crate) const SCHEMA_ID_1: &str = "DXoTtQJNtXtiwWaZAK3rB1:2:example:1.0";
        pub(crate) const SCHEMA_ID_2: &str = "LjgpST2rDriversLicense:2:schema:1.0";
        pub(crate) const CRED_DEF_ID_1: &str = "DXoTtQJNtXtiwWaZAK3rB1:3:CL:98153:default";
        pub(crate) const CRED_DEF_ID_2: &str = "LjgpST2rDriversLicense:3:VCA:12345:default";
        pub(crate) const ENTROPY: Option<&str> = Some("entropy");
        pub(crate) const LINK_SECRET_1_ID: &str = "link:secret:1:id";
        pub(crate) const LINK_SECRET_2_ID: &str = "link:secret:2:id";

        use crate::{
            cl::hash_credential_attribute,
            data_types::cred_def::CredentialDefinitionId,
            data_types::nonce::Nonce,
            data_types::pres_request::PresentationRequestPayload,
            data_types::presentation::RequestedProof,
            prover::vca::prepare_proof_arguments_vca,
            types::{LinkSecret, PresentCredential, PresentCredentials, PresentationRequest},
            Result,
        };
        use tampering_and_unequal_link_secret_tests::*;

        #[test]
        fn test_prepare_empty_presentation() {
            let payload = PresentationRequestPayload {
                nonce: Nonce::new().unwrap(),
                name: "Test".to_string(),
                version: "0.1.0".to_string(),
                requested_attributes: HashMap::new(),
                requested_predicates: HashMap::new(),
                non_revoked: None,
            };
            let pres_req = PresentationRequest::PresentationRequestV1(payload);
            let link_secret = LinkSecret("link secret".to_string());
            let credentials = PresentCredentials::default();
            let cred_defs = HashMap::new();
            let (requested_proof, args) = prepare_proof_arguments_vca(
                "prover.tests.test_prepare_empty_presentation",
                &pres_req,
                &cred_defs,
                &link_secret,
                credentials,
                None,
            )
            .unwrap();
            assert_eq!(requested_proof, RequestedProof::default());
            assert!(args.identifiers.is_empty());
            assert!(args.signatures_and_data.is_empty());
        }

        #[test]
        fn test_prepare_presentation_disclose_name() -> Result<()> {
            let _hack_to_avoid_unused_imports =
                String::from(DID_ID_1) + DID_ID_2 + SCHEMA_ID_1 + SCHEMA_ID_2 + CRED_DEF_ID_2 + LINK_SECRET_2_ID;
            let _another_hack = ENTROPY;
            let wallet = Wallet::new()?;
            // Presentation part
            let pres_req = presentation_req_disclose_name();
            let present_credentials = PresentCredentials(vec![PresentCredential {
                cred: &wallet.credentials
                    [&CredentialDefinitionId(CRED_DEF_ID_1.to_string())],
                timestamp: None,
                rev_state: None,
                requested_attributes: vec![("verifier_request_name".to_owned(), true)]
                    .into_iter()
                    .collect(),
                requested_predicates: HashSet::new(),
                link_secret: None,
            }]);
            let (requested_proof, args) = prepare_proof_arguments_vca(
                "prover.tests.test_prepare_presentation_disclose_name",
                &pres_req,
                &wallet.cred_defs,
                wallet.link_secrets.get(LINK_SECRET_1_ID).expect("LINK_SECRET_1_ID"),
                present_credentials,
                None,
            )
            .unwrap();
            assert_eq!(
                requested_proof.revealed_attrs["verifier_request_name"].raw,
                "John"
            );
            assert_eq!(
                requested_proof.revealed_attrs["verifier_request_name"].encoded,
                hash_credential_attribute("John")?
            );
            assert_eq!(args.identifiers.len(), 1);
            assert_eq!(args.signatures_and_data.len(), 1);
            Ok(())
        }
    }
}

#[cfg(test)]
pub mod tampering_and_unequal_link_secret_tests {
    use std::collections::{HashMap, HashSet};
    use crate::services::verifier::verify_presentation;

    pub(crate) const DID_ID_1: &str = "DXoTtQJNtXtiwWaZAK3rB1";
    pub(crate) const DID_ID_2: &str = "LjgpST2rDriversLicense";
    pub(crate) const SCHEMA_ID_1: &str = "DXoTtQJNtXtiwWaZAK3rB1:2:example:1.0";
    pub(crate) const SCHEMA_ID_2: &str = "LjgpST2rDriversLicense:2:schema:1.0";
    pub(crate) const CRED_DEF_ID_1: &str = "DXoTtQJNtXtiwWaZAK3rB1:3:CL:98153:default";
    pub(crate) const CRED_DEF_ID_2: &str = "LjgpST2rDriversLicense:3:VCA:12345:default";
    pub(crate) const ENTROPY: Option<&str> = Some("entropy");
    pub(crate) const LINK_SECRET_1_ID: &str = "link:secret:1:id";
    pub(crate) const LINK_SECRET_2_ID: &str = "link:secret:2:id";

    use crate::{
        cl::hash_credential_attribute,
        data_types::{
            cred_def::{CredentialDefinition, CredentialDefinitionId},
            nonce::Nonce,
            pres_request::{AttributeInfo, PresentationRequestPayload},
            schema::{Schema, SchemaId},
        },
        error::ErrorKind,
        issuer::{
            create_credential, create_credential_definition, create_credential_offer,
            create_schema,
        },
        prover::{
            create_credential_request, create_presentation, process_credential,
        },
        types::{
            AttributeNames, AttributeValues, Credential, CredentialDefinitionConfig, CredentialDefinitionPrivate, CredentialKeyCorrectnessProof, CredentialOffer, CredentialRevocationConfig, CredentialValues, LinkSecret, PresentCredential, PresentCredentials, PresentationRequest, SignatureType
        },
        Result,
    };

    /// This builder builds schema, credential definition, and credential locally.
    /// In real application, issuer and holder are two separate party.
    #[derive(Default)]
    pub(crate) struct TestCredentialBuilder {
        values: HashMap<String, AttributeValues>,
    }

    impl TestCredentialBuilder {
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn build(
            self,
            entropy: Option<&str>,
            link_secret: &LinkSecret,
            link_secret_id: &str,
            schema_id: SchemaId,
            schema_name: &str,
            cred_def_id: CredentialDefinitionId,
            did: &str,
            revocation_config: Option<CredentialRevocationConfig>,
        ) -> Result<(Schema, CredentialDefinition, Credential)> {
            let schema = self.create_schema(schema_name)?;
            let (cred_def, cred_def_private, correctness_proof) =
                Self::cred_def(
                    &schema_id,
                    &schema,
                    did,
                    revocation_config.is_some()
            )?;
            let cred_offer = Self::credential_offer(correctness_proof, schema_id, cred_def_id)?;
            let (cred_request, cred_request_metadata) = create_credential_request(
                entropy,
                None,
                &cred_def,
                link_secret,
                link_secret_id,
                &cred_offer,
            )?;
            //println!("\nTestCredentialBuilder: link secret: {:?}", link_secret);
            //println!("\nTestCredentialBuilder: cred_request: {:?}", cred_request);
            //println!("\nTestCredentialBuilder: cred_request_metadata: {:?}", cred_request_metadata);
            //println!("\nTestCredentialBuilder: credential values: {:?}", self.values);
            let mut credential = create_credential(
                &cred_def,
                &cred_def_private,
                &cred_offer,
                &cred_request,
                CredentialValues(self.values.into_iter().collect()),
                revocation_config,
            )?;
            process_credential(&mut credential, &cred_request_metadata, link_secret, &cred_def, None)?;
            //println!("\nTestCredentialBuilder: credential: {:?}", credential);
            Ok((schema, cred_def, credential))
        }

        pub(crate) fn add_attr(mut self, name: &str, raw: &str, encoded: &str) -> Result<Self> {
            if self.values.contains_key(name) {
                return Err(err_msg!("Attribute {name} already exists"));
            }
            self.values.insert(
                name.to_owned(),
                AttributeValues {
                     raw: raw.to_owned(),
                     encoded: encoded.to_owned(),
                  });
            Ok(self)
        }

        fn create_schema(&self, schema_name: &str) -> Result<Schema> {
            let attr_names = AttributeNames(
                self.values.keys().map(|k| k.to_owned()).collect()
            );
            create_schema(
                schema_name,
                "1.0",
                DID_ID_1.try_into().unwrap(),
                attr_names,
            )
        }

        fn cred_def(
            schema_id: &SchemaId,
            schema: &Schema,
            did: &str,
            support_revocation: bool
        ) -> Result<(
            CredentialDefinition,
            CredentialDefinitionPrivate,
            CredentialKeyCorrectnessProof,
        )> {
            create_credential_definition(
                schema_id.clone(),
                schema,
                did.try_into().unwrap(),
                "tag",
                SignatureType::VCA,
                CredentialDefinitionConfig { support_revocation },
            )
        }

        fn credential_offer(
            correctness_proof: CredentialKeyCorrectnessProof,
            schema_id: SchemaId,
            cred_def_id: CredentialDefinitionId
        ) -> Result<CredentialOffer> {
            create_credential_offer(schema_id, cred_def_id, &correctness_proof)
        }
    }

    pub(crate) struct Wallet {
        pub(crate) link_secrets: HashMap<String, LinkSecret>,
        pub(crate) schemas: HashMap<SchemaId, Schema>,
        pub(crate) cred_defs: HashMap<CredentialDefinitionId, CredentialDefinition>,
        pub(crate) credentials: HashMap<CredentialDefinitionId, Credential>,
    }

    impl Wallet {
        pub(crate)fn new() -> Result<Self> {
            let link_secret = LinkSecret::new()?;
            Self::new_with_link_secrets(
                link_secret.try_clone()?, LINK_SECRET_1_ID, DID_ID_1,
                link_secret,              LINK_SECRET_1_ID, DID_ID_1)
        }

        pub(crate)fn new_with_link_secrets(
            link_secret_1: LinkSecret,
            link_secret_1_id: &str,
            did_1: &str,
            link_secret_2: LinkSecret,
            link_secret_2_id: &str,
            did_2: &str,
        ) -> Result<Self> {
            let (schema_1, cred_def_1, credential_1) =
                TestCredentialBuilder::default()
                    .add_attr("name", "John", hash_credential_attribute("John")?.as_ref())?
                    .add_attr("age", "18", "18")?
                    .build(
                        ENTROPY,
                        &link_secret_1,
                        link_secret_1_id,
                        SCHEMA_ID_1.try_into().unwrap(),
                        "schema:name",
                        CRED_DEF_ID_1.try_into()?,
                        did_1,
                        None
                    )?;
            let (schema_2, cred_def_2, credential_2) =
                TestCredentialBuilder::default()
                    .add_attr("name", "Smith", hash_credential_attribute("Smith")?.as_ref())?
                    .add_attr("age", "0", "0")?
                    .build(
                        ENTROPY,
                        &link_secret_2,
                        link_secret_2_id,
                        SCHEMA_ID_2.try_into().unwrap(),
                        "driver-license:name",
                        CRED_DEF_ID_2.try_into()?,
                        did_2,
                        None,
                    )?;
            // Create wallet
            let link_secrets : HashMap<String, LinkSecret> = vec![
                (LINK_SECRET_1_ID.to_string(), link_secret_1),
                (LINK_SECRET_2_ID.to_string(), link_secret_2),
            ]
                .into_iter()
                .collect();
            let schemas = vec![
                (SCHEMA_ID_1.try_into()?, schema_1),
                (SCHEMA_ID_2.try_into()?, schema_2),
            ]
                .into_iter()
                .collect();
            let cred_defs = vec![
                (CRED_DEF_ID_1.try_into()?, cred_def_1),
                (CRED_DEF_ID_2.try_into()?, cred_def_2),
            ]
                .into_iter()
                .collect();
            let credentials = vec![
                (CRED_DEF_ID_1.try_into()?, credential_1),
                (CRED_DEF_ID_2.try_into()?, credential_2),
            ]
                .into_iter()
                .collect();
            Ok(Wallet {
                link_secrets,
                schemas,
                cred_defs,
                credentials,
            })
        }
    }

    pub(crate) fn presentation_req_disclose_name() -> PresentationRequest {
        PresentationRequest::PresentationRequestV1(PresentationRequestPayload {
            nonce: Nonce::new().unwrap(),
            name: "Test".to_string(),
            version: "0.1.0".to_string(),
            requested_attributes: vec![(
                "verifier_request_name".to_string(),
                AttributeInfo {
                    name: Some("name".to_string()),
                    names: None,
                    restrictions: None,
                    non_revoked: None,
                },
            )]
            .into_iter()
            .collect(),
            requested_predicates: HashMap::new(),
            non_revoked: None,
        })
    }

    pub(crate) fn presentation_req_disclose_names() -> PresentationRequest {
        PresentationRequest::PresentationRequestV1(PresentationRequestPayload {
            nonce: Nonce::new().unwrap(),
            name: "Test".to_string(),
            version: "0.1.0".to_string(),
            requested_attributes: vec![
                (
                    "verifier_request_name".to_string(),
                    AttributeInfo {
                        name: Some("name".to_string()),
                        names: None,
                        restrictions: None,
                        non_revoked: None,
                    },
                ),
                (
                    "verifier_request_name_2".to_string(),
                    AttributeInfo {
                        name: Some("name".to_string()),
                        names: None,
                        restrictions: None,
                        non_revoked: None,
                    },
                ),
            ]
            .into_iter()
            .collect(),
            requested_predicates: HashMap::new(),
            non_revoked: None,
        })
    }

    #[test]
    fn test_create_presentation_disclose_name() -> Result<()> {
        let wallet = Wallet::new()?;
        let pres_req = presentation_req_disclose_name();
        let present_credentials = PresentCredentials(vec![PresentCredential {
            cred: &wallet.credentials
                [&CredentialDefinitionId(CRED_DEF_ID_1.to_string())],
            timestamp: None,
            rev_state: None,
            requested_attributes: vec![("verifier_request_name".to_owned(), true)]
                .into_iter()
                .collect(),
            requested_predicates: HashSet::new(),
            link_secret: None,
        }]);
        let _presentation = create_presentation(
            &pres_req,
            present_credentials,
            None,
            wallet.link_secrets.get(LINK_SECRET_1_ID).expect(LINK_SECRET_1_ID),
            &wallet.schemas,
            &wallet.cred_defs,
        )?;
        Ok(())
    }

    // Create two credentials.  Each credential has DIFFERENT
    // - credential ids
    // - schema ids
    // - link secrets (the most import part of this test).
    // Use those two credentials in a presentation.
    // The presentation/proof should fail verification because of unequal link secrets.
    #[test]
    fn test_unequal_link_secrets() -> Result<()> {
        let (link_secret_1, link_secret_2) = (LinkSecret::new()?, LinkSecret::new()?);

        //println!("\ntest_unequal_link_secrets 1");
        //println!("\n{link_secret_1:?}\n{LINK_SECRET_1_ID:?}\n{DID_ID_1:?}");
        //println!("\ntest_unequal_link_secrets 2");
        //println!("\n{link_secret_2:?}\n{LINK_SECRET_2_ID:?}\n{DID_ID_2:?}");

        let wallet = Wallet::new_with_link_secrets(
            link_secret_1.try_clone()?, LINK_SECRET_1_ID, DID_ID_1,
            link_secret_2.try_clone()?, LINK_SECRET_2_ID, DID_ID_2)?;

        //println!("\ntest_unequal_link_secrets: wallet.credentials: {:?}", wallet.credentials);

        let pres_req = presentation_req_disclose_names();
        let present_credentials = PresentCredentials(vec![
            PresentCredential {
                cred: &wallet.credentials
                    [&CredentialDefinitionId(CRED_DEF_ID_1.to_string())],
                timestamp: None,
                rev_state: None,
                requested_attributes: vec![("verifier_request_name".to_owned(), true)]
                    .into_iter()
                    .collect(),
                requested_predicates: HashSet::new(),
                link_secret: Some(&link_secret_1),
            },
            PresentCredential {
                cred: &wallet.credentials
                    [&CredentialDefinitionId(CRED_DEF_ID_2.to_string())],
                timestamp: None,
                rev_state: None,
                requested_attributes: vec![("verifier_request_name_2".to_owned(), true)]
                    .into_iter()
                    .collect(),
                requested_predicates: HashSet::new(),
                link_secret: Some(&link_secret_2)
            },
        ]);
        let result = create_and_verify_presentation(&wallet, &pres_req, present_credentials);
        match result {
            Ok(o)  => panic!("test_unequal_link_secrets should have failed: {o:?}"),
            Err(ref e) => {
                #[cfg(not(feature="vca"))]
                assert_eq!(e.kind(), crate::ErrorKind::ProofRejected);
                #[cfg(feature="vca")]
                assert_eq!(e.kind(), crate::ErrorKind::VcaError);
                if let Some(msg) = &e.message {
                    if msg.contains(  // AC2C expected error
                        "CryptoLibraryError(\"Error from underlying cryptography library AC2C, specific_prover_ac2c: InvalidClaimData(\\\"equality statement - claims are not all the same\\\")\")")
                        ||
                        msg.contains( // DNC expected error
                            "General(\"DNC prf.verify BBSPlusProofContributionFailed(1, PairingCheckFailed)\")")
                        ||
                        msg.contains( // V1 expected error
                            "Blinded value for common attribute 'master_secret' different across sub proofs")
                    {
                       Ok(())
                    } else {
                        panic!("test_unequal_link_secrets failed in the wrong way: {e:?}")
                    }
                } else {
                    panic!("test_unequal_link_secrets error message was None: {e:?}")
                }
            }
        }
    }

    fn create_and_verify_presentation(
        wallet: &Wallet,
        pres_req: &PresentationRequest,
        present_credentials: PresentCredentials<Credential>,
    ) -> Result<bool> {
        let presentation = create_presentation(
            pres_req,
            present_credentials,
            None,
            wallet.link_secrets.get(LINK_SECRET_1_ID).expect(LINK_SECRET_1_ID),
            &wallet.schemas,
            &wallet.cred_defs,
        )?;
        verify_presentation(
            &presentation,
            pres_req,
            &wallet.schemas,
            &wallet.cred_defs,
            None,
            None,
            None,
        )
    }

    #[test]
    fn test_tamper_with_requested_proof_making_it_inconsistent_with_proof()  {
        let wallet = Wallet::new().unwrap();
        let pres_req = presentation_req_disclose_name();
        let present_credentials = PresentCredentials(vec![PresentCredential {
            cred: &wallet.credentials[&CredentialDefinitionId(CRED_DEF_ID_1.to_string())],
            timestamp: None,
            rev_state: None,
            requested_attributes: vec![("verifier_request_name".to_owned(), true)]
                .into_iter()
                .collect(),
            requested_predicates: HashSet::new(),
            link_secret: None
        }]);
        // Create the presentation as usual
        let mut presentation = create_presentation(
            &pres_req,
            present_credentials,
            None,
            wallet.link_secrets.get(LINK_SECRET_1_ID).expect("LINK_SECRET_1_ID"),
            &wallet.schemas,
            &wallet.cred_defs,
        ).unwrap();
        let result = verify_presentation(
            &presentation, &pres_req, &wallet.schemas, &wallet.cred_defs, None, None, None);
        assert_eq!(result, Ok(true));

        // Tamper with encoded value
        presentation
            .requested_proof
            .revealed_attrs
            .get_mut("verifier_request_name")
            .unwrap()
            .encoded = "BOGUS".to_string();

        let error = verify_presentation(
            &presentation, &pres_req, &wallet.schemas, &wallet.cred_defs, None, None, None,
        ).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ProofRejected);
    }
}
