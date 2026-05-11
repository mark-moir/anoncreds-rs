use anoncreds::data_types::cred_def::CredentialDefinition;
use anoncreds::data_types::cred_request::{CredentialRequest,CredentialRequestMetadata};
use anoncreds::data_types::cred_offer::CredentialOffer;
use anoncreds::data_types::pres_request::PresentationRequest;
use anoncreds::data_types::rev_reg_def::RevocationRegistryDefinition;
use anoncreds::data_types::rev_status_list::RevocationStatusList;
use anoncreds::types::CredentialRevocationState;
use rstest::rstest;
use serde_json::json;
use std::collections::BTreeSet;
use utils::*;
mod utils;

struct GlobalInfo {
    pub schema_id: String,
    pub cred_def: CredentialDefinition,
    pub cred_def_id: String,
    pub rev_reg_def: RevocationRegistryDefinition,
    pub rev_reg_def_id: String,
    pub tails_location: String,
}

// These tests were based on
// tests/anoncreds_demos.rs : anoncreds_demo_works_with_revocation_for_single_issuer_single_prover

// These tests assume time increments by 1 with NO GAPS.

macro_rules! pln {
    ($fmt:literal $(, $arg:expr)* $(,)?) => {
        {
            const ENABLE_PRINT: bool = false;
            if ENABLE_PRINT {
                println!($fmt $(, $arg)*);
            }
        }
    };
}

// ------------------------------------------------------------------------------
#[rstest]
#[case(CredentialFormat::Legacy, PresentationFormat::Legacy)]
#[case(CredentialFormat::W3C, PresentationFormat::W3C)]
fn anoncreds_revocation_test_works_with_revocation_and_witness_update_for_single_issuer_single_prover(
    #[case] credential_format: CredentialFormat,
    #[case] presentation_format: PresentationFormat,
) {
    // arbitrary start time
    let time = 12;

    let (time, pres_request,
         mut ledger, issuer_wallet, mut prover_wallet, mut verifier_wallet, info) =
        setup_and_issuer_create_and_prover_receive_gvt_credential_and_verifier_update_revocation_and_verifier_specify_presentation_request(
            time, &credential_format);

    //  ===================== create/verify proof using newly created credential ================
    pln!("\n//  ===================== create/verify proof using newly created credential ================");
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger, &presentation_format, &info);

    // should be true because GVT_REV_IDX not revoked and prover's witness is up-to-date
    assert_eq!(result, Ok(true));

    //  ===================== Issuer "issues" credential 2 and 3 ================
    // "issue", in this case, means giving the `GVT_REV_IDX - 2` and `GVT_REV_IDX - 3` bits
    // to the `issued` parameter of `update_revocation_status_list` and
    // updating everyone's revocation lists accordingly.
    // No credential is actually created, only the revocation related parts are done
    // as if credentials with index GVT_REV_IDX - 2 and GVT_REV_IDX - 3 had been issued.
    pln!("\n//  ===================== Issuer \"issues\" credential 2 and 3 ================");
    update_issuer_revocation_and_verifier_revocation(
        time + 10,
        Some(BTreeSet::from([fixtures::GVT_REV_IDX - 2, fixtures::GVT_REV_IDX - 3])),
        None,
        &issuer_wallet, &mut verifier_wallet, &mut ledger, &info);

    prover_catchup_revocation(
        time + 10, GVT_CRED, fixtures::GVT_REV_IDX, &mut prover_wallet, &ledger, &info)
        .expect("prover_catchup_revocation to work");

    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger,
        &presentation_format, &info);

    // should succeed because GVT_REV_IDX - 2 and GVT_REV_IDX - 3 have been issued and prover has
    // updated (though its witness won't have actually changed because of issuance_by_default)
    assert_eq!(result, Ok(true));

    //  ===================== Issuer revokes credential 3 ================
    pln!("\n//  ===================== Issuer revokes credential 3 ================");
    update_issuer_revocation_and_verifier_revocation(
        time + 20,
        None,
        Some(BTreeSet::from([fixtures::GVT_REV_IDX - 3])),
        &issuer_wallet, &mut verifier_wallet, &mut ledger, &info);

    prover_catchup_revocation(
        time + 20, GVT_CRED, fixtures::GVT_REV_IDX, &mut prover_wallet, &ledger, &info)
        .expect("prover_catchup_revocation to work");

    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger,
        &presentation_format, &info);

    // should succeed because GVT_REV_IDX is not revoked and prover has caught up
    assert_eq!(result, Ok(true));
}

// ------------------------------------------------------------------------------
#[rstest]
#[case(CredentialFormat::Legacy, PresentationFormat::Legacy)]
#[case(CredentialFormat::W3C, PresentationFormat::W3C)]
fn anoncreds_revocation_test_works_with_revocation_and_multiple_witness_updates_for_single_issuer_single_prover(
    #[case] credential_format: CredentialFormat,
    #[case] presentation_format: PresentationFormat,
) {
    // arbitrary start time
    let time = 12;

    let (time, pres_request,
         mut ledger, issuer_wallet, mut prover_wallet, mut verifier_wallet, info) =
        setup_and_issuer_create_and_prover_receive_gvt_credential_and_verifier_update_revocation_and_verifier_specify_presentation_request(
            time, &credential_format);

    //  ===================== create/verify proof using newly created credential ================
    pln!("\n//  ===================== create/verify proof using newly created credential ================");
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger,
        &presentation_format, &info);

    // should be true because GVT_REV_IDX not revoked and prover's witness is up-to-date
    assert_eq!(result, Ok(true));

    pln!("\nSuccess after first credential issued");

    //  ===================== Issuer "issues" credential 2 ================
    // "issue", in this case, means giving the `GVT_REV_IDX - 2` bit to the `issued` parameter of
    // `update_revocation_status_list` and updating everyone's revocation lists accordingly.
    // No credential is actually created, only the revocation related parts are done
    // as if a credential with index GVT_REV_IDX - 2 had been issued.
    pln!("\n//  ===================== Issuer \"issues\" credential 2 ================");
    update_issuer_revocation_and_verifier_revocation(
        time + 1,
        Some(BTreeSet::from([fixtures::GVT_REV_IDX - 2])),
        None,
        &issuer_wallet, &mut verifier_wallet, &mut ledger, &info);

    // Done in separate time steps because we want to test prover catchup
    //  ===================== Issuer "issues" credential 3 ================
    pln!("\n//  ===================== Issuer \"issues\" credential 3 ================");
    update_issuer_revocation_and_verifier_revocation(
        time + 2,
        Some(BTreeSet::from([fixtures::GVT_REV_IDX - 3])),
        None,
        &issuer_wallet, &mut verifier_wallet, &mut ledger, &info);

    //  ===================== Issuer revokes credential 2 ================
    // "revoke", in this case, means giving the `GVT_REV_IDX - 2` bit to the `revoked` parameter of
    // `update_revocation_status_list` and updating everyone's revocation lists accordingly.
    pln!("\n//  ===================== Issuer revokes credential 2 ================");
    update_issuer_revocation_and_verifier_revocation(
        time + 3,
        None,
        Some(BTreeSet::from([fixtures::GVT_REV_IDX - 2])),
        &issuer_wallet, &mut verifier_wallet, &mut ledger, &info);

    //  ===================== Issuer revokes credential 3 ================
    pln!("\n//  ===================== Issuer revokes credential 3 ================");
    update_issuer_revocation_and_verifier_revocation(
        time + 4,
        None,
        Some(BTreeSet::from([fixtures::GVT_REV_IDX - 3])),
        &issuer_wallet, &mut verifier_wallet, &mut ledger, &info);

    prover_catchup_revocation(
        time + 4, GVT_CRED, fixtures::GVT_REV_IDX, &mut prover_wallet, &ledger, &info)
        .expect("prover_catchup_revocation to work");

    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger,
        &presentation_format, &info);

    // should be true because GVT_REV_IDX not revoked and prover's witness has been updated
    assert_eq!(result, Ok(true));

    //  ===================== Issuer revokes prover's credential ================
    pln!("\n//  ===================== Issuer revokes prover's credential ================");
    update_issuer_revocation_and_verifier_revocation(
        time + 5,
        None,
        Some(BTreeSet::from([fixtures::GVT_REV_IDX])),
        &issuer_wallet, &mut verifier_wallet, &mut ledger, &info);

    let rev_state = prover_catchup_revocation(
        time + 5, GVT_CRED, fixtures::GVT_REV_IDX, &mut prover_wallet, &ledger, &info);

    if rev_state.is_err() {
        // Prover is unable to update their witness after revocation
        return
    };

    // Prover updated witness after revocation.  In the rest of this test, Prover attempts to used
    // the updated witness (in its wallet), which should not succeed because its credential has been
    // revoked.
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger,
        &presentation_format, &info);

    // should be false because GVT_REV_IDX is revoked
    assert_ne!(result, Ok(true));
}

// ------------------------------------------------------------------------------
#[rstest]
#[case(CredentialFormat::Legacy, PresentationFormat::Legacy)]
#[case(CredentialFormat::W3C, PresentationFormat::W3C)]
fn anoncreds_revocation_test_works_with_revocation_intervals(
    #[case] credential_format: CredentialFormat,
    #[case] presentation_format: PresentationFormat,
) {
    // arbitrary start time
    let time = 12;

    // this creates a credential that is valid starting at time 13
    let (time, _pres_request,
         mut ledger, issuer_wallet, prover_wallet, mut verifier_wallet, info) =
        setup_and_issuer_create_and_prover_receive_gvt_credential_and_verifier_update_revocation_and_verifier_specify_presentation_request(
            time, &credential_format);

    // Setup function advances timestamp by 10, and issues Prover witness for new timestamp
    assert_eq!(time, 22);

    // --------------------------------------------------
    // test credential above interval
    let pres_request = verifier_specifies_gvt_presentation_request(0, 12, &verifier_wallet);
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger, &presentation_format, &info);
    pln!("\n//  above interval: prover_create_gvt_presentation_verifier_verify: {result:?}");
    // should not pass since 22 not in 0,12 interval
    // We would like to check for the specific error:
    //
    //   assert_eq!(result, Err(TestError("Invalid timestamp".into())));
    //
    // But we have seen this fail with non-VCA for the W3C case with
    //
    //   Err(TestError("Presentation does not contain attribute name"))
    //
    // which seems to indicate a bug in V1 (non-VCA) code.
    assert_ne!(result, Ok(true));

    // --------------------------------------------------
    // test credential in interval
    let pres_request = verifier_specifies_gvt_presentation_request(22, 22, &verifier_wallet);
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger, &presentation_format, &info);
    pln!("\n//  in interval: prover_create_gvt_presentation_verifier_verify: {result:?}");
    assert_eq!(result, Ok(true));

    // --------------------------------------------------
    // test credential below interval
    let pres_request = verifier_specifies_gvt_presentation_request(23, 23, &verifier_wallet);
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger, &presentation_format, &info);
    pln!("\n//  below interval: prover_create_gvt_presentation_verifier_verify: {result:?}");
    assert_ne!(result, Ok(true));

    // --------------------------------------------------
    // test credential revoked but request for time before revocation
    assert_eq!(time + 20, 42);
    update_issuer_revocation_and_verifier_revocation(
        time + 20,
        None,
        Some(BTreeSet::from([fixtures::GVT_REV_IDX])),
        &issuer_wallet, &mut verifier_wallet, &mut ledger, &info);
    let pres_request = verifier_specifies_gvt_presentation_request(22, 22, &verifier_wallet);
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger, &presentation_format, &info);
    pln!("\n//  revoked: prover_create_gvt_presentation_verifier_verify: {result:?}");
    assert_eq!(result, Ok(true));

    // --------------------------------------------------
    // test credential revoked and request for time after revocation
    let pres_request = verifier_specifies_gvt_presentation_request(42, 42, &verifier_wallet);
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger, &presentation_format, &info);
    pln!("\n//  revoked: prover_create_gvt_presentation_verifier_verify: {result:?}");
    assert_ne!(result, Ok(true));

    // --------------------------------------------------
    // test prover can still pass after revocation if verifier interval includes time before revocation
    let pres_request = verifier_specifies_gvt_presentation_request(22, 23, &verifier_wallet);
    let result = prover_create_gvt_presentation_verifier_verify(
        &pres_request, &prover_wallet, &verifier_wallet, &ledger, &presentation_format, &info);
    pln!("\n//  revoked: prover_create_gvt_presentation_verifier_verify: {result:?}");
    assert_eq!(result, Ok(true));

}

// ==============================================================================
// support functions below

// ------------------------------------------------------------------------------
// functions that combine roles

fn setup_and_issuer_create_and_prover_receive_gvt_credential_and_verifier_update_revocation_and_verifier_specify_presentation_request(
    time: u64,
    credential_format : &CredentialFormat,
) -> (u64, PresentationRequest,
      Ledger<'_>, IssuerWallet, ProverWallet<'_>, VerifierWallet, GlobalInfo,)
{
    // Create pseudo ledger and wallets
    let mut ledger = Ledger::default();
    let mut issuer_wallet = IssuerWallet::default();
    let mut prover_wallet = ProverWallet::default();
    let mut verifier_wallet = VerifierWallet::default();

    let (info, rev_status_list) = setup_issuer_and_ledger(
        time, GVT_CRED, &mut ledger, &mut issuer_wallet);

    // Verifier revocation data
    update_verifier_revocation(&rev_status_list, &mut verifier_wallet);

    // Create credential. Issuer, Prover and Verifier involved.
    let time = time + 10;
    issuer_create_and_prover_receive_credential_and_verifier_update_revocation(
        time, GVT_CRED, fixtures::GVT_REV_IDX, &rev_status_list,
        &issuer_wallet, &mut prover_wallet, &mut verifier_wallet, &mut ledger,
        credential_format, &info);

    // Verifier presentation request
    // Note: this test uses the same nonce and pres_request multiple times.
    // Real world would at least have a new nonce.
    let pres_request = verifier_specifies_gvt_presentation_request(10, 200, &verifier_wallet);
    (time, pres_request,
     ledger, issuer_wallet, prover_wallet, verifier_wallet, info)
}

#[allow(clippy::too_many_arguments)]
fn issuer_create_and_prover_receive_credential_and_verifier_update_revocation(
    time: u64,
    id: &str,
    rev_idx: u32,
    rev_status_list: &RevocationStatusList,
    issuer_wallet: &IssuerWallet,
    prover_wallet: &mut ProverWallet,
    verifier_wallet: &mut VerifierWallet,
    ledger: &mut Ledger,
    credential_format : &CredentialFormat,
    info: &GlobalInfo,
) -> (RevocationStatusList, CredentialRevocationState) {
    // Issuer creates a Credential Offer
    let cred_offer = issuer_wallet.create_credential_offer(&info.schema_id, &info.cred_def_id);

    // Prover creates a Credential Request
    let (cred_request, cred_request_metadata) =
        prover_wallet.create_credential_request(&info.cred_def, &cred_offer);

    // Issuer issues credential
    let (mut cred, rev_status_list) =
        issuer_issue_credential_and_update_rev_status_list(
            time, id, rev_idx, rev_status_list,
            cred_request, cred_offer, issuer_wallet, credential_format, info);
    pln!("\n// issue_create_and_prover_receive_credential_and_verifier_update_revocation: after issue: rev_status_list_1: {rev_status_list:?}");

    // Write update to Ledger
    pln!("\n// issue_create_and_prover_receive_credential_and_verifier_update_revocation");
    ledger_insert_revocation_status_list(info.rev_reg_def_id.clone(), time, &rev_status_list, ledger);

    // Verifier updates revocation
    update_verifier_revocation(&rev_status_list, verifier_wallet);

    // Prover receives credential
    let prover_rev_state = prover_process_credential_and_create_and_store_rev_state(
        time, id, rev_idx, &rev_status_list,
        &cred_request_metadata, &mut cred, prover_wallet, info).unwrap();

    (rev_status_list, prover_rev_state)
}

fn prover_create_gvt_presentation_verifier_verify(
    pres_request: &PresentationRequest,
    prover_wallet: &ProverWallet,
    verifier_wallet: &VerifierWallet,
    ledger: &Ledger,
    presentation_format: &PresentationFormat,
    info: &GlobalInfo
) -> Result<bool,TestError> {
    let pres = prover_create_gvt_presentation(
        ledger, pres_request, prover_wallet, presentation_format, info);

    verifier_verify_presentation(pres_request, &pres, verifier_wallet, ledger, info)
}

fn update_issuer_revocation_and_verifier_revocation(
    time: u64,
    issued: Option<BTreeSet<u32>>,
    revoked: Option<BTreeSet<u32>>,
    issuer_wallet: &IssuerWallet,
    verifier_wallet: &mut VerifierWallet,
    ledger: &mut Ledger,
    info: &GlobalInfo,
) -> RevocationStatusList {
    let rev_status_list = update_issuer_revocation(time, issued, revoked, issuer_wallet, ledger, info);
    update_verifier_revocation(&rev_status_list, verifier_wallet);
    rev_status_list
}


// ------------------------------------------------------------------------------
// ledger functions

fn ledger_insert_revocation_status_list(
    key: String,
    time: u64,
    rev_status_list: &RevocationStatusList,
    ledger: &mut Ledger<'_>,
) {
    // This box trick is technically safe:
    // - When leaking a Box<T> using Box::leak, you get a 'static reference to the contents,
    //   and the memory will never be freed. This ensures no dangling pointers or use-after-free.
    // But it can be a problem:
    // - A memory leak: Cannot deallocate the memory. If done repeatedly then it uses memory.
    // - Global aliasing: end up with 'static references that stay alive forever
    //   - complicates reasoning about memory use and lifetimes.
    // - Hard to reverse: Once leaked this way, there is no way to reclaim it
    //   - other than to use unsafe tricks like raw pointers and manual memory management
    let key_str: &str = Box::leak(key.into_boxed_str());
    ledger.revocation_list.entry(key_str).or_default().insert(time, rev_status_list.clone());

    pln!("\n// ledger_insert_revocation_status_list");
    print_ledger_sorted_by_time(ledger);
}

fn get_revocation_status_list(time: u64, ledger: &Ledger, info: &GlobalInfo) -> RevocationStatusList {
    let rrdid = &info.rev_reg_def_id.as_str();
    match ledger.revocation_list.get(rrdid).and_then(|inner| inner.get(&time)) {
        Some(l) => l.clone(),
        x => panic!("get_revocation_status_list: {rrdid:?} {time:?} {x:?}"),
    }
}

fn print_ledger_sorted_by_time(ledger: &Ledger<'_>) {
    let mut outer: Vec<_> = ledger.revocation_list.clone().into_iter().collect();
    outer.sort_by_key(|(k, _)| *k);

    for (outer_key, inner) in outer {
        let mut inner: Vec<_> = inner.into_iter().collect();
        inner.sort_by_key(|(k, _)| *k);
        pln!("Key: {}", outer_key);
        inner.reverse(); // start with most recent time
        for (k, v) in inner {
            pln!("  {} => {:?}", k, v);
        }
    }
}

// ------------------------------------------------------------------------------
// issuer functions

fn setup_issuer_and_ledger(
    time: u64,
    schema_name: &str,
    ledger: &mut Ledger,
    issuer_wallet: &mut IssuerWallet,
) -> (GlobalInfo, RevocationStatusList) {
    // Create schema
    let (schema, schema_id) = issuer_wallet.create_schema(ledger, schema_name);
    // Create credential definition
    let (cred_def, cred_def_id) = issuer_wallet.create_cred_def(ledger, &schema, true);
    // Create revocation registry
    let (rev_reg_def_id, rev_reg_def, rev_status_list) = issuer_wallet
        .create_revocation_registry(ledger, &cred_def, Some(time), true);
    pln!("\n// setup_issuer");
    ledger_insert_revocation_status_list(
        rev_reg_def_id.clone(), time, &rev_status_list.clone(), ledger);
    (GlobalInfo {
        schema_id: schema_id.clone(),
        cred_def: cred_def.try_clone().unwrap(),
        cred_def_id: cred_def_id.clone(),
        rev_reg_def: rev_reg_def.clone(),
        rev_reg_def_id: rev_reg_def_id.clone(),
        tails_location : rev_reg_def.value.tails_location.clone(),
    },
    rev_status_list)
}

#[allow(clippy::too_many_arguments)]
fn issuer_issue_credential_and_update_rev_status_list(
    time: u64,  // timestamp
    id: &str,
    rev_idx: u32,
    rev_status_list: &RevocationStatusList,
    cred_request: CredentialRequest,
    cred_offer: CredentialOffer,
    issuer_wallet: &IssuerWallet,
    credential_format : &CredentialFormat,
    info: &GlobalInfo,
) -> (Credentials, RevocationStatusList) {

    // Issuer creates a credential
    let cred_values = fixtures::credential_values(id);

    // The anoncreds_demo_works_with_revocation_for_single_issuer_single_prover in anoncreds_demo.rs
    // first creates the Credential and then updates the RevocationStatusList, incrementing the
    // timestamp between them.  This does not work in our more general setting because we are given
    // the timestamp and cannot count on the next timestamp being the previous one + 1.  Therefore,
    // we update the RevocationStatusList _first_ and then create the Credential using it.
    let rev_status_list = issuer_wallet.update_revocation_status_list(
        &info.cred_def, &info.rev_reg_def_id, rev_status_list,
        Some(BTreeSet::from([rev_idx])),
        None,
        Some(time),
    );

    let cred = issuer_wallet.create_credential(
        credential_format, &info.cred_def_id, &cred_offer, &cred_request, cred_values.into(),
        Some(&info.rev_reg_def_id),
        Some(&rev_status_list),
        Some(rev_idx), // issuer chooses index for this credential
        None,
    );

    (cred, rev_status_list)
}

fn update_issuer_revocation(
    time: u64,
    issued: Option<BTreeSet<u32>>,
    revoked: Option<BTreeSet<u32>>,
    issuer_wallet: &IssuerWallet,
    ledger: &mut Ledger,
    info: &GlobalInfo,
) -> RevocationStatusList {
    // Need previous RevocationStatusList
    let rev_reg_def_id = info.rev_reg_def_id.as_str();
    let available_rsls = ledger.revocation_list.get(&rev_reg_def_id).unwrap();
    let max_timestamp = available_rsls.keys().max()
        .unwrap_or_else(|| panic!("Attempted to update issuer revocation state, but none existing"));
    let prev_rev_status_list = get_revocation_status_list(*max_timestamp, ledger, info);

    let rev_status_list = issuer_wallet.update_revocation_status_list(
        &info.cred_def, &info.rev_reg_def_id, &prev_rev_status_list,
        issued, revoked, Some(time),
    );
    pln!("\n// update_issuer_revocation: updated rev_status_list : {rev_status_list:?}");

    pln!("\n// update_issuer_revocation");
    ledger_insert_revocation_status_list(info.rev_reg_def_id.clone(), time, &rev_status_list, ledger);

    rev_status_list
}

// ------------------------------------------------------------------------------
// prover functions

// Prover receives the credential and processes it
#[allow(clippy::too_many_arguments)]
fn prover_process_credential_and_create_and_store_rev_state(
    time: u64,
    id: &str,
    rev_idx: u32,
    rev_status_list: &RevocationStatusList,
    cred_request_metadata: &CredentialRequestMetadata,
    cred: &mut Credentials,
    prover_wallet: &mut ProverWallet,
    info: &GlobalInfo
) -> Result<CredentialRevocationState,TestError> {

    prover_wallet.store_credential(
        id, cred, cred_request_metadata, &info.cred_def, Some(&info.rev_reg_def));

    pln!("\n// prover_process_credential_and_create_and_store_rev_state: time, rev_status_list: {time}, {rev_status_list:?}");
    update_prover_revocation_aux(
        time, id.to_string(), rev_idx, rev_status_list, None, None, prover_wallet, info)
}

fn prover_create_gvt_presentation(
    ledger: &Ledger,
    pres_request: &PresentationRequest,
    prover_wallet: &ProverWallet,
    presentation_format: &PresentationFormat,
    info: &GlobalInfo,
) -> Presentations {
    let schemas = ledger.resolve_schemas(vec![&info.schema_id]);
    let cred_defs = ledger.resolve_cred_defs(vec![&info.cred_def_id]);
    // Prover creates presentation
    let present_credentials = vec![CredentialToPresent {
        id: GVT_CRED.to_string(),
        attributes: vec![
            PresentAttribute {
                referent: "attr1_referent".to_string(),
                form: PresentAttributeForm::RevealedAttribute,
            },
            PresentAttribute {
                referent: "attr2_referent".to_string(),
                form: PresentAttributeForm::UnrevealedAttribute,
            },
            PresentAttribute {
                referent: "attr3_referent".to_string(),
                form: PresentAttributeForm::RevealedAttribute,
            },
            PresentAttribute {
                referent: "predicate1_referent".to_string(),
                form: PresentAttributeForm::Predicate,
            },
        ],
    }];
    prover_wallet.create_presentation(
        presentation_format, &schemas, &cred_defs, pres_request, &present_credentials, None, None)
}

// This version only exists so it can be called by tests without needing `Some` on the two options.
#[allow(clippy::too_many_arguments)]
fn update_prover_revocation(
    time: u64,
    id: String,
    rev_idx: u32,
    current_rev_status_list: &RevocationStatusList,
    previous_rev_status_list: &RevocationStatusList,
    prover_rev_state: &CredentialRevocationState,
    prover_wallet: &mut ProverWallet,
    info: &GlobalInfo,
) -> Result<CredentialRevocationState,TestError> {
    update_prover_revocation_aux(
        time, id, rev_idx, current_rev_status_list,
        Some(previous_rev_status_list), Some(prover_rev_state),
        prover_wallet, info)
}

#[allow(clippy::too_many_arguments)]
fn update_prover_revocation_aux(
    time: u64,
    _id: String,
    rev_idx: u32,
    current_rev_status_list: &RevocationStatusList,
    previous_rev_status_list: Option<&RevocationStatusList>,
    prover_rev_state: Option<&CredentialRevocationState>,
    prover_wallet: &mut ProverWallet,
    info: &GlobalInfo,
) -> Result<CredentialRevocationState,TestError> {

    pln!("\n// update_prover_revocation: before update: time, current, previous: {time:?}, {current_rev_status_list:?}, {previous_rev_status_list:?}");

    let prover_rev_state = prover_wallet.create_or_update_revocation_state(
        &info.tails_location,
        &info.rev_reg_def,
        current_rev_status_list,
        rev_idx,
        prover_rev_state,
        previous_rev_status_list,
    )?;
    pln!("\n// update_prover_revocation: time, prover_rev_state: {time:?}, {prover_rev_state:?}");

    prover_wallet.rev_states.insert(
        info.rev_reg_def_id.to_string(),
        (Some(prover_rev_state.clone()), Some(time)),
    );
    pln!("\n// update_prover_revocation: time, prover_wallet.rev_states: {time:?}, {:?}",
         prover_wallet.rev_states);

    Ok(prover_rev_state)
}

/// Catch prover revocation state up to timestamp time
#[allow(clippy::too_many_arguments)]
fn prover_catchup_revocation(
    target_time: u64,
    id: &str,
    rev_idx: u32,
    prover_wallet: &mut ProverWallet,
    ledger: &Ledger,
    info: &GlobalInfo
) -> Result<CredentialRevocationState,TestError>
{
    let rev_status_list_current = get_revocation_status_list(target_time, ledger, info);
    pln!("\n// prover_catchup_revocation: rev_status_list_current: {rev_status_list_current:?}");
    assert_eq!(rev_status_list_current.timestamp, Some(target_time));

    #[cfg(not(feature="vca"))] {
        pln!("\n// prover_catchup_revocation: non-VCA branch");

        let (prover_rev_state, prover_time) = get_prover_state_and_time(prover_wallet, info);
        pln!("\n// prover_catchup_revocation: (prover_rev_state, prover_time): ({prover_rev_state:?}, {prover_time:?})");

        let rev_status_list_previous = get_revocation_status_list(prover_time, ledger, info);
        pln!("\n// prover_catchup_revocation: rev_status_list_previous: {rev_status_list_previous:?}");

        return update_prover_revocation(
            target_time, id.to_string(), rev_idx,
            &rev_status_list_current, &rev_status_list_previous,
            &prover_rev_state, prover_wallet, info);
    }
    #[cfg(feature="vca")] {
        pln!("\n// prover_catchup_revocation: VCA branch");
        print_ledger_sorted_by_time(ledger);

        let (_prover_rev_state, prover_time) = get_prover_state_and_time(prover_wallet, info);
        pln!("\n// prover_catchup_revocation: before for loop (prover_rev_state, prover_time): ({_prover_rev_state:?}, {prover_time:?})");

        // get all timestamps and revocation status lists from prover's current time up to and
        // including requested time from ledger
        let rev_reg_def_id = info.rev_reg_def_id.as_str();
        let timestamps_and_rsls: Vec<_> = ledger
            .revocation_list.get(&rev_reg_def_id)
            .unwrap_or_else(|| panic!("No RevocationStatusLists found for {rev_reg_def_id}"))
            .range(prover_time..=target_time)
            .collect();

        if let (Some(first), Some(last)) = (timestamps_and_rsls.first(), timestamps_and_rsls.last()) {
            assert_eq!(first.0, &prover_time, "First entry does not match prover_time");
            assert_eq!(last.0, &target_time, "Last entry does not match target_time");
        } else {
            panic!("No RevocationStatusLists found in interval [{},{}]", prover_time, target_time);
        }

        for (idx, (t, rev_status_list_current)) in timestamps_and_rsls.iter().enumerate() {
            if idx == 0 { continue };  // First entry is where prover is up to, no update needed
            let (prover_rev_state, prover_time) = get_prover_state_and_time(prover_wallet, info);
            pln!("\n// prover_catchup_revocation: (prover_rev_state, prover_time): ({prover_rev_state:?}, {prover_time:?})");

            let (prev_timestamp, rev_status_list_previous) = timestamps_and_rsls.get(idx-1).unwrap();
            pln!("\n// prover_catchup_revocation: previous: ({prev_timestamp}, {rev_status_list_previous:?})");

            // If this fails, let the error propagate.  If called tries to update its witness after
            // it's been revoked, this will fail for some backends.
            update_prover_revocation(
                **t, id.to_string(), rev_idx,
                rev_status_list_current, rev_status_list_previous,
                &prover_rev_state, prover_wallet, info)?;
        }
        let (prover_rev_state, _prover_time) = get_prover_state_and_time(prover_wallet, info);
        return Ok(prover_rev_state)
    }

    fn get_prover_state_and_time(
        prover_wallet: &ProverWallet,
        info: &GlobalInfo
    ) -> (CredentialRevocationState, u64) {
        let rev_states_entry = prover_wallet.rev_states.get(&info.rev_reg_def_id);
        let (prover_rev_state, prover_time) = match rev_states_entry {
            Some((Some(s), Some(t))) => (s.clone(), *t),
            x => panic!("prover_catchup_revocation: get_prover_state_and_time: {x:?}"),
        };
        //assert_eq!(prover_rev_state.timestamp, prover_time); // ***************************
        (prover_rev_state, prover_time)
    }
}

// ------------------------------------------------------------------------------
// verifier functions

fn verifier_specifies_gvt_presentation_request(
    non_revoked_from: u64,
    non_revoked_to: u64,
    verifier_wallet: &VerifierWallet,
) -> PresentationRequest {
    // Note: this request is using the global non_revoked field.
    // But there are also finer-grained non_revoked
    // - i.e. Each Request Attributes (AttributeInfo) and Request Predicate (PredicateInfo)
    //   has a field for NonRevoked.
    let nonce = verifier_wallet.generate_nonce();
    serde_json::from_value(json!({
        "nonce": nonce,
        "name":"pres_req_1",
        "version":"0.1",
        "requested_attributes":{
            "attr1_referent":{
                "name":"name",
                "restrictions": { "issuer_id": GVT_ISSUER_ID }
            },
            "attr2_referent":{
                "name":"sex"
            },
            "attr3_referent":{
                "names": ["name", "height"]
            }
        },
        "requested_predicates":{
            "predicate1_referent":{"name":AGE_ATTR_NAME,"p_type":">=","p_value":18}
        },
        "non_revoked": {"from": non_revoked_from, "to": non_revoked_to}
    })).expect("Error creating proof request")
}

fn verifier_verify_presentation(
    pres_request: &PresentationRequest,
    presentation: &Presentations,
    verifier_wallet: &VerifierWallet,
    ledger: &Ledger,
    info: &GlobalInfo,
) -> Result<bool,TestError> {
    let schemas = ledger.resolve_schemas(vec![&info.schema_id]);
    let cred_defs = ledger.resolve_cred_defs(vec![&info.cred_def_id]);
    let rev_reg_def_map = ledger.resolve_rev_reg_defs(vec![&info.rev_reg_def_id]);
    verifier_wallet.verify_presentation(
        presentation, pres_request, &schemas, &cred_defs,
        Some(&rev_reg_def_map),
        Some(verifier_wallet.list_of_rev_status_list.to_vec()),
        None,
    )
}

fn update_verifier_revocation(
    rev_status_list: &RevocationStatusList,
    verifier_wallet: &mut VerifierWallet,
) {

    if verifier_wallet.list_of_rev_status_list.is_empty() {
        verifier_wallet.list_of_rev_status_list = vec!(rev_status_list.clone());
    } else {
        verifier_wallet.list_of_rev_status_list.push(rev_status_list.clone());
    }
    pln!("\n// update_verifier_revocation: updated list_of_rev_status_list: {:?}",
         verifier_wallet.list_of_rev_status_list);
}
