//! Build feature flag compatibility gate (#404).
//!
//! The flags must come from the compiled artifact, so these tests change every
//! kind of mutable state and expect the report to stay the same.
//!
//! Run: cargo test -p contract-compatibility-gate --test build_features

use earnproof_shared::{
    build_feature_flags, build_features, is_release_build, BuildFeatures, PauseScope,
    BUILD_FEATURES_VERSION, BUILD_FLAG_DEBUG_ASSERTIONS, BUILD_FLAG_UPGRADE_STUBBED,
    KNOWN_BUILD_FLAGS_V1,
};
use issuer_registry::{IssuerRegistryContract, IssuerRegistryContractClient};
use proof_registry::{ProofRegistryContract, ProofRegistryContractClient};
use protocol_config::{ProtocolConfigContract, ProtocolConfigContractClient};
use soroban_sdk::{contracttype, testutils::Address as _, Address, Env};

/// Mirror of the contracts' version key, used to simulate an upgrade.
#[contracttype]
enum UpgradeKey {
    ContractVersion,
}

/// Contracts are linked here as ordinary dependencies, so the upgrade path is
/// the real one and only the profile's debug assertions can set a flag.
fn expected() -> BuildFeatures {
    build_features(build_feature_flags(false, cfg!(debug_assertions)))
}

#[test]
fn published_bits_are_never_renumbered() {
    assert_eq!(BUILD_FEATURES_VERSION, 1);
    assert_eq!(BUILD_FLAG_UPGRADE_STUBBED, 1);
    assert_eq!(BUILD_FLAG_DEBUG_ASSERTIONS, 2);
    assert_eq!(KNOWN_BUILD_FLAGS_V1, 3);
}

#[test]
fn report_describes_the_artifact_and_needs_no_authorization_or_setup() {
    // No mocked auth and no `initialize`: the query must still succeed.
    let env = Env::default();
    let config = ProtocolConfigContractClient::new(&env, &env.register(ProtocolConfigContract, ()));
    let issuers =
        IssuerRegistryContractClient::new(&env, &env.register(IssuerRegistryContract, ()));
    let proofs = ProofRegistryContractClient::new(&env, &env.register(ProofRegistryContract, ()));
    for report in [
        config.get_build_features(),
        issuers.get_build_features(),
        proofs.get_build_features(),
    ] {
        assert_eq!(report, expected());
        assert_eq!(report.flags & !KNOWN_BUILD_FLAGS_V1, 0);
        assert_eq!(is_release_build(&report), !cfg!(debug_assertions));
    }
}

#[test]
fn configuration_pause_and_version_changes_never_alter_the_report() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let config_id = env.register(ProtocolConfigContract, ());
    let config = ProtocolConfigContractClient::new(&env, &config_id);
    config.initialize(&admin);
    let issuers_id = env.register(IssuerRegistryContract, ());
    let issuers = IssuerRegistryContractClient::new(&env, &issuers_id);
    issuers.initialize(&admin);
    let proofs_id = env.register(ProofRegistryContract, ());
    let proofs = ProofRegistryContractClient::new(&env, &proofs_id);
    proofs.initialize(&admin, &issuers_id, &config_id);

    config.approve_schema_version(&1);
    proofs.pause_scope(&PauseScope::Disputes);
    config.pause();
    for id in [&config_id, &issuers_id, &proofs_id] {
        env.as_contract(id, || {
            env.storage()
                .instance()
                .set(&UpgradeKey::ContractVersion, &9u32)
        });
    }

    assert_eq!(proofs.get_capabilities().contract_version, 9);
    assert_eq!(config.get_build_features(), expected());
    assert_eq!(issuers.get_build_features(), expected());
    assert_eq!(proofs.get_build_features(), expected());
}
