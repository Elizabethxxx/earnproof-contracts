//! Batch digest tests (#403): every committed batch records one digest, and a
//! failed batch records nothing.

use earnproof_shared::{
    BatchCommitment, BatchDigest, BatchOperation, ProofError, ProofRegistrationInput,
    RevocationActorRole, BATCH_DIGEST_VERSION, MAX_PROOF_BATCH_SIZE,
};
use issuer_registry::{IssuerRegistryContract, IssuerRegistryContractClient};
use proof_registry::{ProofRegistryContract, ProofRegistryContractClient};
use protocol_config::{ProtocolConfigContract, ProtocolConfigContractClient};
use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
use soroban_sdk::{Address, BytesN, Env, Vec};

const EXPIRES_AT: u64 = 2_000;

struct Registry {
    env: Env,
    client: ProofRegistryContractClient<'static>,
    admin: Address,
    issuer: Address,
}

fn hash(env: &Env, value: u8) -> BytesN<32> {
    BytesN::from_array(env, &[value; 32])
}

fn setup() -> Registry {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_000);
    let admin = Address::generate(&env);
    let issuer = Address::generate(&env);
    let config_id = env.register(ProtocolConfigContract, ());
    let config = ProtocolConfigContractClient::new(&env, &config_id);
    config.initialize(&admin);
    config.approve_schema_version(&1);
    let issuers_id = env.register(IssuerRegistryContract, ());
    let issuers = IssuerRegistryContractClient::new(&env, &issuers_id);
    issuers.initialize(&admin);
    issuers.register_issuer(&hash(&env, 1), &issuer, &hash(&env, 2), &hash(&env, 3));
    let client = ProofRegistryContractClient::new(&env, &env.register(ProofRegistryContract, ()));
    client.initialize(&admin, &issuers_id, &config_id);
    Registry {
        env,
        client,
        admin,
        issuer,
    }
}

impl Registry {
    fn entries(&self, ids: &[u8]) -> Vec<ProofRegistrationInput> {
        let mut entries = Vec::new(&self.env);
        for id in ids {
            entries.push_back(ProofRegistrationInput {
                proof_id_hash: hash(&self.env, *id),
                commitment_hash: hash(&self.env, id.wrapping_add(100)),
                schema_version: 1,
                expires_at: EXPIRES_AT,
                proof_type: hash(&self.env, 1),
            });
        }
        entries
    }

    fn ids(&self, ids: &[u8]) -> Vec<BytesN<32>> {
        let mut out = Vec::new(&self.env);
        for id in ids {
            out.push_back(hash(&self.env, *id));
        }
        out
    }

    fn register(&self, ids: &[u8]) -> BatchCommitment {
        self.client
            .register_proofs_batch(&self.entries(ids), &self.issuer);
        self.client.get_latest_batch_commitment().unwrap()
    }

    fn state(&self) -> (u32, Option<BatchCommitment>) {
        (
            self.client.get_registry_epoch(),
            self.client.get_latest_batch_commitment(),
        )
    }
}

#[test]
fn registration_digest_is_reproducible_from_the_request() {
    let r = setup();
    assert_eq!(r.state(), (0, None));
    let entries = r.entries(&[10, 11, 12]);
    let committed = r.register(&[10, 11, 12]);

    let mut batch = BatchDigest::new(&r.env, BatchOperation::Register);
    for entry in entries.iter() {
        batch.push_registered(&r.issuer, &entry);
    }
    let expected = batch.seal(&r.env, &r.client.address, 1, 0).unwrap();
    assert_eq!(committed, expected);
    assert_eq!(committed.version, BATCH_DIGEST_VERSION);
    assert_eq!(committed.item_count, 3);
    assert_eq!(committed.state_revision, r.client.get_registry_epoch());
    assert_eq!(
        (
            committed.first_event_sequence,
            committed.last_event_sequence
        ),
        (1, 3)
    );
}

#[test]
fn reordering_omitting_or_changing_an_item_changes_the_digest() {
    let r = setup();
    let seal = |entries: Vec<ProofRegistrationInput>| {
        let mut batch = BatchDigest::new(&r.env, BatchOperation::Register);
        for entry in entries.iter() {
            batch.push_registered(&r.issuer, &entry);
        }
        batch.seal(&r.env, &r.client.address, 1, 0).unwrap().digest
    };
    let base = seal(r.entries(&[10, 11, 12]));
    assert_eq!(base, seal(r.entries(&[10, 11, 12])));
    assert_ne!(base, seal(r.entries(&[11, 10, 12])));
    assert_ne!(base, seal(r.entries(&[10, 11])));

    let mut changed = r.entries(&[10, 11, 12]);
    let mut last = changed.pop_back().unwrap();
    last.expires_at += 1;
    changed.push_back(last);
    assert_ne!(base, seal(changed));
}

#[test]
fn revocation_batches_bind_the_actor_and_continue_the_event_range() {
    let r = setup();
    r.register(&[10, 11, 12]);

    r.client.revoke_proofs_batch(&r.ids(&[11, 10]));
    let issuer_batch = r.client.get_latest_batch_commitment().unwrap();
    let mut expected = BatchDigest::new(&r.env, BatchOperation::IssuerRevoke);
    for id in [11, 10] {
        let policy = r.client.get_authority_policy_version();
        expected.push_revoked(
            &hash(&r.env, id),
            &r.issuer,
            policy,
            RevocationActorRole::Issuer,
        );
    }
    assert_eq!(
        issuer_batch,
        expected.seal(&r.env, &r.client.address, 2, 3).unwrap()
    );

    r.client.admin_revoke_proofs_batch(&r.ids(&[12]));
    let admin_batch = r.client.get_latest_batch_commitment().unwrap();
    let mut expected = BatchDigest::new(&r.env, BatchOperation::AdminRevoke);
    expected.push_revoked(
        &hash(&r.env, 12),
        &r.admin,
        r.client.get_authority_policy_version(),
        RevocationActorRole::Admin,
    );
    assert_eq!(
        admin_batch,
        expected.seal(&r.env, &r.client.address, 3, 5).unwrap()
    );
    assert_eq!(
        (
            admin_batch.first_event_sequence,
            admin_batch.last_event_sequence
        ),
        (6, 6)
    );
}

#[test]
fn a_failed_batch_leaves_no_digest_epoch_change_or_event() {
    let r = setup();
    r.register(&[10]);
    let before = r.state();

    // The first entry is valid each time; the last one fails.
    let mut expired = r.entries(&[20, 21]);
    let mut last = expired.pop_back().unwrap();
    last.expires_at = 1_000;
    expired.push_back(last);
    let failures = [
        (expired, ProofError::ProofExpired),
        // Replay of an entry that already committed.
        (r.entries(&[20, 10]), ProofError::ProofAlreadyRegistered),
        (r.entries(&[20, 20]), ProofError::DuplicateBatchElement),
        (r.entries(&[]), ProofError::InvalidBatchSize),
    ];
    for (entries, error) in failures {
        assert_eq!(
            r.client.try_register_proofs_batch(&entries, &r.issuer),
            Err(Ok(error))
        );
        assert!(r.env.events().all().events().is_empty());
        assert_eq!(r.state(), before);
    }
    assert_eq!(
        r.client.try_revoke_proofs_batch(&r.ids(&[10, 99])),
        Err(Ok(ProofError::ProofNotFound))
    );
    assert_eq!(r.state(), before);
    assert!(r.client.is_valid_proof(&hash(&r.env, 10)));
}

#[test]
fn an_unauthorized_batch_leaves_no_digest() {
    let r = setup();
    r.register(&[10]);
    let before = r.state();
    r.env.set_auths(&[]);
    assert!(r
        .client
        .try_register_proofs_batch(&r.entries(&[20]), &r.issuer)
        .is_err());
    assert!(r.client.try_revoke_proofs_batch(&r.ids(&[10])).is_err());
    assert!(r
        .client
        .try_admin_revoke_proofs_batch(&r.ids(&[10]))
        .is_err());
    assert_eq!(r.state(), before);
}

#[test]
fn one_summary_event_follows_the_item_events() {
    let r = setup();
    r.client
        .register_proofs_batch(&r.entries(&[10, 11]), &r.issuer);
    // Two item events and one `batch_committed` event.
    assert_eq!(
        r.env
            .events()
            .all()
            .filter_by_contract(&r.client.address)
            .events()
            .len(),
        3
    );
}

#[test]
fn a_full_size_batch_advances_the_epoch_once() {
    let r = setup();
    r.env.cost_estimate().budget().reset_unlimited();
    let ids: std::vec::Vec<u8> = (10..10 + MAX_PROOF_BATCH_SIZE as u8).collect();
    let registered = r.register(&ids);
    assert_eq!(registered.item_count, MAX_PROOF_BATCH_SIZE);
    assert_eq!(registered.state_revision, 1);
    assert_eq!(
        registered.last_event_sequence,
        u64::from(MAX_PROOF_BATCH_SIZE)
    );
}

/// Fifteen entries is the most a revocation batch can write inside the network
/// limits. The digest must not lower it.
#[test]
fn the_digest_does_not_shrink_the_largest_revocation_batch() {
    let r = setup();
    let ids: std::vec::Vec<u8> = (10..25).collect();
    r.register(&ids);
    r.client.revoke_proofs_batch(&r.ids(&ids));
    let revoked = r.client.get_latest_batch_commitment().unwrap();
    assert_eq!((revoked.item_count, revoked.state_revision), (15, 2));
}

#[test]
fn sealing_rejects_empty_batches_and_sequence_overflow() {
    let r = setup();
    let empty = BatchDigest::new(&r.env, BatchOperation::Register);
    assert_eq!(empty.seal(&r.env, &r.client.address, 1, 0), None);

    let one = || {
        let mut batch = BatchDigest::new(&r.env, BatchOperation::Register);
        batch.push_registered(&r.issuer, &r.entries(&[10]).get(0).unwrap());
        batch
    };
    assert!(one()
        .seal(&r.env, &r.client.address, 1, u64::MAX - 1)
        .is_some());
    assert_eq!(one().seal(&r.env, &r.client.address, 1, u64::MAX), None);
}
