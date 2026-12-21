//! Published batch digest vectors (#403) checked against the shared encoder.

use earnproof_shared::{
    BatchDigest, BatchOperation, ProofRegistrationInput, RevocationActorRole, BATCH_DIGEST_VERSION,
};
use serde_json::Value;
use soroban_sdk::testutils::Ledger as _;
use soroban_sdk::{Address, BytesN, Env};
use std::string::String;
use std::vec::Vec;

fn hash(env: &Env, value: u8) -> BytesN<32> {
    BytesN::from_array(env, &[value; 32])
}

fn testnet() -> Env {
    let env = Env::default();
    let passphrase = soroban_sdk::Bytes::from_slice(&env, b"Test SDF Network ; September 2015");
    let id = env.crypto().sha256(&passphrase).to_array();
    env.ledger().with_mut(|ledger| ledger.network_id = id);
    env
}

#[test]
fn published_batch_vectors_match_the_contract_encoder() {
    let env = testnet();
    let fixture: Value =
        serde_json::from_str(include_str!("../../fixtures/encoding/batch-digest-v1.json")).unwrap();
    let address = |field: &str| Address::from_str(&env, fixture[field].as_str().unwrap());
    let (registry, issuer, admin) = (address("registry"), address("issuer"), address("admin"));

    let mut digests = Vec::new();
    for vector in fixture["vectors"].as_array().unwrap() {
        let id = vector["id"].as_str().unwrap();
        let mut order: Vec<u8> = (0..vector["itemCount"].as_u64().unwrap() as u8).collect();
        if id == "register-two-reordered" {
            order.reverse();
        }
        let operation = match vector["operation"].as_u64().unwrap() {
            1 => BatchOperation::Register,
            2 => BatchOperation::IssuerRevoke,
            3 => BatchOperation::AdminRevoke,
            other => panic!("unknown operation {other}"),
        };
        let mut batch = BatchDigest::new(&env, operation);
        for item in order {
            let proof_id = hash(&env, 0x10 + item);
            match operation {
                BatchOperation::Register => batch.push_registered(
                    &issuer,
                    &ProofRegistrationInput {
                        proof_id_hash: proof_id,
                        commitment_hash: hash(&env, 0x20 + item),
                        schema_version: 1,
                        expires_at: 5000 + u64::from(item),
                        proof_type: hash(&env, 0x30 + item),
                    },
                ),
                BatchOperation::IssuerRevoke => {
                    batch.push_revoked(&proof_id, &issuer, 3, RevocationActorRole::Issuer)
                }
                BatchOperation::AdminRevoke => {
                    batch.push_revoked(&proof_id, &admin, 3, RevocationActorRole::Admin)
                }
            }
        }
        let first = vector["firstEventSequence"].as_u64().unwrap();
        let revision = vector["stateRevision"].as_u64().unwrap() as u32;
        let sealed = batch.seal(&env, &registry, revision, first - 1).unwrap();
        assert_eq!(sealed.version, BATCH_DIGEST_VERSION);
        assert_eq!(
            sealed.last_event_sequence,
            vector["lastEventSequence"].as_u64().unwrap()
        );
        let digest: String = sealed
            .digest
            .to_array()
            .iter()
            .map(|byte| std::format!("{byte:02x}"))
            .collect();
        assert_eq!(digest, vector["digest"].as_str().unwrap(), "{id}");
        digests.push(digest);
    }
    digests.sort();
    digests.dedup();
    assert_eq!(digests.len(), 5);
}
