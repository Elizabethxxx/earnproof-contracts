//! Canonical digest of a committed proof batch, version 1.
//!
//! The digest binds the ordered inputs, each item's outcome, the registry
//! epoch after the batch and the range of item events it emitted. Batches are
//! atomic, so a digest only ever exists for a batch that fully committed.
//!
//! Preimage, integers big-endian and addresses in the 56-byte StrKey form:
//!
//! ```text
//! "earnproof.batch.v1\0" || network_id_32 || registry_56 || operation_u32
//!   || item_count_u32 || item[0] || ... || item[n-1]
//!   || state_revision_u32 || first_event_u64 || last_event_u64
//!
//! registration item = proof_id_32 || issuer_56 || commitment_32
//!   || schema_version_u32 || expires_at_u64 || proof_type_32 || outcome_u32
//! revocation item   = proof_id_32 || revoked_by_56
//!   || policy_version_u32 || actor_role_u32 || outcome_u32
//! ```
//!
//! The operation fixes the item width, so the encoding is unambiguous.

use crate::{ProofRegistrationInput, RevocationActorRole};
use soroban_sdk::{contracttype, Address, Bytes, BytesN, Env};

/// Encoding version of [`BatchCommitment`] and its digest.
pub const BATCH_DIGEST_VERSION: u32 = 1;
/// Domain tag of the version-1 batch digest.
pub const BATCH_DIGEST_DOMAIN: &[u8] = b"earnproof.batch.v1\0";

/// Outcome code of an item that is now registered and active.
pub const BATCH_OUTCOME_REGISTERED: u32 = 1;
/// Outcome code of an item that is now revoked.
pub const BATCH_OUTCOME_REVOKED: u32 = 2;

/// Batch entrypoint that produced a commitment.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum BatchOperation {
    Register = 1,
    IssuerRevoke = 2,
    AdminRevoke = 3,
}

/// Commitment to one successful batch.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchCommitment {
    pub version: u32,
    pub operation: BatchOperation,
    pub item_count: u32,
    /// Registry epoch after the batch committed.
    pub state_revision: u32,
    /// One-based sequence of the batch's first item event, counted across all
    /// batches this registry has committed.
    pub first_event_sequence: u64,
    /// Sequence of the batch's last item event, inclusive.
    pub last_event_sequence: u64,
    pub digest: BytesN<32>,
}

/// Collects items in order while a batch runs, then seals the digest.
pub struct BatchDigest {
    operation: BatchOperation,
    items: Bytes,
    item_count: u32,
}

impl BatchDigest {
    pub fn new(env: &Env, operation: BatchOperation) -> Self {
        BatchDigest {
            operation,
            items: Bytes::new(env),
            item_count: 0,
        }
    }

    pub fn push_registered(&mut self, issuer: &Address, input: &ProofRegistrationInput) {
        self.push_header(&input.proof_id_hash, issuer);
        self.items
            .extend_from_array(&input.commitment_hash.to_array());
        self.items
            .extend_from_array(&input.schema_version.to_be_bytes());
        self.items
            .extend_from_array(&input.expires_at.to_be_bytes());
        self.items.extend_from_array(&input.proof_type.to_array());
        self.finish_item(BATCH_OUTCOME_REGISTERED);
    }

    pub fn push_revoked(
        &mut self,
        proof_id_hash: &BytesN<32>,
        revoked_by: &Address,
        policy_version: u32,
        role: RevocationActorRole,
    ) {
        self.push_header(proof_id_hash, revoked_by);
        self.items.extend_from_array(&policy_version.to_be_bytes());
        self.items
            .extend_from_array(&u32::from(role.tag()).to_be_bytes());
        self.finish_item(BATCH_OUTCOME_REVOKED);
    }

    fn push_header(&mut self, proof_id_hash: &BytesN<32>, actor: &Address) {
        self.items.extend_from_array(&proof_id_hash.to_array());
        self.items.append(&actor.to_string().to_bytes());
    }

    fn finish_item(&mut self, outcome: u32) {
        self.items.extend_from_array(&outcome.to_be_bytes());
        self.item_count += 1;
    }

    /// Seals the batch. `previous_event_sequence` is the last sequence used by
    /// an earlier batch, or `0`. Returns `None` for an empty batch or when the
    /// sequence would overflow.
    pub fn seal(
        self,
        env: &Env,
        registry: &Address,
        state_revision: u32,
        previous_event_sequence: u64,
    ) -> Option<BatchCommitment> {
        if self.item_count == 0 {
            return None;
        }
        let last_event_sequence =
            previous_event_sequence.checked_add(u64::from(self.item_count))?;
        let first_event_sequence = previous_event_sequence + 1;

        let mut preimage = Bytes::from_slice(env, BATCH_DIGEST_DOMAIN);
        preimage.extend_from_array(&env.ledger().network_id().to_array());
        preimage.append(&registry.to_string().to_bytes());
        preimage.extend_from_array(&(self.operation as u32).to_be_bytes());
        preimage.extend_from_array(&self.item_count.to_be_bytes());
        preimage.append(&self.items);
        preimage.extend_from_array(&state_revision.to_be_bytes());
        preimage.extend_from_array(&first_event_sequence.to_be_bytes());
        preimage.extend_from_array(&last_event_sequence.to_be_bytes());

        Some(BatchCommitment {
            version: BATCH_DIGEST_VERSION,
            operation: self.operation,
            item_count: self.item_count,
            state_revision,
            first_event_sequence,
            last_event_sequence,
            digest: env.crypto().sha256(&preimage).to_bytes(),
        })
    }
}
