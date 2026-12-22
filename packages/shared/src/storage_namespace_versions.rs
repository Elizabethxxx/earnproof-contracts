//! Storage key namespace versions, reported independently of the layout.
//!
//! The storage *layout* version (see [`crate::storage_layout`]) says which
//! shape persisted values are in. The storage key *namespace* version says
//! which key encoding the stored entries are addressed by. They move
//! separately, so a contract reports both through separate queries.
//!
//! A namespace status carries:
//!
//! * `active_namespace`: the namespace the stored keys are in.
//! * `code_namespace`: the namespace the deployed code writes.
//! * `min_compatible_namespace` / `max_compatible_namespace`: the namespaces
//!   the deployed code can read. `max` always equals `code_namespace`.
//! * `pending_namespace`: the target of a started advance, or `0`.
//! * `compatibility`: the classification of the pair.
//!
//! Advancing the namespace is a two-step process bound to migration
//! evidence. `begin_namespace_advance` records exactly one step forward
//! together with a non-zero evidence hash, and `complete_namespace_advance`
//! accepts only that same evidence. `active_namespace` changes only at
//! completion, so a started advance never reports itself as current.

use soroban_sdk::{contracttype, BytesN};

/// Encoding version of [`StorageNamespaceVersionStatus`].
pub const STORAGE_NAMESPACE_STATUS_VERSION: u32 = 1;

/// Namespace reported by deployments that predate the namespace key.
pub const LEGACY_STORAGE_NAMESPACE: u32 = 1;

/// Namespace written by the current `issuer-registry` code.
pub const ISSUER_REGISTRY_STORAGE_NAMESPACE: u32 = 1;
/// Namespace written by the current `proof-registry` code.
pub const PROOF_REGISTRY_STORAGE_NAMESPACE: u32 = 1;
/// Namespace written by the current `protocol-config` code.
pub const PROTOCOL_CONFIG_STORAGE_NAMESPACE: u32 = 1;

/// Oldest namespace the current code of every contract can read.
pub const MIN_COMPATIBLE_STORAGE_NAMESPACE: u32 = 1;

/// Classification of the stored namespace against the deployed code.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum StorageNamespaceCompatibility {
    /// Stored namespace equals the code namespace.
    Current = 0,
    /// Stored namespace is older but readable; no advance started.
    AdvanceRequired = 1,
    /// An advance was started and has not completed.
    AdvanceInProgress = 2,
    /// Stored namespace is outside the readable bounds.
    Unsupported = 3,
}

/// A started namespace advance and the migration evidence it is bound to.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageNamespaceAdvance {
    pub target_namespace: u32,
    pub evidence_hash: BytesN<32>,
}

/// Query result of a contract's storage namespace status.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageNamespaceVersionStatus {
    pub status_version: u32,
    pub active_namespace: u32,
    pub code_namespace: u32,
    pub min_compatible_namespace: u32,
    pub max_compatible_namespace: u32,
    pub pending_namespace: u32,
    pub compatibility: StorageNamespaceCompatibility,
}

/// Why a namespace transition was refused. No transition writes state.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StorageNamespaceError {
    /// The target is not exactly one step ahead within the code bounds.
    InvalidTarget,
    /// The evidence hash is all zeroes.
    MissingEvidence,
    /// The active namespace is outside the readable bounds.
    Unsupported,
    /// A different advance is already in progress.
    AdvanceInProgress,
    /// Completion was requested without a started advance.
    NoAdvance,
    /// The presented evidence is not the evidence recorded at start.
    EvidenceMismatch,
}

/// Computes the namespace status. `pending` is the started advance, if any.
pub fn storage_namespace_status(
    active_namespace: u32,
    code_namespace: u32,
    min_compatible_namespace: u32,
    pending: Option<&StorageNamespaceAdvance>,
) -> StorageNamespaceVersionStatus {
    let readable =
        active_namespace >= min_compatible_namespace && active_namespace <= code_namespace;
    let (pending_namespace, compatibility) = if !readable {
        (0, StorageNamespaceCompatibility::Unsupported)
    } else if let Some(advance) = pending {
        (
            advance.target_namespace,
            StorageNamespaceCompatibility::AdvanceInProgress,
        )
    } else if active_namespace == code_namespace {
        (0, StorageNamespaceCompatibility::Current)
    } else {
        (0, StorageNamespaceCompatibility::AdvanceRequired)
    };
    StorageNamespaceVersionStatus {
        status_version: STORAGE_NAMESPACE_STATUS_VERSION,
        active_namespace,
        code_namespace,
        min_compatible_namespace,
        max_compatible_namespace: code_namespace,
        pending_namespace,
        compatibility,
    }
}

/// Starts a one-step namespace advance bound to `evidence_hash`. Starting
/// the same advance again with the same evidence is idempotent.
pub fn begin_namespace_advance(
    active_namespace: u32,
    code_namespace: u32,
    min_compatible_namespace: u32,
    pending: Option<&StorageNamespaceAdvance>,
    target_namespace: u32,
    evidence_hash: BytesN<32>,
) -> Result<StorageNamespaceAdvance, StorageNamespaceError> {
    if active_namespace < min_compatible_namespace || active_namespace > code_namespace {
        return Err(StorageNamespaceError::Unsupported);
    }
    if evidence_hash.to_array() == [0u8; 32] {
        return Err(StorageNamespaceError::MissingEvidence);
    }
    let advance = StorageNamespaceAdvance {
        target_namespace,
        evidence_hash,
    };
    if let Some(existing) = pending {
        return if *existing == advance {
            Ok(advance)
        } else {
            Err(StorageNamespaceError::AdvanceInProgress)
        };
    }
    if active_namespace.checked_add(1) != Some(target_namespace)
        || target_namespace > code_namespace
    {
        return Err(StorageNamespaceError::InvalidTarget);
    }
    Ok(advance)
}

/// Completes the started advance and returns the new active namespace. The
/// presented evidence must equal the evidence recorded at start.
pub fn complete_namespace_advance(
    pending: Option<&StorageNamespaceAdvance>,
    presented_evidence: &BytesN<32>,
) -> Result<u32, StorageNamespaceError> {
    let advance = pending.ok_or(StorageNamespaceError::NoAdvance)?;
    if advance.evidence_hash != *presented_evidence {
        return Err(StorageNamespaceError::EvidenceMismatch);
    }
    Ok(advance.target_namespace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::Env;

    fn evidence(env: &Env, byte: u8) -> BytesN<32> {
        BytesN::from_array(env, &[byte; 32])
    }

    #[test]
    fn current_namespaces_report_their_bounds_independently_of_layout() {
        for code in [
            ISSUER_REGISTRY_STORAGE_NAMESPACE,
            PROOF_REGISTRY_STORAGE_NAMESPACE,
            PROTOCOL_CONFIG_STORAGE_NAMESPACE,
        ] {
            let status = storage_namespace_status(
                LEGACY_STORAGE_NAMESPACE,
                code,
                MIN_COMPATIBLE_STORAGE_NAMESPACE,
                None,
            );
            assert_eq!(status.compatibility, StorageNamespaceCompatibility::Current);
            assert_eq!(status.max_compatible_namespace, code);
            assert_eq!(
                status.min_compatible_namespace,
                MIN_COMPATIBLE_STORAGE_NAMESPACE
            );
            assert_eq!(status.pending_namespace, 0);
            assert_eq!(status.status_version, STORAGE_NAMESPACE_STATUS_VERSION);
        }
    }

    #[test]
    fn older_newer_and_too_old_namespaces_are_classified() {
        assert_eq!(
            storage_namespace_status(1, 2, 1, None).compatibility,
            StorageNamespaceCompatibility::AdvanceRequired
        );
        assert_eq!(
            storage_namespace_status(3, 2, 1, None).compatibility,
            StorageNamespaceCompatibility::Unsupported
        );
        assert_eq!(
            storage_namespace_status(1, 3, 2, None).compatibility,
            StorageNamespaceCompatibility::Unsupported
        );
        assert_eq!(
            storage_namespace_status(0, 1, 1, None).compatibility,
            StorageNamespaceCompatibility::Unsupported
        );
    }

    #[test]
    fn advance_requires_evidence_and_never_reports_completion_early() {
        let env = Env::default();
        assert_eq!(
            begin_namespace_advance(1, 2, 1, None, 2, evidence(&env, 0)),
            Err(StorageNamespaceError::MissingEvidence)
        );
        let advance = begin_namespace_advance(1, 2, 1, None, 2, evidence(&env, 7)).unwrap();
        let status = storage_namespace_status(1, 2, 1, Some(&advance));
        assert_eq!(status.active_namespace, 1);
        assert_eq!(status.pending_namespace, 2);
        assert_eq!(
            status.compatibility,
            StorageNamespaceCompatibility::AdvanceInProgress
        );
        assert_eq!(
            complete_namespace_advance(Some(&advance), &evidence(&env, 8)),
            Err(StorageNamespaceError::EvidenceMismatch)
        );
        assert_eq!(
            complete_namespace_advance(Some(&advance), &evidence(&env, 7)),
            Ok(2)
        );
        assert_eq!(
            complete_namespace_advance(None, &evidence(&env, 7)),
            Err(StorageNamespaceError::NoAdvance)
        );
    }

    #[test]
    fn only_single_steps_within_code_bounds_are_accepted() {
        let env = Env::default();
        assert_eq!(
            begin_namespace_advance(1, 3, 1, None, 3, evidence(&env, 1)),
            Err(StorageNamespaceError::InvalidTarget)
        );
        assert_eq!(
            begin_namespace_advance(1, 1, 1, None, 2, evidence(&env, 1)),
            Err(StorageNamespaceError::InvalidTarget)
        );
        assert_eq!(
            begin_namespace_advance(2, 2, 1, None, 1, evidence(&env, 1)),
            Err(StorageNamespaceError::InvalidTarget)
        );
        assert_eq!(
            begin_namespace_advance(u32::MAX, u32::MAX, 1, None, 0, evidence(&env, 1)),
            Err(StorageNamespaceError::InvalidTarget)
        );
        assert_eq!(
            begin_namespace_advance(4, 3, 1, None, 5, evidence(&env, 1)),
            Err(StorageNamespaceError::Unsupported)
        );
    }

    #[test]
    fn restarting_an_advance_is_idempotent_and_conflicts_are_rejected() {
        let env = Env::default();
        let advance = begin_namespace_advance(1, 2, 1, None, 2, evidence(&env, 7)).unwrap();
        assert_eq!(
            begin_namespace_advance(1, 2, 1, Some(&advance), 2, evidence(&env, 7)),
            Ok(advance.clone())
        );
        assert_eq!(
            begin_namespace_advance(1, 2, 1, Some(&advance), 2, evidence(&env, 9)),
            Err(StorageNamespaceError::AdvanceInProgress)
        );
    }
}
