//! Deterministic state roots committed across a batched migration.
//!
//! A migration records a *source root* (the state it starts from) and a
//! declared *target root* (the state it must end in). Every checkpoint folds
//! the processed batch into a running root:
//!
//! ```text
//! root_0 = source_root
//! root_n = sha256(DOMAIN || version || root_{n-1} || cursor_start || cursor_end || batch_root)
//! ```
//!
//! Rules:
//!
//! * A checkpoint must present the current running root and the current
//!   cursor. A mismatched root or cursor is rejected and nothing advances, so
//!   stale or replayed checkpoints cannot move the migration.
//! * Every function is pure: it returns the next state and never writes.
//!   Callers persist the returned state only on `Ok`, so a failed checkpoint
//!   leaves the stored migration exactly as it was.
//! * Completion requires every item to be processed and the running root to
//!   equal the declared target root. A mismatch blocks completion.

use soroban_sdk::{contracttype, Bytes, BytesN, Env};

/// Encoding version of [`MigrationStateRoots`] and of the root derivation.
pub const MIGRATION_STATE_ROOT_VERSION: u32 = 1;

/// Domain separator mixed into every checkpoint root.
pub const MIGRATION_STATE_ROOT_DOMAIN: &[u8] = b"earnproof.migration.state_root";

/// Committed roots of one migration.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationStateRoots {
    pub root_version: u32,
    /// Root of the state the migration started from.
    pub source_root: BytesN<32>,
    /// Root the migration is declared to end in.
    pub target_root: BytesN<32>,
    /// Running root after the last accepted checkpoint (`source_root` at start).
    pub checkpoint_root: BytesN<32>,
    /// Items processed so far.
    pub cursor: u32,
    /// Items the migration must process.
    pub total_items: u32,
    /// Set once the running root matched `target_root` at full progress.
    pub complete: bool,
}

/// Why a root transition was refused. No transition writes state.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MigrationRootError {
    /// `total_items` is zero or the roots are not usable.
    InvalidInput,
    /// The presented root is not the current running root.
    RootMismatch,
    /// The presented cursor is not the current cursor.
    CursorMismatch,
    /// The batch is empty or runs past `total_items`.
    InvalidRange,
    /// The migration already completed.
    AlreadyComplete,
    /// Completion was requested before every item was processed.
    Incomplete,
    /// Full progress was reached but the running root is not the target root.
    TargetMismatch,
}

/// Derives the running root after one checkpoint.
pub fn compute_checkpoint_root(
    env: &Env,
    previous_root: &BytesN<32>,
    cursor_start: u32,
    cursor_end: u32,
    batch_root: &BytesN<32>,
) -> BytesN<32> {
    let mut payload = Bytes::from_slice(env, MIGRATION_STATE_ROOT_DOMAIN);
    payload.extend_from_array(&MIGRATION_STATE_ROOT_VERSION.to_be_bytes());
    payload.extend_from_array(&previous_root.to_array());
    payload.extend_from_array(&cursor_start.to_be_bytes());
    payload.extend_from_array(&cursor_end.to_be_bytes());
    payload.extend_from_array(&batch_root.to_array());
    env.crypto().sha256(&payload).to_bytes()
}

/// Records the roots at migration start.
pub fn begin_migration_roots(
    source_root: BytesN<32>,
    target_root: BytesN<32>,
    total_items: u32,
) -> Result<MigrationStateRoots, MigrationRootError> {
    if total_items == 0 {
        return Err(MigrationRootError::InvalidInput);
    }
    Ok(MigrationStateRoots {
        root_version: MIGRATION_STATE_ROOT_VERSION,
        checkpoint_root: source_root.clone(),
        source_root,
        target_root,
        cursor: 0,
        total_items,
        complete: false,
    })
}

/// Applies one checkpoint. `expected_root` and `cursor_start` must match the
/// current running root and cursor; the batch must be non-empty and in range.
pub fn advance_migration_roots(
    env: &Env,
    state: &MigrationStateRoots,
    expected_root: &BytesN<32>,
    cursor_start: u32,
    processed_items: u32,
    batch_root: &BytesN<32>,
) -> Result<MigrationStateRoots, MigrationRootError> {
    if state.complete {
        return Err(MigrationRootError::AlreadyComplete);
    }
    if *expected_root != state.checkpoint_root {
        return Err(MigrationRootError::RootMismatch);
    }
    if cursor_start != state.cursor {
        return Err(MigrationRootError::CursorMismatch);
    }
    if processed_items == 0 {
        return Err(MigrationRootError::InvalidRange);
    }
    let cursor_end = cursor_start
        .checked_add(processed_items)
        .ok_or(MigrationRootError::InvalidRange)?;
    if cursor_end > state.total_items {
        return Err(MigrationRootError::InvalidRange);
    }
    let mut next = state.clone();
    next.checkpoint_root = compute_checkpoint_root(
        env,
        &state.checkpoint_root,
        cursor_start,
        cursor_end,
        batch_root,
    );
    next.cursor = cursor_end;
    Ok(next)
}

/// Completes the migration. Requires full progress and a running root equal
/// to both `final_root` and the declared target root.
pub fn complete_migration_roots(
    state: &MigrationStateRoots,
    final_root: &BytesN<32>,
) -> Result<MigrationStateRoots, MigrationRootError> {
    if state.complete {
        return Err(MigrationRootError::AlreadyComplete);
    }
    if state.cursor != state.total_items {
        return Err(MigrationRootError::Incomplete);
    }
    if *final_root != state.checkpoint_root {
        return Err(MigrationRootError::RootMismatch);
    }
    if state.checkpoint_root != state.target_root {
        return Err(MigrationRootError::TargetMismatch);
    }
    let mut next = state.clone();
    next.complete = true;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(env: &Env, byte: u8) -> BytesN<32> {
        BytesN::from_array(env, &[byte; 32])
    }

    /// Target root a migration of `batches` reaches from `source`.
    fn expected_target(env: &Env, source: &BytesN<32>, batches: &[(u32, u32, u8)]) -> BytesN<32> {
        let mut current = source.clone();
        for (start, end, byte) in batches {
            current = compute_checkpoint_root(env, &current, *start, *end, &root(env, *byte));
        }
        current
    }

    #[test]
    fn roots_are_recorded_at_start_checkpoints_and_completion() {
        let env = Env::default();
        let source = root(&env, 1);
        let target = expected_target(&env, &source, &[(0, 2, 7), (2, 3, 8)]);
        let start = begin_migration_roots(source.clone(), target.clone(), 3).unwrap();
        assert_eq!(start.checkpoint_root, source);
        assert_eq!(start.root_version, MIGRATION_STATE_ROOT_VERSION);

        let first = advance_migration_roots(&env, &start, &source, 0, 2, &root(&env, 7)).unwrap();
        assert_eq!(first.cursor, 2);
        assert_ne!(first.checkpoint_root, source);
        let second =
            advance_migration_roots(&env, &first, &first.checkpoint_root, 2, 1, &root(&env, 8))
                .unwrap();
        assert_eq!(second.checkpoint_root, target);

        let done = complete_migration_roots(&second, &target).unwrap();
        assert!(done.complete);
        assert_eq!(done.source_root, source);
        assert_eq!(
            complete_migration_roots(&done, &target),
            Err(MigrationRootError::AlreadyComplete)
        );
    }

    #[test]
    fn root_derivation_is_deterministic_and_binds_every_input() {
        let env = Env::default();
        let base = compute_checkpoint_root(&env, &root(&env, 1), 0, 2, &root(&env, 3));
        assert_eq!(
            base,
            compute_checkpoint_root(&env, &root(&env, 1), 0, 2, &root(&env, 3))
        );
        assert_ne!(
            base,
            compute_checkpoint_root(&env, &root(&env, 2), 0, 2, &root(&env, 3))
        );
        assert_ne!(
            base,
            compute_checkpoint_root(&env, &root(&env, 1), 1, 2, &root(&env, 3))
        );
        assert_ne!(
            base,
            compute_checkpoint_root(&env, &root(&env, 1), 0, 3, &root(&env, 3))
        );
        assert_ne!(
            base,
            compute_checkpoint_root(&env, &root(&env, 1), 0, 2, &root(&env, 4))
        );
    }

    #[test]
    fn mismatched_roots_and_stale_cursors_block_progress_without_changes() {
        let env = Env::default();
        let source = root(&env, 1);
        let start = begin_migration_roots(source.clone(), root(&env, 9), 4).unwrap();
        let snapshot = start.clone();
        assert_eq!(
            advance_migration_roots(&env, &start, &root(&env, 2), 0, 1, &root(&env, 5)),
            Err(MigrationRootError::RootMismatch)
        );
        assert_eq!(
            advance_migration_roots(&env, &start, &source, 1, 1, &root(&env, 5)),
            Err(MigrationRootError::CursorMismatch)
        );
        assert_eq!(start, snapshot);

        // Replaying an accepted checkpoint fails: the running root moved on.
        let first = advance_migration_roots(&env, &start, &source, 0, 1, &root(&env, 5)).unwrap();
        assert_eq!(
            advance_migration_roots(&env, &first, &source, 0, 1, &root(&env, 5)),
            Err(MigrationRootError::RootMismatch)
        );
    }

    #[test]
    fn batch_ranges_are_checked_at_exact_boundaries() {
        let env = Env::default();
        let source = root(&env, 1);
        let start = begin_migration_roots(source.clone(), root(&env, 9), 3).unwrap();
        assert_eq!(
            advance_migration_roots(&env, &start, &source, 0, 0, &root(&env, 5)),
            Err(MigrationRootError::InvalidRange)
        );
        assert_eq!(
            advance_migration_roots(&env, &start, &source, 0, 4, &root(&env, 5)),
            Err(MigrationRootError::InvalidRange)
        );
        assert_eq!(
            advance_migration_roots(&env, &start, &source, 0, 3, &root(&env, 5)).map(|s| s.cursor),
            Ok(3)
        );
        assert_eq!(
            begin_migration_roots(source, root(&env, 9), 0),
            Err(MigrationRootError::InvalidInput)
        );
    }

    #[test]
    fn completion_requires_full_progress_and_the_declared_target() {
        let env = Env::default();
        let source = root(&env, 1);
        let start = begin_migration_roots(source.clone(), root(&env, 9), 2).unwrap();
        assert_eq!(
            complete_migration_roots(&start, &source),
            Err(MigrationRootError::Incomplete)
        );
        let full = advance_migration_roots(&env, &start, &source, 0, 2, &root(&env, 5)).unwrap();
        assert_eq!(
            complete_migration_roots(&full, &root(&env, 3)),
            Err(MigrationRootError::RootMismatch)
        );
        assert_eq!(
            complete_migration_roots(&full, &full.checkpoint_root),
            Err(MigrationRootError::TargetMismatch)
        );
        assert_eq!(
            advance_migration_roots(&env, &full, &full.checkpoint_root, 2, 1, &root(&env, 5)),
            Err(MigrationRootError::InvalidRange)
        );
    }
}
