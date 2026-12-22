//! Per-ledger rate limits for privileged operations.
//!
//! Privileged operations (upgrades, role changes, pause changes, recovery,
//! and dependency replacement) get stricter limits than ordinary mutation
//! budgets: a per-class limit and an aggregate limit, both counted per
//! ledger sequence.
//!
//! Limits are keyed by [`PrivilegedOperation`] class, never by entrypoint.
//! Every entrypoint that performs a privileged change, including aliases and
//! each member of a batch or multi-action proposal, must be charged to its
//! class, so a limit cannot be bypassed by reaching the same change another
//! way. A batch is charged as a whole: either every operation fits and all
//! are counted, or the whole batch is rejected and nothing is counted.
//!
//! [`consume_privileged_operations`] is pure. It returns the next usage
//! record and never writes, so a failed call (rejected by the limit or by
//! any later check of the same invocation) consumes no quota.

use soroban_sdk::contracttype;

/// Encoding version of [`PrivilegedRateLimitPolicy`] and
/// [`PrivilegedLedgerUsage`].
pub const PRIVILEGED_RATE_LIMIT_VERSION: u32 = 1;

/// Default operations of one class allowed per ledger.
pub const DEFAULT_PRIVILEGED_OPERATION_LIMIT: u32 = 1;

/// Default privileged operations of all classes allowed per ledger.
pub const DEFAULT_PRIVILEGED_TOTAL_LIMIT: u32 = 2;

/// Upper bound on either governable limit.
pub const MAX_PRIVILEGED_LIMIT_PER_LEDGER: u32 = 16;

/// Class a privileged operation is charged to.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PrivilegedOperation {
    /// WASM upgrades and successor activation.
    Upgrade = 0,
    /// Admin transfer and governance role or signer changes.
    RoleChange = 1,
    /// Global or scoped pause and unpause.
    PauseChange = 2,
    /// Emergency recovery actions.
    Recovery = 3,
    /// Replacement of a dependency contract address.
    DependencyReplacement = 4,
}

/// Governed per-ledger limits.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivilegedRateLimitPolicy {
    pub policy_version: u32,
    /// Operations of one class allowed per ledger.
    pub per_operation_limit: u32,
    /// Operations of all classes allowed per ledger.
    pub total_limit: u32,
}

/// Privileged operations counted in one ledger.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivilegedLedgerUsage {
    pub usage_version: u32,
    pub ledger: u32,
    pub upgrade: u32,
    pub role_change: u32,
    pub pause_change: u32,
    pub recovery: u32,
    pub dependency_replacement: u32,
    pub total: u32,
}

/// Why a privileged operation was refused. Nothing is counted on refusal.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PrivilegedRateLimitError {
    /// Unsupported version, a zero limit, a limit above the maximum, or a
    /// total limit below the per-operation limit.
    InvalidPolicy,
    /// A batch must contain at least one operation.
    EmptyBatch,
    /// The class limit for this ledger would be exceeded.
    OperationLimitExceeded(PrivilegedOperation),
    /// The aggregate limit for this ledger would be exceeded.
    TotalLimitExceeded,
}

/// The default policy.
pub fn default_privileged_rate_limit_policy() -> PrivilegedRateLimitPolicy {
    PrivilegedRateLimitPolicy {
        policy_version: PRIVILEGED_RATE_LIMIT_VERSION,
        per_operation_limit: DEFAULT_PRIVILEGED_OPERATION_LIMIT,
        total_limit: DEFAULT_PRIVILEGED_TOTAL_LIMIT,
    }
}

/// Checks that a policy can be governed in.
pub fn validate_privileged_rate_limit_policy(
    policy: &PrivilegedRateLimitPolicy,
) -> Result<(), PrivilegedRateLimitError> {
    if policy.policy_version != PRIVILEGED_RATE_LIMIT_VERSION
        || policy.per_operation_limit == 0
        || policy.total_limit == 0
        || policy.per_operation_limit > MAX_PRIVILEGED_LIMIT_PER_LEDGER
        || policy.total_limit > MAX_PRIVILEGED_LIMIT_PER_LEDGER
        || policy.total_limit < policy.per_operation_limit
    {
        return Err(PrivilegedRateLimitError::InvalidPolicy);
    }
    Ok(())
}

fn empty_usage(ledger: u32) -> PrivilegedLedgerUsage {
    PrivilegedLedgerUsage {
        usage_version: PRIVILEGED_RATE_LIMIT_VERSION,
        ledger,
        upgrade: 0,
        role_change: 0,
        pause_change: 0,
        recovery: 0,
        dependency_replacement: 0,
        total: 0,
    }
}

fn class_count(usage: &mut PrivilegedLedgerUsage, operation: PrivilegedOperation) -> &mut u32 {
    match operation {
        PrivilegedOperation::Upgrade => &mut usage.upgrade,
        PrivilegedOperation::RoleChange => &mut usage.role_change,
        PrivilegedOperation::PauseChange => &mut usage.pause_change,
        PrivilegedOperation::Recovery => &mut usage.recovery,
        PrivilegedOperation::DependencyReplacement => &mut usage.dependency_replacement,
    }
}

/// Charges every operation of `operations` to `ledger` and returns the usage
/// record to persist with the operations. A usage record from another ledger
/// counts as empty.
pub fn consume_privileged_operations(
    policy: &PrivilegedRateLimitPolicy,
    usage: Option<&PrivilegedLedgerUsage>,
    ledger: u32,
    operations: &[PrivilegedOperation],
) -> Result<PrivilegedLedgerUsage, PrivilegedRateLimitError> {
    validate_privileged_rate_limit_policy(policy)?;
    if operations.is_empty() {
        return Err(PrivilegedRateLimitError::EmptyBatch);
    }
    let mut next = match usage {
        Some(record) if record.ledger == ledger => record.clone(),
        _ => empty_usage(ledger),
    };
    for operation in operations {
        let count = class_count(&mut next, *operation);
        if *count >= policy.per_operation_limit {
            return Err(PrivilegedRateLimitError::OperationLimitExceeded(*operation));
        }
        *count += 1;
        if next.total >= policy.total_limit {
            return Err(PrivilegedRateLimitError::TotalLimitExceeded);
        }
        next.total += 1;
    }
    Ok(next)
}

/// Charges a single privileged operation.
pub fn consume_privileged_operation(
    policy: &PrivilegedRateLimitPolicy,
    usage: Option<&PrivilegedLedgerUsage>,
    ledger: u32,
    operation: PrivilegedOperation,
) -> Result<PrivilegedLedgerUsage, PrivilegedRateLimitError> {
    consume_privileged_operations(policy, usage, ledger, &[operation])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(per_operation_limit: u32, total_limit: u32) -> PrivilegedRateLimitPolicy {
        PrivilegedRateLimitPolicy {
            policy_version: PRIVILEGED_RATE_LIMIT_VERSION,
            per_operation_limit,
            total_limit,
        }
    }

    #[test]
    fn default_policy_allows_one_of_each_class_and_two_in_total() {
        let policy = default_privileged_rate_limit_policy();
        assert!(validate_privileged_rate_limit_policy(&policy).is_ok());
        let upgrade =
            consume_privileged_operation(&policy, None, 100, PrivilegedOperation::Upgrade).unwrap();
        assert_eq!(
            consume_privileged_operation(
                &policy,
                Some(&upgrade),
                100,
                PrivilegedOperation::Upgrade
            ),
            Err(PrivilegedRateLimitError::OperationLimitExceeded(
                PrivilegedOperation::Upgrade
            ))
        );
        let pause = consume_privileged_operation(
            &policy,
            Some(&upgrade),
            100,
            PrivilegedOperation::PauseChange,
        )
        .unwrap();
        assert_eq!(pause.total, 2);
        assert_eq!(
            consume_privileged_operation(&policy, Some(&pause), 100, PrivilegedOperation::Recovery),
            Err(PrivilegedRateLimitError::TotalLimitExceeded)
        );
    }

    #[test]
    fn the_next_ledger_starts_a_fresh_count() {
        let policy = default_privileged_rate_limit_policy();
        let used =
            consume_privileged_operation(&policy, None, 100, PrivilegedOperation::RoleChange)
                .unwrap();
        let next = consume_privileged_operation(
            &policy,
            Some(&used),
            101,
            PrivilegedOperation::RoleChange,
        )
        .unwrap();
        assert_eq!(next.ledger, 101);
        assert_eq!(next.role_change, 1);
        assert_eq!(next.total, 1);
    }

    #[test]
    fn batches_cannot_bypass_limits_and_are_all_or_nothing() {
        let policy = policy(1, 3);
        assert_eq!(
            consume_privileged_operations(
                &policy,
                None,
                7,
                &[PrivilegedOperation::Recovery, PrivilegedOperation::Recovery]
            ),
            Err(PrivilegedRateLimitError::OperationLimitExceeded(
                PrivilegedOperation::Recovery
            ))
        );
        let used = consume_privileged_operation(
            &policy,
            None,
            7,
            PrivilegedOperation::DependencyReplacement,
        )
        .unwrap();
        let snapshot = used.clone();
        assert_eq!(
            consume_privileged_operations(
                &policy,
                Some(&used),
                7,
                &[
                    PrivilegedOperation::Upgrade,
                    PrivilegedOperation::PauseChange,
                    PrivilegedOperation::Recovery
                ]
            ),
            Err(PrivilegedRateLimitError::TotalLimitExceeded)
        );
        assert_eq!(used, snapshot);
        let fits = consume_privileged_operations(
            &policy,
            Some(&used),
            7,
            &[
                PrivilegedOperation::Upgrade,
                PrivilegedOperation::PauseChange,
            ],
        )
        .unwrap();
        assert_eq!(fits.total, 3);
        assert_eq!(fits.dependency_replacement, 1);
        assert_eq!(
            consume_privileged_operations(&policy, None, 7, &[]),
            Err(PrivilegedRateLimitError::EmptyBatch)
        );
    }

    #[test]
    fn invalid_policies_are_rejected() {
        for bad in [
            policy(0, 1),
            policy(1, 0),
            policy(2, 1),
            policy(
                MAX_PRIVILEGED_LIMIT_PER_LEDGER + 1,
                MAX_PRIVILEGED_LIMIT_PER_LEDGER + 1,
            ),
            PrivilegedRateLimitPolicy {
                policy_version: 2,
                ..policy(1, 1)
            },
        ] {
            assert_eq!(
                consume_privileged_operation(&bad, None, 1, PrivilegedOperation::Upgrade),
                Err(PrivilegedRateLimitError::InvalidPolicy)
            );
        }
        assert!(validate_privileged_rate_limit_policy(&policy(
            MAX_PRIVILEGED_LIMIT_PER_LEDGER,
            MAX_PRIVILEGED_LIMIT_PER_LEDGER
        ))
        .is_ok());
    }
}
