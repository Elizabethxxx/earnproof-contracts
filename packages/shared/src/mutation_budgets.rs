//! Governed mutation budgets per operation domain over ledger windows.
//!
//! Each [`MutationDomain`] has a [`MutationBudgetPolicy`]: at most
//! `max_mutations` accepted mutations per window of `window_ledgers`
//! ledgers. Windows are aligned to ledger sequence numbers:
//!
//! ```text
//! window_start(ledger) = ledger - (ledger % window_ledgers)
//! window = [window_start, window_start + window_ledgers)
//! ```
//!
//! The first ledger of the next window (`window_start + window_ledgers`)
//! starts a fresh budget; the last ledger of a window still counts against
//! the old one. Alignment makes window transitions deterministic and
//! independent of when the first mutation happened.
//!
//! [`consume_mutation_budget`] is pure. It returns the next usage record and
//! never writes, so callers persist the usage only together with the
//! mutation it guards. A rejected over-budget call leaves no partial writes
//! and spends no budget.

use soroban_sdk::contracttype;

/// Encoding version of [`MutationBudgetPolicy`] and [`MutationBudgetUsage`].
pub const MUTATION_BUDGET_POLICY_VERSION: u32 = 1;

/// Longest governable window, in ledgers (~7 days at 5 s per ledger).
pub const MAX_MUTATION_WINDOW_LEDGERS: u32 = 120_960;

/// Operation domain a mutation is charged to.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum MutationDomain {
    /// Protocol configuration values.
    Configuration = 0,
    /// Schema versions, policies, and lifecycle changes.
    SchemaPolicy = 1,
    /// Governance proposals, approvals, and role changes.
    Governance = 2,
    /// Issuer registry records.
    IssuerRegistry = 3,
    /// Proof registry records.
    ProofRegistry = 4,
}

/// Governed budget of one domain.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MutationBudgetPolicy {
    pub policy_version: u32,
    pub window_ledgers: u32,
    pub max_mutations: u32,
}

/// Mutations accepted in the current window of one domain.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MutationBudgetUsage {
    pub usage_version: u32,
    pub domain: MutationDomain,
    pub window_start: u32,
    pub used: u32,
}

/// Why a budget operation was refused. Nothing is written on refusal.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MutationBudgetError {
    /// Unsupported version, zero or oversized window, or zero budget.
    InvalidPolicy,
    /// A mutation must cost at least one unit.
    InvalidCost,
    /// The mutation would exceed the domain budget for this window.
    BudgetExceeded,
}

/// Checks that a policy can be governed in.
pub fn validate_mutation_budget_policy(
    policy: &MutationBudgetPolicy,
) -> Result<(), MutationBudgetError> {
    if policy.policy_version != MUTATION_BUDGET_POLICY_VERSION
        || policy.window_ledgers == 0
        || policy.window_ledgers > MAX_MUTATION_WINDOW_LEDGERS
        || policy.max_mutations == 0
    {
        return Err(MutationBudgetError::InvalidPolicy);
    }
    Ok(())
}

/// First ledger of the window containing `ledger`. `window_ledgers` must be
/// non-zero.
pub fn mutation_window_start(ledger: u32, window_ledgers: u32) -> u32 {
    ledger - (ledger % window_ledgers)
}

/// First ledger of the window after the one containing `ledger`, saturating
/// at `u32::MAX`. `window_ledgers` must be non-zero.
pub fn next_mutation_window_start(ledger: u32, window_ledgers: u32) -> u32 {
    mutation_window_start(ledger, window_ledgers).saturating_add(window_ledgers)
}

/// Mutations already used in the window containing `ledger`.
fn used_in_window(
    domain: MutationDomain,
    usage: Option<&MutationBudgetUsage>,
    window_start: u32,
) -> u32 {
    match usage {
        Some(record) if record.domain == domain && record.window_start == window_start => {
            record.used
        }
        _ => 0,
    }
}

/// Budget left for `domain` at `ledger`.
pub fn remaining_mutation_budget(
    policy: &MutationBudgetPolicy,
    domain: MutationDomain,
    usage: Option<&MutationBudgetUsage>,
    ledger: u32,
) -> Result<u32, MutationBudgetError> {
    validate_mutation_budget_policy(policy)?;
    let start = mutation_window_start(ledger, policy.window_ledgers);
    Ok(policy
        .max_mutations
        .saturating_sub(used_in_window(domain, usage, start)))
}

/// Charges `cost` mutations to `domain` at `ledger` and returns the usage
/// record to persist with the mutation. A usage record from an earlier
/// window or another domain counts as empty.
pub fn consume_mutation_budget(
    policy: &MutationBudgetPolicy,
    domain: MutationDomain,
    usage: Option<&MutationBudgetUsage>,
    ledger: u32,
    cost: u32,
) -> Result<MutationBudgetUsage, MutationBudgetError> {
    validate_mutation_budget_policy(policy)?;
    if cost == 0 {
        return Err(MutationBudgetError::InvalidCost);
    }
    let window_start = mutation_window_start(ledger, policy.window_ledgers);
    let used = used_in_window(domain, usage, window_start)
        .checked_add(cost)
        .ok_or(MutationBudgetError::BudgetExceeded)?;
    if used > policy.max_mutations {
        return Err(MutationBudgetError::BudgetExceeded);
    }
    Ok(MutationBudgetUsage {
        usage_version: MUTATION_BUDGET_POLICY_VERSION,
        domain,
        window_start,
        used,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(window_ledgers: u32, max_mutations: u32) -> MutationBudgetPolicy {
        MutationBudgetPolicy {
            policy_version: MUTATION_BUDGET_POLICY_VERSION,
            window_ledgers,
            max_mutations,
        }
    }

    #[test]
    fn budgets_fill_up_and_reject_without_spending() {
        let policy = policy(10, 2);
        let first =
            consume_mutation_budget(&policy, MutationDomain::Configuration, None, 21, 1).unwrap();
        assert_eq!(first.window_start, 20);
        let second =
            consume_mutation_budget(&policy, MutationDomain::Configuration, Some(&first), 22, 1)
                .unwrap();
        assert_eq!(second.used, 2);
        assert_eq!(
            consume_mutation_budget(&policy, MutationDomain::Configuration, Some(&second), 23, 1),
            Err(MutationBudgetError::BudgetExceeded)
        );
        assert_eq!(
            remaining_mutation_budget(&policy, MutationDomain::Configuration, Some(&second), 23),
            Ok(0)
        );
    }

    #[test]
    fn window_transitions_have_exact_aligned_boundaries() {
        let policy = policy(10, 1);
        let used =
            consume_mutation_budget(&policy, MutationDomain::SchemaPolicy, None, 20, 1).unwrap();
        assert_eq!(
            consume_mutation_budget(&policy, MutationDomain::SchemaPolicy, Some(&used), 29, 1),
            Err(MutationBudgetError::BudgetExceeded)
        );
        let next =
            consume_mutation_budget(&policy, MutationDomain::SchemaPolicy, Some(&used), 30, 1)
                .unwrap();
        assert_eq!(next.window_start, 30);
        assert_eq!(next.used, 1);
        assert_eq!(next_mutation_window_start(29, 10), 30);
        assert_eq!(next_mutation_window_start(30, 10), 40);
        assert_eq!(next_mutation_window_start(u32::MAX, 10), u32::MAX);
    }

    #[test]
    fn domains_are_budgeted_independently() {
        let policy = policy(10, 1);
        let governance =
            consume_mutation_budget(&policy, MutationDomain::Governance, None, 5, 1).unwrap();
        assert_eq!(
            consume_mutation_budget(&policy, MutationDomain::Governance, Some(&governance), 5, 1),
            Err(MutationBudgetError::BudgetExceeded)
        );
        let registry = consume_mutation_budget(
            &policy,
            MutationDomain::IssuerRegistry,
            Some(&governance),
            5,
            1,
        )
        .unwrap();
        assert_eq!(registry.domain, MutationDomain::IssuerRegistry);
        assert_eq!(registry.used, 1);
    }

    #[test]
    fn multi_unit_costs_are_all_or_nothing() {
        let policy = policy(100, 3);
        let used =
            consume_mutation_budget(&policy, MutationDomain::ProofRegistry, None, 1, 2).unwrap();
        assert_eq!(
            consume_mutation_budget(&policy, MutationDomain::ProofRegistry, Some(&used), 1, 2),
            Err(MutationBudgetError::BudgetExceeded)
        );
        let full =
            consume_mutation_budget(&policy, MutationDomain::ProofRegistry, Some(&used), 1, 1)
                .unwrap();
        assert_eq!(full.used, 3);
        let saturated = MutationBudgetUsage {
            used: u32::MAX,
            ..full
        };
        assert_eq!(
            consume_mutation_budget(
                &policy,
                MutationDomain::ProofRegistry,
                Some(&saturated),
                1,
                1
            ),
            Err(MutationBudgetError::BudgetExceeded)
        );
    }

    #[test]
    fn invalid_policies_and_costs_are_rejected() {
        for bad in [
            policy(0, 1),
            policy(MAX_MUTATION_WINDOW_LEDGERS + 1, 1),
            policy(10, 0),
            MutationBudgetPolicy {
                policy_version: 2,
                ..policy(10, 1)
            },
        ] {
            assert_eq!(
                consume_mutation_budget(&bad, MutationDomain::Configuration, None, 1, 1),
                Err(MutationBudgetError::InvalidPolicy)
            );
        }
        assert!(validate_mutation_budget_policy(&policy(MAX_MUTATION_WINDOW_LEDGERS, 1)).is_ok());
        assert_eq!(
            consume_mutation_budget(&policy(10, 1), MutationDomain::Configuration, None, 1, 0),
            Err(MutationBudgetError::InvalidCost)
        );
    }
}
