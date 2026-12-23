# Mutation Budgets per Ledger Window

Source: [`packages/shared/src/mutation_budgets.rs`](../packages/shared/src/mutation_budgets.rs)

Each operation domain has a governed `MutationBudgetPolicy`: at most
`max_mutations` accepted mutations per window of `window_ledgers` ledgers.

Domains: `Configuration`, `SchemaPolicy`, `Governance`, `IssuerRegistry`,
`ProofRegistry`. Each is budgeted independently.

## Windows

Windows are aligned to ledger sequence numbers:

```text
window_start = ledger - (ledger % window_ledgers)
window       = [window_start, window_start + window_ledgers)
```

The last ledger of a window still counts against it. The first ledger of the
next window starts a fresh budget. Alignment makes transitions independent of
when the first mutation happened.

## Policy bounds

| Field | Bound |
| --- | --- |
| `policy_version` | `MUTATION_BUDGET_POLICY_VERSION` (1) |
| `window_ledgers` | 1 to `MAX_MUTATION_WINDOW_LEDGERS` (120,960, about 7 days) |
| `max_mutations` | at least 1 |

## Failure behavior

`consume_mutation_budget` is pure. It returns the usage record to persist
together with the mutation it guards, so an over-budget call
(`BudgetExceeded`) leaves no partial writes and spends no budget. Multi-unit
costs are all-or-nothing. A zero cost fails with `InvalidCost`, and an invalid
policy fails with `InvalidPolicy`. A usage record from an earlier window or
another domain counts as empty.
