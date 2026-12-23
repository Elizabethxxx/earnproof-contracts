# Privileged Operation Rate Limits

Source: [`packages/shared/src/privileged_rate_limits.rs`](../packages/shared/src/privileged_rate_limits.rs)

Privileged operations have stricter limits than ordinary
[mutation budgets](mutation-budgets.md). They are counted per ledger sequence,
with both a per-class limit and an aggregate limit.

| Class | Covers |
| --- | --- |
| `Upgrade` | WASM upgrades and successor activation |
| `RoleChange` | Admin transfer and governance role or signer changes |
| `PauseChange` | Global or scoped pause and unpause |
| `Recovery` | Emergency recovery actions |
| `DependencyReplacement` | Replacing a dependency contract address |

Defaults: 1 operation per class per ledger and 2 privileged operations in
total per ledger. Both limits are governable from 1 to 16, and the total limit
may not be lower than the per-class limit.

## Bypass resistance

Limits are keyed by operation class, never by entrypoint. Every entrypoint
that performs a privileged change, including aliases and every member of a
batch or multi-action proposal, is charged to its class. A batch is charged
as a whole: either every operation fits and all are counted, or the batch is
rejected (`OperationLimitExceeded` or `TotalLimitExceeded`) and nothing is
counted.

## Failure behavior

`consume_privileged_operations` is pure and returns the usage record to
persist with the operations. A failed call consumes no quota, whether it was
rejected by the limit or by a later check in the same invocation. The next
ledger starts a fresh count. Empty batches fail with `EmptyBatch`, and invalid
policies fail with `InvalidPolicy`.
