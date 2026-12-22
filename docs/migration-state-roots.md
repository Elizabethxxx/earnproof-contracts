# Migration State Roots

Source: [`packages/shared/src/migration_state_roots.rs`](../packages/shared/src/migration_state_roots.rs)

A batched migration commits deterministic state roots at start, at every
checkpoint, and at completion.

| Moment | Recorded |
| --- | --- |
| Start | `source_root`, declared `target_root`, `total_items`; running root = `source_root` |
| Checkpoint | running root = `sha256(domain, version, previous root, cursor_start, cursor_end, batch_root)` |
| Completion | allowed only when `cursor == total_items` and running root == `target_root` |

The domain separator is `earnproof.migration.state_root` and the encoding
version is `MIGRATION_STATE_ROOT_VERSION` (1). Integers are big-endian.

## Failure behavior

Every transition is a pure function that returns the next state. Callers
persist it only on success, so a failed checkpoint never advances migration
state.

| Condition | Error |
| --- | --- |
| `total_items == 0` at start | `InvalidInput` |
| Presented root is not the running root (stale or replayed checkpoint) | `RootMismatch` |
| Presented cursor is not the current cursor | `CursorMismatch` |
| Empty batch, or batch ends past `total_items` | `InvalidRange` |
| Completion before full progress | `Incomplete` |
| Full progress but running root differs from `target_root` | `TargetMismatch` |
| Any transition after completion | `AlreadyComplete` |

Replays are rejected because an accepted checkpoint changes the running root,
so presenting the previous root again fails with `RootMismatch`.
