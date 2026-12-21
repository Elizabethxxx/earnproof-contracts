# Ledger-Time Semantics

All time-sensitive behavior reads `Env::ledger().timestamp()`. Tests set this
value explicitly through the reusable `LedgerClock` fixture in
`tests/time/src/lib.rs`.

## Deadline Rules

Every comparison goes through `packages/shared/src/deadlines.rs`. There are two
rules:

- **Half-open window** `[opens, closes)`. The action is allowed at `opens` and
  refused at `closes`.
- **Inclusive proof expiry**. A proof is valid at `expires_at` and expired one
  second later.

| Deadline | Clock | At the exact boundary |
|---|---|---|
| Proof validity | timestamp | still valid at `expires_at` |
| Proof archival | timestamp | refused at `expires_at`, allowed after |
| New or extended proof expiry | timestamp | refused when equal to now |
| Delayed proof activation | timestamp | active at `activates_at` |
| Dispute filing window | timestamp | open at `opens_at`, closed at `closes_at` |
| Upgrade timelock | ledger | allowed at `earliest_execution` |
| Upgrade approval expiry | ledger | expired at `expires_at` |
| Critical and emergency proposals | ledger | expired at `expires_at` |
| Delegated role | ledger | active at activation, expired at expiration |
| Address rotation | ledger | expired at `expires_at_ledger` |
| Admin transfer (recovery) | ledger | expired at `expires_at_ledger` |
| Successor activation | ledger | allowed at `earliest_activation_ledger` |
| Decommission grace | ledger | ended at `grace_ends_ledger` |

When one window closes where another action opens, exactly one of them is
allowed on any ledger. For example, an emergency proposal can be approved up to
`expires_at - 1` and cleaned up from `expires_at`.

## Boundary Semantics

| Check | Expression | Inclusive? | Boundary |
|-------|-----------|------------|----------|
| Registration | `expires_at <= now` → reject | Exclusive lower | `expires_at` must be **strictly greater** than `now` |
| Validity | `now <= expires_at` → valid | Inclusive upper | Proof is valid **at** `expires_at`, invalid one tick after |
| Revocation | `revoked_at = now` | Exact match | Terminal; dominates both registration and validity checks |
| Schema approval | `approved == true` | State guard | Instantaneous — no time component |
| Protocol pause | `paused == true` | State guard | Instantaneous — no time component |

### Interval diagram (proof validity)

```
         registered                expires_at              expires_at + 1
              │                          │                          │
  ────────────┼──────────────────────────┼──────────────────────────┼────
    NOT VALID │        VALID (Active)    │   VALID (at boundary)    │ NOT VALID
  ────────────┼──────────────────────────┼──────────────────────────┼────
              │                          │                          │
         expires_at > now           now == expires_at           now > expires_at
         (rejected)                (accepted)                  (expired)
```

### Registration interval

Registration rejects `expires_at` in the closed interval `[0, now]`. The
accepted interval is `(now, u64::MAX]`. This is an **exclusive lower bound**:
the proof must expire strictly in the future.

### Validity interval

An Active proof is valid for `now` in the interval `[created_at, expires_at]`.
This is an **inclusive upper bound**: the proof remains valid at the exact
expiry timestamp and becomes invalid at `expires_at + 1`.

### Revocation

Revocation is terminal and time-independent. Once `status == Revoked`, the
proof is invalid regardless of the current timestamp or `expires_at` value.
`revoked_at` records the timestamp at the moment of revocation and is `0`
until that point.

### Timestamp regression

Ledger sequence is monotonic, but a later ledger may repeat or report a lower
timestamp. Proof-registry therefore records a contract-local timestamp
high-water mark whenever proof registration, validity, archival, dispute filing
or revocation compares a timestamp. Batch and delayed registration, archival and
the dispute window previously used the raw timestamp, so a regression could
accept an expired entry or reopen a closed window.
The effective timestamp is `max(current_timestamp, observed_timestamp)`.
Equal timestamps are idempotent, and a regression cannot reopen an expired
proof or move terminal revocation metadata backward. This high-water mark
contains no user data and advances only when a greater timestamp is observed.

### Schema deprecation

Schema deprecation is a **state guard**, not a time interval. It takes effect
immediately at the timestamp it is called. Existing proofs registered against
a now-deprecated schema remain valid; only new registrations are rejected.

## Edge Cases

- **`u64::MAX` as `expires_at`**: Valid. Registration performs no `now + interval`
  arithmetic, so there is no overflow. Clients must reject values that overflow
  their own interval calculations before submitting.
- **`0` as `expires_at`**: Rejected with `ProofExpired`. Zero is not in the
  future.
- **`expires_at == now`**: Rejected with `ProofExpired`. The lower bound is
  exclusive.
- **`expires_at == 1` with `now == 0`**: Accepted. `1 > 0`.

## Test Coverage

`tests/time/src/boundaries.rs` checks each deadline above before, at and after
its boundary. The tests below are in `tests/time/src/lib.rs` and use the
deterministic `LedgerClock` fixture. Neither file reads wall-clock time.

| Test | What it verifies |
|------|-----------------|
| `validity_is_inclusive_at_expiration_and_false_after` | Inclusive upper bound at `expires_at` |
| `registration_requires_strictly_future_expiration` | Exclusive lower bound: rejects `now-1`, `now`, `0` |
| `revocation_dominates_expiration` | Revoked proof is invalid even before natural expiry |
| `zero_schema_and_pause_are_deterministic_guards` | State guards, not time intervals |
| `maximum_timestamp_is_representable_without_interval_overflow` | `u64::MAX` does not overflow |
| `proof_valid_before_expiry` | Valid one tick before `expires_at` |
| `proof_valid_at_exact_expiry` | Valid exactly at `expires_at` |
| `proof_invalid_after_expiry` | Invalid one tick after `expires_at` |
| `deprecated_schema_rejects_new_registrations` | Deprecated schema blocks new proofs |
| `schema_deprecation_takes_effect_immediately` | Same-timestamp approve+deprecate |
| `proof_registered_before_deprecation_remains_valid` | Existing proofs survive deprecation |
| `zero_expires_at_rejected` | `0` is rejected |
| `one_is_valid_expires_at_when_now_is_zero` | `1` accepted when `now = 0` |
| `revocation_before_expiry_makes_invalid` | Pre-expiry revocation |
| `revoked_at_timestamp_is_correct` | `revoked_at` matches revocation time |
| `created_at_matches_registration_timestamp` | `created_at` matches registration time |
| `timestamp_regression_does_not_reopen_an_expired_proof` | Later ledger with lower timestamp stays expired |
| `equal_timestamps_are_deterministic_across_monotonic_ledgers` | Equal timestamps preserve the same validity result |
| `revocation_metadata_uses_the_timestamp_high_water_mark` | Terminal metadata never moves backward |
| `revoked_at_zero_until_revoked` | `revoked_at = 0` on fresh proof |
| `multiple_proofs_different_expiry_times` | Each proof expires at its own boundary |
| `revoked_proof_ignores_expiry_advance` | Revocation is terminal across time advancement |
