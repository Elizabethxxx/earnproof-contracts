# Batch Digests

Every committed proof batch records one digest over what it did. A client that
knows the request can recompute the digest and detect a reordered, omitted or
altered item.

| Entrypoint | Operation code |
|---|---|
| `register_proofs_batch` | 1 |
| `revoke_proofs_batch` | 2 |
| `admin_revoke_proofs_batch` | 3 |

`get_latest_batch_commitment()` returns the most recent `BatchCommitment`, or
`None` before the first batch. It needs no authorization. The same fields are
published in one `batch_committed` event, after the batch's item events. Only
the latest commitment is stored; use the events for older ones.

## Digest (version 1)

SHA-256 over the following bytes. Integers are unsigned and big-endian.
Addresses are the 56 ASCII bytes of the StrKey.

| Field | Bytes |
|---|---|
| Domain `earnproof.batch.v1\0` | 19 |
| Network id | 32 |
| Proof-registry address | 56 |
| Operation code | 4 |
| Item count | 4 |
| Items, in request order | see below |
| State revision | 4 |
| First event sequence | 8 |
| Last event sequence | 8 |

A registration item is the proof id (32), issuer (56), commitment (32), schema
version (4), expiry (8), proof type (32) and outcome (4). A revocation item is
the proof id (32), revoking address (56), authority policy version (4), actor
role (4; 1 issuer, 2 admin) and outcome (4).

Outcome `1` is registered and `2` is revoked. There is no failure outcome,
because a batch with a failing item does not commit.

The normative vectors are in
[batch-digest-v1.json](../tests/fixtures/encoding/batch-digest-v1.json).

## Behaviour

- **State revision** is the registry epoch after the batch. A committed batch
  now advances the epoch by exactly one, whatever its size. Batches did not
  advance it before this version.
- **Event range** counts item events across all committed batches, starting at
  1. Consecutive batches have adjacent ranges, so a gap means a batch was
  missed. Single-proof events are not part of this count.
- **Failure.** Validation, authorization, pause and limit failures roll the
  whole call back. The previous commitment, the epoch and the event range stay
  as they were.
- **Replay.** Resubmitting a committed batch fails, because its proofs are
  already registered or revoked. No second digest is created.
- **Concurrency.** Soroban runs conflicting batches one after another. Each gets
  its own epoch and event range, so the same items committed in a different
  order of batches produce different digests.
- **Overflow.** A batch whose event range would pass `u64::MAX` fails with
  `ProofCountOverflow`.

## Compatibility

Entrypoint signatures, errors and item events are unchanged. The new event, the
query and the instance key are additive. An upgraded registry returns `None`
until its first batch, and needs no migration.

Registering or revoking more than 15 proofs in one call already exceeds the
default network limits in the test host. The digest does not lower that number.
