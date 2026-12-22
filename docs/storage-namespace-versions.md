# Storage Key Namespace Versions

Source: [`packages/shared/src/storage_namespace_versions.rs`](../packages/shared/src/storage_namespace_versions.rs)

The storage key namespace version identifies the key encoding stored entries
are addressed by. It is reported independently of the storage layout version
(see [storage-layout-versions.md](storage-layout-versions.md)): a layout step
does not imply a namespace step, and the reverse is also true.

`StorageNamespaceVersionStatus` (status version 1) reports:

| Field | Meaning |
| --- | --- |
| `active_namespace` | Namespace the stored keys are in |
| `code_namespace` | Namespace the deployed code writes |
| `min_compatible_namespace` / `max_compatible_namespace` | Namespaces the code can read; `max` equals `code_namespace` |
| `pending_namespace` | Target of a started advance, or `0` |
| `compatibility` | `Current`, `AdvanceRequired`, `AdvanceInProgress`, or `Unsupported` |

Every contract currently writes namespace 1 and reads namespaces 1 through 1.
Deployments that predate the namespace key report namespace 1.

## Advancing

1. `begin_namespace_advance` records exactly one step forward, at most
   `code_namespace`, bound to a non-zero migration evidence hash. Repeating
   the same start is idempotent. A different start while one is pending fails
   with `AdvanceInProgress`.
2. `complete_namespace_advance` accepts only the evidence recorded at start
   and returns the new active namespace.

`active_namespace` changes only at completion, so a started advance reports
`AdvanceInProgress` and never `Current`. Missing evidence (`MissingEvidence`),
skipped or backward steps (`InvalidTarget`), unreadable namespaces
(`Unsupported`), completion without a start (`NoAdvance`), and wrong evidence
(`EvidenceMismatch`) are all rejected without changes.
