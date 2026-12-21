# Contract Build Feature Flags

`get_capabilities()` says which entrypoints a build has.
`get_build_features()` says how the deployed WASM was compiled, where that
changes what it does at runtime. All three contracts expose it. It is read-only,
needs no authorization, and works before `initialize`.

`BuildFeatures` carries:

- `version`: encoding version of the flags (currently `1`).
- `flags`: a `u64` bitmap.

| Bit | Name | Meaning |
|---|---|---|
| 0 | `BUILD_FLAG_UPGRADE_STUBBED` | `upgrade_contract` records an upgrade but does not replace the WASM. Test builds only. |
| 1 | `BUILD_FLAG_DEBUG_ASSERTIONS` | Compiled with debug assertions, so a failed assertion traps. |

A release artifact reports `flags == 0`. Do not deploy, or keep trusting, a
contract that reports anything else.

## Rules

- **Taken from the artifact.** The value is a constant built from `cfg!` in the
  contract crate. No storage key backs it and no entrypoint sets it. Only
  installing different WASM can change it.
- **Never stale.** Configuration, pausing, migration and stored version changes
  do not affect it. After an upgrade, the new code answers.
- **Append-only.** Bits are not renumbered or reused within a version. Changing
  the meaning of a bit needs a new `version`.
- **Unknown values fail closed.** Treat an unknown `version`, or a set bit that
  is not in the table, as "not a release build". `is_release_build` in
  `packages/shared` does this.
- **Older deployments** do not have the entrypoint. Check capability `24`
  (`build_features`) with `has_capability` first. A missing entrypoint means
  "unknown", not "release".
