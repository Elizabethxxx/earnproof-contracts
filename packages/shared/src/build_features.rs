//! Compile-time build feature flags reported by every contract.
//!
//! [`crate::capabilities`] says which entrypoints a build implements. This
//! bitmap says *how* the artifact was compiled where that changes runtime
//! behaviour. The value is a constant of the WASM: no storage backs it and no
//! entrypoint sets it. A release artifact reports `0`.
//!
//! Bits are never renumbered or reused within one
//! [`BUILD_FEATURES_VERSION`]. See `docs/contract-build-features.md`.

use soroban_sdk::contracttype;

/// Encoding version of [`BuildFeatures::flags`].
pub const BUILD_FEATURES_VERSION: u32 = 1;

/// `upgrade_contract` skips the host call that replaces the WASM. Only set in
/// test builds; such an artifact must never be deployed.
pub const BUILD_FLAG_UPGRADE_STUBBED: u64 = 1 << 0;

/// Compiled with debug assertions, so failed assertions trap where a release
/// build continues.
pub const BUILD_FLAG_DEBUG_ASSERTIONS: u64 = 1 << 1;

/// Every bit defined for version 1. All other bits are reserved and zero.
pub const KNOWN_BUILD_FLAGS_V1: u64 = BUILD_FLAG_UPGRADE_STUBBED | BUILD_FLAG_DEBUG_ASSERTIONS;

/// Versioned report returned by every contract's `get_build_features`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildFeatures {
    /// Encoding version of `flags`; see [`BUILD_FEATURES_VERSION`].
    pub version: u32,
    /// Bitmap of `BUILD_FLAG_*` values.
    pub flags: u64,
}

/// Encodes the flags. Each contract calls this in a `const` with its own
/// `cfg!` results, because `cfg!` is evaluated per crate.
pub const fn build_feature_flags(upgrade_stubbed: bool, debug_assertions: bool) -> u64 {
    let mut flags = 0;
    if upgrade_stubbed {
        flags |= BUILD_FLAG_UPGRADE_STUBBED;
    }
    if debug_assertions {
        flags |= BUILD_FLAG_DEBUG_ASSERTIONS;
    }
    flags
}

/// Builds the version-1 report for `flags`.
pub const fn build_features(flags: u64) -> BuildFeatures {
    BuildFeatures {
        version: BUILD_FEATURES_VERSION,
        flags,
    }
}

/// Whether a report describes a build that may be deployed. Fails closed for
/// an unknown version or undefined bits.
pub const fn is_release_build(features: &BuildFeatures) -> bool {
    features.version == BUILD_FEATURES_VERSION && features.flags == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_1_bits_are_pinned() {
        assert_eq!(BUILD_FEATURES_VERSION, 1);
        assert_eq!(build_feature_flags(false, false), 0);
        assert_eq!(build_feature_flags(true, false), 0b01);
        assert_eq!(build_feature_flags(false, true), 0b10);
        assert_eq!(build_feature_flags(true, true), KNOWN_BUILD_FLAGS_V1);
    }

    #[test]
    fn only_a_known_flagless_report_is_a_release_build() {
        assert!(is_release_build(&build_features(0)));
        assert!(!is_release_build(&build_features(
            BUILD_FLAG_UPGRADE_STUBBED
        )));
        assert!(!is_release_build(&build_features(1 << 40)));
        assert!(!is_release_build(&BuildFeatures {
            version: BUILD_FEATURES_VERSION + 1,
            flags: 0,
        }));
    }
}
