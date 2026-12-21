//! Canonical encoding of Stellar account and contract addresses, version 1.
//!
//! `docs/encoding.md` is the normative description and
//! `tests/fixtures/encoding/address-v1.json` holds the cross-language vectors.
//!
//! * **Text**: the 56-character StrKey, upper case, with a valid checksum.
//!   Accounts start with `G`, contracts with `C`. No other form is accepted.
//! * **Bytes**: one kind byte (`0` account, `1` contract) then the 32-byte
//!   payload. Comparing these bytes gives the canonical order, which is also
//!   the order Soroban uses for `Address`.
//! * **Hash**: SHA-256 of [`ADDRESS_HASH_DOMAIN`], the network id and the
//!   bytes. A StrKey does not name a network, so the network is bound here.

use soroban_sdk::{Address, Bytes, BytesN, Env, String};

/// Length of an account or contract StrKey.
pub const ADDRESS_STRKEY_LEN: usize = 56;
/// Length of the canonical byte form.
pub const CANONICAL_ADDRESS_LEN: usize = 33;
/// Domain tag of the version-1 address hash.
pub const ADDRESS_HASH_DOMAIN: &[u8] = b"earnproof.address.v1\0";

const ACCOUNT_VERSION_BYTE: u8 = 6 << 3;
const CONTRACT_VERSION_BYTE: u8 = 2 << 3;

/// Decodes a canonical StrKey into kind byte and payload.
///
/// Returns `None` for any other length, lower case, characters outside the
/// base32 alphabet, a wrong checksum, or a StrKey of another kind such as a
/// muxed account.
pub fn decode_address_strkey(strkey: &[u8]) -> Option<[u8; CANONICAL_ADDRESS_LEN]> {
    if strkey.len() != ADDRESS_STRKEY_LEN {
        return None;
    }
    // 56 base32 characters are exactly 35 bytes, so there are no spare bits:
    // version byte, 32-byte payload, then a little-endian CRC16/XMODEM.
    let mut raw = [0u8; 35];
    let groups = strkey.as_chunks::<8>().0;
    for (chunk, out) in groups.iter().zip(raw.as_chunks_mut::<5>().0) {
        let mut group = 0u64;
        for character in chunk {
            let value = match character {
                b'A'..=b'Z' => character - b'A',
                b'2'..=b'7' => character - b'2' + 26,
                _ => return None,
            };
            group = (group << 5) | u64::from(value);
        }
        out.copy_from_slice(&group.to_be_bytes()[3..]);
    }
    if crc16_xmodem(&raw[..33]).to_le_bytes() != raw[33..] {
        return None;
    }
    raw[0] = match raw[0] {
        ACCOUNT_VERSION_BYTE => 0,
        CONTRACT_VERSION_BYTE => 1,
        _ => return None,
    };
    let mut canonical = [0u8; CANONICAL_ADDRESS_LEN];
    canonical.copy_from_slice(&raw[..33]);
    Some(canonical)
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for byte in data {
        crc ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn decode_text(text: &String) -> Option<[u8; CANONICAL_ADDRESS_LEN]> {
    if text.len() as usize != ADDRESS_STRKEY_LEN {
        return None;
    }
    let mut strkey = [0u8; ADDRESS_STRKEY_LEN];
    text.copy_into_slice(&mut strkey);
    decode_address_strkey(&strkey)
}

/// Parses caller-supplied text, returning `None` where
/// `Address::from_string` would trap.
pub fn parse_canonical_address(text: &String) -> Option<Address> {
    decode_text(text).map(|_| Address::from_string(text))
}

/// Canonical bytes of an address, or `None` for a kind version 1 does not
/// define.
pub fn canonical_address_bytes(address: &Address) -> Option<[u8; CANONICAL_ADDRESS_LEN]> {
    decode_text(&address.to_string())
}

/// Domain-separated address hash for an explicit network id.
pub fn address_hash(env: &Env, network_id: &BytesN<32>, address: &Address) -> Option<BytesN<32>> {
    let canonical = canonical_address_bytes(address)?;
    let mut preimage = Bytes::from_slice(env, ADDRESS_HASH_DOMAIN);
    preimage.extend_from_array(&network_id.to_array());
    preimage.extend_from_array(&canonical);
    Some(env.crypto().sha256(&preimage).to_bytes())
}

/// Whether `expected` is the hash of `address` on the network this contract
/// runs on. A hash made for another network does not match.
pub fn address_hash_matches(env: &Env, address: &Address, expected: &BytesN<32>) -> bool {
    address_hash(env, &env.ledger().network_id(), address).as_ref() == Some(expected)
}
