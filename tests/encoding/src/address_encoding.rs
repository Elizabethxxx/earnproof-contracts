//! Canonical address vectors (#405) checked against the shared Rust encoder.
//! `scripts/check-encoding-vectors.py` recomputes the same file independently.

use earnproof_shared::address_encoding::{
    address_hash, address_hash_matches, canonical_address_bytes, decode_address_strkey,
    parse_canonical_address,
};
use serde_json::Value;
use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::{Address, BytesN, Env, String as SorobanString};
use std::string::String;
use std::vec::Vec;

fn fixture() -> Value {
    serde_json::from_str(include_str!("../../fixtures/encoding/address-v1.json")).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| std::format!("{byte:02x}"))
        .collect()
}

fn unhex32(env: &Env, text: &str) -> BytesN<32> {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
    }
    BytesN::from_array(env, &out)
}

#[test]
fn published_vectors_match_the_contract_encoder() {
    let env = Env::default();
    let fixture = fixture();
    for vector in fixture["vectors"].as_array().unwrap() {
        let strkey = vector["strkey"].as_str().unwrap();
        let canonical = vector["canonicalHex"].as_str().unwrap();
        assert_eq!(
            hex(&decode_address_strkey(strkey.as_bytes()).unwrap()),
            canonical
        );

        let address = parse_canonical_address(&SorobanString::from_str(&env, strkey)).unwrap();
        assert_eq!(address.to_string(), SorobanString::from_str(&env, strkey));
        assert_eq!(hex(&canonical_address_bytes(&address).unwrap()), canonical);

        for (name, expected) in vector["hash"].as_object().unwrap() {
            let network = &fixture["networks"][name]["networkId"];
            let network = unhex32(&env, network.as_str().unwrap());
            assert_eq!(
                hex(&address_hash(&env, &network, &address).unwrap().to_array()),
                expected.as_str().unwrap()
            );
        }
    }
}

#[test]
fn invalid_text_is_rejected_without_trapping() {
    let env = Env::default();
    for vector in fixture()["invalid"].as_array().unwrap() {
        let strkey = vector["strkey"].as_str().unwrap();
        assert_eq!(
            decode_address_strkey(strkey.as_bytes()),
            None,
            "{}",
            vector["id"]
        );
        assert!(parse_canonical_address(&SorobanString::from_str(&env, strkey)).is_none());
    }
}

#[test]
fn a_hash_for_another_network_does_not_match() {
    let env = Env::default();
    let fixture = fixture();
    let vector = &fixture["vectors"][0];
    let text = SorobanString::from_str(&env, vector["strkey"].as_str().unwrap());
    let address = parse_canonical_address(&text).unwrap();
    let hash = |name: &str| unhex32(&env, vector["hash"][name].as_str().unwrap());

    for (current, other) in [("testnet", "public"), ("public", "testnet")] {
        let network = &fixture["networks"][current]["networkId"];
        let network = unhex32(&env, network.as_str().unwrap());
        env.ledger()
            .with_mut(|ledger| ledger.network_id = network.to_array());
        assert!(address_hash_matches(&env, &address, &hash(current)));
        assert!(!address_hash_matches(&env, &address, &hash(other)));
        assert!(!address_hash_matches(
            &env,
            &Address::generate(&env),
            &hash(current)
        ));
    }
}

#[test]
fn canonical_byte_order_matches_the_host_address_order() {
    let env = Env::default();
    let fixture = fixture();
    let mut vectors: Vec<(Vec<u8>, Address, &str)> = fixture["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .map(|vector| {
            let strkey = vector["strkey"].as_str().unwrap();
            let address = Address::from_str(&env, strkey);
            let bytes = canonical_address_bytes(&address).unwrap().to_vec();
            (bytes, address, vector["id"].as_str().unwrap())
        })
        .collect();
    vectors.sort_by(|left, right| left.0.cmp(&right.0));

    let order: Vec<&str> = vectors.iter().map(|(_, _, id)| *id).collect();
    let expected: Vec<&str> = fixture["canonicalOrder"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    assert_eq!(order, expected);
    for pair in vectors.windows(2) {
        assert!(pair[0].1 < pair[1].1);
    }
}

#[test]
fn every_single_character_change_is_rejected() {
    let fixture = fixture();
    let strkey = fixture["vectors"][1]["strkey"].as_str().unwrap().as_bytes();
    for index in 0..strkey.len() {
        for replacement in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" {
            if strkey[index] == *replacement {
                continue;
            }
            let mut changed = strkey.to_vec();
            changed[index] = *replacement;
            assert_eq!(decode_address_strkey(&changed), None, "position {index}");
        }
    }
}
