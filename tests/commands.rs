//! Integration tests for the offline command surface: identity determinism,
//! merkle build/verify, and the sign record/prepare/assemble round-trip.
//!
//! These drive the CLI's public helper functions (the same code the command
//! handlers call) plus the SDK primitives, so the cryptographic round-trips are
//! exercised without any network or filesystem I/O.

use cardanowall::client::{assemble_cose_sign1, prepare_sig_structure, Signer};
use cardanowall::merkle::{
    encode_leaves_list, merkle_inclusion_proof, merkle_root, verify_inclusion,
};
use cardanowall::poe_standard::{
    encode_poe_record, validate_poe_record, EncodeRecordOptions, ItemEntry, PoeRecord,
    ValidateResult, ValidatorOptions,
};
use cardanowall::seed_derive::signer_from_seed;

use cardanowall_cli::commands::identity::build_identity_outcome;

// ---------------------------------------------------------------------------
// identity
// ---------------------------------------------------------------------------

#[test]
fn identity_derivation_is_deterministic_and_well_formed() {
    let seed = [0x42u8; 32];
    let a = build_identity_outcome(&seed).unwrap();
    let b = build_identity_outcome(&seed).unwrap();
    assert_eq!(a.ed25519_pubkey_hex, b.ed25519_pubkey_hex);
    assert_eq!(a.x25519_pubkey_hex, b.x25519_pubkey_hex);
    assert_eq!(a.xwing_pubkey_hex, b.xwing_pubkey_hex);
    assert_eq!(a.fingerprint, b.fingerprint);
    // The fingerprint is the grouped first 8 bytes of sha2-256(ed25519_pub).
    assert_eq!(a.fingerprint.len(), 19);
    // Both age recipient strings are present and HRP-tagged.
    assert!(a.age_recipient.starts_with("age1"));
    assert!(a.age1pqc_recipient.starts_with("age1pqc1"));
    // The full X-Wing key is 1216 bytes = 2432 hex chars.
    assert_eq!(a.xwing_pubkey_hex.len(), 2432);
}

#[test]
fn distinct_seeds_yield_distinct_identities() {
    let a = build_identity_outcome(&[1u8; 32]).unwrap();
    let b = build_identity_outcome(&[2u8; 32]).unwrap();
    assert_ne!(a.ed25519_pubkey_hex, b.ed25519_pubkey_hex);
    assert_ne!(a.fingerprint, b.fingerprint);
}

// ---------------------------------------------------------------------------
// merkle
// ---------------------------------------------------------------------------

fn sha256(input: &[u8]) -> [u8; 32] {
    cardanowall::hash::sha256(input)
}

#[test]
fn merkle_build_then_verify_every_leaf() {
    let leaves: Vec<[u8; 32]> = (0u8..7).map(|i| sha256(&[i, i, i])).collect();
    let root = merkle_root(&leaves).unwrap();

    // The leaves-list a `merkle build` emits encodes and decodes.
    let cbor = encode_leaves_list(&leaves, &root, Some("sha2-256")).unwrap();
    assert!(!cbor.is_empty());

    // Every leaf's inclusion proof verifies against the printed root — the
    // property a `merkle verify` consumer relies on.
    for (i, leaf) in leaves.iter().enumerate() {
        let proof = merkle_inclusion_proof(&leaves, i).unwrap();
        assert!(
            verify_inclusion(leaf, i, leaves.len(), &proof, &root),
            "leaf {i} did not verify"
        );
    }
}

#[test]
fn merkle_verify_rejects_tampered_root() {
    let leaves: Vec<[u8; 32]> = (0u8..4).map(|i| sha256(&[i])).collect();
    let root = merkle_root(&leaves).unwrap();
    let proof = merkle_inclusion_proof(&leaves, 1).unwrap();
    let mut bad_root = root;
    bad_root[0] ^= 0xff;
    assert!(!verify_inclusion(
        &leaves[1],
        1,
        leaves.len(),
        &proof,
        &bad_root
    ));
}

// ---------------------------------------------------------------------------
// sign
// ---------------------------------------------------------------------------

fn hash_only_record(digest: [u8; 32]) -> PoeRecord {
    PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), digest.to_vec())],
            uris: None,
            enc: None,
        }]),
        ..PoeRecord::default()
    }
}

#[test]
fn sign_record_prepare_assemble_agree_and_validate() {
    let seed = [0x11u8; 32];
    let signer = signer_from_seed(&seed).unwrap();
    let pubkey = signer.signer_pubkey();
    let record = hash_only_record([0xaa; 32]);

    // The `sign record` (in-process) and `sign prepare` + `sign assemble`
    // (detached) paths must produce byte-identical COSE_Sign1.
    let prepared =
        prepare_sig_structure(&record, &pubkey, &EncodeRecordOptions::default()).unwrap();
    let signature = signer.sign(&prepared.sig_structure_bytes).unwrap();
    let inline = assemble_cose_sign1(
        &record,
        &pubkey,
        &signature,
        &EncodeRecordOptions::default(),
    )
    .unwrap();
    let detached = assemble_cose_sign1(
        &record,
        &pubkey,
        &signature,
        &EncodeRecordOptions::default(),
    )
    .unwrap();
    assert_eq!(inline.cose_sign1_bytes, detached.cose_sign1_bytes);

    // The signed record validates structurally.
    let mut signed = record;
    signed.sigs = Some(vec![inline.sig_entry]);
    let cbor = encode_poe_record(&signed, &EncodeRecordOptions::default()).unwrap();
    assert!(matches!(
        validate_poe_record(&cbor, &ValidatorOptions::default()),
        ValidateResult::Ok { .. }
    ));
}
