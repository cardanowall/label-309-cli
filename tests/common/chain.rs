//! A stub of the public side of the network for driving the real binary: a
//! Koios-compatible explorer and a storage gateway on one loopback port, and
//! the records and transactions to serve from it.
//!
//! The transactions are real in what the verifier checks: the hash is the
//! hash of the body, and the body commits to the auxiliary data that carries
//! the record under label 309.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use cardanowall::cbor::{encode_canonical_cbor, CborValue};
use cardanowall::client::{assemble_cose_sign1, prepare_sig_structure, Signer};
use cardanowall::cose::{cose_sign1_label309_build, CoseHeader, Label309Signer};
use cardanowall::hash::{blake2b256, sha256};
use cardanowall::poe_standard::{
    encode_poe_record, encode_record_body_for_signing, EncScheme1, EncodeRecordOptions,
    EncryptionEnvelope, ItemEntry, PassphraseBlock, PoeRecord, SigEntry, Slot,
};
use cardanowall::sealed_poe::{
    ecies_sealed_poe_wrap, passphrase_sealed_poe_seal, PassphraseParams, PassphraseSealArgs,
    SealedKem, SealedSlots, WrapArgs,
};
use cardanowall::seed_derive::{
    derive_ed25519_keypair, derive_mlkem768x25519_keypair, derive_x25519_keypair, signer_from_seed,
};
use serde_json::json;

use super::stub_gateway::{read_request, CapturedRequest};

/// The block the stub puts every transaction's depth against.
pub const TIP: u64 = 5000;
pub const BLOCK_TIME: u64 = 1_700_000_000;
pub const BLOCK_SLOT: u64 = 1500;

/// An Arweave transaction id made of one character.
pub fn txid(fill: char) -> String {
    std::iter::repeat_n(fill, 43).collect()
}

/// The `ar://` URI of [`txid`].
pub fn ar(fill: char) -> String {
    format!("ar://{}", txid(fill))
}

/// A plain item that commits to `content` and lists `uris`.
pub fn item_of(content: &[u8], uris: &[String]) -> ItemEntry {
    ItemEntry {
        hashes: vec![("sha2-256".to_string(), sha256(content).to_vec())],
        uris: (!uris.is_empty()).then(|| uris.to_vec()),
        enc: None,
    }
}

pub fn record_of(items: Vec<ItemEntry>) -> PoeRecord {
    PoeRecord {
        v: 1,
        items: Some(items),
        ..PoeRecord::default()
    }
}

/// `record` with the signature of the identity `seed` gives added to it.
pub fn signed_by(mut record: PoeRecord, seed: &[u8; 32]) -> PoeRecord {
    let options = EncodeRecordOptions::default();
    let signer = signer_from_seed(seed).expect("a signer");
    let public_key = signer.signer_pubkey();
    let prepared =
        prepare_sig_structure(&record, &public_key, &options).expect("the bytes to sign");
    let signature = signer
        .sign(&prepared.sig_structure_bytes)
        .expect("the signature");
    let assembled =
        assemble_cose_sign1(&record, &public_key, &signature, &options).expect("the signature");
    record
        .sigs
        .get_or_insert_with(Vec::new)
        .push(assembled.sig_entry);
    record
}

/// `record` with a signature entry that names the COSE algorithm `alg` in
/// its protected header: -8 is the one a Label 309 verifier checks.
pub fn signed_with_alg(mut record: PoeRecord, seed: &[u8; 32], alg: i64) -> PoeRecord {
    let identity = derive_ed25519_keypair(seed).expect("a key pair");
    let body = encode_record_body_for_signing(&record, &EncodeRecordOptions::default())
        .expect("the signed body");
    let protected = CoseHeader::new()
        .with_int(1, CborValue::int(alg))
        .with_int(4, CborValue::bytes(identity.public_key.to_vec()));
    let cose_sign1 = cose_sign1_label309_build(
        &protected,
        &CoseHeader::new(),
        &body,
        Label309Signer::Seed(&identity.secret_key),
    )
    .expect("a signature");
    record.sigs.get_or_insert_with(Vec::new).push(SigEntry {
        cose_sign1,
        cose_key: None,
    });
    record
}

/// Which network the address of a wallet signature belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundTo {
    Mainnet,
    Preprod,
}

/// A record with signatures of the wallet path: each carries its key inline
/// and, in its protected header, the stake address of that key on one
/// network. A verifier accepts such a signature in a transaction of that
/// network only.
///
/// The signatures are two `wallet-cose` vectors of the conformance corpus of
/// the standard, which sign exactly this record: one bound to a mainnet
/// address and one to a preprod address.
pub fn wallet_signed_record(bound_to: &[BoundTo]) -> PoeRecord {
    const MAINNET: (&str, &str) = (
        "84582aa201276761646472657373581de1c0ac267123489cbb1f305efc17ecbc96fb19db0abf85058b24f650\
         0aa0f6584059f11c21790a35c5d30e73cfaed5baa3239f51462f707e6749a571f350c978089bb7567e788d1f\
         ee8b0b9e970d1420146d0eb312955857c9662a4da731132e03",
        "a401010327200621582068e1eaa6c138b5927a6a75e8e3a5f2a884fe5bc5f28a775ff925bab89c07ff8f",
    );
    const PREPROD: (&str, &str) = (
        "84582aa201276761646472657373581de0d4fe4d2a20960211044655c7089759eeb550424e699a69301e1829\
         2ca0f65840aaa1eeb73bfecb1341f3ac3572b16eb824f6b477ec11609bb6ce0c4e387ec7264597eb5cffc721\
         93e16519d89aeec7232e51a5701ed8c0983fe9a2b702c14d05",
        "a401010327200621582081264d83053b9f93679589f1b89d7a45fa699d832600f225ddb2a13345ef7817",
    );
    let sigs = bound_to
        .iter()
        .map(|network| {
            let (cose_sign1, cose_key) = match network {
                BoundTo::Mainnet => MAINNET,
                BoundTo::Preprod => PREPROD,
            };
            SigEntry {
                cose_sign1: hex::decode(cose_sign1).expect("hex"),
                cose_key: Some(hex::decode(cose_key).expect("hex")),
            }
        })
        .collect();
    PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), vec![0u8; 32])],
            uris: None,
            enc: None,
        }]),
        sigs: Some(sigs),
        ..PoeRecord::default()
    }
}

/// The canonical bytes of a record.
pub fn body_of(record: &PoeRecord) -> Vec<u8> {
    encode_poe_record(record, &EncodeRecordOptions::default()).expect("the record encodes")
}

/// A transaction that carries `record_body` under label 309, and its hash.
/// `salt` goes into the fee, so that two transactions with one record differ.
pub fn tx_carrying(record_body: &[u8], salt: u64) -> (String, Vec<u8>) {
    let chunks = CborValue::Array(
        record_body
            .chunks(64)
            .map(|chunk| CborValue::Bytes(chunk.to_vec()))
            .collect(),
    );
    let aux = CborValue::Map(vec![(CborValue::Unsigned(309), chunks)]);
    let aux_bytes = encode_canonical_cbor(&aux).expect("the auxiliary data encodes");
    let body = CborValue::Map(vec![
        (CborValue::Unsigned(2), CborValue::Unsigned(170_000 + salt)),
        (
            CborValue::Unsigned(7),
            CborValue::Bytes(blake2b256(&aux_bytes).to_vec()),
        ),
    ]);
    let body_bytes = encode_canonical_cbor(&body).expect("the body encodes");
    let tx_hash = hex::encode(blake2b256(&body_bytes));

    let mut tx: Vec<u8> = vec![0x84];
    tx.extend_from_slice(&body_bytes);
    tx.push(0xa0); // an empty witness set
    tx.push(0xf5); // is_valid
    tx.extend_from_slice(&aux_bytes);
    (tx_hash, tx)
}

/// Standard base64 with padding: how a records feed carries the bytes of a
/// record.
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let at = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let group = (at(0) << 16) | (at(1) << 8) | at(2);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(ALPHABET[((group >> shift) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A sealed item and the ciphertext its URIs should lead to.
pub struct Sealed {
    pub item: ItemEntry,
    pub ciphertext: Vec<u8>,
}

fn hashes_of(content: &[u8]) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([("sha2-256".to_string(), sha256(content).to_vec())])
}

fn sealed_with(
    content: &[u8],
    uris: &[String],
    enc: EncryptionEnvelope,
    ciphertext: Vec<u8>,
) -> Sealed {
    Sealed {
        item: ItemEntry {
            hashes: hashes_of(content).into_iter().collect(),
            uris: (!uris.is_empty()).then(|| uris.to_vec()),
            enc: Some(enc),
        },
        ciphertext,
    }
}

/// The X25519 public key of the identity a seed gives.
pub fn recipient_of_seed(seed: &[u8; 32]) -> Vec<u8> {
    derive_x25519_keypair(seed)
        .expect("a keypair")
        .public_key
        .to_vec()
}

/// The X-Wing public key of the identity a seed gives.
pub fn hybrid_recipient_of_seed(seed: &[u8; 32]) -> Vec<u8> {
    derive_mlkem768x25519_keypair(seed)
        .expect("a keypair")
        .public_key
        .to_vec()
}

/// Seal `plaintext` to the X-Wing public keys `recipients`.
pub fn seal_to_hybrid_keys(plaintext: &[u8], recipients: &[Vec<u8>], uris: &[String]) -> Sealed {
    let sealed = ecies_sealed_poe_wrap(WrapArgs {
        plaintext,
        hashes: &hashes_of(plaintext),
        recipient_public_keys: recipients,
        kem: SealedKem::Mlkem768X25519,
    })
    .expect("the seal");
    let SealedSlots::Mlkem768X25519(slots) = &sealed.envelope.slots else {
        panic!("an X-Wing seal has X-Wing slots");
    };
    let enc = EncryptionEnvelope::Scheme1(EncScheme1 {
        scheme: 1,
        aead: sealed.envelope.aead.clone(),
        nonce: sealed.envelope.nonce.clone(),
        kem: Some(sealed.envelope.kem.clone()),
        slots: Some(
            slots
                .iter()
                .map(|slot| Slot {
                    epk: None,
                    kem_ct: Some(slot.kem_ct.clone()),
                    wrap: Some(slot.wrap.clone()),
                })
                .collect(),
        ),
        slots_mac: Some(sealed.envelope.slots_mac.clone()),
        passphrase: None,
    });
    sealed_with(plaintext, uris, enc, sealed.ciphertext)
}

/// Seal `plaintext` to the X25519 public keys `recipients`.
pub fn seal_to_keys(plaintext: &[u8], recipients: &[Vec<u8>], uris: &[String]) -> Sealed {
    let sealed = ecies_sealed_poe_wrap(WrapArgs {
        plaintext,
        hashes: &hashes_of(plaintext),
        recipient_public_keys: recipients,
        kem: SealedKem::X25519,
    })
    .expect("the seal");
    let SealedSlots::X25519(slots) = &sealed.envelope.slots else {
        panic!("an X25519 seal has X25519 slots");
    };
    let enc = EncryptionEnvelope::Scheme1(EncScheme1 {
        scheme: 1,
        aead: sealed.envelope.aead.clone(),
        nonce: sealed.envelope.nonce.clone(),
        kem: Some(sealed.envelope.kem.clone()),
        slots: Some(
            slots
                .iter()
                .map(|slot| Slot {
                    epk: Some(slot.epk.clone()),
                    kem_ct: None,
                    wrap: Some(slot.wrap.clone()),
                })
                .collect(),
        ),
        slots_mac: Some(sealed.envelope.slots_mac.clone()),
        passphrase: None,
    });
    sealed_with(plaintext, uris, enc, sealed.ciphertext)
}

/// Seal `plaintext` to a passphrase, with the least work the profile allows.
pub fn seal_to_passphrase(plaintext: &[u8], passphrase: &str, uris: &[String]) -> Sealed {
    let sealed = passphrase_sealed_poe_seal(PassphraseSealArgs {
        plaintext,
        hashes: &hashes_of(plaintext),
        passphrase,
        params: Some(PassphraseParams {
            m: 65536,
            t: 3,
            p: 1,
        }),
    })
    .expect("the seal");
    let kdf = &sealed.envelope.passphrase;
    let enc = EncryptionEnvelope::Scheme1(EncScheme1 {
        scheme: 1,
        aead: sealed.envelope.aead.clone(),
        nonce: sealed.envelope.nonce.clone(),
        kem: None,
        slots: None,
        slots_mac: None,
        passphrase: Some(PassphraseBlock {
            alg: kdf.alg.clone(),
            salt: kdf.salt.clone(),
            params: vec![
                ("m".to_string(), kdf.params.m),
                ("t".to_string(), kdf.params.t),
                ("p".to_string(), kdf.params.p),
            ],
        }),
    });
    sealed_with(plaintext, uris, enc, sealed.blob)
}

#[derive(Default)]
struct ChainState {
    /// Transaction hash to (bytes, block height).
    txs: BTreeMap<String, (Vec<u8>, u64)>,
    /// Request path to the bytes served there.
    content: BTreeMap<String, Vec<u8>>,
    explorer_down: bool,
}

/// The running stub. One address is both the explorer and the storage
/// gateway: `--cardano-gateway`, `--arweave-gateway` and `--ipfs-gateway`
/// all take [`StubChain::url`].
pub struct StubChain {
    port: u16,
    state: Arc<Mutex<ChainState>>,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl StubChain {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub chain");
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(ChainState::default()));
        let requests: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let (served, log) = (Arc::clone(&state), Arc::clone(&requests));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let (served, log) = (Arc::clone(&served), Arc::clone(&log));
                std::thread::spawn(move || handle(stream, &served, &log));
            }
        });
        Self {
            port,
            state,
            requests,
        }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Put a transaction on the chain, `depth` blocks deep.
    pub fn add_tx(&self, tx_hash: &str, tx: &[u8], depth: u64) {
        self.state
            .lock()
            .unwrap()
            .txs
            .insert(tx_hash.to_string(), (tx.to_vec(), TIP - depth + 1));
    }

    /// Put a record on the chain in a transaction of its own, and return the
    /// hash of that transaction.
    pub fn add_record(&self, record: &PoeRecord, depth: u64) -> String {
        let (tx_hash, tx) = tx_carrying(&body_of(record), 0);
        self.add_tx(&tx_hash, &tx, depth);
        tx_hash
    }

    /// Serve `bytes` at the Arweave transaction id [`txid`]`(fill)`.
    pub fn serve_ar(&self, fill: char, bytes: &[u8]) {
        self.serve(&format!("/{}", txid(fill)), bytes);
    }

    /// Serve `bytes` at a request path.
    pub fn serve(&self, path: &str, bytes: &[u8]) {
        self.state
            .lock()
            .unwrap()
            .content
            .insert(path.to_string(), bytes.to_vec());
    }

    /// Make every explorer request fail from now on.
    pub fn take_explorer_down(&self) {
        self.state.lock().unwrap().explorer_down = true;
    }

    pub fn requests(&self) -> Vec<CapturedRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// The requests to an explorer endpoint (`tx_cbor`, `tx_info`, `tip`).
    pub fn explorer_requests(&self, endpoint: &str) -> Vec<CapturedRequest> {
        self.requests()
            .into_iter()
            .filter(|r| r.path == format!("/{endpoint}"))
            .collect()
    }

    /// The requests for content: everything that is not an explorer call.
    pub fn content_requests(&self) -> Vec<CapturedRequest> {
        self.requests()
            .into_iter()
            .filter(|r| !matches!(r.path.as_str(), "/tx_cbor" | "/tx_info" | "/tip"))
            .collect()
    }
}

fn respond(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} Scripted\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle(
    stream: TcpStream,
    state: &Arc<Mutex<ChainState>>,
    log: &Arc<Mutex<Vec<CapturedRequest>>>,
) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let Some(request) = read_request(&mut reader) else {
        return;
    };
    log.lock().unwrap().push(request.clone());
    let mut stream = stream;
    let state = state.lock().unwrap();
    let explorer_call = matches!(request.path.as_str(), "/tx_cbor" | "/tx_info" | "/tip");
    if explorer_call && state.explorer_down {
        respond(&mut stream, 503, "application/json", b"{}");
        return;
    }
    let asked_for = || -> Option<(String, &(Vec<u8>, u64))> {
        let body: serde_json::Value = serde_json::from_slice(&request.body).ok()?;
        let tx_hash = body["_tx_hashes"][0].as_str()?.to_string();
        let found = state.txs.get(&tx_hash)?;
        Some((tx_hash, found))
    };
    let answer = match request.path.as_str() {
        "/tx_cbor" => match asked_for() {
            Some((tx_hash, (tx, _))) => json!([{ "tx_hash": tx_hash, "cbor": hex::encode(tx) }]),
            None => json!([]),
        },
        "/tx_info" => match asked_for() {
            Some((tx_hash, (_, block_height))) => json!([{
                "tx_hash": tx_hash,
                "tx_timestamp": BLOCK_TIME,
                "absolute_slot": BLOCK_SLOT,
                "block_height": block_height,
            }]),
            None => json!([]),
        },
        "/tip" => json!([{ "block_height": TIP }]),
        path => {
            match state.content.get(path) {
                Some(bytes) => respond(&mut stream, 200, "application/octet-stream", bytes),
                None => respond(&mut stream, 404, "text/plain", b"not found"),
            }
            return;
        }
    };
    respond(
        &mut stream,
        200,
        "application/json",
        answer.to_string().as_bytes(),
    );
}
