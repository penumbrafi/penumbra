//! Tests of the reference signer, and the generator of the files under `vectors/`.
//!
//! `ZPQ_BLESS=1 cargo test` rewrites those files from the reference signer. Without it the
//! test fails if they differ.
use crate::hash::{
    fold_path, inner_hash, message_digest, message_hash, Hashes, MessageWithContext,
    PersonalizedBlake2b512, Position, Reader,
};
use crate::params::{
    DIGEST_PERSONALIZATION, FORS_PROOF_BYTES, FORS_TREES, HEIGHTS, LIVE_HEIGHTS, MAX_CONTEXT_BYTES,
    MESSAGE_PERSONALIZATION, N, PARAMETER_BLOCK, PRUNED_NODE_PERSONALIZATION, PRUNED_POSITION_BITS,
    PUBLIC_KEY_BYTES, RANDOMIZER_PERSONALIZATION, SIGNATURE_BYTES, WOTS_BYTES, WOTS_CHAINS,
    WOTS_COUNTER_BYTES, WOTS_DIGIT_SUM,
};
use crate::sign::derive_secrets;
use crate::{fors, is_canonical, verify, wots, Error, KeyMode, SigningKey};
use blake2::{digest::Mac, Blake2bMac512};
use blake2::{Blake2b512, Blake2s256, Digest};
use core::cell::Cell;
use sha2::Sha256;
use std::{
    collections::BTreeSet,
    env, format, fs,
    path::PathBuf,
    string::{String, ToString},
    sync::OnceLock,
    vec,
    vec::Vec,
};

#[derive(Clone, Copy)]
struct KeyInputs {
    secret: [u8; 2 * N],
    pk_seed: [u8; N],
}

const ZERO_INPUTS: KeyInputs = KeyInputs {
    secret: [0; 2 * N],
    pk_seed: [0; N],
};

/// The Ledger fixtures restart the byte counter for each 20-byte block.
fn ledger_inputs(number: u32, roles: [u8; 3]) -> KeyInputs {
    let counter = number.to_le_bytes();
    let byte = |role: u8, i: usize| role ^ counter[i % 4] ^ (i as u8).wrapping_mul(29);
    KeyInputs {
        secret: core::array::from_fn(|i| byte(roles[i / N], i % N)),
        pk_seed: core::array::from_fn(|i| byte(roles[2], i)),
    }
}

fn fixture_inputs(key_number: u32) -> KeyInputs {
    ledger_inputs(key_number, [5, 6, 7].map(|role| role ^ 0xc0))
}

/// The numbered message the firmware signs.
fn fixture_message(number: u32) -> Vec<u8> {
    let mut message = b"ZPQ-B2SB-160 fixture message no.".to_vec();
    message.extend(number.to_be_bytes());
    message
}

fn counting_inputs() -> KeyInputs {
    KeyInputs {
        secret: core::array::from_fn(|i| i as u8),
        pk_seed: core::array::from_fn(|i| (2 * N + i) as u8),
    }
}

/// The inputs of the regular key that signs a transaction digest as Zcash does.
fn zcash_regular_inputs() -> KeyInputs {
    KeyInputs {
        secret: core::array::from_fn(|i| 0xff - i as u8),
        pk_seed: core::array::from_fn(|i| 0x5a ^ i as u8),
    }
}

/// The inputs of the custody key that signs a transaction digest as Zcash does.
fn zcash_custody_inputs() -> KeyInputs {
    KeyInputs {
        secret: core::array::from_fn(|i| 0x3c ^ (i as u8).wrapping_mul(7)),
        pk_seed: core::array::from_fn(|i| 0xa5 ^ (i as u8).wrapping_mul(13)),
    }
}

/// The context under which Zcash signs a transparent input.
const ZCASH_CONTEXT: &[u8] = b"ZcashT";

/// A stand-in for the 32-byte transaction digest that Zcash passes as the message.
fn transaction_digest() -> Vec<u8> {
    (0..32).map(|i| 0xd0 ^ (i * 5) as u8).collect()
}

fn key(mut inputs: KeyInputs) -> SigningKey {
    SigningKey::from_seed(KeyMode::Regular, &mut inputs.secret, inputs.pk_seed)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone)]
struct Case {
    name: &'static str,
    comment: &'static str,
    valid: bool,
    /// The mode of the key that signed. Every invalid case uses a regular key.
    mode: KeyMode,
    public_key: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
    /// Present when the signature is the reference signer's honest output.
    inputs: Option<KeyInputs>,
}

/// The values a verifier computes on the way to the root, for debugging an implementation.
/// Computing them enforces neither the grinding rule nor the digit sum.
struct Trace {
    fors_leaves: [u32; FORS_TREES],
    hypertree_index: u32,
    fors_public_key: [u8; N],
    /// The counter of each layer's one-time signature, bottom layer first.
    counters: [u32; HEIGHTS.len()],
    /// The sum of the digits that each counter gives.
    digit_sums: [u32; HEIGHTS.len()],
    leading_zero: [bool; HEIGHTS.len()],
    omitted_siblings: Vec<String>,
    layer_roots: [[u8; N]; HEIGHTS.len()],
}

fn trace(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Trace {
    let hashes = Hashes::new(public_key[..N].try_into().unwrap());
    let mut signature = Reader(signature);
    let message_with_context = MessageWithContext::new(context, message).unwrap();
    let digest = message_digest(&signature.node(), public_key, message_with_context);
    let fors_public_key = fors::public_key_from_signature(&hashes, &digest, &mut signature);
    let mut signed = fors_public_key;
    let mut index = digest.index;
    let mut counters = [0; HEIGHTS.len()];
    let mut leading_zero = [false; HEIGHTS.len()];
    let mut omitted_siblings = Vec::new();
    let mut digit_sums = [0; HEIGHTS.len()];
    let layer_roots = core::array::from_fn(|layer| {
        let key = Position::new(layer, index);
        let counter = signature.take(WOTS_COUNTER_BYTES);
        let (clear, digits) = wots::digits(&hashes, key, &signed, counter);
        leading_zero[layer] = clear;
        counters[layer] = u32::from_be_bytes(counter.try_into().unwrap());
        digit_sums[layer] = wots::digit_sum(&digits);
        let leaf = wots::public_key_from_digits(&hashes, key, &digits, &mut signature);
        let path = signature.take(HEIGHTS[layer] * N);
        let live_height = LIVE_HEIGHTS[layer];
        omitted_siblings.extend(path[live_height * N..].chunks_exact(N).map(hex));
        signed = fold_path(&hashes, leaf, key.leaf, path, |height, index| {
            key.tree_node(height, index)
        });
        index = key.tree;
        signed
    });
    Trace {
        fors_leaves: digest.fors_leaves,
        hypertree_index: digest.index,
        fors_public_key,
        counters,
        digit_sums,
        leading_zero,
        omitted_siblings,
        layer_roots,
    }
}

/// Names of the cases that break the digit-sum rule, by hypertree layer.
const DIGIT_SUM_CASES: [&str; HEIGHTS.len()] = [
    "digit-sum-wrong-in-layer-0",
    "digit-sum-wrong-in-layer-1",
    "digit-sum-wrong-in-layer-2",
];

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut honest = |name, comment, inputs: KeyInputs, message: Vec<u8>, context: Vec<u8>| {
        let key = key(inputs);
        let signature = key.sign(&message, &context).unwrap().to_vec();
        cases.push(Case {
            name,
            comment,
            valid: true,
            mode: KeyMode::Regular,
            public_key: key.public_key().to_vec(),
            message,
            context,
            signature,
            inputs: Some(inputs),
        });
    };
    honest(
        "fixture-key-message-130",
        "The first message of the Ledger research firmware, also stored as 130.sig.",
        fixture_inputs(0),
        fixture_message(130),
        Vec::new(),
    );
    honest(
        "empty-message",
        "A message of no bytes.",
        counting_inputs(),
        Vec::new(),
        Vec::new(),
    );
    honest(
        "32-byte-message",
        "A message the size of a transaction digest.",
        counting_inputs(),
        (0..32).collect(),
        Vec::new(),
    );
    honest(
        "32-byte-message-with-context",
        "The message of 32-byte-message under a 15-byte context.",
        counting_inputs(),
        (0..32).collect(),
        b"Bonsai test ctx".to_vec(),
    );
    honest(
        "longest-context",
        "An empty message under a context of 255 bytes, the longest allowed.",
        counting_inputs(),
        Vec::new(),
        longest_context(),
    );
    honest(
        "long-message",
        "A 300-byte message under all-zero seeds.",
        ZERO_INPUTS,
        (0..300).map(|i| (i * 7 % 256) as u8).collect(),
        Vec::new(),
    );
    honest(
        ZCASH_REGULAR_CASE,
        "A regular key signs a 32-byte digest under the context ZcashT, as Zcash signs a \
         transparent input.",
        zcash_regular_inputs(),
        transaction_digest(),
        ZCASH_CONTEXT.to_vec(),
    );

    let inputs = counting_inputs();
    let signer = key(inputs);
    let public_key = signer.public_key().to_vec();
    let message: Vec<u8> = (0..32).collect();
    let signature = signer.sign(&message, &[]).unwrap().to_vec();
    let mut invalid_in =
        |name, comment, public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]| {
            cases.push(Case {
                name,
                comment,
                valid: false,
                mode: KeyMode::Regular,
                public_key: public_key.to_vec(),
                message: message.to_vec(),
                context: context.to_vec(),
                signature: signature.to_vec(),
                inputs: None,
            });
        };
    // Most invalid cases use the empty context.
    let mut invalid = |name, comment, public_key: &[u8], message: &[u8], signature: &[u8]| {
        invalid_in(name, comment, public_key, message, &[], signature)
    };

    invalid(
        "signature-for-another-message",
        "A valid signature of a different message under the same key.",
        &public_key,
        &message,
        &signer.sign(b"another message", &[]).unwrap(),
    );
    for (layer, name) in DIGIT_SUM_CASES.into_iter().enumerate() {
        invalid(
            name,
            "Signed with a counter whose digits do not add up to 232 in one hypertree layer \
             (0 is the bottom layer). Every hash in the signature is consistent and it \
             recovers the right root, so only the digit-sum rule rejects it.",
            &public_key,
            &message,
            &signer.sign_with(&message, &[], |at, clear, sum| {
                clear && ((sum == WOTS_DIGIT_SUM) != (at == layer))
            }),
        );
    }

    for (layer, name) in ["high-bit-bottom", "high-bit-middle", "high-bit-top"]
        .into_iter()
        .enumerate()
    {
        invalid(
            name,
            "All digits sum to 232, but the leading digest bit is set in this layer.",
            &public_key,
            &message,
            &signer.sign_with(&message, &[], |at, clear, sum| {
                sum == WOTS_DIGIT_SUM && (clear != (at == layer))
            }),
        );
    }

    let first_wots = N + FORS_TREES * FORS_PROOF_BYTES;
    let flips = [
        (
            "randomizer-changed",
            "One bit of the randomizer changed.",
            0,
        ),
        (
            "fors-secret-changed",
            "One bit of the first FORS secret changed.",
            N,
        ),
        (
            "fors-path-changed",
            "One bit of the first FORS sibling changed.",
            2 * N,
        ),
        (
            "one-time-counter-changed",
            "One bit of the bottom layer's counter changed.",
            first_wots + WOTS_COUNTER_BYTES - 1,
        ),
        (
            "one-time-signature-changed",
            "One bit of the first chain value of the bottom layer changed.",
            first_wots + WOTS_COUNTER_BYTES,
        ),
        (
            "hypertree-path-changed",
            "One bit of the first hypertree sibling changed.",
            first_wots + WOTS_BYTES,
        ),
        (
            "pruned-sibling-changed",
            "One bit of the last byte, in the last omitted sibling of the top authentication \
             path, changed.",
            SIGNATURE_BYTES - 1,
        ),
    ];
    for (name, comment, position) in flips {
        let mut changed = signature.clone();
        changed[position] ^= 1;
        invalid(name, comment, &public_key, &message, &changed);
    }

    let mut other_message = message.clone();
    other_message[31] ^= 1;
    invalid(
        "message-changed",
        "A valid signature checked against a message that differs in one bit.",
        &public_key,
        &other_message,
        &signature,
    );
    invalid(
        "signature-one-byte-short",
        "A valid signature without its last byte.",
        &public_key,
        &message,
        &signature[..SIGNATURE_BYTES - 1],
    );
    let mut long = signature.clone();
    long.push(0);
    invalid(
        "signature-one-byte-long",
        "A valid signature followed by one extra byte.",
        &public_key,
        &message,
        &long,
    );
    for (name, comment, position) in [
        (
            "public-seed-changed",
            "One bit of the public seed changed.",
            0,
        ),
        (
            "public-root-changed",
            "One bit of the public root changed.",
            PUBLIC_KEY_BYTES - 1,
        ),
    ] {
        let mut changed = public_key.clone();
        changed[position] ^= 1;
        invalid(name, comment, &changed, &message, &signature);
    }
    invalid(
        "public-key-one-byte-short",
        "A valid signature checked against a public key without its last byte.",
        &public_key[..PUBLIC_KEY_BYTES - 1],
        &message,
        &signature,
    );
    invalid(
        "another-key",
        "A valid signature checked against the public key of the all-zero seeds.",
        &key(ZERO_INPUTS).public_key(),
        &message,
        &signature,
    );

    // The encoding 0 || len(ctx) || ctx || M must keep every context apart from every other.
    invalid_in(
        "context-added",
        "A valid signature of 32-byte-message, made under the empty context, checked under a \
         context of one zero byte.",
        &public_key,
        &message,
        &[0],
        &signature,
    );
    let context = b"Bonsai test ctx";
    let with_context = signer.sign(&message, context).unwrap();
    invalid_in(
        "context-dropped",
        "The signature of 32-byte-message-with-context, checked under the empty context.",
        &public_key,
        &message,
        &[],
        &with_context,
    );
    invalid_in(
        "context-moved-into-message",
        "The signature of 32-byte-message-with-context, checked with the context moved to the \
         front of the message and an empty context.",
        &public_key,
        &[&context[..], &message].concat(),
        &[],
        &with_context,
    );
    invalid_in(
        "context-too-long",
        "A signature of the empty message under the first 255 context bytes of \
         longest-context, checked under 256 bytes. No context over 255 bytes is valid.",
        &public_key,
        &[],
        &[&longest_context()[..], &[0]].concat(),
        &signer.sign(&[], &longest_context()).unwrap(),
    );

    // Pass over the smallest qualifying counter in the bottom layer and take the next one.
    let passed_over = Cell::new(false);
    let second_counter = signer.sign_with(&message, &[], |at, clear, sum| {
        clear && sum == WOTS_DIGIT_SUM && (at != 0 || passed_over.replace(true))
    });
    cases.push(Case {
        name: SECOND_COUNTER_CASE,
        comment: "Valid, and verifiers must accept it. Same key and message as \
                  32-byte-message, but the bottom layer uses the second qualifying counter \
                  instead of the smallest. Signers must never produce this: together with \
                  32-byte-message it deliberately releases a second digit set from one \
                  one-time key of a public test key.",
        valid: true,
        mode: KeyMode::Regular,
        public_key,
        message,
        context: Vec::new(),
        signature: second_counter.to_vec(),
        inputs: None,
    });
    cases
}

/// A context of the longest allowed length.
fn longest_context() -> Vec<u8> {
    (0..MAX_CONTEXT_BYTES)
        .map(|i| (i * 11 % 256) as u8)
        .collect()
}

/// The valid case whose bottom layer uses a counter other than the smallest.
const SECOND_COUNTER_CASE: &str = "second-counter-in-layer-0";

/// For each layer, whether the signature's counter is the smallest that gives a zero leading
/// bit and the required digit sum for the node signed there.
fn smallest_counters(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> [bool; HEIGHTS.len()] {
    let trace = trace(public_key, message, context, signature);
    let hashes = Hashes::new(public_key[..N].try_into().unwrap());
    let mut index = trace.hypertree_index;
    core::array::from_fn(|layer| {
        let key = Position::new(layer, index);
        index = key.tree;
        let signed = match layer {
            0 => trace.fors_public_key,
            _ => trace.layer_roots[layer - 1],
        };
        let qualifies = |counter: u32| {
            let (clear, digits) = wots::digits(&hashes, key, &signed, &counter.to_be_bytes());
            clear && wots::digit_sum(&digits) == WOTS_DIGIT_SUM
        };
        let counter = trace.counters[layer];
        qualifies(counter) && !(0..counter).any(qualifies)
    })
}

/// The randomizer for one counter, with the BLAKE2b message laid out as the specification gives it:
/// the public seed, a zero byte, the context length, the context, the message, then the counter,
/// keyed by SK.prf and personalized with `ZPQRNDv1`.
fn randomizer_for(
    sk_prf: &[u8; N],
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    counter: u32,
) -> [u8; N] {
    let mut transcript = public_key[..N].to_vec();
    transcript.extend([0, u8::try_from(context.len()).unwrap()]);
    transcript.extend(context);
    transcript.extend(message);
    transcript.extend(counter.to_be_bytes());
    assert_eq!(transcript.len(), 26 + context.len() + message.len());
    let mut mac =
        Blake2bMac512::new_with_salt_and_personal(sk_prf, &[], b"ZPQRNDv1\0\0\0\0\0\0\0\0")
            .unwrap();
    mac.update(&transcript);
    mac.finalize().into_bytes()[..N].try_into().unwrap()
}

/// The counter that produced an honest signature's randomizer, found by trying counters upward
/// from zero with the key's SK.prf.
fn randomizer_counter(case: &Case) -> u32 {
    let secret = case.inputs.expect("an honest case").secret;
    let (_, sk_prf) = derive_secrets(&secret, case.mode);
    (0..1 << 20)
        .find(|&counter| {
            randomizer_for(
                &sk_prf,
                &case.public_key,
                &case.message,
                &case.context,
                counter,
            ) == case.signature[..N]
        })
        .expect("the randomizer comes from a counter below 2^20")
}

/// The names of the cases that sign a transaction digest under `ZcashT`.
const ZCASH_REGULAR_CASE: &str = "zcash-digest-regular";
const ZCASH_CUSTODY_CASE: &str = "zcash-digest-custody";

/// The custody case built from the same inputs, message and context as `32-byte-message`.
const MODE_CASE: &str = "custody-same-inputs-as-32-byte-message";

/// An honest custody signature, checked against the verifier.
fn custody_case(
    name: &'static str,
    comment: &'static str,
    signer: &SigningKey,
    inputs: KeyInputs,
    message: Vec<u8>,
    context: Vec<u8>,
) -> Case {
    let public_key = signer.public_key();
    let signature = signer.sign(&message, &context).unwrap();
    assert!(
        verify(&public_key, &message, &context, &signature),
        "{name}"
    );
    Case {
        name,
        comment,
        valid: true,
        mode: KeyMode::Custody,
        public_key: public_key.to_vec(),
        message,
        context,
        signature: signature.to_vec(),
        inputs: Some(inputs),
    }
}

/// The custody cases, built once per test run because each custody key builds 65,536 leaves.
fn custody_cases() -> Vec<Case> {
    static CASES: OnceLock<Vec<Case>> = OnceLock::new();
    CASES.get_or_init(build_custody_cases).clone()
}

/// The custody cases, from two custody keys. The first key's setup runs once with the default
/// number of workers and once on one thread, and both builds must sign identically.
fn build_custody_cases() -> Vec<Case> {
    let inputs = counting_inputs();
    let custody = SigningKey::from_seed(KeyMode::Custody, &mut { inputs.secret }, inputs.pk_seed);
    assert_eq!(custody.mode(), KeyMode::Custody);
    let public_key = custody.public_key();
    let high_message = (0u32..)
        .map(fixture_message)
        .find(|message| {
            let signature = custody.sign(message, &[]).unwrap();
            trace(&public_key, message, &[], &signature).hypertree_index >= 1 << 31
        })
        .unwrap();
    let mut secret = inputs.secret;
    let (serial, _) = SigningKey::build(
        KeyMode::Custody,
        &mut secret,
        inputs.pk_seed,
        || 1,
        crate::trace::Stopwatch::off,
    );
    assert_eq!(serial.public_key(), public_key);
    assert_eq!(
        serial.sign(&high_message, &[]),
        custody.sign(&high_message, &[])
    );

    let zcash_inputs = zcash_custody_inputs();
    let zcash = SigningKey::from_seed(
        KeyMode::Custody,
        &mut { zcash_inputs.secret },
        zcash_inputs.pk_seed,
    );
    vec![
        custody_case(
            "custody-high-position",
            "Full top tree, position bit 31 set.",
            &custody,
            inputs,
            high_message,
            Vec::new(),
        ),
        custody_case(
            MODE_CASE,
            "The secret, public seed, message and context of 32-byte-message, signed by a \
             custody key. Key derivation binds the mode, so the public seed matches \
             32-byte-message but the public root and the signature differ.",
            &custody,
            inputs,
            (0..32).collect(),
            Vec::new(),
        ),
        custody_case(
            ZCASH_CUSTODY_CASE,
            "A custody key signs a 32-byte digest under the context ZcashT, as Zcash signs a \
             transparent input.",
            &zcash,
            zcash_inputs,
            transaction_digest(),
            ZCASH_CONTEXT.to_vec(),
        ),
    ]
}

fn json(cases: &[Case]) -> String {
    let mut out = String::from("{\n  \"scheme\": \"ZPQ-B2SB-160\",\n");
    out += &format!("  \"public_key_bytes\": {PUBLIC_KEY_BYTES},\n");
    out += &format!("  \"signature_bytes\": {SIGNATURE_BYTES},\n");
    out += &format!("  \"parameter_block\": \"{}\",\n", hex(&PARAMETER_BLOCK));
    out += &format!(
        "  \"parameter_block_blake2b\": \"{}\",\n  \"cases\": [\n",
        hex(&Blake2b512::digest(PARAMETER_BLOCK))
    );
    for (number, case) in cases.iter().enumerate() {
        let mut fields = vec![
            ("name", format!("\"{}\"", case.name)),
            ("comment", format!("\"{}\"", case.comment)),
            ("valid", case.valid.to_string()),
            ("public_key", format!("\"{}\"", hex(&case.public_key))),
            ("message", format!("\"{}\"", hex(&case.message))),
            ("context", format!("\"{}\"", hex(&case.context))),
            ("signature", format!("\"{}\"", hex(&case.signature))),
        ];
        if let Some(KeyInputs { secret, pk_seed }) = case.inputs {
            let public_key = case.public_key.as_slice().try_into().unwrap();
            let trace = trace(public_key, &case.message, &case.context, &case.signature);
            let roots: Vec<_> = trace.layer_roots.iter().map(|r| hex(r)).collect();
            let mode = case.mode;
            let custody = mode == KeyMode::Custody;
            fields.push((
                "mode",
                format!("\"{}\"", if custody { "custody" } else { "regular" }),
            ));
            if !custody {
                fields.push((
                    "omitted_siblings",
                    format!("[\"{}\"]", trace.omitted_siblings.join("\", \"")),
                ));
            }
            let (derived_sk_seed, derived_sk_prf) = derive_secrets(&secret, mode);
            fields.extend([
                ("secret", format!("\"{}\"", hex(&secret))),
                ("pk_seed", format!("\"{}\"", hex(&pk_seed))),
                (
                    "derived_sk_seed",
                    format!("\"{}\"", hex(&derived_sk_seed[..])),
                ),
                (
                    "derived_sk_prf",
                    format!("\"{}\"", hex(&derived_sk_prf[..])),
                ),
                ("randomizer_counter", randomizer_counter(case).to_string()),
                ("fors_leaves", format!("{:?}", trace.fors_leaves)),
                ("hypertree_index", trace.hypertree_index.to_string()),
                (
                    "fors_public_key",
                    format!("\"{}\"", hex(&trace.fors_public_key)),
                ),
                ("one_time_counters", format!("{:?}", trace.counters)),
                ("layer_roots", format!("[\"{}\"]", roots.join("\", \""))),
            ]);
        }
        let body: Vec<_> = fields
            .iter()
            .map(|(name, value)| format!("      \"{name}\": {value}"))
            .collect();
        let comma = if number + 1 == cases.len() { "" } else { "," };
        out += &format!("    {{\n{}\n    }}{comma}\n", body.join(",\n"));
    }
    out + "  ]\n}\n"
}

/// Every generated file under `vectors/`, by name.
fn vector_files() -> Vec<(String, Vec<u8>)> {
    let signer = key(fixture_inputs(0));
    let mut files = vec![("pk.bin".to_string(), signer.public_key().to_vec())];
    let mut sums = String::new();
    for number in 130..140 {
        let message = fixture_message(number);
        let signature = signer.sign(&message, &[]).unwrap();
        sums += &format!("{}  {number}.sig\n", hex(&Sha256::digest(signature)));
        files.push((format!("{number}.msg"), message));
        files.push((format!("{number}.sig"), signature.to_vec()));
    }
    files.push(("SHA256SUMS".to_string(), sums.into_bytes()));
    let mut cases = cases();
    cases.extend(custody_cases());
    files.push(("kat.json".to_string(), json(&cases).into_bytes()));
    files
}

#[test]
fn vectors_on_disk_are_the_reference_signer_output() {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors");
    for (name, contents) in vector_files() {
        let path = directory.join(&name);
        if env::var_os("ZPQ_BLESS").is_some() {
            fs::write(&path, &contents).unwrap();
        }
        assert!(
            fs::read(&path).ok().as_deref() == Some(contents.as_slice()),
            "vectors/{name} is stale: run `ZPQ_BLESS=1 cargo test` and review the change"
        );
    }
}

#[test]
fn cases_verify_as_labelled() {
    for case in cases() {
        assert_eq!(
            verify(
                &case.public_key,
                &case.message,
                &case.context,
                &case.signature
            ),
            case.valid,
            "{}",
            case.name
        );
    }
}

/// The cases an HSM implementation reproduces. Zcash signs a 32-byte transaction digest under
/// the context `ZcashT`, and the vectors carry one such signature from each mode. Key derivation
/// binds the mode, so one secret and public seed give a different key in each mode.
#[test]
fn hsm_cases_cover_both_modes() {
    let mut honest: Vec<Case> = cases()
        .into_iter()
        .filter(|case| case.inputs.is_some())
        .collect();
    honest.extend(custody_cases());
    let find = |name: &str| honest.iter().find(|case| case.name == name).unwrap();
    for (name, mode) in [
        (ZCASH_REGULAR_CASE, KeyMode::Regular),
        (ZCASH_CUSTODY_CASE, KeyMode::Custody),
    ] {
        let case = find(name);
        assert_eq!(case.mode, mode, "{name}");
        assert_eq!(case.message.len(), 32, "{name}");
        assert_eq!(case.context, b"ZcashT", "{name}");
    }
    let custody_keys: BTreeSet<_> = honest
        .iter()
        .filter(|case| case.mode == KeyMode::Custody)
        .map(|case| &case.public_key)
        .collect();
    assert_eq!(custody_keys.len(), 2);

    let (regular, custody) = (find("32-byte-message"), find(MODE_CASE));
    let (regular_inputs, custody_inputs) = (regular.inputs.unwrap(), custody.inputs.unwrap());
    assert_eq!(regular_inputs.secret, custody_inputs.secret);
    assert_eq!(regular_inputs.pk_seed, custody_inputs.pk_seed);
    assert_eq!(
        (&regular.message, &regular.context),
        (&custody.message, &custody.context)
    );
    assert_eq!(
        (regular.mode, custody.mode),
        (KeyMode::Regular, KeyMode::Custody)
    );
    assert_eq!(regular.public_key[..N], custody.public_key[..N]);
    assert_ne!(regular.public_key[N..], custody.public_key[N..]);
    assert!(!verify(
        &custody.public_key,
        &regular.message,
        &regular.context,
        &regular.signature
    ));
}

/// The cases built to break one rule must be right in every other respect, or a verifier
/// that skipped that rule would still reject them for another reason.
#[test]
fn each_rule_case_breaks_only_its_rule() {
    let cases = cases();
    let trace_of = |name: &str| {
        let case = cases.iter().find(|case| case.name == name).unwrap();
        assert!(!case.valid, "{name}");
        let public_key: &[u8; PUBLIC_KEY_BYTES] = case.public_key.as_slice().try_into().unwrap();
        let trace = trace(public_key, &case.message, &case.context, &case.signature);
        assert_eq!(
            trace.layer_roots[HEIGHTS.len() - 1],
            public_key[N..],
            "{name}"
        );
        trace
    };

    for (layer, name) in DIGIT_SUM_CASES.into_iter().enumerate() {
        let trace = trace_of(name);
        assert!(trace.leading_zero.iter().all(|&clear| clear));
        for (at, sum) in trace.digit_sums.into_iter().enumerate() {
            assert_eq!(sum == WOTS_DIGIT_SUM, at != layer, "{name}, layer {at}");
        }
    }
    for (layer, name) in ["high-bit-bottom", "high-bit-middle", "high-bit-top"]
        .into_iter()
        .enumerate()
    {
        let trace = trace_of(name);
        assert_eq!(trace.digit_sums, [WOTS_DIGIT_SUM; HEIGHTS.len()]);
        assert_eq!(trace.leading_zero, core::array::from_fn(|at| at != layer));
    }

    let find = |name: &str| cases.iter().find(|case| case.name == name).unwrap();
    let honest = find("32-byte-message");
    let sibling = find("pruned-sibling-changed");
    let public_key = honest.public_key.as_slice().try_into().unwrap();
    let sibling_trace = trace(public_key, &honest.message, &[], &sibling.signature);
    assert_ne!(
        sibling_trace.layer_roots[HEIGHTS.len() - 1],
        public_key[N..]
    );

    // The second-counter case differs from the honest signature of the same message only in
    // the bottom layer's counter and chain values, so it releases a second digit set from the
    // same one-time key for the same signed node.
    let bent = find(SECOND_COUNTER_CASE);
    assert!(bent.valid);
    assert_eq!(
        (&bent.public_key, &bent.message),
        (&honest.public_key, &honest.message)
    );
    let public_key: &[u8; PUBLIC_KEY_BYTES] = bent.public_key.as_slice().try_into().unwrap();
    assert_eq!(
        smallest_counters(public_key, &bent.message, &[], &bent.signature),
        [false, true, true]
    );
    let (bent_trace, honest_trace) = (
        trace(public_key, &bent.message, &[], &bent.signature),
        trace(public_key, &honest.message, &[], &honest.signature),
    );
    assert!(bent_trace.counters[0] > honest_trace.counters[0]);
    assert_eq!(bent_trace.counters[1..], honest_trace.counters[1..]);
    assert_eq!(bent_trace.fors_public_key, honest_trace.fors_public_key);
    assert_eq!(bent_trace.layer_roots, honest_trace.layer_roots);
    let differing: Vec<usize> = (0..SIGNATURE_BYTES)
        .filter(|&at| bent.signature[at] != honest.signature[at])
        .collect();
    let first_wots = N + FORS_TREES * FORS_PROOF_BYTES;
    assert!(differing
        .iter()
        .all(|&at| (first_wots..first_wots + WOTS_BYTES).contains(&at)));
}

/// A signature that is valid except for one byte of the final root. The public key is hashed
/// into the message digest, so changing a byte of the key's root alone changes every leaf the
/// signature opens; these are signed with the secret key for the changed public key instead.
/// Each byte position catches a verifier that compares only part of the root: the first byte
/// one that skips a prefix, the last one that skips a suffix, the middle one either half.
#[test]
fn a_root_that_differs_in_one_byte_is_rejected() {
    let mut signer = key(counting_inputs());
    let public_key = signer.public_key();
    let (message, context) = (b"root differs in one byte", b"ZcashT");
    for at in [0, N / 2, N - 1] {
        let mut changed = public_key;
        changed[N + at] ^= 1;
        let signature = signer.sign_as(changed, message, context);
        let trace = trace(&changed, message, context, &signature);
        assert_eq!(trace.leading_zero, [true; HEIGHTS.len()], "byte {at}");
        assert_eq!(
            trace.digit_sums,
            [WOTS_DIGIT_SUM; HEIGHTS.len()],
            "byte {at}"
        );
        let reached = trace.layer_roots[HEIGHTS.len() - 1];
        let differing: Vec<usize> = (0..N).filter(|&i| reached[i] != changed[N + i]).collect();
        assert_eq!(differing, [at], "only root byte {at} differs");
        assert!(
            !verify(&changed, message, context, &signature),
            "root byte {at}"
        );
        assert!(
            !is_canonical(&changed, message, context, &signature),
            "root byte {at}"
        );
    }
}

/// Signatures whose digits sum to one less, and one more, than the required sum in one layer,
/// and to the required sum in the others. Each is consistent everywhere else and recovers the
/// right root, so only an exact comparison of the digit sum rejects it.
#[test]
fn digit_sums_one_off_the_required_sum_are_rejected() {
    let signer = key(counting_inputs());
    let public_key = signer.public_key();
    let message: Vec<u8> = (0..32).collect();
    for layer in 0..HEIGHTS.len() {
        for wrong in [WOTS_DIGIT_SUM - 1, WOTS_DIGIT_SUM + 1] {
            let signature = signer.sign_with(&message, &[], |at, clear, sum| {
                clear && sum == if at == layer { wrong } else { WOTS_DIGIT_SUM }
            });
            let trace = trace(&public_key, &message, &[], &signature);
            assert_eq!(trace.leading_zero, [true; HEIGHTS.len()]);
            let mut sums = [WOTS_DIGIT_SUM; HEIGHTS.len()];
            sums[layer] = wrong;
            assert_eq!(trace.digit_sums, sums);
            assert_eq!(trace.layer_roots[HEIGHTS.len() - 1], public_key[N..]);
            assert!(
                !verify(&public_key, &message, &[], &signature),
                "digit sum {wrong} in layer {layer}"
            );
        }
    }
}

/// Every one-time key signs one fixed node, so it stays safe only if every signature through it
/// uses the same counter. The honest signer must emit the smallest qualifying counter.
#[test]
fn honest_signers_use_the_smallest_counter_in_every_layer() {
    let mut honest: Vec<Case> = cases()
        .into_iter()
        .filter(|case| case.inputs.is_some())
        .collect();
    honest.extend(custody_cases());
    assert!(honest.len() >= 5);
    for case in honest {
        let public_key = case.public_key.as_slice().try_into().unwrap();
        assert_eq!(
            smallest_counters(public_key, &case.message, &case.context, &case.signature),
            [true; HEIGHTS.len()],
            "{}",
            case.name
        );
        assert!(
            is_canonical(
                &case.public_key,
                &case.message,
                &case.context,
                &case.signature
            ),
            "{}",
            case.name
        );
    }
}

/// `is_canonical` accepts exactly the valid signatures whose counters are all the smallest:
/// every labelled case but the second-counter one, and no signature that takes the second
/// qualifying counter in any one layer, with or without a signing context.
#[test]
fn is_canonical_accepts_only_valid_signatures_with_the_smallest_counters() {
    for case in cases() {
        assert_eq!(
            is_canonical(
                &case.public_key,
                &case.message,
                &case.context,
                &case.signature
            ),
            case.valid && case.name != SECOND_COUNTER_CASE,
            "{}",
            case.name
        );
    }
    let signer = key(counting_inputs());
    let public_key = signer.public_key();
    let message = b"second counter";
    for context in [&b""[..], ZCASH_CONTEXT] {
        let honest = signer.sign(message, context).unwrap();
        assert!(verify(&public_key, message, context, &honest));
        assert!(is_canonical(&public_key, message, context, &honest));
        for layer in 0..HEIGHTS.len() {
            let passed_over = Cell::new(false);
            let second_counter = signer.sign_with(message, context, |at, clear, sum| {
                clear && sum == WOTS_DIGIT_SUM && (at != layer || passed_over.replace(true))
            });
            assert!(
                verify(&public_key, message, context, &second_counter),
                "layer {layer}"
            );
            let mut expected = [true; HEIGHTS.len()];
            expected[layer] = false;
            assert_eq!(
                smallest_counters(&public_key, message, context, &second_counter),
                expected
            );
            assert!(
                !is_canonical(&public_key, message, context, &second_counter),
                "layer {layer}"
            );
        }
    }
}

#[test]
fn signs_and_verifies_messages_of_many_lengths() {
    let signer = key(counting_inputs());
    assert_eq!(signer.mode(), KeyMode::Regular);
    let public_key = signer.public_key();
    // Exercise BLAKE2b-512 block boundaries in both message-dependent inputs. With the empty
    // context, the first digest stage fills its first block at 66 message bytes and its second
    // at 194. The randomizer input, after the key block, fills its first block at 102 bytes with
    // the counter and at 106 without it.
    for length in [
        0, 1, 19, 20, 31, 32, 47, 48, 49, 65, 66, 67, 68, 69, 101, 102, 103, 105, 106, 107, 127,
        128, 129, 193, 194, 195, 300,
    ] {
        let message: Vec<u8> = (0..length).map(|i| i as u8).collect();
        let signature = signer.sign(&message, &[]).unwrap();
        assert!(
            verify(&public_key, &message, &[], &signature),
            "length {length}"
        );
        assert!(
            Ok(signature) == signer.sign(&message, &[]),
            "signing is deterministic"
        );
        assert_eq!(
            smallest_counters(&public_key, &message, &[], &signature),
            [true; HEIGHTS.len()],
            "length {length}"
        );
        assert!(
            is_canonical(&public_key, &message, &[], &signature),
            "length {length}"
        );
        let mut longer = message.clone();
        longer.push(0);
        assert!(
            !verify(&public_key, &longer, &[], &signature),
            "length {length}"
        );
    }
}

/// A context of up to 255 bytes signs and verifies only under itself. A longer one is refused
/// by the signer and rejected by the verifier.
#[test]
fn contexts_up_to_255_bytes_bind_the_signature() {
    let signer = key(counting_inputs());
    let public_key = signer.public_key();
    let message = b"message";
    let longest = longest_context();
    for length in [0, 1, 2, 64, MAX_CONTEXT_BYTES] {
        let context = &longest[..length];
        let signature = signer.sign(message, context).unwrap();
        assert!(verify(&public_key, message, context, &signature));
        assert!(is_canonical(&public_key, message, context, &signature));
        assert!(!verify(
            &public_key,
            message,
            &longest[..length ^ 1],
            &signature
        ));
        assert!(!is_canonical(
            &public_key,
            message,
            &longest[..length ^ 1],
            &signature
        ));
    }
    let too_long = vec![0; MAX_CONTEXT_BYTES + 1];
    assert_eq!(signer.sign(message, &too_long), Err(Error::ContextTooLong));
    let signature = signer
        .sign(message, &too_long[..MAX_CONTEXT_BYTES])
        .unwrap();
    assert!(!verify(&public_key, message, &too_long, &signature));
    assert!(!is_canonical(&public_key, message, &too_long, &signature));
}

/// A traced key setup and signature give the same key and signature as the untraced calls,
/// lap each phase once, and count at least the hashes a regular key's structure needs. The
/// counters are shared with tests running alongside, so only lower bounds are exact.
#[cfg(feature = "trace")]
#[test]
fn tracing_changes_nothing_and_counts_every_hash() {
    // Each reading is one tick later, so every phase lapped once reads exactly one.
    let mut ticks = 0;
    let mut clock = || {
        ticks += 1;
        ticks
    };
    let inputs = counting_inputs();
    crate::trace::reset();
    let (traced, keygen) = SigningKey::from_seed_traced(
        KeyMode::Regular,
        &mut { inputs.secret },
        inputs.pk_seed,
        &mut clock,
    );
    let one_time_key = WOTS_CHAINS as u32 * (1 + crate::params::WOTS_MAX_DIGIT);
    assert!(crate::trace::counts().f >= (1 << LIVE_HEIGHTS[2]) * one_time_key);
    assert_eq!(traced.public_key(), key(inputs).public_key());
    assert_eq!(
        (
            keygen.secrets_ns,
            keygen.top.leaves_ns,
            keygen.top.merkle_ns,
            keygen.top.pruned_ns
        ),
        (1, 1, 1, 1)
    );

    let message = fixture_message(1);
    crate::trace::reset();
    let (signature, sign) = traced.sign_traced(&message, &[], &mut clock).unwrap();
    let counts = crate::trace::counts();
    assert!(Ok(signature) == traced.sign(&message, &[]));
    assert!(counts.message_digests >= sign.randomizer_tries);
    assert!(counts.digits >= sign.wots_tries.iter().sum::<u32>());
    // Both lower trees rebuild their live one-time keys.
    assert!(counts.f >= 2 * (1 << LIVE_HEIGHTS[0]) * one_time_key);
    assert!(sign.randomizer_tries >= 1 && sign.wots_tries.iter().all(|&tries| tries >= 1));
    assert_eq!((sign.randomizer_ns, sign.fors_ns, sign.paths_ns), (1, 1, 3));
    assert_eq!(sign.wots_search_ns, [1; 3]);
    assert_eq!(sign.wots_chains_ns, [1; 3]);
    for tree in sign.lower_trees {
        assert_eq!((tree.leaves_ns, tree.merkle_ns, tree.pruned_ns), (1, 1, 1));
    }
}

#[test]
fn digits_skip_exactly_the_leading_bit() {
    let seed = [7; N];
    let hashes = Hashes::new(&seed);
    let key = Position::new(1, 12345);
    // First and twentieth digest bytes from Python hashlib.blake2s for this seed, address and node.
    for (counter, first, last) in [
        (0u32, 107, 255),
        (1, 171, 148),
        (65_535, 3, 195),
        (65_536, 246, 130),
        (65_537, 5, 185),
        (u32::MAX, 50, 139),
    ] {
        let (clear, digits) = wots::digits(&hashes, key, &[9; N], &counter.to_be_bytes());
        assert_eq!(clear, first & 0x80 == 0);
        assert_eq!(digits[0], (first as u32 >> 4) & 7);
        assert_eq!(digits[WOTS_CHAINS - 1], last as u32 & 7);
    }
}

/// BLAKE2b-512 of the parameter block of the construction with in-band message and digest
/// labels, as published in 0.4.0-rc.1.
const PREVIOUS_PARAMETER_HASH: [u8; 64] = [
    0xc8, 0xce, 0x70, 0x18, 0x3b, 0x04, 0x5a, 0x85, 0x6d, 0x5b, 0xcb, 0xf1, 0x35, 0xf3, 0x46, 0xe0,
    0xe3, 0x62, 0x1f, 0x78, 0xee, 0xd2, 0x39, 0x20, 0x4c, 0x5f, 0xe1, 0x70, 0x72, 0xa1, 0x19, 0xe4,
    0x82, 0xff, 0xec, 0xe1, 0x9d, 0xf9, 0x68, 0xd9, 0x44, 0x3a, 0xc8, 0x41, 0x64, 0xb2, 0xf6, 0x08,
    0xfa, 0x32, 0xb0, 0x4a, 0x42, 0x9d, 0xe7, 0x8b, 0x5c, 0xd2, 0x86, 0xef, 0x93, 0xdd, 0x63, 0xcf,
];

/// Key derivation hashes the parameter block, and the specification publishes that hash.
/// Changing a parameter or label on purpose changes every key: update the specification, the
/// vectors and any device signer's copy of the block with it.
#[test]
fn key_derivation_binds_the_published_parameter_block() {
    assert_eq!(
        hex(&Blake2b512::digest(PARAMETER_BLOCK)),
        "edf0bd5e5b93b2839f6da2094599800ae7c964a6c3e366dc357a8a1d2bce8907b64afd357038e3baad5daeba66cb9a457399ce166d23bcb9a26c48f7df1a3e8a"
    );
    let key = counting_inputs().secret;
    let mut secrets = Vec::new();
    for mode in [KeyMode::Regular, KeyMode::Custody] {
        let derived = derive_secrets(&key, mode);
        for (role, secret) in [(0, *derived.0), (1, *derived.1)] {
            // The BLAKE2b key and message exactly as the specification lays them out.
            let mut message = vec![mode as u8, role];
            message.extend(Blake2b512::digest(PARAMETER_BLOCK));
            assert_eq!((key.len(), message.len()), (40, 66));
            let mut mac = Blake2bMac512::new_from_slice(&key).unwrap();
            mac.update(&message);
            assert_eq!(secret[..], mac.finalize().into_bytes()[..N]);
            // Reconstruct the published 0.4.0-rc.1 derivation to check revision separation.
            let mut old = Blake2bMac512::new_from_slice(&key).unwrap();
            old.update(b"ZPQ-B2SB-160/key/v1");
            old.update(&[mode as u8, role]);
            old.update(&PREVIOUS_PARAMETER_HASH);
            assert_ne!(secret[..], old.finalize().into_bytes()[..N]);
            secrets.push(secret);
        }
    }
    secrets.sort();
    secrets.dedup();
    assert_eq!(secrets.len(), 4, "every mode and role gives its own secret");
}

/// In a regular key every one-time secret comes from SK.seed, but the derived siblings, and so
/// the roots that the upper one-time keys sign, come from SK.prf. If each secret came from only
/// one half of the secret, changing the second half alone would make the same one-time keys
/// sign different roots. Both derived seeds depend on the entire secret.
#[test]
fn changing_either_secret_half_changes_every_one_time_key() {
    let inputs = counting_inputs();
    let base = key(inputs);
    let (sk_seed, sk_prf) = derive_secrets(&inputs.secret, KeyMode::Regular);
    let base_leaves: BTreeSet<_> = base.top_levels()[0].iter().collect();
    assert_eq!(base_leaves.len(), 1 << LIVE_HEIGHTS[HEIGHTS.len() - 1]);

    for offset in [0, N] {
        let mut changed = inputs;
        changed.secret[offset..offset + N].fill(0x55);
        let (new_seed, new_prf) = derive_secrets(&changed.secret, KeyMode::Regular);
        assert_ne!(sk_seed, new_seed);
        assert_ne!(sk_prf, new_prf);

        let other = key(changed);
        assert!(other.top_levels()[0]
            .iter()
            .all(|leaf| !base_leaves.contains(leaf)));
        for height in LIVE_HEIGHTS[HEIGHTS.len() - 1]..HEIGHTS[HEIGHTS.len() - 1] {
            assert_ne!(
                other.top_levels()[height][1],
                base.top_levels()[height][1],
                "derived sibling at height {height}"
            );
        }
    }
}

/// Every honest signature takes the first randomizer counter whose position the key can sign:
/// counter zero for custody, and for a regular key the first position in its live subtrees.
#[test]
fn honest_signers_take_the_first_qualifying_randomizer() {
    let mut honest: Vec<Case> = cases()
        .into_iter()
        .filter(|case| case.inputs.is_some())
        .collect();
    honest.extend(custody_cases());
    for case in honest {
        let secret = case.inputs.unwrap().secret;
        let (_, sk_prf) = derive_secrets(&secret, case.mode);
        let counter = randomizer_counter(&case);
        let public_key: &[u8; PUBLIC_KEY_BYTES] = case.public_key.as_slice().try_into().unwrap();
        let position = |counter| {
            let randomizer =
                randomizer_for(&sk_prf, public_key, &case.message, &case.context, counter);
            let message_with_context =
                MessageWithContext::new(&case.context, &case.message).unwrap();
            message_digest(&randomizer, public_key, message_with_context).index
        };
        match case.mode {
            KeyMode::Custody => assert_eq!(counter, 0, "{}", case.name),
            KeyMode::Regular => {
                assert_eq!(position(counter) & PRUNED_POSITION_BITS, 0, "{}", case.name);
                assert!(
                    (0..counter).all(|c| position(c) & PRUNED_POSITION_BITS != 0),
                    "{}",
                    case.name
                );
            }
        }
    }
}

/// The two stages of the message digest, built byte for byte as the specification lays them out.
/// Neither has an in-band label: each stage has its own BLAKE2b personalization instead. The
/// digest's input is always 104 bytes.
#[test]
fn message_hashes_follow_the_specified_layout() {
    let public_key: [u8; PUBLIC_KEY_BYTES] = core::array::from_fn(|i| i as u8);
    let randomizer = [0xa5; N];
    for (message, context) in [
        (&b""[..], &b""[..]),
        (b"short", b""),
        (&[0x77; 66], b""),
        (&[0x77; 300], b"ctx"),
        (b"", &[0x11; 255]),
    ] {
        let message_with_context = MessageWithContext::new(context, message).unwrap();
        let inner_input = [
            &randomizer[..],
            &public_key[..],
            &[0, context.len() as u8],
            context,
            message,
        ]
        .concat();
        let inner = PersonalizedBlake2b512::new(b"ZPQMSGv1\0\0\0\0\0\0\0\0")
            .chain_update(&inner_input)
            .finalize();
        assert_eq!(
            inner,
            inner_hash(&randomizer, &public_key, message_with_context)
        );

        let digest_input = [&randomizer[..], &public_key[..N], &inner[..]].concat();
        let digest = PersonalizedBlake2b512::new(b"ZPQDGSv1\0\0\0\0\0\0\0\0")
            .chain_update(&digest_input)
            .finalize();
        assert_eq!(
            digest,
            message_hash(&randomizer, &public_key, message_with_context)
        );

        assert_eq!(inner_input.len(), 62 + context.len() + message.len());
        assert_eq!(digest_input.len(), 104);
    }
    // Python: hashlib.blake2b(randomizer + public_key + b"\0\0", person=b"ZPQMSGv1"),
    // then hashlib.blake2b(randomizer + public_key[:20] + inner, person=b"ZPQDGSv1").
    let message_with_context = MessageWithContext::new(&[], &[]).unwrap();
    assert_eq!(
        hex(&inner_hash(&randomizer, &public_key, message_with_context)),
        "c951e0910fc667892d8f2ee6eff488e291a4d26966062bfa75a885c58ffa24e0269ceb2289b44e7cd91299319896b40983f8535208453902168d26cf226705c3"
    );
    assert_eq!(
        hex(&message_hash(&randomizer, &public_key, message_with_context)),
        "e29f88df17589cd030404fa471af7de2508e2396a1a8312a41231532e942e151c7a146c5719194e1456ac0f6d3c4e7db004ecdb152e305eceeb77ceadb55d403"
    );
    // Personalization changes the function: without it the same input hashes differently.
    assert_ne!(
        Blake2b512::digest([&randomizer[..], &public_key[..], &[0, 0]].concat())[..],
        inner_hash(&randomizer, &public_key, message_with_context)[..]
    );
    let personalizations = [
        MESSAGE_PERSONALIZATION,
        DIGEST_PERSONALIZATION,
        RANDOMIZER_PERSONALIZATION,
        PRUNED_NODE_PERSONALIZATION,
    ];
    assert_eq!(BTreeSet::from(personalizations).len(), 4);
}

#[test]
fn direct_digit_search_matches_the_reference_digits() {
    let hashes = Hashes::new(&[0x5a; N]);
    for (layer, index, fill) in [(0, 3, 0x11), (1, 200, 0x7e), (2, 65_535, 0xc4)] {
        let key = Position::new(layer, index);
        let message = core::array::from_fn(|i| fill ^ (i as u8).wrapping_mul(13));

        for counter in (0..3_000u32).chain([65_535, 65_536, 65_537, u32::MAX]) {
            let counter = counter.to_be_bytes();
            let (clear, digits) = wots::digits(&hashes, key, &message, &counter);
            let search = wots::DigitSearch::new(&hashes.pk_seed, key, &message, &counter[..2]);
            let (direct_clear, sum, words) = search.try_counter(counter[2..].try_into().unwrap());
            assert_eq!(
                (direct_clear, sum, wots::digits_from_words(&words)),
                (clear, wots::digit_sum(&digits), digits)
            );
        }
    }
}

#[test]
fn signing_continues_when_the_low_counter_bytes_roll_over() {
    let signer = key(counting_inputs());
    let public_key = signer.public_key();
    let message = b"cross the first counter group";
    let bottom_attempts = Cell::new(0u32);
    let signature = signer.sign_with(message, &[], |layer, clear, sum| {
        if layer == 0 {
            let counter = bottom_attempts.get();
            bottom_attempts.set(counter + 1);
            if counter <= u32::from(u16::MAX) {
                return false;
            }
        }
        clear && sum == WOTS_DIGIT_SUM
    });
    let recorded = trace(&public_key, message, &[], &signature).counters[0];
    assert!(recorded > u32::from(u16::MAX));
    assert_eq!(recorded, bottom_attempts.get() - 1);
    assert!(verify(&public_key, message, &[], &signature));
    assert!(!is_canonical(&public_key, message, &[], &signature));
}

#[test]
fn keyed_prefix_matches_rustcrypto_at_block_and_counter_boundaries() {
    use crate::backend::KeyedBlake2b;
    let mut key = [0; 40];
    key[..20].fill(0xa7);
    for key in [&key[..20], &key[..]] {
        for len in [1, 123, 124, 125, 127, 128, 129, 256, 300] {
            let message = vec![0x42; len];
            for personalization in [&b""[..], RANDOMIZER_PERSONALIZATION] {
                let mut prefix = KeyedBlake2b::personalized(key, personalization, &message[..1]);
                prefix.update(&[]);
                prefix.update(&message[1..]);
                for counter in [0u32, 255, 256, u32::MAX] {
                    let mut attempt = prefix.clone();
                    attempt.update(&counter.to_be_bytes());
                    let mut reference =
                        Blake2bMac512::new_with_salt_and_personal(key, &[], personalization)
                            .unwrap();
                    reference.update(&message);
                    reference.update(&counter.to_be_bytes());
                    let mut tag = [0; 64];
                    attempt.finalize_into(&mut tag);
                    assert_eq!(tag[..], reference.finalize().into_bytes()[..]);
                }
            }
        }
    }
}

#[test]
fn key_length_and_digest_length_are_bound_by_initialization() {
    use crate::backend::KeyedBlake2b;
    // Python hashlib.blake2b with the same padded key bytes and two key lengths.
    let mut key = [0; 40];
    key[..20].fill(0xa7);
    let message = b"Bonsai";
    let mut short = [0; 64];
    KeyedBlake2b::new(&key[..20], message).finalize_into(&mut short);
    let mut long = [0; 64];
    KeyedBlake2b::new(&key, message).finalize_into(&mut long);
    assert_ne!(short, long);
    // The second half of the derivation key is present even when it is all zero.
    let (seed, _) = derive_secrets(&key, KeyMode::Regular);
    assert_eq!(hex(&seed[..]), "e5c60e278cdd46e7889f86f43f03f0bb7a8afaa3");
    assert_ne!(short[..], Blake2b512::digest(message)[..]);
    assert_eq!(
        short[..20],
        [149, 6, 19, 186, 91, 93, 57, 203, 77, 37, 99, 49, 110, 26, 144, 247, 161, 112, 78, 251]
    );
    assert_eq!(
        long[..20],
        [13, 45, 68, 206, 252, 14, 136, 70, 68, 27, 105, 84, 195, 87, 48, 103, 113, 116, 248, 42]
    );
    assert_ne!(
        short[..20],
        [
            211, 135, 75, 52, 246, 18, 222, 228, 91, 197, 201, 198, 231, 197, 181, 242, 195, 246,
            19, 121
        ]
    );
}

/// Compare the cached nonfinal seed block to a one-shot digest, including
/// parent nodes, FORS roots and all WOTS+C chain endpoints.
#[test]
fn cached_seed_matches_full_blake2_inputs() {
    let seed = [0x7b; N];
    let hashes = Hashes::new(&seed);
    let address = Position::new(0, 42).tree_node(1, 3);
    let value = [0x6a; N];
    let f = Blake2s256::new()
        .chain_update(seed)
        .chain_update([0; 64 - N])
        .chain_update(address)
        .chain_update(value)
        .finalize();
    assert_eq!(hashes.f(address, &value), f[..N]);
    let right = [0xb9; N];
    for address in [address, Position::new(0, 42).fors_node(1, 3)] {
        let h = Blake2s256::new()
            .chain_update(seed)
            .chain_update([0; 64 - N])
            .chain_update(address)
            .chain_update(value)
            .chain_update(right)
            .finalize();
        assert_eq!(hashes.h(address, &value, &right), h[..N]);
        assert_ne!(hashes.h(address, &right, &value), h[..N]);
    }
    for count in [FORS_TREES, WOTS_CHAINS] {
        let nodes = vec![value; count];
        let t = Blake2b512::new()
            .chain_update(seed)
            .chain_update([0; 128 - N])
            .chain_update(address)
            .chain_update(nodes.as_flattened())
            .finalize();
        assert_eq!(hashes.t(address, &nodes), t[..N]);
    }
}
