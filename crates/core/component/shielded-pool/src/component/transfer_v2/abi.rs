//! `application/x-solidity-abi` codec for ICS-20 v1 packet data.
//!
//! The wire form is Solidity's `abi.encode(IICS20TransferMsgs.FungibleTokenPacketData)`
//! as written by Eureka's `ICS20Transfer.sol` (solidity-v3.0.2,
//! `contracts/ICS20Transfer.sol:274`) and read by its `onRecvPacket`
//! (`:322`), with the struct
//!
//! ```solidity
//! struct FungibleTokenPacketData { string denom; string sender; string receiver; uint256 amount; string memo; }
//! ```
//!
//! ibc-go v10 implements the same codec with go-ethereum's `abi.Arguments`
//! (`modules/apps/transfer/types/solidity_abi.go`). The struct is one dynamic
//! tuple argument, so the bytes are a `0x20` offset word followed by the tuple:
//! five head words (string offsets relative to the tuple start, and `amount`
//! inline) and the four string tails (length word, bytes, zero padding to 32).
//!
//! `amount` is carried as the canonical decimal string of the full `uint256`,
//! like ibc-go's `big.Int.String()`. This codec does not apply Penumbra's
//! 128-bit [`Amount`](penumbra_sdk_num::Amount) limit; the transfer handler does,
//! when it parses the string, and fails the packet (error acknowledgement) for
//! anything above `u128::MAX`.
//!
//! Decoding is strict: the input must be exactly what [`encode`] produces for
//! the decoded value (canonical offsets, zero padding, no trailing bytes), and
//! strings must be UTF-8. Solidity's `abi.encode` always produces that form.

use anyhow::{Context, Result};
use penumbra_sdk_proto::penumbra::core::component::ibc::v1::FungibleTokenPacketData;

const WORD: usize = 32;
/// Head words of the tuple: denom, sender, receiver, amount, memo.
const HEAD_WORDS: usize = 5;

/// `abi.encode(FungibleTokenPacketData)`. Fails if `amount` is not a decimal
/// number that fits in `uint256`.
pub fn encode(data: &FungibleTokenPacketData) -> Result<Vec<u8>> {
    let amount = parse_u256_decimal(&data.amount)?;
    let strings: [&[u8]; 4] = [
        data.denom.as_bytes(),
        data.sender.as_bytes(),
        data.receiver.as_bytes(),
        data.memo.as_bytes(),
    ];
    let tail_len: usize = strings.iter().map(|s| WORD + padded_len(s.len())).sum();
    let mut out = Vec::with_capacity(WORD + HEAD_WORDS * WORD + tail_len);

    // Offset of the (dynamic) tuple from the start of the encoding.
    out.extend_from_slice(&usize_word(WORD));

    // Tuple head. String offsets are relative to the start of the tuple.
    let mut offsets = [0usize; 4];
    let mut next = HEAD_WORDS * WORD;
    for (offset, s) in offsets.iter_mut().zip(strings.iter()) {
        *offset = next;
        next += WORD + padded_len(s.len());
    }
    out.extend_from_slice(&usize_word(offsets[0]));
    out.extend_from_slice(&usize_word(offsets[1]));
    out.extend_from_slice(&usize_word(offsets[2]));
    out.extend_from_slice(&amount);
    out.extend_from_slice(&usize_word(offsets[3]));

    // Tails, in field order.
    for s in strings {
        out.extend_from_slice(&usize_word(s.len()));
        out.extend_from_slice(s);
        out.resize(out.len() + padded_len(s.len()) - s.len(), 0);
    }
    Ok(out)
}

/// `abi.decode(bytes, (FungibleTokenPacketData))`, accepting only the
/// canonical encoding.
pub fn decode(bytes: &[u8]) -> Result<FungibleTokenPacketData> {
    anyhow::ensure!(
        read_usize(bytes, 0)? == WORD,
        "ABI FungibleTokenPacketData: tuple offset must be 0x20"
    );
    let base = WORD;
    let field = |i: usize| base + i * WORD;
    let data = FungibleTokenPacketData {
        denom: read_string(bytes, base, field(0)).context("denom")?,
        sender: read_string(bytes, base, field(1)).context("sender")?,
        receiver: read_string(bytes, base, field(2)).context("receiver")?,
        amount: u256_to_decimal(read_word(bytes, field(3)).context("amount")?),
        memo: read_string(bytes, base, field(4)).context("memo")?,
    };
    anyhow::ensure!(
        encode(&data)? == bytes,
        "ABI FungibleTokenPacketData is not canonically encoded"
    );
    Ok(data)
}

fn padded_len(len: usize) -> usize {
    len.div_ceil(WORD) * WORD
}

fn usize_word(n: usize) -> [u8; WORD] {
    let mut w = [0u8; WORD];
    w[WORD - 8..].copy_from_slice(&(n as u64).to_be_bytes());
    w
}

fn read_word(bytes: &[u8], at: usize) -> Result<[u8; WORD]> {
    let end = at
        .checked_add(WORD)
        .filter(|end| *end <= bytes.len())
        .context("ABI word out of bounds")?;
    Ok(bytes[at..end].try_into().expect("slice is one word"))
}

/// A word used as an offset or length: must fit in a `u64` and a `usize`.
fn read_usize(bytes: &[u8], at: usize) -> Result<usize> {
    let w = read_word(bytes, at)?;
    anyhow::ensure!(
        w[..WORD - 8].iter().all(|b| *b == 0),
        "ABI offset or length out of range"
    );
    let n = u64::from_be_bytes(w[WORD - 8..].try_into().expect("8 bytes"));
    usize::try_from(n).context("ABI offset or length out of range")
}

/// The string whose offset (relative to `base`) is stored at `head`.
fn read_string(bytes: &[u8], base: usize, head: usize) -> Result<String> {
    let start = base
        .checked_add(read_usize(bytes, head)?)
        .context("ABI string offset out of range")?;
    let len = read_usize(bytes, start)?;
    let data_start = start + WORD; // read_usize checked start + WORD <= bytes.len()
    let data_end = data_start
        .checked_add(len)
        .filter(|end| *end <= bytes.len())
        .context("ABI string out of bounds")?;
    String::from_utf8(bytes[data_start..data_end].to_vec()).context("ABI string is not UTF-8")
}

/// Parses a non-empty string of ASCII digits into a big-endian `uint256`.
fn parse_u256_decimal(s: &str) -> Result<[u8; WORD]> {
    anyhow::ensure!(
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
        "ICS-20 amount {s:?} is not a decimal number"
    );
    let mut n = [0u8; WORD];
    for digit in s.bytes().map(|b| b - b'0') {
        // n = n * 10 + digit
        let mut carry = digit as u16;
        for byte in n.iter_mut().rev() {
            let v = (*byte as u16) * 10 + carry;
            *byte = v as u8;
            carry = v >> 8;
        }
        anyhow::ensure!(carry == 0, "ICS-20 amount {s:?} does not fit in uint256");
    }
    Ok(n)
}

/// Canonical decimal form of a big-endian `uint256` (no leading zeros).
fn u256_to_decimal(mut n: [u8; WORD]) -> String {
    let mut digits = Vec::new();
    loop {
        // n, r = n / 10, n % 10
        let mut rem = 0u16;
        for byte in n.iter_mut() {
            let v = (rem << 8) | *byte as u16;
            *byte = (v / 10) as u8;
            rem = v % 10;
        }
        digits.push(b'0' + rem as u8);
        if n.iter().all(|b| *b == 0) {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).expect("ASCII digits")
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use penumbra_sdk_num::Amount;

    /// One `packet` line of `testdata/eureka_ics20_abi.txt`.
    pub(in super::super) struct PacketVector {
        pub name: String,
        pub data: FungibleTokenPacketData,
        pub encoded: Vec<u8>,
    }

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s.strip_prefix("0x").expect("0x prefix")).expect("hex")
    }

    fn unhex_str(s: &str) -> String {
        String::from_utf8(unhex(s)).expect("UTF-8")
    }

    const VECTORS: &str = include_str!("testdata/eureka_ics20_abi.txt");

    /// Vectors written by Solidity (`abi.encode`) against Eureka solidity-v3.0.2's
    /// `IICS20TransferMsgs.FungibleTokenPacketData`; see
    /// `brinance/contracts-eureka-vectors/gen.sh`.
    pub(in super::super) fn packet_vectors() -> Vec<PacketVector> {
        VECTORS
            .lines()
            .filter(|l| l.starts_with("packet "))
            .map(|l| {
                let t: Vec<&str> = l.split(' ').collect();
                assert_eq!(t.len(), 8, "malformed vector line {l:?}");
                PacketVector {
                    name: t[1].to_string(),
                    data: FungibleTokenPacketData {
                        denom: unhex_str(t[2]),
                        sender: unhex_str(t[3]),
                        receiver: unhex_str(t[4]),
                        amount: t[5].to_string(),
                        memo: unhex_str(t[6]),
                    },
                    encoded: unhex(t[7]),
                }
            })
            .collect()
    }

    pub(in super::super) fn ack_vector(name: &str) -> Vec<u8> {
        let prefix = format!("ack {name} ");
        let line = VECTORS
            .lines()
            .find(|l| l.starts_with(&prefix))
            .expect("ack vector present");
        unhex(&line[prefix.len()..])
    }

    fn vector(name: &str) -> PacketVector {
        packet_vectors()
            .into_iter()
            .find(|v| v.name == name)
            .expect("vector present")
    }

    #[test]
    fn solidity_vectors_are_byte_identical_both_ways() {
        let vectors = packet_vectors();
        assert_eq!(vectors.len(), 10);
        for v in vectors {
            assert_eq!(
                hex::encode(encode(&v.data).unwrap()),
                hex::encode(&v.encoded),
                "encode {}",
                v.name
            );
            assert_eq!(decode(&v.encoded).unwrap(), v.data, "decode {}", v.name);
        }
    }

    #[test]
    fn fixed_vector_all_empty() {
        // Hand-derived: tuple offset, head (offsets 0xa0, 0xc0, 0xe0, amount 0,
        // offset 0x100), four zero-length tails.
        let mut expected = String::new();
        for w in [0x20u8, 0xa0, 0xc0, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] {
            expected.push_str(&"00".repeat(31));
            expected.push_str(&format!("{w:02x}"));
        }
        // Fix the memo offset word (0x100 does not fit one byte).
        let mut bytes = hex::decode(&expected).unwrap();
        bytes[5 * WORD + 30] = 0x01;
        bytes[5 * WORD + 31] = 0x00;
        let data = FungibleTokenPacketData {
            denom: String::new(),
            sender: String::new(),
            receiver: String::new(),
            amount: "0".into(),
            memo: String::new(),
        };
        assert_eq!(encode(&data).unwrap(), bytes);
        assert_eq!(decode(&bytes).unwrap(), data);
        assert_eq!(vector("all_empty_zero").encoded, bytes);
    }

    #[test]
    fn amounts_above_u128_decode_but_are_not_penumbra_amounts() {
        let max128 = vector("amount_u128_max");
        let d = decode(&max128.encoded).unwrap();
        assert_eq!(d.amount, u128::MAX.to_string());
        assert_eq!(Amount::try_from(d.amount).unwrap(), Amount::from(u128::MAX));

        for name in ["amount_u128_max_plus_one", "amount_u256_max"] {
            let d = decode(&vector(name).encoded).unwrap();
            assert!(Amount::try_from(d.amount).is_err(), "{name}");
        }
        assert_eq!(
            decode(&vector("amount_u256_max").encoded).unwrap().amount,
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
    }

    #[test]
    fn encode_rejects_bad_amounts() {
        let mut d = vector("amount_u256_max").data;
        for bad in [
            "",
            "+1",
            "-1",
            "1.0",
            " 1",
            "0x10",
            // uint256::MAX + 1
            "115792089237316195423570985008687907853269984665640564039457584007913129639936",
        ] {
            d.amount = bad.into();
            assert!(encode(&d).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn decode_rejects_malformed_without_panicking() {
        let v = vector("long_memo_quotes_unicode").encoded;
        // Every truncation, and trailing bytes.
        for len in 0..v.len() {
            assert!(decode(&v[..len]).is_err(), "truncated to {len}");
        }
        let mut long = v.clone();
        long.push(0);
        assert!(decode(&long).is_err());
        long.extend_from_slice(&[0u8; 31]);
        assert!(decode(&long).is_err(), "trailing zero word");

        // Wrong tuple offset.
        let mut bad = v.clone();
        bad[31] = 0x40;
        assert!(decode(&bad).is_err());

        // Offsets and lengths with high bits set, or pointing past the end.
        for word in [1usize, 2, 3, 5] {
            for (byte, value) in [(WORD - 1, 0xffu8), (0, 0x80), (WORD - 9, 0x01)] {
                let mut bad = v.clone();
                bad[word * WORD + byte] = value;
                assert!(decode(&bad).is_err(), "word {word} byte {byte}");
            }
        }

        // Non-zero padding after the denom (42 bytes, so 22 padding bytes).
        let mut bad = vector("evm_to_penumbra_empty_memo").encoded;
        let denom_tail = WORD + 5 * WORD;
        bad[denom_tail + WORD + 42] = 1;
        assert!(decode(&bad).is_err());

        // Invalid UTF-8 in a correctly framed string.
        let mut d = vector("evm_to_penumbra_empty_memo");
        d.encoded[denom_tail + WORD] = 0xff;
        assert!(decode(&d.encoded).is_err());
    }

    #[test]
    fn decode_never_panics_on_single_byte_mutations() {
        for v in packet_vectors() {
            for i in 0..v.encoded.len() {
                for x in [0x01u8, 0x80, 0xff] {
                    let mut m = v.encoded.clone();
                    m[i] ^= x;
                    // Either rejected or a different canonical value.
                    if let Ok(d) = decode(&m) {
                        assert_eq!(encode(&d).unwrap(), m);
                    }
                }
            }
        }
    }

    #[test]
    fn u256_decimal_round_trip() {
        for s in ["0", "1", "10", "255", "256", "18446744073709551616"] {
            assert_eq!(u256_to_decimal(parse_u256_decimal(s).unwrap()), s);
        }
        assert_eq!(u256_to_decimal(parse_u256_decimal("007").unwrap()), "7");
        assert_eq!(
            u256_to_decimal(parse_u256_decimal(&u128::MAX.to_string()).unwrap()),
            u128::MAX.to_string()
        );
    }
}
