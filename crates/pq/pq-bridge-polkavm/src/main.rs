//! `#![no_std]` `#![no_main]` PolkaVM (`pallet-revive`) contract wrapping
//! `penumbra-pq-bridge-contract` for Polkadot Asset Hub (`para_id = 1000`, `riscv64`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;

use pallet_revive_uapi::{CallFlags, HostFn, HostFnImpl, ReturnFlags, StorageFlags};
use penumbra_pq_bridge_contract::{
    call_rotate_epoch_bytes, postcard_from_bytes_exact, rotate_from_finalized_header,
    settle_from_finalized_header, verify_and_accumulate_chunk, verify_packet_stateless,
    verify_packet_stateless_with_root, BridgeVaultState, PendingHeaderAcc, QmdbPacketArgs,
    SettledPacket, VoteChunk,
};
use penumbra_pq_bridge_verifier::blake3_hash;

const SELECTOR_UPDATE_QMDB_ROOT: [u8; 4] = [0xea, 0x1f, 0x9d, 0x53];
const SELECTOR_MINT_FROM_PENUMBRA: [u8; 4] = [0x07, 0x20, 0x8a, 0x27];
const WUM_CALL_GAS: u64 = 400_000;

#[cfg(any(all(any(target_arch = "riscv32", target_arch = "riscv64"), target_feature = "e"), doc))]
polkavm_derive::min_stack_size!(32768);

const ARENA_SIZE: usize = 512 * 1024;
const MAX_CALLDATA_BYTES: usize = 256 * 1024;
const MAX_STATE_BYTES: usize = 64 * 1024;
const STATE_KEY: [u8; 32] = *b"penumbra2-pq-bridge-vault-v1\0\0\0\0";
const COUNT_KEY: [u8; 32] = *b"penumbra2-pq-bridge-count-v1\0\0\0\0";
const SETTLE_ONLY_COUNT_KEY: [u8; 32] = *b"penumbra2-pq-bridge-scnt-v1\0\0\0\0\0";
const WUM_KEY: [u8; 32] = *b"penumbra2-pq-bridge-wum-v1\0\0\0\0\0\0";

#[inline]
fn pkt_storage_key(packet_id: &[u8; 32]) -> [u8; 32] {
    blake3_hash(b"penumbra2-pvm-pkt-v1", packet_id)
}

#[inline]
fn settle_only_storage_key(packet_id: &[u8; 32]) -> [u8; 32] {
    blake3_hash(b"penumbra2-pvm-settle-only-v1", packet_id)
}

fn load_pinned_wum() -> Option<[u8; 20]> {
    let mut buf = [0u8; 20];
    let mut out: &mut [u8] = &mut buf;
    if HostFnImpl::get_storage(StorageFlags::empty(), &WUM_KEY, &mut out).is_ok()
        && out.len() == 20
        && buf != [0u8; 20]
    {
        Some(buf)
    } else {
        None
    }
}

fn require_pinned_wum(wum_callee: &[u8; 20]) {
    let Some(pinned) = load_pinned_wum() else {
        revert();
    };
    if *wum_callee == [0u8; 20] || *wum_callee != pinned {
        revert();
    }
}

#[inline]
fn acc_storage_key(epoch: u64, chain_id_hash: &[u8; 32], header_digest: &[u8; 32]) -> [u8; 32] {
    let mut pre = [0u8; 72];
    pre[..8].copy_from_slice(&epoch.to_le_bytes());
    pre[8..40].copy_from_slice(chain_id_hash);
    pre[40..72].copy_from_slice(header_digest);
    blake3_hash(b"penumbra2-pvm-acc-v3", &pre)
}

fn is_packet_processed(packet_id: &[u8; 32]) -> bool {
    let key = pkt_storage_key(packet_id);
    let mut buf = [0u8; 1];
    let mut out: &mut [u8] = &mut buf;
    HostFnImpl::get_storage(StorageFlags::empty(), &key, &mut out).is_ok() && !out.is_empty()
}

fn load_counter(key: &[u8; 32]) -> u64 {
    let mut buf = [0u8; 8];
    let mut out: &mut [u8] = &mut buf;
    if HostFnImpl::get_storage(StorageFlags::empty(), key, &mut out).is_ok()
        && out.len() == 8
    {
        u64::from_le_bytes([
            out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
        ])
    } else {
        0
    }
}

fn load_processed_count() -> u64 {
    load_counter(&COUNT_KEY)
}

fn validate_initial_state_inner(state_bytes: &[u8]) -> Result<(), ()> {
    if state_bytes.is_empty() || state_bytes.len() > MAX_STATE_BYTES {
        return Err(());
    }
    let state = postcard_from_bytes_exact::<BridgeVaultState>(state_bytes).map_err(|_| ())?;
    if state.chain_id_hash == [0u8; 32] {
        return Err(());
    }
    if !state.processed_packets.is_empty() {
        return Err(());
    }
    if state.validators.is_empty() {
        return Err(());
    }
    let mut seen_ids = alloc::collections::BTreeSet::new();
    let mut total_stake: u128 = 0;
    for v in &state.validators {
        if v.voting_power == 0 {
            return Err(());
        }
        if !seen_ids.insert(v.validator_id) {
            return Err(());
        }
        total_stake = total_stake
            .checked_add(v.voting_power as u128)
            .ok_or(())?;
    }
    if total_stake == 0 {
        return Err(());
    }
    Ok(())
}

fn validate_initial_state(state_bytes: &[u8]) {
    if validate_initial_state_inner(state_bytes).is_err() {
        revert();
    }
}

fn mark_packet_processed(packet_id: &[u8; 32]) {
    if is_packet_processed(packet_id) {
        revert();
    }
    let key = pkt_storage_key(packet_id);
    HostFnImpl::set_storage(StorageFlags::empty(), &key, &[1u8]);
    let next_count = load_counter(&COUNT_KEY).saturating_add(1);
    HostFnImpl::set_storage(
        StorageFlags::empty(),
        &COUNT_KEY,
        &next_count.to_le_bytes(),
    );
}

fn store_state_compact(state: &BridgeVaultState) {
    let mut compact = state.clone();
    compact.processed_packets.clear();
    let Ok(bytes) = postcard::to_allocvec(&compact) else {
        revert();
    };
    if bytes.is_empty() || bytes.len() > MAX_STATE_BYTES {
        revert();
    }
    HostFnImpl::set_storage(StorageFlags::empty(), &STATE_KEY, &bytes);
}

fn load_acc(epoch: u64, chain_id_hash: &[u8; 32], header_digest: &[u8; 32]) -> Option<PendingHeaderAcc> {
    let key = acc_storage_key(epoch, chain_id_hash, header_digest);
    let mut backing = vec![0u8; MAX_STATE_BYTES];
    let len = {
        let mut out: &mut [u8] = &mut backing;
        if HostFnImpl::get_storage(StorageFlags::empty(), &key, &mut out).is_err() {
            return None;
        }
        out.len()
    };
    if len == 0 {
        return None;
    }
    postcard_from_bytes_exact(&backing[..len]).ok()
}

fn store_acc(epoch: u64, chain_id_hash: &[u8; 32], header_digest: &[u8; 32], acc: &PendingHeaderAcc) {
    let key = acc_storage_key(epoch, chain_id_hash, header_digest);
    let Ok(bytes) = postcard::to_allocvec(acc) else {
        revert();
    };
    if bytes.len() > MAX_STATE_BYTES {
        revert();
    }
    HostFnImpl::set_storage(StorageFlags::empty(), &key, &bytes);
}

#[repr(align(16))]
struct Arena([u8; ARENA_SIZE]);

struct BumpAlloc {
    arena: UnsafeCell<Arena>,
    offset: UnsafeCell<usize>,
}

// SAFETY: PolkaVM contracts execute strictly single-threaded.
unsafe impl Sync for BumpAlloc {}

unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(1);
        let size = layout.size();
        let cur = unsafe { *self.offset.get() };
        let aligned = (cur + align - 1) & !(align - 1);
        let Some(end) = aligned.checked_add(size) else {
            return core::ptr::null_mut();
        };
        if end > ARENA_SIZE {
            return core::ptr::null_mut();
        }
        unsafe {
            *self.offset.get() = end;
            (*self.arena.get()).0.as_mut_ptr().add(aligned)
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: BumpAlloc = BumpAlloc {
    arena: UnsafeCell::new(Arena([0u8; ARENA_SIZE])),
    offset: UnsafeCell::new(0),
};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    unsafe {
        core::arch::asm!("unimp", options(noreturn));
    }
    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    loop {}
}

/// Reset the deterministic per-call bump arena before each contract invocation.
#[inline]
fn reset_arena() {
    unsafe {
        *ALLOC.offset.get() = 0;
    }
}

#[inline]
fn revert() -> ! {
    HostFnImpl::return_value(ReturnFlags::REVERT, &[])
}

#[inline]
fn return_ok(data: &[u8]) -> ! {
    HostFnImpl::return_value(ReturnFlags::empty(), data)
}

fn read_calldata() -> Vec<u8> {
    let size = HostFnImpl::call_data_size();
    if size == 0 || size > MAX_CALLDATA_BYTES as u64 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    HostFnImpl::call_data_copy(&mut buf, 0);
    buf
}

fn load_state() -> Vec<u8> {
    let mut backing = vec![0u8; MAX_STATE_BYTES];
    let len = {
        let mut out: &mut [u8] = &mut backing;
        if HostFnImpl::get_storage(StorageFlags::empty(), &STATE_KEY, &mut out).is_err() {
            revert();
        }
        out.len()
    };
    backing.truncate(len);
    backing
}

fn split_state_and_arg(input: &[u8]) -> (&[u8], &[u8]) {
    if input.len() < 4 {
        revert();
    }
    let state_len = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let rest = &input[4..];
    if state_len > rest.len() {
        revert();
    }
    (&rest[..state_len], &rest[state_len..])
}

fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_evm_addr_ascii(bytes: &[u8]) -> Option<[u8; 20]> {
    let hex_part = bytes.strip_prefix(b"0x").or_else(|| bytes.strip_prefix(b"0X"))?;
    if hex_part.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    for i in 0..20 {
        let hi = hex_nibble(hex_part[2 * i])?;
        let lo = hex_nibble(hex_part[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Parse exact ASCII payload `"{chain_id}:UM:{amount_micro}:0x{40_hex_recipient}"`.
fn parse_um_packet_payload(value: &[u8]) -> Option<(u64, u64, [u8; 20])> {
    let mut parts = value.split(|&b| b == b':');
    let chain_id = parse_ascii_u64(parts.next()?)?;
    let asset = parts.next()?;
    if asset != b"UM" {
        return None;
    }
    let amount_micro = parse_ascii_u64(parts.next()?)?;
    if amount_micro == 0 {
        return None;
    }
    let recipient = parse_evm_addr_ascii(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((chain_id, amount_micro, recipient))
}

fn encode_u64_word(val: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&val.to_be_bytes());
    w
}

fn encode_addr_word(addr: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..32].copy_from_slice(addr);
    w
}

fn mark_settle_only_processed(packet_id: &[u8; 32]) {
    let key = settle_only_storage_key(packet_id);
    let mut buf = [0u8; 1];
    let mut out: &mut [u8] = &mut buf;
    if HostFnImpl::get_storage(StorageFlags::empty(), &key, &mut out).is_ok() && !out.is_empty() {
        revert();
    }
    HostFnImpl::set_storage(StorageFlags::empty(), &key, &[1u8]);
    let next_count = load_counter(&SETTLE_ONLY_COUNT_KEY).saturating_add(1);
    HostFnImpl::set_storage(
        StorageFlags::empty(),
        &SETTLE_ONLY_COUNT_KEY,
        &next_count.to_le_bytes(),
    );
}

fn mint_wum_after_cei(wum_callee: &[u8; 20], settled: &SettledPacket, qmdb_root: &[u8; 32]) -> ! {
    require_pinned_wum(wum_callee);
    let Some((parsed_chain_id, amount_micro, recipient)) = parse_um_packet_payload(&settled.value)
    else {
        revert();
    };
    if parsed_chain_id != settled.chain_id {
        revert();
    }

    // Checks-Effects-Interactions: persist O(1) per-packet replay slot + counter BEFORE call_evm!
    mark_packet_processed(&settled.packet_id);

    let zero_val = [0u8; 32];
    let mut update_calldata = Vec::with_capacity(68);
    update_calldata.extend_from_slice(&SELECTOR_UPDATE_QMDB_ROOT);
    update_calldata.extend_from_slice(&encode_u64_word(settled.height));
    update_calldata.extend_from_slice(qmdb_root);
    if HostFnImpl::call_evm(
        CallFlags::empty(),
        wum_callee,
        WUM_CALL_GAS,
        &zero_val,
        &update_calldata,
        None,
    )
    .is_err()
    {
        revert();
    }

    let mut mint_calldata = Vec::with_capacity(132);
    mint_calldata.extend_from_slice(&SELECTOR_MINT_FROM_PENUMBRA);
    mint_calldata.extend_from_slice(&encode_u64_word(settled.sequence));
    mint_calldata.extend_from_slice(&encode_addr_word(&recipient));
    mint_calldata.extend_from_slice(&encode_u64_word(amount_micro));
    mint_calldata.extend_from_slice(qmdb_root);
    if HostFnImpl::call_evm(
        CallFlags::empty(),
        wum_callee,
        WUM_CALL_GAS,
        &zero_val,
        &mint_calldata,
        None,
    )
    .is_err()
    {
        revert();
    }

    return_ok(&settled.packet_id);
}

fn exec_settle(state_bytes: &[u8], payload: &[u8]) -> ! {
    let Ok(state): Result<BridgeVaultState, _> = postcard_from_bytes_exact(state_bytes) else {
        revert();
    };
    match verify_packet_stateless(&state, payload) {
        Ok(settled) => {
            mark_settle_only_processed(&settled.packet_id);
            return_ok(&settled.packet_id);
        }
        Err(_) => revert(),
    }
}

fn exec_rotate(state_bytes: &[u8], rot_bytes: &[u8]) -> ! {
    match call_rotate_epoch_bytes(state_bytes, rot_bytes) {
        Ok((next_state, new_epoch)) => {
            if let Ok(parsed) = postcard_from_bytes_exact::<BridgeVaultState>(&next_state) {
                store_state_compact(&parsed);
            } else {
                revert();
            }
            return_ok(&new_epoch.to_le_bytes());
        }
        Err(_) => revert(),
    }
}

/// Zero-guardian PQ settlement + cross-contract `PenumbraWrappedUM` V2 mint hook.
/// Calldata: `0x03 || wum_contract[20] || postcard(BridgePacketProof)`.
fn exec_settle_and_mint_wum(state_bytes: &[u8], body: &[u8]) -> ! {
    if body.len() <= 20 {
        revert();
    }
    let Ok(wum_callee): Result<[u8; 20], _> = body[..20].try_into() else {
        revert();
    };
    let proof_bytes = &body[20..];

    let Ok(state): Result<BridgeVaultState, _> = postcard_from_bytes_exact(state_bytes) else {
        revert();
    };
    let Ok((settled, qmdb_root)) = verify_packet_stateless_with_root(&state, proof_bytes) else {
        revert();
    };
    mint_wum_after_cei(&wum_callee, &settled, &qmdb_root);
}

/// Multi-tx chunked quorum accumulation for 100+ validator sets.
/// Calldata: `0x05 || postcard(VoteChunk)`.
/// Returns 17 bytes: `not_power (u64 LE) || fin_power (u64 LE) || finalized (u8)`.
fn exec_accumulate_chunk(state_bytes: &[u8], body: &[u8]) -> ! {
    let Ok(state): Result<BridgeVaultState, _> = postcard_from_bytes_exact(state_bytes) else {
        revert();
    };
    if state.paused {
        revert();
    }
    let Ok(chunk): Result<VoteChunk, _> = postcard_from_bytes_exact(body) else {
        revert();
    };
    let Ok(digest) = chunk.header.digest_for_chain(&state.chain_id_hash) else {
        revert();
    };
    let existing = load_acc(state.epoch, &state.chain_id_hash, &digest);
    let Ok(updated) = verify_and_accumulate_chunk(
        existing,
        &chunk,
        state.epoch,
        &state.validators,
        &state.chain_id_hash,
    ) else {
        revert();
    };
    store_acc(state.epoch, &state.chain_id_hash, &digest, &updated);
    let mut out = [0u8; 17];
    let not_sat = updated.not_power.min(u64::MAX as u128) as u64;
    let fin_sat = updated.fin_power.min(u64::MAX as u128) as u64;
    out[0..8].copy_from_slice(&not_sat.to_le_bytes());
    out[8..16].copy_from_slice(&fin_sat.to_le_bytes());
    out[16] = updated.finalized as u8;
    return_ok(&out);
}

/// Settle & mint `wUM` against an already-finalized chunked header (`0x06`).
/// Calldata: `0x06 || wum_contract[20] || header_digest[32] || postcard(QmdbPacketArgs)`.
fn exec_settle_chunked_and_mint_wum(state_bytes: &[u8], body: &[u8]) -> ! {
    if body.len() <= 52 {
        revert();
    }
    let Ok(wum_callee): Result<[u8; 20], _> = body[..20].try_into() else {
        revert();
    };
    let Ok(header_digest): Result<[u8; 32], _> = body[20..52].try_into() else {
        revert();
    };
    let Ok(state): Result<BridgeVaultState, _> = postcard_from_bytes_exact(state_bytes) else {
        revert();
    };
    let Some(acc) = load_acc(state.epoch, &state.chain_id_hash, &header_digest) else {
        revert();
    };
    let Ok(args): Result<QmdbPacketArgs, _> = postcard_from_bytes_exact(&body[52..]) else {
        revert();
    };
    let Ok(settled) = settle_from_finalized_header(&state, &acc, &args) else {
        revert();
    };
    let qmdb_root = acc.header.app_state_root;
    mint_wum_after_cei(&wum_callee, &settled, &qmdb_root);
}

/// Rotate validator set against an already-finalized chunked header (`0x07`).
/// Calldata: `0x07 || header_digest[32] || postcard(QmdbPacketArgs)`.
fn exec_rotate_chunked(state_bytes: &[u8], body: &[u8]) -> ! {
    if body.len() <= 32 {
        revert();
    }
    let Ok(header_digest): Result<[u8; 32], _> = body[..32].try_into() else {
        revert();
    };
    let Ok(mut state): Result<BridgeVaultState, _> = postcard_from_bytes_exact(state_bytes) else {
        revert();
    };
    let Some(acc) = load_acc(state.epoch, &state.chain_id_hash, &header_digest) else {
        revert();
    };
    let Ok(args): Result<QmdbPacketArgs, _> = postcard_from_bytes_exact(&body[32..]) else {
        revert();
    };
    let Ok(new_epoch) = rotate_from_finalized_header(&mut state, &acc, &args) else {
        revert();
    };
    store_state_compact(&state);
    return_ok(&new_epoch.to_le_bytes());
}

/// Read-only state summary:
/// `chain_id (u64 LE) || epoch (u64 LE) || validators.len() (u32 LE) || processed_count (u32 LE) || paused (u8)` (25 bytes).
fn exec_get_info(state_bytes: &[u8]) -> ! {
    let Ok(state): Result<BridgeVaultState, _> = postcard_from_bytes_exact(state_bytes) else {
        revert();
    };
    let processed_count = load_processed_count() as u32;
    let mut out = [0u8; 25];
    out[0..8].copy_from_slice(&state.chain_id.to_le_bytes());
    out[8..16].copy_from_slice(&state.epoch.to_le_bytes());
    out[16..20].copy_from_slice(&(state.validators.len() as u32).to_le_bytes());
    out[20..24].copy_from_slice(&processed_count.to_le_bytes());
    out[24] = state.paused as u8;
    return_ok(&out);
}

/// Standard `pallet-revive` contract constructor entrypoint.
///
/// Constructor calldata modes:
/// - `0x00 || state_bytes` — persist initial `BridgeVaultState` and return empty.
/// - `0x01 || state_len_u32_le || state_bytes || payload_bytes` — persist, reload, run
///   `settle_packet`, persist updated state, and return 32-byte `packet_id`.
/// - `0x02 || state_len_u32_le || state_bytes || rot_bytes` — persist, reload, run
///   `rotate_epoch`, persist updated state, and return 8-byte LE `new_epoch`.
#[polkavm_derive::polkavm_export]
pub extern "C" fn deploy() {
    reset_arena();
    let input = read_calldata();
    let Some((&mode, body)) = input.split_first() else {
        revert();
    };
    match mode {
        0x00 => {
            validate_initial_state(body);
            HostFnImpl::set_storage(StorageFlags::empty(), &STATE_KEY, body);
            return_ok(&[]);
        }
        0x01 => {
            let (state_bytes, payload) = split_state_and_arg(body);
            validate_initial_state(state_bytes);
            HostFnImpl::set_storage(StorageFlags::empty(), &STATE_KEY, state_bytes);
            let stored = load_state();
            exec_settle(&stored, payload);
        }
        0x02 => {
            let (state_bytes, rot_bytes) = split_state_and_arg(body);
            validate_initial_state(state_bytes);
            HostFnImpl::set_storage(StorageFlags::empty(), &STATE_KEY, state_bytes);
            let stored = load_state();
            exec_rotate(&stored, rot_bytes);
        }
        0x03 => {
            if body.len() <= 20 {
                revert();
            }
            let Ok(wum_addr): Result<[u8; 20], _> = body[..20].try_into() else {
                revert();
            };
            if wum_addr == [0u8; 20] {
                revert();
            }
            let state_bytes = &body[20..];
            validate_initial_state(state_bytes);
            HostFnImpl::set_storage(StorageFlags::empty(), &WUM_KEY, &wum_addr);
            HostFnImpl::set_storage(StorageFlags::empty(), &STATE_KEY, state_bytes);
            return_ok(&[]);
        }
        _ => revert(),
    }
}

/// Standard `pallet-revive` contract call entrypoint.
///
/// Selectors:
/// - `0x01 || payload_bytes` — verify Simplex finality + QMDB BLAKE3 MMR packet proof, persist
///   replay set update, and return 32-byte `packet_id`.
/// - `0x02 || rot_bytes` — verify chained PQ Simplex finality + QMDB proof for
///   `consensus/epochs/<epoch + 1>`, persist new validator set, and return 8-byte LE `new_epoch`.
#[polkavm_derive::polkavm_export]
pub extern "C" fn call() {
    reset_arena();
    let input = read_calldata();
    let Some((&selector, body)) = input.split_first() else {
        revert();
    };
    let state_bytes = load_state();
    match selector {
        0x01 => exec_settle(&state_bytes, body),
        0x02 => exec_rotate(&state_bytes, body),
        0x03 => exec_settle_and_mint_wum(&state_bytes, body),
        0x04 => exec_get_info(&state_bytes),
        0x05 => exec_accumulate_chunk(&state_bytes, body),
        0x06 => exec_settle_chunked_and_mint_wum(&state_bytes, body),
        0x07 => exec_rotate_chunked(&state_bytes, body),
        _ => revert(),
    }
}
