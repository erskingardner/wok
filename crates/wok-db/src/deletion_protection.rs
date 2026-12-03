//! Resolve the signed marker from payloads without changing PackedEvent or
//! migration bytes. Call only when author deletion would otherwise apply.

use crate::vanish::VANISH_KIND;
use crate::{lookup_event_by_id_ro, DbError, Decompressor, RoTxn, RwTxn};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use wok_event::{
    deletion_protection, nostr_json_to_packed_event, verify_nostr_event, EventLimits,
    PackedEventView, DELETION_KIND,
};

const MAX_PAYLOAD_JSON: usize = 16 * 1024 * 1024;
const CACHE_CAPACITY: usize = 4096;

/// Shared by an environment's readers and writer. Fingerprinting both primary
/// records makes entries safe across old snapshots, payload rewrites, and IDs
/// allocated again after an aborted transaction. No mmap bytes are retained.
#[derive(Default)]
pub(crate) struct ProtectionCache {
    #[cfg(test)]
    pub(crate) payload_checks: usize,
    #[cfg(test)]
    pub(crate) payload_verifications: usize,
    values: HashMap<(u64, [u8; 32]), bool>,
    order: VecDeque<(u64, [u8; 32])>,
}

fn cached_protection(
    cache: &Mutex<ProtectionCache>,
    lev: u64,
    packed: PackedEventView<'_>,
    raw: &[u8],
    verify: impl FnOnce() -> Result<bool, DbError>,
) -> Result<bool, DbError> {
    #[cfg(test)]
    {
        cache.lock().unwrap().payload_checks += 1;
    }
    let mut hash = Sha256::new();
    hash.update((packed.as_bytes().len() as u64).to_le_bytes());
    hash.update(packed.as_bytes());
    hash.update(raw);
    let key = (lev, hash.finalize().into());
    if let Some(value) = cache
        .lock()
        .ok()
        .and_then(|cache| cache.values.get(&key).copied())
    {
        return Ok(value);
    }
    // Signature verification happens outside the shared lock.
    #[cfg(test)]
    {
        cache.lock().unwrap().payload_verifications += 1;
    }
    let value = verify()?;
    if let Ok(mut cache) = cache.lock() {
        if !cache.values.contains_key(&key) {
            if cache.order.len() == CACHE_CAPACITY {
                if let Some(old) = cache.order.pop_front() {
                    cache.values.remove(&old);
                }
            }
            cache.order.push_back(key);
            cache.values.insert(key, value);
        }
    }
    Ok(value)
}

/// A marker grants protection only after NIP-01 ID and signature verification,
/// including for historical data imported with verification disabled. Legacy
/// tao IDs remain importable, but do not acquire this extension's protection.
pub fn is_deletion_protected_json(
    packed: PackedEventView<'_>,
    json: &str,
) -> Result<bool, DbError> {
    let event = wok_event::json::parse_strict(json)?;
    if !deletion_protection(&event).unwrap_or(false) {
        return Ok(false);
    }
    // Historical imports need not meet today's configurable admission limits,
    // but they must still be structurally valid NIP-01 events. Repacking here
    // only checks the payload; it never rewrites migrated PackedEvent bytes.
    let limits = EventLimits {
        max_event_size: usize::MAX,
        max_num_tags: usize::MAX,
        max_tag_val_size: usize::MAX,
    };
    let Ok(repacked) = nostr_json_to_packed_event(&event, &limits) else {
        return Ok(false);
    };
    let expected = repacked.view();
    Ok(expected.id() == packed.id()
        && expected.pubkey() == packed.pubkey()
        && expected.kind() == packed.kind()
        && expected.created_at() == packed.created_at()
        && expected.expiration() == packed.expiration()
        && verify_nostr_event(packed, &event).is_ok())
}

fn is_deletion_protected_ro_at(
    txn: &RoTxn<'_>,
    lev: u64,
    packed: PackedEventView<'_>,
) -> Result<bool, DbError> {
    let raw = txn
        .get_u64(txn.env().dbis().event_payload, lev)?
        .ok_or_else(|| DbError::msg("missing payload while checking deletion protection"))?;
    cached_protection(&txn.env().inner.protection_cache, lev, packed, raw, || {
        let mut decomp = Decompressor::new();
        is_deletion_protected_json(packed, decomp.decode(txn, raw, MAX_PAYLOAD_JSON)?)
    })
}

pub(crate) fn is_deletion_protected_ro(
    txn: &RoTxn<'_>,
    packed: PackedEventView<'_>,
) -> Result<bool, DbError> {
    let Some((lev, _)) = lookup_event_by_id_ro(txn, packed.id())? else {
        return Ok(false);
    };
    is_deletion_protected_ro_at(txn, lev, packed)
}

/// Pre-verify and cache deletion-protection results for a kind-5 event's
/// stored same-author `e` targets on a read transaction (for example on a
/// parallel ingester thread), so the single writer hits the shared
/// `ProtectionCache` without decompressing, repacking or verifying signatures
/// inside its write transaction.
pub fn prewarm_deletion_protection_ro(
    txn: &RoTxn<'_>,
    deletion: PackedEventView<'_>,
) -> Result<(), DbError> {
    if deletion.kind() != DELETION_KIND {
        return Ok(());
    }
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut scan_err: Option<DbError> = None;
    deletion.foreach_tag(|tag_name, tag_val| {
        if scan_err.is_some() {
            return false;
        }
        if tag_name != 'e' {
            return true;
        }
        let Ok(id): Result<[u8; 32], _> = tag_val.try_into() else {
            return true;
        };
        if !seen.insert(id) {
            return true;
        }
        match lookup_event_by_id_ro(txn, tag_val) {
            Ok(Some((lev, buf))) => {
                if let Ok(other) = PackedEventView::new(&buf) {
                    if other.kind() != VANISH_KIND
                        && other.kind() != DELETION_KIND
                        && other.pubkey() == deletion.pubkey()
                    {
                        if let Err(err) = is_deletion_protected_ro_at(txn, lev, other) {
                            scan_err = Some(err);
                            return false;
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                scan_err = Some(err);
                return false;
            }
        }
        true
    });
    if let Some(err) = scan_err {
        return Err(err);
    }
    Ok(())
}

pub(crate) fn is_deletion_protected_rw(
    txn: &RwTxn<'_>,
    lev: u64,
    packed: PackedEventView<'_>,
) -> Result<bool, DbError> {
    let raw = txn
        .get_u64(txn.env().dbis().event_payload, lev)?
        .ok_or_else(|| DbError::msg("missing payload while checking deletion protection"))?;
    cached_protection(&txn.env().inner.protection_cache, lev, packed, raw, || {
        let mut decomp = Decompressor::new();
        is_deletion_protected_json(packed, decomp.decode_rw(txn, raw, MAX_PAYLOAD_JSON)?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use wok_event::{PackedEventBuilder, PackedEventTagBuilder};

    #[test]
    fn repeated_reads_verify_once_but_changed_primary_bytes_verify_again() {
        let cache = Mutex::new(ProtectionCache::default());
        let packed = PackedEventBuilder::build(
            &[1; 32],
            &[2; 32],
            100,
            1,
            0,
            &PackedEventTagBuilder::default(),
        )
        .unwrap();
        let calls = Cell::new(0);
        let check = |raw: &[u8], answer| {
            cached_protection(&cache, 1, packed.view(), raw, || {
                calls.set(calls.get() + 1);
                Ok(answer)
            })
            .unwrap()
        };
        assert!(check(b"signed payload", true));
        assert!(check(b"signed payload", false));
        assert_eq!(calls.get(), 1);
        assert!(!check(b"changed payload", false));
        assert_eq!(calls.get(), 2);
        // A reader on the older snapshot still sees its own verified bytes.
        assert!(check(b"signed payload", false));
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn prewarm_verifies_unique_targets_on_read_so_writer_hits_cache() {
        use secp256k1::{Keypair, SecretKey, SECP256K1};
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let env = crate::Env::open(dir.path(), crate::EnvOptions::for_tests()).unwrap();
        env.ensure_initialized().unwrap();
        let key =
            Keypair::from_secret_key(SECP256K1, &SecretKey::from_byte_array(&[42; 32]).unwrap());
        let pubkey = hex::encode(key.x_only_public_key().0.serialize());
        let sign = |kind: u64, created_at: u64, tags: serde_json::Value| {
            let mut ev = json!({
                "pubkey": pubkey,
                "created_at": created_at,
                "kind": kind,
                "tags": tags,
                "content": "nipd9 prewarm test",
            });
            let id = wok_event::event_id_hash(&ev).unwrap();
            ev["id"] = json!(hex::encode(id));
            ev["sig"] = json!(hex::encode(
                SECP256K1.sign_schnorr_no_aux_rand(&id, &key).as_ref()
            ));
            let parsed =
                wok_event::parse_and_verify_event(&ev, &EventLimits::default(), None, true, false)
                    .unwrap();
            (hex::encode(id), parsed.packed.into_bytes(), parsed.json)
        };

        let (protected_id, p_packed, p_json) = sign(1, 1_700_000_001, json!([["no_delete"]]));
        let (normal_id, n_packed, n_json) = sign(1, 1_700_000_002, json!([]));
        let mut seed = vec![
            crate::EventToWrite::new(p_packed, p_json),
            crate::EventToWrite::new(n_packed, n_json),
        ];
        let mut rw = env.begin_rw().unwrap();
        crate::write_events(&mut rw, &mut crate::NoopNegentropy, &mut seed, false).unwrap();
        rw.commit().unwrap();

        // Kind-5 with duplicate `e` tags for both targets.
        let (_, d_packed, d_json) = sign(
            DELETION_KIND,
            1_700_000_010,
            json!([
                ["e", protected_id],
                ["e", protected_id],
                ["e", normal_id],
                ["e", normal_id],
            ]),
        );

        // Prewarm on RoTxn verifies each unique target exactly once.
        let ro = env.begin_ro().unwrap();
        prewarm_deletion_protection_ro(&ro, PackedEventView::new(&d_packed).unwrap()).unwrap();
        drop(ro);
        let verifications_after_prewarm = env
            .inner
            .protection_cache
            .lock()
            .unwrap()
            .payload_verifications;
        assert_eq!(verifications_after_prewarm, 2);

        // Writer hits the shared cache with zero additional verifications,
        // keeps the protected event, and deletes the normal event.
        let mut batch = vec![crate::EventToWrite::new(d_packed, d_json)];
        let mut rw = env.begin_rw().unwrap();
        crate::write_events(&mut rw, &mut crate::NoopNegentropy, &mut batch, false).unwrap();
        rw.commit().unwrap();
        assert_eq!(
            env.inner
                .protection_cache
                .lock()
                .unwrap()
                .payload_verifications,
            verifications_after_prewarm
        );

        let ro = env.begin_ro().unwrap();
        assert!(
            lookup_event_by_id_ro(&ro, &hex::decode(&protected_id).unwrap())
                .unwrap()
                .is_some()
        );
        assert!(
            lookup_event_by_id_ro(&ro, &hex::decode(&normal_id).unwrap())
                .unwrap()
                .is_none()
        );
    }
}
