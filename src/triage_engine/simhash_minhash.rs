//! 64-Bit Char/Token Shingle SimHash (with 4-Band Pigeonhole LSH) & 32-Permutation MinHash
//! Near-Duplicate Alert Storm Suppression Engine.
//!
//! Designed for deterministic sub-millisecond deduplication of monitoring floods, CI failure
//! storms, webhook retries with mutated timestamps/UUIDs, and broadcast announcements across
//! bilingual (Chinese + English) message bodies.

use serde::{Deserialize, Serialize};

/// Number of universal hash permutations in each MinHash signature (`32 * 4 = 128` bytes).
pub const MINHASH_PERMUTATIONS: usize = 32;

/// Maximum Hamming distance (out of 64 bits) treated as a SimHash near-duplicate by default.
pub const DEFAULT_MAX_HAMMING_DISTANCE: u32 = 5;

/// Minimum MinHash Jaccard similarity (`0.0..=1.0`) required to confirm storm suppression
/// when Hamming distance is borderline (`4..=8`).
pub const DEFAULT_MIN_JACCARD_SIMILARITY: f64 = 0.62;

/// Default sliding time window for coalescing duplicate alert storms (30 minutes).
pub const DEFAULT_STORM_WINDOW_MS: i64 = 30 * 60 * 1_000;

/// Mersenne prime $2^{61} - 1$ for overflow-free 128-bit modular universal hashing.
const MERSENNE_61: u128 = (1u128 << 61) - 1;

/// Compact locality-sensitive fingerprint for an inbox event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalFingerprint {
    pub simhash: u64,
    /// Four 16-bit pigeonhole bands (`simhash` split into 4 x 16-bit slices) enabling exact
    /// SQLite indexed candidate lookup for any pair within Hamming distance `<= 3` (and high
    /// recall up to Hamming distance `<= 6`).
    pub bands: [u16; 4],
    pub minhash: [u32; MINHASH_PERMUTATIONS],
    pub shingle_count: usize,
}

/// Historical candidate loaded from `triage_verdicts` LSH band index during storm evaluation.
#[derive(Clone, Debug)]
pub struct HistoricalFingerprint {
    pub event_id: i64,
    pub anchor_event_id: i64,
    pub source: String,
    pub conversation_id: Option<String>,
    pub received_at_ms: i64,
    pub simhash: u64,
    pub minhash: [u32; MINHASH_PERMUTATIONS],
    pub prior_storm_count: u32,
}

/// Configuration thresholds governing near-duplicate storm coalescing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StormPolicy {
    pub window_ms: i64,
    pub max_hamming: u32,
    pub min_jaccard: f64,
    /// Emit periodic unsuppressed rollup heartbeats at power-of-two storm counts (`8, 32, 128...`)
    /// so downstream patrols know an incident flood is still active without drowning in every item.
    pub allow_logarithmic_heartbeats: bool,
    /// Require matching `source` to coalesce into the same storm bucket.
    pub same_source_only: bool,
}

impl Default for StormPolicy {
    fn default() -> Self {
        Self {
            window_ms: DEFAULT_STORM_WINDOW_MS,
            max_hamming: DEFAULT_MAX_HAMMING_DISTANCE,
            min_jaccard: DEFAULT_MIN_JACCARD_SIMILARITY,
            allow_logarithmic_heartbeats: true,
            same_source_only: false,
        }
    }
}

/// Verdict returned by the near-duplicate storm evaluator for a newly ingested event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StormDisposition {
    pub is_near_duplicate: bool,
    pub is_suppressed: bool,
    pub is_logarithmic_heartbeat: bool,
    pub anchor_event_id: Option<i64>,
    pub storm_occurrence: u32,
    pub matched_event_id: Option<i64>,
    pub hamming_distance: Option<u32>,
    pub jaccard_similarity: Option<f64>,
    pub storm_signature_hex: String,
}

impl SignalFingerprint {
    /// Computes both 64-bit SimHash (with 4 x 16-bit LSH bands) and 32-permutation MinHash
    /// over canonicalized, volatile-token-scrubbed message text.
    pub fn compute(title: Option<&str>, body: &str) -> Self {
        let scrubbed = scrub_volatile_tokens(title, body);
        let shingles = extract_bilingual_shingles(&scrubbed);

        if shingles.is_empty() {
            return Self {
                simhash: 0,
                bands: [0, 0, 0, 0],
                minhash: [u32::MAX; MINHASH_PERMUTATIONS],
                shingle_count: 0,
            };
        }

        let mut bit_weights = [0i32; 64];
        let mut minhash = [u32::MAX; MINHASH_PERMUTATIONS];
        let coeffs = permutation_coefficients();

        for &(shingle_hash, weight) in &shingles {
            let w = i32::from(weight);
            for (bit, acc) in bit_weights.iter_mut().enumerate() {
                if ((shingle_hash >> bit) & 1) == 1 {
                    *acc += w;
                } else {
                    *acc -= w;
                }
            }

            let x = u128::from(shingle_hash);
            for (perm_idx, &(a, b)) in coeffs.iter().enumerate() {
                let permuted = ((a.wrapping_mul(x).wrapping_add(b)) % MERSENNE_61) as u32;
                if permuted < minhash[perm_idx] {
                    minhash[perm_idx] = permuted;
                }
            }
        }

        let mut simhash = 0u64;
        for (bit, &weight) in bit_weights.iter().enumerate() {
            if weight > 0 {
                simhash |= 1u64 << bit;
            }
        }

        let bands = simhash_bands(simhash);
        Self {
            simhash,
            bands,
            minhash,
            shingle_count: shingles.len(),
        }
    }

    /// Encodes the 32 `u32` MinHash registers into a 128-byte little-endian BLOB for SQLite.
    pub fn encode_minhash_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MINHASH_PERMUTATIONS * 4);
        for &val in &self.minhash {
            out.extend_from_slice(&val.to_le_bytes());
        }
        out
    }

    /// Decodes a 128-byte little-endian SQLite BLOB back into 32 `u32` MinHash registers.
    pub fn decode_minhash_blob(blob: &[u8]) -> Option<[u32; MINHASH_PERMUTATIONS]> {
        if blob.len() != MINHASH_PERMUTATIONS * 4 {
            return None;
        }
        let mut arr = [0u32; MINHASH_PERMUTATIONS];
        for (idx, chunk) in blob.chunks_exact(4).enumerate() {
            arr[idx] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        Some(arr)
    }
}

/// Splits a 64-bit SimHash into four 16-bit LSH pigeonhole band keys.
#[inline]
pub fn simhash_bands(simhash: u64) -> [u16; 4] {
    [
        (simhash & 0xFFFF) as u16,
        ((simhash >> 16) & 0xFFFF) as u16,
        ((simhash >> 32) & 0xFFFF) as u16,
        ((simhash >> 48) & 0xFFFF) as u16,
    ]
}

/// Computes exact bitwise Hamming distance (`0..=64`) between two 64-bit SimHashes.
#[inline]
pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Estimates Jaccard set similarity (`0.0..=1.0`) between two 32-register MinHash signatures.
pub fn estimate_jaccard(
    a: &[u32; MINHASH_PERMUTATIONS],
    b: &[u32; MINHASH_PERMUTATIONS],
) -> f64 {
    if a.iter().all(|&v| v == u32::MAX) && b.iter().all(|&v| v == u32::MAX) {
        return 1.0;
    }
    if a.iter().all(|&v| v == u32::MAX) || b.iter().all(|&v| v == u32::MAX) {
        return 0.0;
    }
    let matches = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    (matches as f64) / (MINHASH_PERMUTATIONS as f64)
}

/// Evaluates an incoming event's [`SignalFingerprint`] against recent LSH candidate fingerprints
/// to determine whether it belongs to an active alert storm and should be suppressed.
pub fn evaluate_storm(
    current_event_id: i64,
    current_source: &str,
    current_received_ms: i64,
    fp: &SignalFingerprint,
    candidates: &[HistoricalFingerprint],
    policy: &StormPolicy,
) -> StormDisposition {
    let sig_hex = format!("{:016x}", fp.simhash);
    if fp.shingle_count < 2 || candidates.is_empty() {
        return StormDisposition {
            is_near_duplicate: false,
            is_suppressed: false,
            is_logarithmic_heartbeat: false,
            anchor_event_id: None,
            storm_occurrence: 1,
            matched_event_id: None,
            hamming_distance: None,
            jaccard_similarity: None,
            storm_signature_hex: sig_hex,
        };
    }

    let cutoff_ms = current_received_ms.saturating_sub(policy.window_ms.max(1_000));
    let mut best_match: Option<(&HistoricalFingerprint, u32, f64)> = None;

    for cand in candidates {
        if cand.event_id == current_event_id || cand.received_at_ms < cutoff_ms {
            continue;
        }
        if policy.same_source_only && cand.source != current_source {
            continue;
        }
        let dist = hamming_distance(fp.simhash, cand.simhash);
        let jaccard = estimate_jaccard(&fp.minhash, &cand.minhash);

        let is_dup = dist <= policy.max_hamming
            || (dist <= policy.max_hamming.saturating_add(4) && jaccard >= policy.min_jaccard)
            || jaccard >= (policy.min_jaccard + 0.15).min(0.95);

        if !is_dup {
            continue;
        }

        let better = match best_match {
            None => true,
            Some((_, best_dist, best_jac)) => {
                dist < best_dist || (dist == best_dist && jaccard > best_jac)
            }
        };
        if better {
            best_match = Some((cand, dist, jaccard));
        }
    }

    let Some((matched, dist, jaccard)) = best_match else {
        return StormDisposition {
            is_near_duplicate: false,
            is_suppressed: false,
            is_logarithmic_heartbeat: false,
            anchor_event_id: None,
            storm_occurrence: 1,
            matched_event_id: None,
            hamming_distance: None,
            jaccard_similarity: None,
            storm_signature_hex: sig_hex,
        };
    };

    let anchor_id = if matched.anchor_event_id > 0 {
        matched.anchor_event_id
    } else {
        matched.event_id
    };
    let occurrence = matched.prior_storm_count.saturating_add(1).max(2);

    // Power-of-twooccurrences >= 8 (8, 16, 32, 64...) can emit a non-suppressed heartbeat
    // rollup so downstream agents observe sustained storm intensity without per-event spam.
    let is_heartbeat = policy.allow_logarithmic_heartbeats
        && occurrence >= 8
        && occurrence.is_power_of_two();
    let is_suppressed = !is_heartbeat;

    StormDisposition {
        is_near_duplicate: true,
        is_suppressed,
        is_logarithmic_heartbeat: is_heartbeat,
        anchor_event_id: Some(anchor_id),
        storm_occurrence: occurrence,
        matched_event_id: Some(matched.event_id),
        hamming_distance: Some(dist),
        jaccard_similarity: Some(jaccard),
        storm_signature_hex: format!("{:016x}", matched.simhash),
    }
}

/// Scrubs volatile per-instance tokens (ISO timestamps, UUIDs, long hex hashes, ephemeral PIDs,
/// millisecond durations, and IPv4 ephemeral ports) so repeated alert blasts with fresh timestamps
/// or trace IDs produce stable near-identical shingles!
pub fn scrub_volatile_tokens(title: Option<&str>, body: &str) -> String {
    let combined = match title {
        Some(t) if !t.trim().is_empty() => format!("{}\n{}", t.trim(), body),
        _ => body.to_owned(),
    };

    let mut out = String::with_capacity(combined.len().min(32 * 1024));
    for raw_tok in combined.split_whitespace().take(2048) {
        let trimmed = raw_tok.trim_matches(|c: char| {
            matches!(c, '[' | ']' | '(' | ')' | '{' | '}' | ',' | ';' | '"' | '\'')
        });
        if trimmed.is_empty() {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=').filter(|(k, v)| !k.is_empty() && !v.is_empty()) {
            for ch in key.chars().flat_map(char::to_lowercase) {
                out.push(ch);
            }
            out.push(' ');
            append_scrubbed_atom(&mut out, val);
        } else {
            append_scrubbed_atom(&mut out, trimmed);
        }
        if out.len() >= 32 * 1024 {
            break;
        }
    }
    out
}

fn append_scrubbed_atom(out: &mut String, atom: &str) {
    if looks_like_uuid_or_long_hex(atom) {
        out.push_str("<id> ");
    } else if looks_like_iso_timestamp_or_clock(atom) {
        out.push_str("<ts> ");
    } else if looks_like_volatile_numeric(atom) {
        out.push_str("<num> ");
    } else {
        for ch in atom.chars().flat_map(char::to_lowercase) {
            out.push(ch);
        }
        out.push(' ');
    }
}

fn looks_like_uuid_or_long_hex(tok: &str) -> bool {
    // Standard 36-char UUID `8-4-4-4-12` or >=12-char pure hex digest/commit SHA
    if tok.len() == 36
        && tok.as_bytes()[8] == b'-'
        && tok.as_bytes()[13] == b'-'
        && tok.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return true;
    }
    let hex_part = tok.strip_prefix("0x").unwrap_or(tok);
    hex_part.len() >= 12 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn looks_like_iso_timestamp_or_clock(tok: &str) -> bool {
    // e.g. `2026-12-25T09:15:42Z`, `2026-12-25`, `09:15:42.123`
    let digit_count = tok.bytes().filter(u8::is_ascii_digit).count();
    let sep_count = tok
        .bytes()
        .filter(|b| matches!(b, b'-' | b':' | b'T' | b'Z' | b'.' | b'+'))
        .count();
    digit_count >= 6 && sep_count >= 2 && digit_count + sep_count == tok.len()
}

fn looks_like_volatile_numeric(tok: &str) -> bool {
    // Pure multi-digit numbers (>= 4 digits, e.g. epoch timestamps, PIDs, port numbers, durations `482ms`)
    let core = tok
        .strip_suffix("ms")
        .or_else(|| tok.strip_suffix('s'))
        .unwrap_or(tok);
    core.len() >= 4 && core.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Extracts weighted 64-bit hashed shingles supporting both Latin/ASCII word 2-grams/1-grams
/// and CJK character bigrams so Chinese and English messages achieve equally sharp LSH resolution.
fn extract_bilingual_shingles(normalized: &str) -> Vec<(u64, u8)> {
    let mut ascii_words: Vec<&str> = Vec::new();
    let mut cjk_chars: Vec<char> = Vec::new();
    let mut shingles: Vec<(u64, u8)> = Vec::new();

    let flush_cjk = |chars: &mut Vec<char>, out: &mut Vec<(u64, u8)>| {
        if chars.len() == 1 {
            out.push((splitmix64_str_char('C', chars[0], '\0'), 2));
        } else if chars.len() >= 2 {
            for pair in chars.windows(2) {
                out.push((splitmix64_str_char('B', pair[0], pair[1]), 3));
            }
        }
        chars.clear();
    };

    let mut word_start: Option<usize> = None;
    for (idx, ch) in normalized.char_indices() {
        if is_cjk_ideograph(ch) {
            if let Some(ws) = word_start.take() {
                ascii_words.push(&normalized[ws..idx]);
            }
            cjk_chars.push(ch);
        } else if ch.is_alphanumeric() || matches!(ch, '_' | '<' | '>') {
            flush_cjk(&mut cjk_chars, &mut shingles);
            if word_start.is_none() {
                word_start = Some(idx);
            }
        } else {
            flush_cjk(&mut cjk_chars, &mut shingles);
            if let Some(ws) = word_start.take() {
                ascii_words.push(&normalized[ws..idx]);
            }
        }
    }
    flush_cjk(&mut cjk_chars, &mut shingles);
    if let Some(ws) = word_start {
        ascii_words.push(&normalized[ws..]);
    }

    for &w in &ascii_words {
        if w.len() >= 2 {
            let weight = if w.starts_with('<') { 1 } else { 2 };
            shingles.push((splitmix64_bytes(b"W1:", w.as_bytes(), b""), weight));
        }
    }
    for pair in ascii_words.windows(2) {
        shingles.push((splitmix64_bytes(pair[0].as_bytes(), b" ", pair[1].as_bytes()), 3));
    }

    shingles
}

fn is_cjk_ideograph(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0x3040..=0x30FF
            | 0xAC00..=0xD7AF
            | 0x20000..=0x2A6DF
    )
}

fn splitmix64_bytes(a: &[u8], b: &[u8], c: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for slice in [a, b, c] {
        for &byte in slice {
            h ^= u64::from(byte);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    mix64(h)
}

fn splitmix64_str_char(tag: char, c1: char, c2: char) -> u64 {
    let mut buf = [0u8; 12];
    let n0 = tag.encode_utf8(&mut buf[0..4]).len();
    let n1 = c1.encode_utf8(&mut buf[4..8]).len();
    let n2 = c2.encode_utf8(&mut buf[8..12]).len();
    splitmix64_bytes(&buf[0..n0], &buf[4..4 + n1], &buf[8..8 + n2])
}

#[inline]
fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Deterministic `(a_i, b_i)` universal hash coefficients in `[1, 2^61 - 2]`.
fn permutation_coefficients() -> [(u128, u128); MINHASH_PERMUTATIONS] {
    let mut table = [(0u128, 0u128); MINHASH_PERMUTATIONS];
    for (idx, slot) in table.iter_mut().enumerate() {
        let seed_a = mix64(0x517c_c1b7_2722_0a95 ^ ((idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        let seed_b = mix64(0x2545_f491_4f6c_dd1d ^ ((idx as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9)));
        let a = (u128::from(seed_a) % (MERSENNE_61 - 2)) + 1;
        let b = u128::from(seed_b) % MERSENNE_61;
        *slot = (a, b);
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_alert_storms_with_mutated_timestamps_and_uuids_while_passing_distinct_alerts() {
        let alert_1 = SignalFingerprint::compute(
            Some("[Alert] Tokyo Redis Connection Timeout"),
            "2026-12-25T09:00:01Z trace=550e8400-e29b-41d4-a716-446655440000 Upstream redis-primary:6379 failed after 5012ms",
        );
        let alert_2 = SignalFingerprint::compute(
            Some("[Alert] Tokyo Redis Connection Timeout"),
            "2026-12-25T09:01:44Z trace=9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d Upstream redis-primary:6379 failed after 5048ms",
        );
        let distinct = SignalFingerprint::compute(
            Some("[Contest] 报名表最终核对通知"),
            "请各参赛队长在今晚十点前登录系统核对队员身份证与学院信息。",
        );

        assert_eq!(hamming_distance(alert_1.simhash, alert_2.simhash), 0);
        assert!(estimate_jaccard(&alert_1.minhash, &alert_2.minhash) > 0.95);
        assert!(hamming_distance(alert_1.simhash, distinct.simhash) > 15);
        assert!(estimate_jaccard(&alert_1.minhash, &distinct.minhash) < 0.15);

        let history = vec![HistoricalFingerprint {
            event_id: 101,
            anchor_event_id: 101,
            source: "custom".into(),
            conversation_id: Some("alerts".into()),
            received_at_ms: 1_000_000,
            simhash: alert_1.simhash,
            minhash: alert_1.minhash,
            prior_storm_count: 1,
        }];

        let verdict_dup = evaluate_storm(
            102,
            "custom",
            1_060_000,
            &alert_2,
            &history,
            &StormPolicy::default(),
        );
        assert!(verdict_dup.is_near_duplicate);
        assert!(verdict_dup.is_suppressed);
        assert_eq!(verdict_dup.anchor_event_id, Some(101));
        assert_eq!(verdict_dup.storm_occurrence, 2);

        let verdict_distinct = evaluate_storm(
            103,
            "dingtalk",
            1_060_000,
            &distinct,
            &history,
            &StormPolicy::default(),
        );
        assert!(!verdict_distinct.is_near_duplicate);
        assert!(!verdict_distinct.is_suppressed);
    }

    #[test]
    fn emits_logarithmic_heartbeat_at_eighth_storm_occurrence() {
        let fp = SignalFingerprint::compute(Some("网关高延迟告警"), "东京节点 HTTP 502 错误率超过阈值");
        let history = vec![HistoricalFingerprint {
            event_id: 50,
            anchor_event_id: 10,
            source: "dingtalk".into(),
            conversation_id: None,
            received_at_ms: 500_000,
            simhash: fp.simhash,
            minhash: fp.minhash,
            prior_storm_count: 7,
        }];
        let disp = evaluate_storm(51, "dingtalk", 510_000, &fp, &history, &StormPolicy::default());
        assert!(disp.is_near_duplicate);
        assert_eq!(disp.storm_occurrence, 8);
        assert!(disp.is_logarithmic_heartbeat);
        assert!(!disp.is_suppressed);
    }
}
