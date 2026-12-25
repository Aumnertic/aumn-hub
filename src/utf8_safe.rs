//! UTF-8 and Unicode cluster-safe text truncation, header unfolding, and storage key bounding.

use sha2::{Digest, Sha256};

pub const MAX_STORAGE_KEY_BYTES: usize = 1024;
pub const MAX_TITLE_BYTES: usize = 512;
pub const MAX_FTS_INDEX_BYTES: usize = 128 * 1024;

#[inline]
pub fn is_cluster_continuation(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
            | 0x200C..=0x200D
            | 0xFE00..=0xFE0F
            | 0xE0100..=0xE01EF
            | 0x1F3FB..=0x1F3FF
            | 0xE0020..=0xE007F
    )
}

#[inline]
fn is_regional_indicator(ch: char) -> bool {
    matches!(ch as u32, 0x1F1E6..=0x1F1FF)
}

/// Finds the largest byte index `<= max_bytes` in `input` that lies on both a valid UTF-8
/// scalar boundary and a safe cluster boundary (ZWJ, VS, combining marks, skin-tones, flags).
pub fn safe_truncate_boundary(input: &str, max_bytes: usize) -> usize {
    if input.len() <= max_bytes {
        return input.len();
    }
    if max_bytes == 0 {
        return 0;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    while end > 0 {
        let suffix_next = input[end..].chars().next();
        let prefix_last = input[..end].chars().next_back();
        if suffix_next.is_some_and(is_cluster_continuation) || prefix_last == Some('\u{200D}') {
            if let Some(prev) = prefix_last {
                end -= prev.len_utf8();
                continue;
            }
        }
        if prefix_last.is_some_and(is_regional_indicator) && suffix_next.is_some_and(is_regional_indicator) {
            let ri_count = input[..end].chars().rev().take_while(|c| is_regional_indicator(*c)).count();
            if ri_count % 2 == 1 {
                end -= prefix_last.map_or(0, char::len_utf8);
                continue;
            }
        }
        break;
    }
    end
}

#[inline]
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    &input[..safe_truncate_boundary(input, max_bytes)]
}

pub fn truncate_chars(input: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match input.char_indices().nth(max_chars) {
        Some((idx, _)) => truncate_utf8_bytes(input, idx),
        None => input,
    }
}

pub fn truncate_utf8_with_ellipsis(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    const ELLIPSIS: &str = "…";
    if max_bytes <= ELLIPSIS.len() {
        return truncate_utf8_bytes(input, max_bytes).to_owned();
    }
    let prefix = truncate_utf8_bytes(input, max_bytes - ELLIPSIS.len());
    format!("{prefix}{ELLIPSIS}")
}

/// Unfolds multi-line header strings and collapses control/whitespace runs into single spaces.
pub fn sanitize_single_line(input: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(input.len().min(max_bytes));
    let mut pending_space = false;
    for ch in input.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !cleaned.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            cleaned.push(' ');
            pending_space = false;
        }
        cleaned.push(ch);
    }
    if cleaned.len() <= max_bytes {
        cleaned
    } else {
        cleaned.truncate(safe_truncate_boundary(&cleaned, max_bytes));
        cleaned.trim_end().to_owned()
    }
}

/// Normalizes CRLF to LF, strips disallowed C0/C1 control chars, and bounds to `max_bytes`.
pub fn sanitize_multiline_body(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut prev_cr = false;
    for ch in input.chars() {
        if ch == '\r' {
            out.push('\n');
            prev_cr = true;
        } else if ch == '\n' {
            if !prev_cr {
                out.push('\n');
            }
            prev_cr = false;
        } else {
            prev_cr = false;
            if ch == '\t' || !ch.is_control() {
                out.push(ch);
            }
        }
    }
    if out.len() > max_bytes {
        out.truncate(safe_truncate_boundary(&out, max_bytes));
    }
    out
}

/// Strips control chars from storage keys and bounds keys exceeding `max_bytes` via SHA-256 suffix.
pub fn normalize_storage_key(raw: &str, max_bytes: usize) -> Option<String> {
    let mut compact = String::with_capacity(raw.len().min(max_bytes + 64));
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if ch.is_whitespace() {
            if !compact.is_empty() {
                prev_space = true;
            }
            continue;
        }
        if prev_space {
            compact.push(' ');
            prev_space = false;
        }
        compact.push(ch);
    }
    let trimmed = compact.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_owned());
    }
    let digest_hex = hex::encode(Sha256::digest(trimmed.as_bytes()));
    let suffix = format!("~sha256:{digest_hex}");
    if max_bytes <= suffix.len() {
        return Some(digest_hex[..max_bytes.min(digest_hex.len())].to_owned());
    }
    let prefix = truncate_utf8_bytes(trimmed, max_bytes - suffix.len()).trim_end();
    Some(format!("{prefix}{suffix}"))
}

pub fn chunk_utf8_safe(input: &str, max_chunk_bytes: usize) -> Vec<&str> {
    if input.is_empty() {
        return Vec::new();
    }
    let budget = max_chunk_bytes.max(16);
    let (mut chunks, mut cursor) = (Vec::new(), 0);
    while cursor < input.len() {
        let rem = &input[cursor..];
        if rem.len() <= budget {
            chunks.push(rem);
            break;
        }
        let hard_end = safe_truncate_boundary(rem, budget);
        if hard_end == 0 {
            let step = rem.chars().next().map_or(1, char::len_utf8);
            chunks.push(&rem[..step]);
            cursor += step;
            continue;
        }
        let min_soft = (hard_end * 3) / 4;
        let window = &rem[min_soft..hard_end];
        let split_at = window
            .rfind('\n')
            .map(|r| min_soft + r + 1)
            .or_else(|| window.rfind(' ').map(|r| min_soft + r + 1))
            .unwrap_or(hard_end);
        chunks.push(&rem[..split_at]);
        cursor += split_at;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_cjk_and_zwj_emoji_without_panicking_or_splitting_clusters() {
        let text = "通知：👨‍👩‍👧‍👦报名表截止";
        for cap in 0..=text.len() + 4 {
            let sliced = truncate_utf8_bytes(text, cap);
            assert!(sliced.len() <= cap);
            assert!(!sliced.ends_with('\u{200D}'));
        }
        assert_eq!(truncate_utf8_bytes(text, 20), "通知：");
        assert_eq!(truncate_utf8_bytes(text, 34), "通知：👨‍👩‍👧‍👦");
    }

    #[test]
    fn preserves_regional_indicator_flag_pairs_and_skin_tones() {
        let flag_and_wave = "🇨🇳👋🏽你好";
        assert_eq!(truncate_utf8_bytes(flag_and_wave, 6), "");
        assert_eq!(truncate_utf8_bytes(flag_and_wave, 8), "🇨🇳");
        assert_eq!(truncate_utf8_bytes(flag_and_wave, 12), "🇨🇳");
        assert_eq!(truncate_utf8_bytes(flag_and_wave, 16), "🇨🇳👋🏽");
    }

    #[test]
    fn normalizes_control_chars_and_bounds_oversized_storage_keys() {
        let folded = "  <msg-id-01\r\n\t@mail.example.com>  ";
        assert_eq!(
            normalize_storage_key(folded, MAX_STORAGE_KEY_BYTES).as_deref(),
            Some("<msg-id-01@mail.example.com>")
        );
        let huge = format!("thread/{}/{}", "竞赛群", "x".repeat(1500));
        let b1 = normalize_storage_key(&huge, MAX_STORAGE_KEY_BYTES).unwrap();
        let b2 = normalize_storage_key(&huge, MAX_STORAGE_KEY_BYTES).unwrap();
        assert_eq!(b1, b2);
        assert!(b1.len() <= MAX_STORAGE_KEY_BYTES && b1.contains("~sha256:"));
    }

    #[test]
    fn chunks_mixed_cjk_text_cleanly() {
        let msg = "第一段：请大家在周五前提交材料。\n第二段：逾期系统自动关闭通道。\n第三段：如有疑问联系助教。";
        let chunks = chunk_utf8_safe(msg, 52);
        assert!(chunks.len() >= 2 && chunks.concat() == msg);
    }
}
