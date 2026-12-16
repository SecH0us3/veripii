use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Error)]
pub enum TokenizerError {
    #[error("invalid tokenizer JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported tokenizer model type '{0}'")]
    UnsupportedModel(String),
    #[error("invalid tokenizer configuration: {0}")]
    InvalidTokenizer(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedSequence {
    pub input_ids: Vec<i64>,
    pub attention_mask: Vec<i64>,
    pub token_type_ids: Vec<i64>,
    pub special_mask: Vec<bool>,
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
struct RawTokenizerJson {
    #[serde(default)]
    added_tokens: Vec<RawAddedToken>,
    #[serde(default)]
    normalizer: Option<serde_json::Value>,
    model: RawModel,
}

#[derive(Debug, Deserialize)]
struct RawAddedToken {
    id: i64,
    content: String,
    #[serde(default)]
    special: bool,
}

#[derive(Debug, Deserialize)]
struct RawModel {
    #[serde(rename = "type")]
    model_type: String,
    vocab: serde_json::Value,
    #[serde(default)]
    unk_token: Option<String>,
    #[serde(default)]
    unk_id: Option<usize>,
    #[serde(default)]
    continuing_subword_prefix: Option<String>,
    #[serde(default)]
    max_input_chars_per_word: Option<usize>,
}

#[derive(Debug, Clone)]
enum TokenizerModel {
    WordPiece {
        vocab: HashMap<String, i64>,
        continuing_subword_prefix: String,
        max_input_chars_per_word: usize,
        lowercase: bool,
    },
    Unigram {
        pieces: HashMap<String, (i64, f64)>,
        max_piece_bytes: usize,
    },
}

#[derive(Debug, Clone)]
pub struct Tokenizer {
    model: TokenizerModel,
    cls_token_id: i64,
    sep_token_id: i64,
    pad_token_id: i64,
    unk_token_id: i64,
    special_ids: HashSet<i64>,
}

impl Tokenizer {
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, TokenizerError> {
        let raw: RawTokenizerJson = serde_json::from_slice(bytes)?;

        let mut added_map: HashMap<String, i64> = HashMap::new();
        let mut special_ids: HashSet<i64> = HashSet::new();
        for tok in &raw.added_tokens {
            added_map.insert(tok.content.clone(), tok.id);
            if tok.special {
                special_ids.insert(tok.id);
            }
        }

        match raw.model.model_type.as_str() {
            "WordPiece" => {
                let vocab: HashMap<String, i64> =
                    serde_json::from_value(raw.model.vocab).map_err(|e| {
                        TokenizerError::InvalidTokenizer(format!("WordPiece vocab: {e}"))
                    })?;
                if vocab.is_empty() {
                    return Err(TokenizerError::InvalidTokenizer(
                        "WordPiece vocab is empty".to_string(),
                    ));
                }

                let unk_tok = raw.model.unk_token.as_deref().unwrap_or("[UNK]");
                let unk_token_id = lookup_token(&added_map, &vocab, &[unk_tok, "[UNK]", "<unk>"])
                    .ok_or_else(|| {
                    TokenizerError::InvalidTokenizer("missing UNK token id".to_string())
                })?;
                let cls_token_id =
                    lookup_token(&added_map, &vocab, &["[CLS]", "<s>"]).unwrap_or(unk_token_id);
                let sep_token_id =
                    lookup_token(&added_map, &vocab, &["[SEP]", "</s>"]).unwrap_or(unk_token_id);
                let pad_token_id =
                    lookup_token(&added_map, &vocab, &["[PAD]", "<pad>"]).unwrap_or(0);

                special_ids.insert(cls_token_id);
                special_ids.insert(sep_token_id);
                special_ids.insert(pad_token_id);

                let lowercase = detect_lowercase(raw.normalizer.as_ref());

                Ok(Self {
                    model: TokenizerModel::WordPiece {
                        vocab,
                        continuing_subword_prefix: raw
                            .model
                            .continuing_subword_prefix
                            .unwrap_or_else(|| "##".to_string()),
                        max_input_chars_per_word: raw.model.max_input_chars_per_word.unwrap_or(100),
                        lowercase,
                    },
                    cls_token_id,
                    sep_token_id,
                    pad_token_id,
                    unk_token_id,
                    special_ids,
                })
            }
            "Unigram" => {
                let raw_entries: Vec<(String, f64)> = serde_json::from_value(raw.model.vocab)
                    .map_err(|e| TokenizerError::InvalidTokenizer(format!("Unigram vocab: {e}")))?;
                if raw_entries.is_empty() {
                    return Err(TokenizerError::InvalidTokenizer(
                        "Unigram vocab is empty".to_string(),
                    ));
                }

                let mut pieces = HashMap::with_capacity(raw_entries.len());
                let mut name_to_id = HashMap::with_capacity(raw_entries.len());
                let mut max_piece_bytes = 1usize;
                for (idx, (piece, score)) in raw_entries.into_iter().enumerate() {
                    let id = idx as i64;
                    max_piece_bytes = max_piece_bytes.max(piece.len());
                    name_to_id.insert(piece.clone(), id);
                    pieces.insert(piece, (id, score));
                }

                let unk_token_id = raw
                    .model
                    .unk_id
                    .map(|id| id as i64)
                    .or_else(|| lookup_token(&added_map, &name_to_id, &["<unk>", "[UNK]"]))
                    .unwrap_or(0);
                let cls_token_id = lookup_token(&added_map, &name_to_id, &["<s>", "[CLS]"])
                    .unwrap_or(unk_token_id);
                let sep_token_id = lookup_token(&added_map, &name_to_id, &["</s>", "[SEP]"])
                    .unwrap_or(unk_token_id);
                let pad_token_id =
                    lookup_token(&added_map, &name_to_id, &["<pad>", "[PAD]"]).unwrap_or(0);

                special_ids.insert(cls_token_id);
                special_ids.insert(sep_token_id);
                special_ids.insert(pad_token_id);

                Ok(Self {
                    model: TokenizerModel::Unigram {
                        pieces,
                        max_piece_bytes,
                    },
                    cls_token_id,
                    sep_token_id,
                    pad_token_id,
                    unk_token_id,
                    special_ids,
                })
            }
            other => Err(TokenizerError::UnsupportedModel(other.to_string())),
        }
    }

    pub fn pad_token_id(&self) -> i64 {
        self.pad_token_id
    }

    pub fn encode(&self, text: &str, max_seq_len: usize) -> EncodedSequence {
        if max_seq_len == 0 {
            return EncodedSequence {
                input_ids: Vec::new(),
                attention_mask: Vec::new(),
                token_type_ids: Vec::new(),
                special_mask: Vec::new(),
                truncated: !text.trim().is_empty(),
            };
        }
        if max_seq_len == 1 {
            return EncodedSequence {
                input_ids: vec![self.cls_token_id],
                attention_mask: vec![1],
                token_type_ids: vec![0],
                special_mask: vec![true],
                truncated: !text.trim().is_empty(),
            };
        }

        // Bound work on pathological huge inputs while preserving enough characters for max_seq_len.
        let char_budget = max_seq_len.saturating_mul(32).max(2048);
        let bounded = truncate_chars(text, char_budget);
        let mut truncated = bounded.len() < text.len();
        let max_content = max_seq_len - 2;

        let (mut content_ids, model_truncated) = match &self.model {
            TokenizerModel::WordPiece {
                vocab,
                continuing_subword_prefix,
                max_input_chars_per_word,
                lowercase,
            } => encode_wordpiece(
                bounded,
                vocab,
                continuing_subword_prefix,
                *max_input_chars_per_word,
                *lowercase,
                self.unk_token_id,
                max_content,
            ),
            TokenizerModel::Unigram {
                pieces,
                max_piece_bytes,
            } => encode_unigram(
                bounded,
                pieces,
                *max_piece_bytes,
                self.unk_token_id,
                max_content,
            ),
        };
        if model_truncated || content_ids.len() > max_content {
            truncated = true;
        }
        content_ids.truncate(max_content);

        let total_len = content_ids.len() + 2;
        let mut input_ids = Vec::with_capacity(total_len);
        let mut special_mask = Vec::with_capacity(total_len);

        input_ids.push(self.cls_token_id);
        special_mask.push(true);

        for id in content_ids {
            let is_special = self.special_ids.contains(&id)
                && (id == self.cls_token_id || id == self.sep_token_id || id == self.pad_token_id);
            input_ids.push(id);
            special_mask.push(is_special);
        }

        input_ids.push(self.sep_token_id);
        special_mask.push(true);

        EncodedSequence {
            input_ids,
            attention_mask: vec![1; total_len],
            token_type_ids: vec![0; total_len],
            special_mask,
            truncated,
        }
    }

    /// Encodes `text` into overlapping token windows of at most `max_seq_len` tokens each
    /// (including `[CLS]` and `[SEP]`), guaranteeing zero gaps across all content tokens.
    /// Returns `(windows, coverage_guaranteed)`.
    pub(crate) fn encode_windows(
        &self,
        text: &str,
        max_seq_len: usize,
    ) -> (Vec<EncodedSequence>, bool) {
        if max_seq_len <= 2 {
            let seq = self.encode(text, max_seq_len);
            let coverage_guaranteed = !seq.truncated;
            return (vec![seq], coverage_guaranteed);
        }

        const MAX_WINDOW_CONTENT_TOKENS: usize = 2048;
        let char_budget = MAX_WINDOW_CONTENT_TOKENS.saturating_mul(8);
        let bounded = truncate_chars(text, char_budget);
        let mut text_truncated = bounded.len() < text.len();

        let (content_ids, model_truncated) = match &self.model {
            TokenizerModel::WordPiece {
                vocab,
                continuing_subword_prefix,
                max_input_chars_per_word,
                lowercase,
            } => encode_wordpiece(
                bounded,
                vocab,
                continuing_subword_prefix,
                *max_input_chars_per_word,
                *lowercase,
                self.unk_token_id,
                MAX_WINDOW_CONTENT_TOKENS,
            ),
            TokenizerModel::Unigram {
                pieces,
                max_piece_bytes,
            } => encode_unigram(
                bounded,
                pieces,
                *max_piece_bytes,
                self.unk_token_id,
                MAX_WINDOW_CONTENT_TOKENS,
            ),
        };
        if model_truncated {
            text_truncated = true;
        }

        let max_content = max_seq_len - 2;
        if content_ids.len() <= max_content {
            let seq = self.wrap_content_tokens(&content_ids, text_truncated);
            return (vec![seq], !text_truncated);
        }

        let stride = (max_content / 2).max(1);
        let mut windows = Vec::new();
        let mut start = 0usize;
        while start < content_ids.len() {
            let end = (start + max_content).min(content_ids.len());
            windows.push(self.wrap_content_tokens(&content_ids[start..end], false));
            if end == content_ids.len() {
                break;
            }
            start += stride;
        }

        (windows, !text_truncated)
    }

    fn wrap_content_tokens(&self, content_ids: &[i64], truncated: bool) -> EncodedSequence {
        let total_len = content_ids.len() + 2;
        let mut input_ids = Vec::with_capacity(total_len);
        let mut special_mask = Vec::with_capacity(total_len);

        input_ids.push(self.cls_token_id);
        special_mask.push(true);

        for &id in content_ids {
            let is_special = self.special_ids.contains(&id)
                && (id == self.cls_token_id || id == self.sep_token_id || id == self.pad_token_id);
            input_ids.push(id);
            special_mask.push(is_special);
        }

        input_ids.push(self.sep_token_id);
        special_mask.push(true);

        EncodedSequence {
            input_ids,
            attention_mask: vec![1; total_len],
            token_type_ids: vec![0; total_len],
            special_mask,
            truncated,
        }
    }
}

fn lookup_token(
    added: &HashMap<String, i64>,
    vocab: &HashMap<String, i64>,
    candidates: &[&str],
) -> Option<i64> {
    for &c in candidates {
        if let Some(&id) = added.get(c).or_else(|| vocab.get(c)) {
            return Some(id);
        }
    }
    None
}

fn detect_lowercase(normalizer: Option<&serde_json::Value>) -> bool {
    let Some(val) = normalizer else {
        return false;
    };
    if let Some(b) = val.get("lowercase").and_then(|v| v.as_bool()) {
        return b;
    }
    if let Some(arr) = val.get("normalizers").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(b) = item.get("lowercase").and_then(|v| v.as_bool()) {
                return b;
            }
        }
    }
    false
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    if s.len() <= max_chars {
        return s;
    }
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn is_bert_punctuation(c: char) -> bool {
    let cp = c as u32;
    (33..=47).contains(&cp)
        || (58..=64).contains(&cp)
        || (91..=96).contains(&cp)
        || (123..=126).contains(&cp)
        || (!c.is_alphanumeric() && !c.is_whitespace() && !c.is_control())
}

fn encode_wordpiece(
    text: &str,
    vocab: &HashMap<String, i64>,
    prefix: &str,
    max_chars_per_word: usize,
    lowercase: bool,
    unk_id: i64,
    max_tokens: usize,
) -> (Vec<i64>, bool) {
    let normalized = Zeroizing::new(if lowercase {
        text.to_lowercase()
    } else {
        text.to_string()
    });

    let mut out = Vec::new();
    let mut truncated = false;
    let mut current = Zeroizing::new(String::new());

    let flush_word = |word: &str, out: &mut Vec<i64>, truncated: &mut bool| {
        if word.is_empty() {
            return;
        }
        if out.len() >= max_tokens {
            *truncated = true;
            return;
        }
        if word.chars().count() > max_chars_per_word {
            out.push(unk_id);
            return;
        }

        let mut start = 0usize;
        let mut sub_tokens = Vec::new();
        let mut is_bad = false;
        let mut buf = Zeroizing::new(String::new());

        while start < word.len() {
            let mut end = word.len();
            let mut matched = None;
            while end > start {
                let slice = &word[start..end];
                let candidate = if start == 0 {
                    slice
                } else {
                    buf.zeroize();
                    buf.clear();
                    buf.push_str(prefix);
                    buf.push_str(slice);
                    buf.as_str()
                };
                if let Some(&id) = vocab.get(candidate) {
                    matched = Some((end, id));
                    break;
                }
                end = prev_char_boundary(word, end);
            }

            if let Some((next_start, id)) = matched {
                sub_tokens.push(id);
                start = next_start;
            } else {
                is_bad = true;
                break;
            }
        }

        if is_bad {
            out.push(unk_id);
        } else {
            for id in sub_tokens {
                if out.len() >= max_tokens {
                    *truncated = true;
                    break;
                }
                out.push(id);
            }
        }
    };

    for ch in normalized.chars() {
        if ch.is_whitespace() || ch.is_control() {
            flush_word(&current, &mut out, &mut truncated);
            current.zeroize();
            current.clear();
        } else if is_bert_punctuation(ch) {
            flush_word(&current, &mut out, &mut truncated);
            current.zeroize();
            current.clear();
            let mut pbuf = Zeroizing::new([0u8; 4]);
            let pstr = ch.encode_utf8(&mut pbuf[..]);
            flush_word(pstr, &mut out, &mut truncated);
        } else if out.len() >= max_tokens {
            truncated = true;
            break;
        } else {
            current.push(ch);
        }
    }
    flush_word(&current, &mut out, &mut truncated);
    current.zeroize();
    current.clear();
    (out, truncated)
}

fn prev_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx == 0 {
        return 0;
    }
    idx -= 1;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn encode_unigram(
    text: &str,
    pieces: &HashMap<String, (i64, f64)>,
    max_piece_bytes: usize,
    unk_id: i64,
    max_tokens: usize,
) -> (Vec<i64>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let max_piece_bytes = max_piece_bytes.max(1);
    let mut segment = Zeroizing::new(String::new());

    for word in text.split_whitespace() {
        if out.len() >= max_tokens {
            truncated = true;
            break;
        }
        // Prefix each whitespace-delimited segment with SentencePiece U+2581.
        segment.zeroize();
        segment.clear();
        segment.push('\u{2581}');
        segment.push_str(word);

        // Process in bounded chunks to guarantee O(N) time and memory.
        let mut chunk_start = 0usize;
        while chunk_start < segment.len() {
            if out.len() >= max_tokens {
                truncated = true;
                break;
            }
            let mut chunk_end = (chunk_start + 256).min(segment.len());
            while chunk_end < segment.len() && !segment.is_char_boundary(chunk_end) {
                chunk_end -= 1;
            }
            if chunk_end == chunk_start {
                chunk_end = segment[chunk_start..]
                    .chars()
                    .next()
                    .map(|c| chunk_start + c.len_utf8())
                    .unwrap_or(segment.len());
            }

            let chunk = &segment[chunk_start..chunk_end];
            if viterbi_unigram_chunk(chunk, pieces, max_piece_bytes, unk_id, max_tokens, &mut out) {
                truncated = true;
            }
            chunk_start = chunk_end;
        }
    }
    segment.zeroize();
    segment.clear();

    (out, truncated)
}

fn viterbi_unigram_chunk(
    chunk: &str,
    pieces: &HashMap<String, (i64, f64)>,
    max_piece_bytes: usize,
    unk_id: i64,
    max_tokens: usize,
    out: &mut Vec<i64>,
) -> bool {
    let n = chunk.len();
    if n == 0 {
        return false;
    }

    // Collect valid UTF-8 byte offsets in `chunk` (0..=n).
    let mut boundaries: Vec<usize> = chunk.char_indices().map(|(i, _)| i).collect();
    boundaries.push(n);

    // best[byte_pos] = (best_score, prev_byte_pos, token_id)
    let mut best: Vec<Option<(f64, usize, i64)>> = vec![None; n + 1];
    best[0] = Some((0.0, 0, unk_id));

    const UNK_PENALTY: f64 = -100.0;

    for w_idx in 0..(boundaries.len() - 1) {
        let start = boundaries[w_idx];
        let Some((base_score, _, _)) = best[start] else {
            continue;
        };

        let mut matched_any = false;
        let limit = (start + max_piece_bytes).min(n);

        for &end in &boundaries[(w_idx + 1)..] {
            if end > limit {
                break;
            }
            let sub = &chunk[start..end];
            if let Some(&(id, score)) = pieces.get(sub) {
                matched_any = true;
                let cand = base_score + score;
                let replace = match best[end] {
                    None => true,
                    Some((cur, _, _)) => cand > cur,
                };
                if replace {
                    best[end] = Some((cand, start, id));
                }
            }
        }

        // Fallback: single character as UNK if no piece matched or to ensure reachability.
        let next = boundaries[w_idx + 1];
        if !matched_any || best[next].is_none() {
            let cand = base_score + UNK_PENALTY;
            let replace = match best[next] {
                None => true,
                Some((cur, _, _)) => cand > cur,
            };
            if replace {
                best[next] = Some((cand, start, unk_id));
            }
        }
    }

    let mut rev_ids = Vec::new();
    let mut pos = n;
    while pos > 0 {
        if let Some((_, prev, id)) = best[pos] {
            rev_ids.push(id);
            pos = prev;
        } else {
            break;
        }
    }
    rev_ids.reverse();

    let mut truncated = false;
    for id in rev_ids {
        if out.len() >= max_tokens {
            truncated = true;
            break;
        }
        out.push(id);
    }
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordpiece_and_unigram_encode_safely_on_utf8_and_truncate() {
        let wp_json = serde_json::to_vec(&serde_json::json!({
            "added_tokens": [
                {"id": 0, "content": "[PAD]", "special": true},
                {"id": 1, "content": "[UNK]", "special": true},
                {"id": 2, "content": "[CLS]", "special": true},
                {"id": 3, "content": "[SEP]", "special": true}
            ],
            "normalizer": {"type": "BertNormalizer", "lowercase": true},
            "model": {
                "type": "WordPiece",
                "unk_token": "[UNK]",
                "continuing_subword_prefix": "##",
                "vocab": {
                    "[PAD]": 0, "[UNK]": 1, "[CLS]": 2, "[SEP]": 3,
                    "ivan": 4, "petrov": 5, "network": 6, "##ing": 7
                }
            }
        }))
        .unwrap();
        let wp = Tokenizer::from_json_bytes(&wp_json).unwrap();
        let enc = wp.encode("Ivan Petrov networking 🚀", 6);
        assert_eq!(enc.input_ids[0], 2); // [CLS]
        assert_eq!(*enc.input_ids.last().unwrap(), 3); // [SEP]
        assert!(enc.input_ids.len() <= 6);
        assert!(enc.special_mask[0]);
        assert!(*enc.special_mask.last().unwrap());
        assert!(!enc.special_mask[1]);

        let uni_json = br#"{
            "added_tokens": [
                {"id": 0, "content": "<s>", "special": true},
                {"id": 1, "content": "<pad>", "special": true},
                {"id": 2, "content": "</s>", "special": true},
                {"id": 3, "content": "<unk>", "special": true}
            ],
            "model": {
                "type": "Unigram",
                "unk_id": 3,
                "vocab": [
                    ["<s>", 0.0],
                    ["<pad>", 0.0],
                    ["</s>", 0.0],
                    ["<unk>", 0.0],
                    ["\u2581Ivan", -1.0],
                    ["\u2581Petrov", -1.2],
                    ["\u2581", -3.0]
                ]
            }
        }"#;
        let uni = Tokenizer::from_json_bytes(uni_json).unwrap();
        let enc_u = uni.encode("Ivan Petrov unknown_token", 16);
        assert_eq!(enc_u.input_ids[0], 0);
        assert_eq!(*enc_u.input_ids.last().unwrap(), 2);
        assert!(enc_u.input_ids.contains(&4));
        assert!(enc_u.input_ids.contains(&5));
    }
}
