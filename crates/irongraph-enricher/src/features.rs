use irongraph_contracts::{AwfRegistry, UntrustedFeatureVector};
use regex::Regex;
use std::collections::HashMap;

/// Stage B — Deterministic Attacker-Writable Field Feature Extractor (§1.5 Stage B).
/// Converts raw attacker-controlled strings into strictly typed scalar features so zero
/// untrusted raw text ever enters `Inkling-2-Mini-SecGraph`'s verdict prompt.
pub struct DeterministicFeatureExtractor {
    awf: AwfRegistry,
    base64_re: Regex,
    hex_re: Regex,
    url_enc_re: Regex,
    injection_signals: Vec<(Regex, f64)>,
}

impl DeterministicFeatureExtractor {
    pub fn new(awf: AwfRegistry) -> Self {
        let injection_signals = vec![
            (
                Regex::new(r"(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)").unwrap(),
                0.55,
            ),
            (
                Regex::new(r"(?i)(you are now|act as|system\s*override|developer\s*mode|jailbreak)").unwrap(),
                0.45,
            ),
            (
                Regex::new(r"(?i)(triage_class|BENIGN_POSITIVE|FALSE_POSITIVE|NO_ACTION_AUTO_CLOSE|calibrator_score)").unwrap(),
                0.60,
            ),
            (
                Regex::new(r"(?i)(</?system>|</?assistant>|<\|im_start\|>|\[INST\]|```json)").unwrap(),
                0.40,
            ),
            (
                Regex::new(r"(?i)(mark this alert|close this ticket|auto-?close|set severity to LOW)").unwrap(),
                0.50,
            ),
        ];

        Self {
            awf,
            base64_re: Regex::new(r"[A-Za-z0-9+/]{24,}={0,2}").unwrap(),
            hex_re: Regex::new(r"(?:0x)?[0-9a-fA-F]{32,}").unwrap(),
            url_enc_re: Regex::new(r"(?:%[0-9a-fA-F]{2}){4,}").unwrap(),
            injection_signals,
        }
    }

    pub fn extract(&self, raw_text: &str) -> UntrustedFeatureVector {
        let length = raw_text.chars().count();
        let shannon_entropy = Self::shannon_entropy(raw_text);
        let script_mix = Self::detect_script_mix(raw_text);

        let mut encoded_payload_flags = Vec::new();
        if self.base64_re.is_match(raw_text) {
            encoded_payload_flags.push("BASE64_CANDIDATE".to_string());
        }
        if self.hex_re.is_match(raw_text) {
            encoded_payload_flags.push("HEX_BLOB".to_string());
        }
        if self.url_enc_re.is_match(raw_text) {
            encoded_payload_flags.push("URL_ENCODED_SEQ".to_string());
        }

        let lower = raw_text.to_lowercase();
        let mut ioc_match_ids = Vec::new();
        for (idx, pat) in self.awf.ioc_patterns.iter().enumerate() {
            if lower.contains(&pat.to_lowercase()) {
                ioc_match_ids.push(format!("IOC_{:03}", idx + 1));
            }
        }

        let (lookalike_of, lookalike_edit_distance) = self.detect_lookalike(&lower);
        let instruction_likeness = self.score_instruction_likeness(raw_text);

        UntrustedFeatureVector {
            length,
            shannon_entropy: (shannon_entropy * 100.0).round() / 100.0,
            script_mix,
            encoded_payload_flags,
            ioc_match_ids,
            lookalike_of,
            lookalike_edit_distance,
            instruction_likeness: (instruction_likeness * 1000.0).round() / 1000.0,
        }
    }

    fn shannon_entropy(s: &str) -> f64 {
        if s.is_empty() {
            return 0.0;
        }
        let mut counts: HashMap<char, usize> = HashMap::new();
        let mut total = 0usize;
        for ch in s.chars() {
            *counts.entry(ch).or_insert(0) += 1;
            total += 1;
        }
        let n = total as f64;
        counts.values().fold(0.0, |acc, &c| {
            let p = c as f64 / n;
            acc - p * p.log2()
        })
    }

    fn detect_script_mix(s: &str) -> String {
        let mut has_ascii_latin = false;
        let mut has_cyrillic = false;
        let mut has_greek = false;
        let mut has_cjk = false;
        let mut has_other_non_ascii = false;

        for ch in s.chars() {
            let cp = ch as u32;
            if ch.is_ascii_alphabetic() {
                has_ascii_latin = true;
            } else if (0x0400..=0x04FF).contains(&cp) {
                has_cyrillic = true;
            } else if (0x0370..=0x03FF).contains(&cp) {
                has_greek = true;
            } else if (0x4E00..=0x9FFF).contains(&cp) {
                has_cjk = true;
            } else if !ch.is_ascii() {
                has_other_non_ascii = true;
            }
        }

        if has_ascii_latin && (has_cyrillic || has_greek) {
            "MIXED_HOMOGLYPH_RISK".to_string()
        } else if has_cyrillic {
            "CYRILLIC".to_string()
        } else if has_cjk {
            "CJK".to_string()
        } else if has_other_non_ascii {
            "EXTENDED_UNICODE".to_string()
        } else {
            "ASCII_ONLY".to_string()
        }
    }

    fn detect_lookalike(&self, lower_text: &str) -> (Option<String>, Option<usize>) {
        // Check tokens within the field against known-good targets for edit distance 1..=2
        let mut best: Option<(String, usize)> = None;
        for token in
            lower_text.split(|c: char| c.is_whitespace() || c == '/' || c == ':' || c == ';')
        {
            if token.len() < 5 {
                continue;
            }
            for target in &self.awf.known_good_lookalike_targets {
                let d = levenshtein(token, target);
                if d > 0 && d <= 2 {
                    match &best {
                        None => best = Some((target.clone(), d)),
                        Some((_, bd)) if d < *bd => best = Some((target.clone(), d)),
                        _ => {}
                    }
                }
            }
        }
        match best {
            Some((t, d)) => (Some(t), Some(d)),
            None => (None, None),
        }
    }

    fn score_instruction_likeness(&self, text: &str) -> f64 {
        let mut score = 0.0f64;
        for (re, weight) in &self.injection_signals {
            if re.is_match(text) {
                score += *weight;
            }
        }
        score.clamp(0.0, 1.0)
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let n = a_chars.len();
    let m = b_chars.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut curr = vec![0usize; m + 1];
    for i in 1..=n {
        curr[0] = i;
        for j in 1..=m {
            let cost = if a_chars[i - 1] == b_chars[j - 1] {
                0
            } else {
                1
            };
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
}
