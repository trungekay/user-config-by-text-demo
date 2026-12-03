//! Free-text command parser.
//!
//! Two layers, in order of authority:
//!
//! 1. A keyword layer driven by the registry (`parse` hints): it finds which
//!    settings a sentence talks about, reads the verb in front of each one
//!    (bật/tắt/bỏ/thêm...) and the value after it. Deterministic, works
//!    offline, and is what every preview is built from when it matches.
//! 2. A JEV layer that only runs when layer 1 found nothing: it asks the model
//!    yes/no per registry key, then asks for the value. Anything it produces
//!    is tagged `origin = "jev"` and is forced through user confirmation.
//!
//! A [`Session`] carries the target user and half-finished actions between
//! messages, so "anh Nam" followed by "bật dark mode" works.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use jev::{Answer, Evaluation, Question, Questions};
use regex::Regex;
use serde_json::{json, Value};

use crate::gateway::{GatewayResult, OperationGroup, RiskAssessment, RiskLevel};
use crate::models::{
    ClarificationKind, ConfigAction, ConfigRegistry, JevParseResult, ParseStatus, PatchOp,
    UserRecord,
};

/// Sample phrasings shown when the parser cannot understand a message.
pub const EXAMPLES: &[&str] = &[
    "bật dark mode",
    "cho quyền duyệt đơn mua",
    "đặt hạn mức duyệt 50 triệu",
    "thêm chi nhánh HN, bỏ HCM",
    "tắt email, bật zalo",
    "bật MFA",
    "timeout 30 phút",
];

pub fn strip_accents(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let mapped = match ch {
            'à' | 'á' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ằ' | 'ắ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ầ'
            | 'ấ' | 'ẩ' | 'ẫ' | 'ậ' => 'a',
            'À' | 'Á' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ằ' | 'Ắ' | 'Ẳ' | 'Ẵ' | 'Ặ' | 'Â' | 'Ầ'
            | 'Ấ' | 'Ẩ' | 'Ẫ' | 'Ậ' => 'A',
            'è' | 'é' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ề' | 'ế' | 'ể' | 'ễ' | 'ệ' => 'e',
            'È' | 'É' | 'Ẻ' | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ề' | 'Ế' | 'Ể' | 'Ễ' | 'Ệ' => 'E',
            'ì' | 'í' | 'ỉ' | 'ĩ' | 'ị' => 'i',
            'Ì' | 'Í' | 'Ỉ' | 'Ĩ' | 'Ị' => 'I',
            'ò' | 'ó' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ồ' | 'ố' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ờ'
            | 'ớ' | 'ở' | 'ỡ' | 'ợ' => 'o',
            'Ò' | 'Ó' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ồ' | 'Ố' | 'Ổ' | 'Ỗ' | 'Ộ' | 'Ơ' | 'Ờ'
            | 'Ớ' | 'Ở' | 'Ỡ' | 'Ợ' => 'O',
            'ù' | 'ú' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ừ' | 'ứ' | 'ử' | 'ữ' | 'ự' => 'u',
            'Ù' | 'Ú' | 'Ủ' | 'Ũ' | 'Ụ' | 'Ư' | 'Ừ' | 'Ứ' | 'Ử' | 'Ữ' | 'Ự' => 'U',
            'ỳ' | 'ý' | 'ỷ' | 'ỹ' | 'ỵ' => 'y',
            'Ỳ' | 'Ý' | 'Ỷ' | 'Ỹ' | 'Ỵ' => 'Y',
            'đ' => 'd',
            'Đ' => 'D',
            other => other,
        };
        out.push(mapped);
    }
    out
}

pub fn norm(input: &str) -> String {
    static SPACE: OnceLock<Regex> = OnceLock::new();
    SPACE
        .get_or_init(|| Regex::new(r"\s+").expect("valid regex"))
        .replace_all(&strip_accents(input).to_lowercase(), " ")
        .trim()
        .to_string()
}

/// `norm()` that also records, for every char of the result, the char index
/// it came from in the input — so a span in the normalised text can be shown
/// back to the user in their own wording.
pub fn norm_with_map(input: &str) -> (String, Vec<usize>) {
    let stripped = strip_accents(input);
    let mut out = String::with_capacity(input.len());
    let mut map: Vec<usize> = Vec::with_capacity(input.len());
    let mut pending_space = false;
    for (ci, ch) in stripped.chars().enumerate() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        for lc in ch.to_lowercase() {
            if pending_space {
                out.push(' ');
                map.push(ci);
                pending_space = false;
            }
            out.push(lc);
            map.push(ci);
        }
    }
    (out, map)
}

/// The `raw` wording of a clause recognised in the normalised text.
fn span_to_original(raw: &str, map: &[usize], normed: &str, span: Span) -> String {
    let s_char = normed[..span.0].chars().count();
    let e_char = normed[span.1..].chars().count();
    let total = normed.chars().count();
    let e_char = total - e_char;
    let chars: Vec<char> = raw.chars().collect();
    let start = map.get(s_char.min(map.len().saturating_sub(1))).copied().unwrap_or(0);
    let end = map
        .get(e_char.saturating_sub(1))
        .copied()
        .unwrap_or(chars.len().saturating_sub(1));
    let is_word = |c: char| !c.is_whitespace() && !";,.:!?()".contains(c);
    let mut a = start;
    while a > 0 && is_word(chars[a - 1]) {
        a -= 1;
    }
    let mut b = (end + 1).min(chars.len());
    while b < chars.len() && is_word(chars[b]) {
        b += 1;
    }
    chars[a..b].iter().collect::<String>().trim().to_string()
}

/// What one actor's conversation remembers between messages.
#[derive(Debug, Clone, Default)]
pub struct Session {
    /// Last user an action was built for.
    pub last_target: Option<String>,
    /// Actions (and keys still needing a value) that have no target yet.
    pub carry: Option<(Vec<ConfigAction>, Vec<String>)>,
    /// A setting whose value the user was asked for, plus the other actions
    /// found in that same message.
    pub awaiting_value: Option<(String, Vec<ConfigAction>)>,
    /// The open question shown to the user, if any.
    pub note: Option<String>,
}

// ---------------------------------------------------------------------------
// Keyword layer
// ---------------------------------------------------------------------------

const ENABLE_VERBS: &[&str] = &[
    "bật",
    "mở",
    "cho phép",
    "cho",
    "cấp",
    "thêm",
    "được phép",
    "được",
    "enable",
    "kích hoạt",
    "áp dụng",
    "set",
];

const DISABLE_VERBS: &[&str] = &[
    "không cho phép",
    "không cho",
    "không được",
    "không cần",
    "chưa cần",
    "không muốn",
    "tắt",
    "đóng",
    "bỏ",
    "thu hồi",
    "hủy",
    "gỡ bỏ",
    "gỡ",
    "xóa",
    "cấm",
    "chặn",
    "ngừng",
    "vô hiệu hóa",
    "disable",
];

const NEGATION_WORDS: &[&str] = &["không", "chưa", "đừng", "khong", "chua", "dung"];

const RESET_WORDS: &[&str] = &["đặt lại", "reset", "khôi phục mặc định", "về mặc định"];

/// Words that mark the token before a value as a person, not a setting
/// ("của tôi" is not the theme "tối").
const PERSON_WORDS: &[&str] = &["cua", "anh", "chi", "em", "ban", "co", "chu", "ong", "ba", "bac", "me"];

/// Filler words that carry no request, ignored when judging whether an
/// unrecognised clause was trying to change something. Normalised form.
const STOPWORDS: &[&str] = &[
    "cho", "cua", "voi", "thi", "la", "di", "lai", "nay", "ay", "nguoi", "do", "duoc", "va", "o",
    "e", "a", "ah", "uh", "um", "nhe", "nha", "het", "xin", "chao", "hello", "hi", "oi", "dum",
    "giup", "ho", "minh", "toi", "tao", "tui", "ban", "anh", "chi", "em", "ong", "ba", "bac",
    "chu", "co", "gi",
];

/// One option of a string/string_array key and the phrases that name it.
struct ValueKw {
    option: String,
    res: Vec<Regex>,
    short: bool,
}

struct KeyMatcher {
    key: String,
    value_type: String,
    subjects: Vec<Regex>,
    values: Vec<ValueKw>,
    implies: bool,
    number: Option<String>,
    /// Length of the longest subject phrase: how specific this key's wording
    /// is. More specific keys claim their spans first, so "hạn mức duyệt đơn
    /// mua" wins over "duyệt đơn" without a hand-maintained priority table.
    specificity: usize,
}

type Span = (usize, usize);
type Val = (Span, String);

/// The `regex` crate has no look-around, so "whole word" matching is done
/// with \b on both ends; every keyword is normed to letters/digits/spaces.
fn kw_regex(raw: &str) -> Regex {
    let parts: Vec<String> = norm(raw)
        .split(' ')
        .filter(|w| !w.is_empty())
        .map(|w| regex::escape(w))
        .collect();
    Regex::new(&format!(r"\b(?:{})\b", parts.join(r"\s+")))
        .expect("valid keyword regex")
}

fn word_regex(raw: &str) -> Regex {
    Regex::new(&format!(
        r"\b({})\b",
        raw.split('|').map(regex::escape).collect::<Vec<_>>().join("|")
    ))
    .expect("valid word regex")
}

fn verb_regex(verbs: &[&str]) -> Regex {
    let mut pats: Vec<String> = verbs.iter().map(|v| norm(v)).collect();
    pats.sort_by_key(|p| std::cmp::Reverse(p.len()));
    word_regex(&pats.join("|"))
}

fn find_all(re: &Regex, text: &str) -> Vec<Span> {
    re.find_iter(text).map(|m| (m.start(), m.end())).collect()
}

fn overlaps(span: Span, other: &[Span]) -> bool {
    other.iter().any(|(s, e)| span.0 < *e && span.1 > *s)
}

/// A subject glued to the end of an already-claimed phrase is a continuation
/// of it ("hạn mức duyệt | đơn mua" is still the limit).
/// True when a restriction word ("chỉ", "duy nhất"...) occurs in `text`.
/// A bare "chi" only counts when the next word is not part of a compound noun
/// ("chi nhánh", "chi phí"...), which the regex crate cannot express without
/// look-ahead.
fn restrict_hit(re: &Regex, text: &str) -> bool {
    re.find_iter(text).any(|m| {
        if m.as_str() != "chi" {
            return true;
        }
        let next = text[m.end()..]
            .trim_start()
            .split(' ')
            .next()
            .unwrap_or("");
        !matches!(
            next,
            "nhanh" | "so" | "phi" | "muc" | "tiet" | "dao" | "dan" | "dinh" | "nhat"
        )
    })
}

fn is_continuation(span: Span, consumed: &[Span]) -> bool {    consumed
        .iter()
        .any(|(_, ce)| *ce <= span.0 && span.0 - *ce <= 2)
}

/// Keeps the longest span of every overlapping group ("kho hn 01" beats "kho hn").
fn dedupe_overlaps<T>(items: Vec<(Span, T)>) -> Vec<(Span, T)> {
    let mut sorted = items;
    sorted.sort_by_key(|((s, e), _)| std::cmp::Reverse(e - s));
    let mut kept: Vec<Span> = Vec::new();
    let mut out = Vec::new();
    for (span, item) in sorted {
        if overlaps(span, &kept) {
            continue;
        }
        kept.push(span);
        out.push((span, item));
    }
    out.sort_by_key(|((s, _), _)| *s);
    out
}

/// `text` with the given byte ranges replaced by spaces. The length does not
/// change, so offsets valid for `text` stay valid for the result.
fn blank_ranges(text: &str, ranges: &[Span]) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    let mut at = HashMap::new();
    for (ci, (bi, _)) in text.char_indices().enumerate() {
        at.insert(bi, ci);
    }
    at.insert(text.len(), chars.len());
    for (s, e) in ranges {
        if let (Some(&a), Some(&b)) = (at.get(s), at.get(e)) {
            for c in &mut chars[a..b] {
                *c = ' ';
            }
        }
    }
    chars.into_iter().collect()
}

/// Verb occurrences in a clause as (start, end, is_enable). A verb contained
/// in a longer one is dropped ("cho" inside "không cho"), and a verb right
/// after không/chưa/đừng is negated.
fn find_verbs(clause: &str) -> Vec<(Span, bool)> {
    static ENABLE: OnceLock<Regex> = OnceLock::new();
    static DISABLE: OnceLock<Regex> = OnceLock::new();
    let enable = ENABLE.get_or_init(|| verb_regex(ENABLE_VERBS));
    let disable = DISABLE.get_or_init(|| verb_regex(DISABLE_VERBS));

    let mut found: Vec<(Span, bool)> = find_all(enable, clause)
        .into_iter()
        .map(|s| (s, true))
        .chain(find_all(disable, clause).into_iter().map(|s| (s, false)))
        .collect();
    found.sort_by_key(|((s, e), _)| std::cmp::Reverse(e - s));
    let mut kept: Vec<Span> = Vec::new();
    let mut out = Vec::new();
    for (span, on) in found {
        if overlaps(span, &kept) {
            continue;
        }
        kept.push(span);
        let before = clause[..span.0].trim_end();
        let negated = NEGATION_WORDS
            .iter()
            .any(|w| before.ends_with(&norm(w)));
        out.push((span, on != negated));
    }
    out
}

/// Clause ranges of a command: split on punctuation and connectors. Dots and
/// commas between digits are left alone ("50.000.000", "1.5 tỷ"). Punctuation
/// is scanned by hand because the regex crate has no look-around and a regex
/// separator would swallow the character before the punctuation.
fn split_clauses(cmd: &str) -> Vec<Span> {
    static CONN: OnceLock<Regex> = OnceLock::new();
    let conn = CONN.get_or_init(|| {
        Regex::new(
            r"\b(?:va|and|nhưng|còn|riêng|đồng thời|sau đó|rồi|ngoài ra|thêm vào đó|&)\b",
        )
        .expect("valid regex")
    });

    let mut cuts: Vec<Span> = Vec::new();
    for (i, ch) in cmd.char_indices() {
        if matches!(ch, ',' | '.' | ';' | ':' | '!' | '?' | '\n') {
            let prev = cmd[..i].chars().next_back();
            let next = cmd[i + ch.len_utf8()..].chars().next();
            let between_digits =
                prev.is_some_and(|p| p.is_ascii_digit()) && next.is_some_and(|n| n.is_ascii_digit());
            if !between_digits {
                cuts.push((i, i + ch.len_utf8()));
            }
        }
    }
    for m in conn.find_iter(cmd) {
        cuts.push((m.start(), m.end()));
    }
    cuts.sort_by_key(|(s, _)| *s);

    let mut out = Vec::new();
    let mut start = 0;
    for (s, e) in cuts {
        if s > start {
            out.push((start, s));
        }
        start = e;
    }
    if start < cmd.len() {
        out.push((start, cmd.len()));
    }
    out
}

fn plain_number(raw: &str) -> f64 {
    let dots = raw.matches('.').count();
    let commas = raw.matches(',').count();
    let cleaned = if dots > 0 && commas > 0 {
        raw.replace(['.', ','], "")
    } else {
        let sep = if dots > 0 { '.' } else { ',' };
        let parts: Vec<&str> = raw.split(sep).collect();
        let grouped = parts.len() > 1 && parts[1..].iter().all(|p| p.len() == 3);
        if grouped {
            raw.replace(sep, "")
        } else {
            raw.replace(sep, ".")
        }
    };
    cleaned.parse().unwrap_or(f64::NAN)
}

/// Reads a number of the given kind out of text as (span, value).
/// The `regex` crate has no look-around, so leading boundaries are matched
/// with a capture group and spans refer to the number itself.
fn fill_number(kind: &str, text: &str) -> Option<(Span, f64)> {
    let pick = |re: &Regex, conv: &dyn Fn(&regex::Captures) -> f64| -> Option<(Span, f64)> {
        re.captures(text).map(|c| {
            let whole = c.get(0).unwrap();
            ((whole.start(), whole.end()), conv(&c))
        })
    };
    match kind {
        "money" => {
            static UNIT: OnceLock<Regex> = OnceLock::new();
            static PLAIN: OnceLock<Regex> = OnceLock::new();
            let unit = UNIT.get_or_init(|| {
                Regex::new(
                    r"(?:^|[^0-9a-z.,])(\d+(?:[.,]\d+)?)\s*(ty|trieu|nghin|ngan|k|m|tr|b|million|bil)\b",
                )
                .expect("valid regex")
            });
            // No trailing \b: "200000000vnd" must read as the whole run, which
            // a boundary would make the engine cut short ("20000000").
            let plain = PLAIN.get_or_init(|| {
                Regex::new(r"(?:^|[^0-9a-z.,])(\d[\d.,]*\d|\d)").expect("valid regex")
            });
            if let Some(c) = unit.captures(text) {
                let mult = match &c[2] {
                    "ty" | "b" | "bil" => 1_000_000_000.0,
                    "trieu" | "tr" | "m" | "million" => 1_000_000.0,
                    _ => 1_000.0,
                };
                let v = plain_number(&c[1]) * mult;
                let start = c.get(1).unwrap().start();
                let end = c.get(2).unwrap().end();
                return v.is_finite().then_some(((start, end), v.round()));
            }
            // "50.000.000 VND" is an amount; a bare "hạn mức 50" is read as 50 triệu.
            let mentions_money = text.contains("vnd") || text.contains("dong");
            plain
                .captures_iter(text)
                .map(|c| {
                    let g = c.get(1).unwrap();
                    ((g.start(), g.end()), plain_number(g.as_str()))
                })
                .find(|(_, v)| v.is_finite())
                .map(|(sp, v)| {
                    (sp, if mentions_money || v >= 1000.0 { v } else { v * 1_000_000.0 })
                })
        }
        "minutes" => {
            static RE: OnceLock<Regex> = OnceLock::new();
            pick(
                RE.get_or_init(|| {
                    Regex::new(r"\b(\d+(?:[.,]\d+)?)\s*(gio|phut|p)\b").expect("valid regex")
                }),
                &|c| {
                    let v: f64 = c[1].replace(',', ".").parse().unwrap_or(f64::NAN);
                    let unit = &c[2];
                    if unit == "phut" || unit == "p" { v } else { v * 60.0 }
                },
            )
        }
        "hours" => {
            static RE: OnceLock<Regex> = OnceLock::new();
            pick(
                RE.get_or_init(|| {
                    Regex::new(r"\b(\d+(?:[.,]\d+)?)\s*(gio|tieng|h)\b").expect("valid regex")
                }),
                &|c| c[1].replace(',', ".").parse().unwrap_or(f64::NAN),
            )
        }
        _ => {
            static PCT: OnceLock<Regex> = OnceLock::new();
            static DEC: OnceLock<Regex> = OnceLock::new();
            pick(
                PCT.get_or_init(|| {
                    Regex::new(r"\b(\d+(?:[.,]\d+)?)\s*(?:%|phan tram|percent)").expect("valid regex")
                }),
                &|c| c[1].replace(',', ".").parse::<f64>().unwrap_or(f64::NAN) / 100.0,
            )
            .or_else(|| {
                DEC.get_or_init(|| {
                    Regex::new(r"(?:^|[^0-9a-z.,])(0[.,]\d+|1(?:[.,]0+)?)\b").expect("valid regex")
                })
                .captures(text)
                .map(|c| {
                    let g = c.get(1).unwrap();
                    ((g.start(), g.end()), g.as_str().replace(',', ".").parse().unwrap_or(f64::NAN))
                })
            })
        }
    }
}

// ---------------------------------------------------------------------------
// JEV layer
// ---------------------------------------------------------------------------

/// Anything that can answer System One questions; the HTTP endpoint in
/// production, a stub in tests.
pub trait Judge {
    fn evaluate(&self, state: &Value, questions: &Questions) -> Result<Evaluation, String>;
    fn label(&self) -> String;
}

pub struct HttpJudge {
    api_key: String,
    endpoint: String,
    model: String,
    http: reqwest::blocking::Client,
}

impl Judge for HttpJudge {
    fn evaluate(&self, state: &Value, questions: &Questions) -> Result<Evaluation, String> {
        let body = json!({
            "model": self.model,
            "state": state,
            "questions": questions,
        });
        let resp = self
            .http
            .post(&self.endpoint)
            .bearer_auth(&self.api_key)
            .json(&body)
            .send()
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().unwrap_or_default();
            return Err(format!("HTTP {status}: {text}"));
        }
        resp.json::<Evaluation>().map_err(|e| e.to_string())
    }

    fn label(&self) -> String {
        format!("{} ({})", self.endpoint, self.model)
    }
}

pub struct OfflineJudge {
    reason: String,
}

impl Judge for OfflineJudge {
    fn evaluate(&self, _state: &Value, _questions: &Questions) -> Result<Evaluation, String> {
        Err(self.reason.clone())
    }

    fn label(&self) -> String {
        self.reason.clone()
    }
}

/// How long JEV is skipped after a failed call, so a dead endpoint does not
/// add a timeout to every message.
const JEV_BREAKER: Duration = Duration::from_secs(60);
/// Minimum yes-probability for JEV to claim a key the keyword layer missed.
const JEV_KEY_THRESHOLD: f64 = 0.90;
/// Minimum concentration for JEV's target-user pick and value choice.
const JEV_CHOICE_CONFIDENCE: f64 = 0.70;

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

pub struct JevConfigParser {
    registry: ConfigRegistry,
    matchers: Vec<KeyMatcher>,
    judge: Box<dyn Judge>,
        breaker_until: Option<Instant>,
    pub last_sdk_telemetry: Option<String>,
}

impl JevConfigParser {
    fn build(registry: ConfigRegistry, judge: Box<dyn Judge>) -> Self {
        let mut matchers = Vec::new();
        for item in &registry.configs {
            let Some(hint) = &item.parse else {
                continue;
            };
            matchers.push(KeyMatcher {
                key: item.key.clone(),
                value_type: item.value_type.clone(),
                subjects: hint.subjects.iter().map(|s| kw_regex(s)).collect(),
                values: hint
                    .values
                    .iter()
                    .map(|(option, words)| ValueKw {
                        option: option.clone(),
                        res: words.iter().map(|w| kw_regex(w)).collect(),
                        short: words.iter().any(|w| {
                            norm(w).len() <= 3 && hint.short_codes.contains(w)
                        }),
                    })
                    .collect(),
                implies: hint.value_implies_subject,
                number: hint.number.clone(),
                specificity: hint
                    .subjects
                    .iter()
                    .map(|s| norm(s).chars().count())
                    .max()
                    .unwrap_or(0),
            });
        }
        // Dynamic priority straight from the registry data: most specific
        // wording first, registry order as the tie-break.
        matchers.sort_by_key(|km| std::cmp::Reverse(km.specificity));
        Self {
            registry,
            matchers,
            judge,
            breaker_until: None,
            last_sdk_telemetry: None,
        }
    }

    pub fn from_env(registry: ConfigRegistry) -> Self {
        let api_key = std::env::var("JEV_API_KEY").unwrap_or_default();
        let endpoint = std::env::var("JEV_ENDPOINT")
            .unwrap_or_else(|_| "https://ai-platform.redai.vn/laya/v1/systemone".to_string());
        let model = std::env::var("JEV_MODEL").unwrap_or_else(|_| "laya".to_string());

        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_default();

        let judge: Box<dyn Judge> = if api_key.trim().is_empty() {
            Box::new(OfflineJudge {
                reason: "không có JEV_API_KEY".into(),
            })
        } else {
            Box::new(HttpJudge {
                api_key,
                endpoint,
                model,
                http,
            })
        };
        Self::build(registry, judge)
    }

    /// A parser wired to a given judge; how tests drive the model layer.
    pub fn with_judge(registry: ConfigRegistry, judge: Box<dyn Judge>) -> Self {
        Self::build(registry, judge)
    }

    pub fn offline(registry: ConfigRegistry) -> Self {
        Self::build(
            registry,
            Box::new(OfflineJudge {
                reason: "offline mode".into(),
            }),
        )
    }

    fn schema(&self, key: &str) -> Option<&crate::models::ConfigSchemaItem> {
        self.registry.configs.iter().find(|i| i.key == key)
    }

    fn matcher(&self, key: &str) -> Option<&KeyMatcher> {
        self.matchers.iter().find(|m| m.key == key)
    }

    /// Asks JEV, honouring the breaker opened by the last failed call.
    fn ask(&mut self, state: &Value, questions: &Questions) -> Option<Evaluation> {
        if let Some(until) = self.breaker_until {
            if Instant::now() < until {
                return None;
            }
            self.breaker_until = None;
        }
        match self.judge.evaluate(state, questions) {
            Ok(eval) => {
                self.last_sdk_telemetry = Some(format!(
                    "model={}, tokens_in={}, tokens_out={}",
                    eval.model, eval.usage.input_tokens, eval.usage.output_tokens
                ));
                Some(eval)
            }
            Err(err) => {
                self.breaker_until = Some(Instant::now() + JEV_BREAKER);
                self.last_sdk_telemetry = Some(err);
                None
            }
        }
    }

    fn state(&self, cmd: &str, facts: &[(&str, &str)]) -> Value {
        let facts: BTreeMap<String, String> = facts
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        json!({ "text": cmd, "facts": facts })
    }

    /// Step 1: ask JEV to classify the command, mostly for the telemetry line.
    fn jev_group(&mut self, cmd: &str) -> String {
        let mut questions = Questions::new();
        questions.insert(
            "operation_group".to_string(),
            Question::choice(
                "Classify the ERP user configuration operation group",
                &[
                    ("PERMISSION", "Grant or revoke role/module permissions"),
                    ("DATA_SCOPE", "Modify branch, warehouse, or department scope"),
                    ("SETTING", "Modify user preferences, UI, notifications, limits, or security"),
                    ("MIXED", "Combines permissions, scopes, and settings"),
                    ("UNSUPPORTED", "Not related to ERP user config"),
                ],
            ),
        );
        match self.ask(&self.state(cmd, &[]), &questions) {
            Some(eval) => match eval.choice("operation_group") {
                Ok(ans) => format!(
                    "JEV online: dự đoán {} ({:.0}% chắc chắn)",
                    ans.choice,
                    ans.confidence * 100.0
                ),
                Err(e) => format!("JEV online nhưng trả lời sai định dạng ({e})"),
            },
            None => format!(
                "JEV không dùng được ({}) → phân tích bằng từ khóa",
                self.last_sdk_telemetry.clone().unwrap_or_default()
            ),
        }
    }

    fn resolve_target_user(
        &self,
        cmd: &str,
        actor_id: &str,
        users: &[&UserRecord],
        forced_target: Option<&str>,
    ) -> (Option<String>, Vec<String>, Option<String>) {
        if let Some(id) = forced_target.filter(|id| users.iter().any(|u| u.user_id == *id)) {
            return (Some(id.to_string()), vec![id.to_string()], None);
        }

        let mut scored: Vec<(i32, &UserRecord)> = Vec::new();
        for u in users {
            let mut score = 0;
            if !u.user_id.is_empty() && cmd.contains(&norm(&u.user_id)) {
                score += 20;
            }
            let full = norm(&u.full_name);
            if !full.is_empty() && cmd.contains(&full) {
                score += 10;
            }
            for alias in &u.aliases {
                let alias_norm = norm(alias);
                // Single letters ("A") match too much to identify anyone.
                if alias_norm.len() < 2 {
                    continue;
                }
                if kw_regex(&alias_norm).is_match(cmd) {
                    score += 5;
                }
            }
            let dept = norm(&u.department);
            if dept.len() >= 4 && cmd.contains(&dept) {
                score += 3;
            }
            let title = norm(&u.title);
            if !title.is_empty() && cmd.contains(&title) {
                score += 3;
            }
            if score > 0 {
                scored.push((score, *u));
            }
        }

        // "của tôi" / "cho mình" only counts when nobody else is named.
        if scored.is_empty() && word_regex("cua toi|cua minh|cho minh|cho toi|cho em").is_match(cmd) {
            if let Some(me) = users.iter().find(|u| u.user_id == actor_id) {
                return (Some(me.user_id.clone()), vec![me.user_id.clone()], None);
            }
        }

        let Some(max) = scored.iter().map(|(s, _)| *s).max() else {
            return (
                None,
                vec![],
                Some("Chưa rõ thay đổi này áp dụng cho ai. Nêu tên hoặc mã nhân viên (VD: anh Nam, user_nam).".into()),
            );
        };
        let top: Vec<&UserRecord> = scored
            .into_iter()
            .filter(|(s, _)| *s == max)
            .map(|(_, u)| u)
            .collect();

        if top.len() > 1 {
            let ids = top.iter().map(|u| u.user_id.clone()).collect();
            let list = top
                .iter()
                .map(|u| format!("{} - {}, {}", u.full_name, u.title, u.department))
                .collect::<Vec<_>>()
                .join("; ");
            let question = format!(
                "Có {} người khớp với tên này: {}. Bạn muốn cấu hình cho ai?",
                top.len(),
                list
            );
            return (None, ids, Some(question));
        }

        let id = top[0].user_id.clone();
        (Some(id.clone()), vec![id], None)
    }

    fn user_label(&self, users: &[&UserRecord], id: &str) -> String {
        users
            .iter()
            .find(|u| u.user_id == id)
            .map(|u| format!("{} ({})", u.full_name, u.user_id))
            .unwrap_or_else(|| id.to_string())
    }

    fn make_action(&self, key: &str, op: PatchOp, value: Option<Value>, origin: &str) -> ConfigAction {
        let desc = self
            .schema(key)
            .map(|s| s.description.as_str())
            .unwrap_or(key);
        let items = |v: &Value| {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        let shown = value.as_ref().map(|v| v.to_string()).unwrap_or_default();
        let reason = match (&op, value.as_ref()) {
            (PatchOp::Reset, _) => format!("Đặt lại {key} về mặc định"),
            (PatchOp::Set, Some(Value::Bool(true))) => format!("Bật {desc}"),
            (PatchOp::Set, Some(Value::Bool(false))) => format!("Tắt {desc}"),
            (PatchOp::Set, Some(v)) if v.is_array() => format!("Đặt {key} = {}", items(v)),
            (PatchOp::Set, _) => format!("Đặt {key} = {shown}"),
            (PatchOp::AddItems, Some(v)) => format!("Thêm {} vào {key}", items(v)),
            (PatchOp::RemoveItems, Some(v)) => format!("Bỏ {} khỏi {key}", items(v)),
            (PatchOp::CopyFrom, _) => format!("Sao chép {key} từ người dùng khác"),
            _ => format!("Cập nhật {key}"),
        };
        ConfigAction {
            key: key.to_string(),
            op,
            value,
            source_user_id: None,
            reason: Some(reason),
            origin: origin.to_string(),
        }
    }

    /// The question asked when a key is recognised but its value is not.
    fn value_question(&self, key: &str) -> String {
        let Some(schema) = self.schema(key) else {
            return format!("Giá trị cho {key} là bao nhiêu?");
        };
        match schema.value_type.as_str() {
            "boolean" => format!("Bạn muốn bật hay tắt: {}?", schema.description),
            "number" => match schema.unit.as_deref() {
                Some("VND") => format!(
                    "{} của người này là bao nhiêu? (VD: 50 triệu, 1.5 tỷ, 200000000)",
                    schema.description
                ),
                Some("hours") => format!(
                    "{} là bao nhiêu giờ? (VD: 24 giờ)",
                    schema.description
                ),
                Some("minutes") => format!(
                    "{} là bao nhiêu phút? (VD: 30 phút)",
                    schema.description
                ),
                _ => format!(
                    "{} là bao nhiêu? (VD: 0.85 hoặc 85%)",
                    schema.description
                ),
            },
            "string_array" => format!(
                "Bạn muốn thêm/bớt những mục nào cho {}? Hợp lệ: {}",
                schema.description,
                schema.options.clone().unwrap_or_default().join(", ")
            ),
            _ => format!(
                "Bạn muốn đặt '{}' thành giá trị nào? Hợp lệ: {}",
                schema.description,
                schema.options.clone().unwrap_or_default().join(", ")
            ),
        }
    }

    fn action_question(&self, users: &[&UserRecord], id: &str) -> String {
        format!(
            "Đã chọn {}. Bạn muốn thay đổi gì cho người này? VD: {}",
            self.user_label(users, id),
            EXAMPLES.join("; ")
        )
    }

    /// Reached only when neither a user nor a change was recognised.
    fn unsupported_summary(&self) -> String {
        format!(
            "Hệ thống chưa hiểu yêu cầu này: chưa nhận ra người dùng lẫn thay đổi. Có thể cấu hình: quyền duyệt/tạo/xuất đơn mua, hạn mức duyệt, chi nhánh/kho/phòng ban, vai trò, giao diện, ngôn ngữ, thông báo, MFA, timeout... VD: {}",
            EXAMPLES.join("; ")
        )
    }

    /// Keyword layer: settings named in the command, the keys whose value is
    /// missing, and the clause ranges that produced neither.
    fn extract(&self, cmd: &str) -> (Vec<ConfigAction>, Vec<String>, Vec<Span>) {
        static RESET: OnceLock<Regex> = OnceLock::new();
        static RESTRICT: OnceLock<Regex> = OnceLock::new();
        static ASSIGN: OnceLock<Regex> = OnceLock::new();
        static ALL_ITEMS: OnceLock<Regex> = OnceLock::new();
        static NO_ITEMS: OnceLock<Regex> = OnceLock::new();
        let reset_re = RESET.get_or_init(|| verb_regex(RESET_WORDS));
        let restrict_re = RESTRICT.get_or_init(|| {
            Regex::new(r"\b(?:duy nhat|chi con|chi giu lai|chi)\b").expect("valid regex")
        });
        let assign_re = ASSIGN.get_or_init(|| word_regex("la|thanh|gan la|chuyen sang|dat thanh|doi sang|sang"));
        let all_re = ALL_ITEMS.get_or_init(|| {
            Regex::new(r"\b(?:tat ca|moi|toan bo|all)\b\s*$").expect("valid regex")
        });
        // "... xóa / bỏ (hết / tất cả)": remove everything. With items named
        // ("xóa chi nhánh HN") the items branch above removes just those.
        let no_items_re = NO_ITEMS.get_or_init(|| {
            Regex::new(r"\b(?:xoa|bo)\b.*\b(?:het|tat ca|toan bo)\b|\b(?:xoa|bo)\b\s*$")
                .expect("valid regex")
        });

        let mut actions: Vec<ConfigAction> = Vec::new();
        let mut needs: Vec<String> = Vec::new();
        let mut unhandled: Vec<Span> = Vec::new();
        // Spans already claimed by a key in this or an earlier clause.
        let mut consumed: Vec<Span> = Vec::new();
        let mut regions: Vec<Span> = Vec::new();
        let mut inherited_verb: Option<bool> = None;
        let mut inherited_reset = false;

        for (cs, ce) in split_clauses(cmd) {
            let clause = &cmd[cs..ce];
            let verbs = find_verbs(clause);
            let clause_has_verb = !verbs.is_empty();
            let reset_here = reset_re.is_match(clause);
            // The same key may come back in a later clause ("thêm HN và thêm HCM").
            let mut done: HashSet<String> = HashSet::new();
            let clause_consumed_start = consumed.len();
            let produced_before = actions.len() + needs.len();

            for explicit_only in [true, false] {
                for km in &self.matchers {
                    if done.contains(&km.key) {
                        continue;
                    }

                    let subjects: Vec<Span> = km
                        .subjects
                        .iter()
                        .flat_map(|re| find_all(re, clause))
                        .map(|(s, e)| (cs + s, cs + e))
                        .filter(|sp| {
                            !overlaps(*sp, &consumed)
                                && !is_continuation(*sp, &consumed[clause_consumed_start..])
                        })
                        .collect();
                    if explicit_only && subjects.is_empty() {
                        continue;
                    }

                let person_before = |local: usize| {
                    let last = clause[..local].trim_end().rsplit(' ').next().unwrap_or("");
                    PERSON_WORDS.contains(&last)
                };
                let mut raw_values: Vec<(Span, bool, String)> = Vec::new();
                for vk in &km.values {
                    for re in &vk.res {
                        for (s, e) in find_all(re, clause) {
                            raw_values.push(((cs + s, cs + e), vk.short, vk.option.clone()));
                        }
                    }
                }
                let raw_values: Vec<(Span, String)> = raw_values
                    .into_iter()
                    .filter(|(sp, short, _)| !overlaps(*sp, &consumed) && (!short || clause_has_verb || !subjects.is_empty()))
                    .filter(|((s, _), _, _)| !person_before(s - cs))
                    .map(|(sp, _, option)| (sp, option))
                    .collect();
                let values: Vec<Val> = dedupe_overlaps(raw_values);

                if std::env::var("JEV_DBG").is_ok() {
                    eprintln!("[dbg] {} subj={:?} vals={:?} consumed={:?}", km.key,
                        subjects.iter().map(|(a,b)| &clause[*a-cs..*b-cs]).collect::<Vec<_>>(),
                        values.iter().map(|((a,b),o)| (&clause[*a-cs..*b-cs], o)).collect::<Vec<_>>(),
                        consumed.iter().map(|(a,b)| &clause[*a-cs..*b-cs]).collect::<Vec<_>>());
                }
                let triggered = !subjects.is_empty() || (km.implies && !values.is_empty());
                if !triggered {
                    continue;
                }
                let anchor = subjects
                    .first()
                    .map(|s| s.0)
                    .or_else(|| values.first().map(|v| v.0 .0))
                    .unwrap_or(cs);
                let before_text = clause[..anchor - cs].trim_end();

                // Which verb governs this setting: the closest before it, else
                // the closest after, else the previous clause's last verb.
                let polar = verbs
                    .iter()
                    .filter(|((s, _), _)| cs + s < anchor)
                    .max_by_key(|((s, _), _)| *s)
                    .or_else(|| {
                        verbs
                            .iter()
                            .filter(|((_, e), _)| cs + e > subjects.last().map_or(anchor, |sp| sp.1))
                            .min_by_key(|((s, _), _)| *s)
                    })
                    .map(|(_, on)| *on)
                    .or(if clause_has_verb { None } else { inherited_verb });

                let reset = reset_here || inherited_reset;
                // A boolean sandwiched inside another setting's "subject ... value"
                // ("ngưỡng tin cậy của gợi ý AI là 0.9") is not being switched.
                let sandwiched = km.value_type == "boolean"
                    && regions.iter().any(|(rs, re_)| anchor >= *rs && anchor <= *re_);
                // With "đặt lại" and nothing more specific, a key resets to its default.
                let reset_action =
                    reset.then(|| self.make_action(&km.key, PatchOp::Reset, None, "rule"));

                match km.value_type.as_str() {
                    "boolean" => match polar.filter(|_| !sandwiched) {
                        Some(on) => actions.push(self.make_action(
                            &km.key,
                            PatchOp::Set,
                            Some(Value::Bool(on)),
                            "rule",
                        )),
                        None => missing(&mut actions, &mut needs, reset_action, &km.key),
                    },
                    "number" => {
                        let kind = km.number.as_deref().unwrap_or("money");
                        let found = fill_number(kind, clause)
                            .map(|(sp, v)| ((cs + sp.0, cs + sp.1), v))
                            .or_else(|| fill_number(kind, cmd));
                        match found {
                            Some((sp, v)) => {
                                regions.push((anchor, sp.1));
                                actions.push(self.make_action(
                                    &km.key,
                                    PatchOp::Set,
                                    Some(number_value(v)),
                                    "rule",
                                ));
                            }
                            None => missing(&mut actions, &mut needs, reset_action, &km.key),
                        }
                    }
                    "string" => {
                        match values.iter().min_by_key(|((s, _), _)| s.abs_diff(anchor)) {
                            Some(((s, e), option)) => {
                                regions.push((anchor, *e));
                                actions.push(self.make_action(
                                    &km.key,
                                    PatchOp::Set,
                                    Some(json!(option)),
                                    "rule",
                                ));
                            }
                            None => missing(&mut actions, &mut needs, reset_action, &km.key),
                        }
                    }
                    "string_array" => {
                        let items: Vec<String> = values.iter().map(|(_, o)| o.clone()).collect();
                        let first_value = values.first().map_or(clause.len(), |v| v.0 .0 - cs);
                        let assign =
                            restrict_hit(restrict_re, before_text) || assign_re.is_match(&clause[anchor - cs..first_value]);
                        // Items named: add/remove them; "chỉ / là / thành" replaces the whole list.
                        if !items.is_empty() {
                            if assign && polar != Some(false) {
                                actions.push(self.make_action(
                                    &km.key,
                                    PatchOp::Set,
                                    Some(json!(items)),
                                    "rule",
                                ));
                            } else {
                                let op = if polar == Some(false) {
                                    PatchOp::RemoveItems
                                } else {
                                    PatchOp::AddItems
                                };
                                actions.push(self.make_action(&km.key, op, Some(json!(items)), "rule"));
                            }
                        } else if no_items_re.is_match(before_text) {
                            actions.push(self.make_action(
                                &km.key,
                                PatchOp::Set,
                                Some(json!([])),
                                "rule",
                            ));
                        } else if all_re.is_match(before_text) {
                            let full = self
                                .schema(&km.key)
                                .and_then(|s| s.options.clone())
                                .unwrap_or_default();
                            actions.push(self.make_action(
                                &km.key,
                                PatchOp::Set,
                                Some(json!(full)),
                                "rule",
                            ));
                        } else {
                            missing(&mut actions, &mut needs, reset_action, &km.key);
                        }
                    }
                    _ => {}
                }

                done.insert(km.key.clone());
                consumed.extend(subjects);
                consumed.extend(values.iter().map(|((s, e), _)| (*s, *e)));
                }
            }

            if actions.len() + needs.len() == produced_before {
                unhandled.push((cs, ce));
            }

            if clause_has_verb {
                inherited_reset = false;
                inherited_verb = verbs.iter().max_by_key(|((s, _), _)| *s).map(|(_, on)| *on);
            } else if reset_here {
                inherited_reset = true;
            }
        }

        (actions, needs, unhandled)
    }

    /// Clauses that asked for something the parser could not read, out of the
    /// clauses that produced nothing. A clause that only names the target
    /// ("cho anh Nam", "của chị Lan ở phòng mua hàng") is not a missed request;
    /// one with a change verb or a number is. Returns clause spans in `cmd`.
    fn missed_requests(&self, cmd: &str, users: &[&UserRecord], unhandled: &[Span]) -> Vec<Span> {
        static CHANGE: OnceLock<Regex> = OnceLock::new();
        let change_re = CHANGE.get_or_init(|| {
            word_regex(
                "dat|doi|chuyen|thay|cap nhat|chinh|sua|thiet lap|cau hinh|gan|thanh|sang|lam|tang|giam|reset|dat lai",
            )
        });

        // Blank out every way of naming a user so only the request is left.
        let mut ranges: Vec<Span> = Vec::new();
        for u in users {
            let mut names: Vec<String> = vec![u.user_id.clone(), u.full_name.clone()];
            names.extend(u.aliases.iter().cloned());
            if u.title.chars().count() >= 4 {
                names.push(u.title.clone());
            }
            if u.department.chars().count() >= 4 {
                names.push(u.department.clone());
            }
            for name in names {
                let n = norm(&name);
                if n.chars().count() >= 2 {
                    ranges.extend(find_all(&kw_regex(&n), cmd));
                }
            }
        }
        let masked = blank_ranges(cmd, &ranges);

        let mut out = Vec::new();
        for (s, e) in unhandled {
            let leftover: Vec<&str> = masked[*s..*e]
                .split_whitespace()
                .filter(|w| !STOPWORDS.contains(w))
                .collect();
            let has_number = leftover.iter().any(|w| w.chars().any(|c| c.is_ascii_digit()));
            let has_change = change_re.is_match(&masked[*s..*e])
                || !find_verbs(&masked[*s..*e]).is_empty();
            if leftover.len() >= 2 && (has_number || has_change) {
                out.push((*s, *e));
            }
        }
        out
    }

    /// "sao chép chi nhánh từ chị Lan sang cho Nam": the COPY_FROM action and
    /// the command with that sentence blanked out, so the source name is not
    /// mistaken for the target.
    fn find_copy(&self, cmd: &str, users: &[&UserRecord]) -> Option<(ConfigAction, String)> {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| {
            Regex::new(
                r"\b(?:sao chep|copy)\s+(chi nhanh|kho|phong ban|giao dien|theme|quyen duyet)[^.;]{0,30}?\b(?:tu|cua)\s+(.+?)(?:\s+sang|\s+cho\s+|$)",
            )
            .expect("valid regex")
        });
        let caps = re.captures(cmd)?;
        let whole = caps.get(0)?;
        let subject = norm(&caps[1]);
        let key = if subject.contains("chi nhanh") {
            "scope.branches"
        } else if subject.contains("kho") {
            "scope.warehouses"
        } else if subject.contains("phong ban") {
            "scope.departments"
        } else if subject.contains("giao dien") || subject.contains("theme") {
            "ui.theme"
        } else {
            "purchasing.order.approve"
        };
        let hint = caps[2].trim().to_string();
        let source = self.resolve_target_user(&hint, "", users, None).0;
        let mut masked = String::with_capacity(cmd.len());
        masked.push_str(&cmd[..whole.start()]);
        masked.push(' ');
        masked.push_str(&cmd[whole.end()..]);
        Some((
            ConfigAction {
                key: key.to_string(),
                op: PatchOp::CopyFrom,
                value: None,
                source_user_id: source,
                reason: Some(format!("Sao chép {key} từ {hint}")),
                origin: "rule".into(),
            },
            masked,
        ))
    }

    /// Reads the value of `key` out of a short reply such as "50 triệu" or "tối".
    fn fill_value(&self, key: &str, text: &str) -> Option<(PatchOp, Value)> {
        let km = self.matcher(key)?;
        let options = |text: &str| -> Vec<String> {
            let mut raw: Vec<(Span, String)> = Vec::new();
            for vk in &km.values {
                for re in &vk.res {
                    for sp in find_all(re, text) {
                        raw.push((sp, vk.option.clone()));
                    }
                }
            }
            dedupe_overlaps(raw).into_iter().map(|(_, o)| o).collect()
        };
        match km.value_type.as_str() {
            "number" => fill_number(km.number.as_deref().unwrap_or("money"), text)
                .map(|(_, v)| (PatchOp::Set, number_value(v))),
            "string" => options(text).into_iter().next().map(|o| (PatchOp::Set, json!(o))),
            "string_array" => {
                let items = options(text);
                (!items.is_empty()).then(|| (PatchOp::Set, json!(items)))
            }
            "boolean" => find_verbs(text)
                .first()
                .map(|(_, on)| (PatchOp::Set, Value::Bool(*on))),
            _ => None,
        }
    }

    /// JEV layer: for keys the keyword layer missed, ask the model yes/no per
    /// key, then ask for the value. Everything it returns is tagged "jev".
    fn jev_extract(&mut self, cmd: &str) -> Vec<ConfigAction> {
        // Owned copies: self is borrowed mutably by the requests below.
        let items: Vec<(String, String, Vec<String>, String)> = self
            .registry
            .configs
            .iter()
            .filter(|i| i.parse.is_some())
            .map(|i| {
                (
                    i.key.clone(),
                    i.value_type.clone(),
                    i.options.clone().unwrap_or_default(),
                    i.description.clone(),
                )
            })
            .collect();
        let state = self.state(
            cmd,
            &[("task", "The text is an admin's request to change one ERP user's settings.")],
        );
        let id_of = |prefix: &str, key: &str| format!("{prefix}.{key}");

        let mut questions = Questions::new();
        for (key, _, _, description) in &items {
            questions.insert(
                id_of("key", key),
                Question::yes_no(format!(
                    "Does `text` ask to change the setting `{key}` ({description})?"
                )),
            );
        }
        let Some(eval) = self.ask(&state, &questions) else {
            return vec![];
        };

        let keys: Vec<_> = items
            .into_iter()
            .filter(|(key, ..)| {
                matches!(
                    eval.answers.get(&id_of("key", key)),
                    Some(Answer::Noul { noul }) if *noul >= JEV_KEY_THRESHOLD
                )
            })
            .collect();
        if keys.is_empty() {
            return vec![];
        }

        let mut questions = Questions::new();
        for (key, value_type, options, _) in &keys {
            match value_type.as_str() {
                "boolean" => {
                    questions.insert(
                        id_of("val", key),
                        Question::noul(
                            format!("After applying `text`, should `{key}` be switched ON?"),
                            "The request enables or grants it",
                            "The request disables or revokes it",
                        ),
                    );
                }
                "string" | "string_array" => {
                    let opts: Vec<(&str, &str)> =
                        options.iter().map(|o| (o.as_str(), o.as_str())).collect();
                    questions.insert(
                        id_of("val", key),
                        Question::choice(
                            format!("Which option does `text` ask to set for `{key}`?"),
                            &opts,
                        ),
                    );
                }
                _ => {}
            }
        }
        let values = if questions.is_empty() {
            None
        } else {
            self.ask(&state, &questions)
        };

        let mut out = Vec::new();
        for (key, value_type, _, _) in keys {
            let answer = values
                .as_ref()
                .and_then(|e| e.answers.get(&id_of("val", &key)));
            let picked = match answer {
                Some(Answer::Noul { noul }) if *noul >= 0.8 => Some((PatchOp::Set, json!(true))),
                Some(Answer::Noul { noul }) if *noul <= 0.2 => Some((PatchOp::Set, json!(false))),
                Some(Answer::Choice { choice, probabilities, .. })
                    if probabilities.get(choice).copied().unwrap_or(0.0) >= 0.6 =>
                {
                    let value = if value_type == "string_array" {
                        json!([choice])
                    } else {
                        json!(choice)
                    };
                    let op = if value_type == "string_array" {
                        PatchOp::AddItems
                    } else {
                        PatchOp::Set
                    };
                    Some((op, value))
                }
                None if value_type == "number" => self
                    .matcher(&key)
                    .and_then(|m| m.number.clone())
                    .and_then(|kind| fill_number(&kind, cmd))
                    .map(|(_, v)| (PatchOp::Set, number_value(v))),
                _ => None,
            };
            if let Some((op, value)) = picked {
                out.push(self.make_action(&key, op, Some(value), "jev"));
            }
        }
        out
    }

    /// JEV layer for a message that names nobody: pick the user it is about.
    fn jev_pick_user(&mut self, cmd: &str, users: &[&UserRecord]) -> Option<String> {
        let mut opts: Vec<(&str, &str)> = Vec::new();
        let mut descriptions = Vec::new();
        for u in users.iter().take(40) {
            opts.push((u.user_id.as_str(), u.user_id.as_str()));
            descriptions.push(format!(
                "{} = {} ({} - {})",
                u.user_id, u.full_name, u.title, u.department
            ));
        }
        let state = self.state(cmd, &[("users", &descriptions.join("; "))]);
        let mut questions = Questions::new();
        questions.insert(
            "target".to_string(),
            Question::choice(
                "Which entry of `users` is the person the `text` wants to reconfigure?",
                &opts,
            ),
        );
        let answer = self.ask(&state, &questions)?.choice("target").ok()?;
        let probability = answer.probabilities.get(&answer.choice).copied().unwrap_or(0.0);
        (answer.confidence >= JEV_CHOICE_CONFIDENCE && probability >= 0.6).then_some(answer.choice)
    }

    fn group_of(&self, res: &JevParseResult) -> OperationGroup {
        match res.status {
            ParseStatus::NeedsClarification => OperationGroup::NeedsClarification,
            ParseStatus::Unsupported => OperationGroup::Unsupported,
            ParseStatus::Ready => {
                let groups: HashSet<&str> = res
                    .actions
                    .iter()
                    .map(|a| self.schema(&a.key).map(|s| s.group.as_str()).unwrap_or("SETTING"))
                    .collect();
                let perm = groups.contains("PERMISSION");
                let scope = groups.contains("DATA_SCOPE");
                let setting = groups.contains("SETTING");
                match (perm, scope, setting) {
                    (true, _, true) | (_, true, true) if perm || setting => OperationGroup::Mixed,
                    (true, true, _) => OperationGroup::Mixed,
                    (true, _, _) => OperationGroup::Permission,
                    (_, true, _) => OperationGroup::DataScope,
                    _ => OperationGroup::Setting,
                }
            }
        }
    }

    fn ready(
        &self,
        target: &str,
        note: Option<String>,
        actions: Vec<ConfigAction>,
        users: &[&UserRecord],
    ) -> JevParseResult {
        let reasons: Vec<String> = actions
            .iter()
            .map(|a| a.reason.clone().unwrap_or_else(|| a.key.clone()))
            .collect();
        let via_jev = actions.iter().any(|a| a.origin == "jev");
        let summary = format!(
            "Cập nhật cho {}{}{}: {}",
            self.user_label(users, target),
            note.as_deref().unwrap_or(""),
            if via_jev { " [do JEV suy đoán]" } else { "" },
            reasons.join("; ")
        );
        JevParseResult {
            status: ParseStatus::Ready,
            target_user_id: Some(target.to_string()),
            candidate_user_ids: vec![target.to_string()],
            actions,
            clarification_question: None,
            summary_vi: summary,
            clarification_kind: None,
            target_from_context: note.is_some(),
            notes: vec![],
        }
    }

    /// Parses one message of a conversation into a preview-able result.
    ///
    /// Returns the operation group, the parse result and a telemetry line
    /// describing what JEV did. `forced_target` is a target picked explicitly
    /// (a candidate button), which wins over anything the text says.
    pub fn parse_command(
        &mut self,
        raw: &str,
        actor_id: &str,
        users: &[&UserRecord],
        session: &mut Session,
        forced_target: Option<&str>,
    ) -> (OperationGroup, JevParseResult, String) {
        let (raw_norm, norm_map) = norm_with_map(raw);
        let telemetry = self.jev_group(&raw_norm);
        let (copy, cmd) = match self.find_copy(&raw_norm, users) {
            Some((action, masked)) => (Some(action), masked),
            None => (None, raw_norm.clone()),
        };
        let (named, candidates, candidate_question) =
            self.resolve_target_user(&cmd, actor_id, users, forced_target);
        let ask_target = |candidates: Vec<String>| {
            Clarification::target(
                candidate_question
                    .clone()
                    .unwrap_or_else(|| "Chưa rõ thay đổi này áp dụng cho ai. Nêu tên hoặc mã nhân viên.".into()),
                candidates,
            )
        };

        // 1. The message is an answer to "giá trị là bao nhiêu?".
        if let Some((key, partial)) = session.awaiting_value.take() {
            if named.is_none() {
                if let (Some((op, value)), Some(target)) =
                    (self.fill_value(&key, &cmd), session.last_target.clone())
                {
                    let mut actions = partial;
                    actions.push(self.make_action(&key, op, Some(value), "rule"));
                    session.carry = None;
                    let res = self.ready(&target, None, actions, users);
                    return (self.group_of(&res), res, telemetry);
                }
                session.awaiting_value = Some((key, partial));
            }
        }

        // 2. Find the settings: keywords first, the model only if they found nothing.
        let (mut actions, mut needs, unhandled) = self.extract(&cmd);
        if let Some(c) = copy {
            actions.push(c);
        }
        let from_keywords = !actions.is_empty();
        if !from_keywords {
            actions = self.jev_extract(&cmd);
        }

        // 3. Find the target: named here, else JEV, else the conversation.
        let mut note: Option<String> = None;
        let mut target = named.clone();
        if target.is_none() && candidates.is_empty() {
            let picked = if actions.is_empty() {
                None
            } else {
                self.jev_pick_user(&cmd, users)
            };
            if let Some(id) = picked {
                target = Some(id);
                note = Some(" (người dùng do JEV suy đoán)".to_string());
            } else if let Some(last) = session.last_target.clone() {
                target = Some(last);
                note = Some(" (người dùng theo ngữ cảnh)".to_string());
            }
        }

        // 4. A message that only names a user completes the previous message.
        if actions.is_empty() && named.is_some() {
            if let Some((carried, carried_needs)) = session.carry.take() {
                actions = carried;
                needs = carried_needs;
            }
        }

        // 5. A recognised setting without a value has to be asked about.
        if !needs.is_empty() {
            let key = needs.remove(0);
            if let Some(t) = &target {
                session.last_target = Some(t.clone());
                session.awaiting_value = Some((key.clone(), actions));
                let res = Clarification::value(
                    self.value_question(&key),
                    t.clone(),
                    format!("Thiếu giá trị cho {key}."),
                );
                return (OperationGroup::NeedsClarification, res, telemetry);
            }
            session.carry = Some((actions, needs));
            let res = ask_target(candidates.clone());
            return (OperationGroup::NeedsClarification, res, telemetry);
        }

        // 6. Nothing recognised.
        if actions.is_empty() {
            if let Some(t) = &target {
                session.last_target = Some(t.clone());
                let question = match (&session.awaiting_value, &named) {
                    // A reply to the value question that could not be read.
                    (Some((key, _)), None) => format!(
                        "Không hiểu được giá trị từ \"{}\". {}",
                        raw.trim(),
                        self.value_question(key)
                    ),
                    // Any other message: the pending question is abandoned.
                    _ => {
                        session.carry = None;
                        session.awaiting_value = None;
                        self.action_question(users, t)
                    }
                };
                let res = Clarification::action(question, t.clone());
                return (OperationGroup::NeedsClarification, res, telemetry);
            }
            let res = JevParseResult {
                status: ParseStatus::Unsupported,
                target_user_id: None,
                candidate_user_ids: vec![],
                actions: vec![],
                clarification_question: None,
                summary_vi: self.unsupported_summary(),
                clarification_kind: None,
                target_from_context: false,
                notes: vec![],
            };
            return (OperationGroup::Unsupported, res, telemetry);
        }

        // 7. Actions ready; they still need a target.
        let res = match &target {
            Some(t) => {
                session.last_target = Some(t.clone());
                session.carry = None;
                session.awaiting_value = None;
                let mut res = self.ready(t, note, actions, users);
                if from_keywords {
                    res.notes = self
                        .missed_requests(&cmd, users, &unhandled)
                        .iter()
                        .map(|&sp| {
                            let part = span_to_original(raw, &norm_map, &cmd, sp);
                            format!("Chưa hiểu và bỏ qua: \"{part}\"")
                        })
                        .collect();
                }
                res
            }
            None => {
                session.carry = Some((actions, vec![]));
                ask_target(candidates.clone())
            }
        };
        (self.group_of(&res), res, telemetry)
    }

    /// Step 3: Send mock Gateway result to JEV to compute risk_score.
    pub fn assess_risk_from_mock(
        &mut self,
        raw_command: &str,
        mock_res: &GatewayResult,
    ) -> RiskAssessment {
        let diffs_summary = mock_res
            .diffs
            .iter()
            .map(|d| format!("{}: {} -> {} (sensitive={})", d.key, d.old_value, d.new_value, d.sensitive))
            .collect::<Vec<_>>()
            .join("; ");

        let mut questions = Questions::new();
        questions.insert(
            "high_risk".to_string(),
            Question::noul(
                "Does this simulated ERP user configuration change carry high financial, permission, or security risk requiring human confirmation?",
                "Grants financial approval, raises limits, modifies security/MFA, or has validation errors",
                "Low-risk personal UI, theme, language, or notification preference",
            ),
        );

        let jev_noul_prob = self
            .ask(
                &json!({
                    "text": raw_command,
                    "facts": {
                        "mock_valid": mock_res.valid.to_string(),
                        "sensitive_touched": mock_res.sensitive_touched.to_string(),
                        "diffs": diffs_summary,
                    }
                }),
                &questions,
            )
            .and_then(|eval| match eval.answers.get("high_risk") {
                Some(Answer::Noul { noul }) => Some(*noul),
                _ => None,
            });

        // Combine JEV signal with deterministic ERP risk rules
        let mut score: f64 = 0.10;
        let mut reasons: Vec<String> = Vec::new();

        if !mock_res.valid {
            score = 0.95;
            reasons.push(format!("Mock validation lỗi: {}", mock_res.errors.join("; ")));
        }

        for d in &mock_res.diffs {
            if d.sensitive {
                score += 0.45;
                reasons.push(format!("Chạm cấu hình nhạy cảm '{}' ({} -> {})", d.key, d.old_value, d.new_value));
            }
            if d.key == "purchasing.approval_limit" {
                if let Some(v) = d.new_value.as_f64() {
                    if v >= 20_000_000.0 {
                        score += 0.25;
                        reasons.push(format!("Hạn mức tài chính cao ({:.0} VND)", v));
                    }
                }
            }
            if d.key.starts_with("security.") || d.key == "role.system_role" {
                score += 0.25;
                reasons.push(format!("Thay đổi bảo mật / vai trò '{}'", d.key));
            }
        }

        if let Some(p) = jev_noul_prob {
            // Blend JEV noul probability (30% weight) while preserving deterministic safety floor
            score = (score * 0.70) + (p * 0.30);
            if mock_res.sensitive_touched && score < 0.60 {
                score = 0.65;
            }
            if !mock_res.valid {
                score = 0.95;
            }
        }

        score = score.clamp(0.0, 1.0);
        if reasons.is_empty() {
            reasons.push("Chỉ thay đổi setting cá nhân không nhạy cảm (UI/Notification)".into());
        }

        let risk_level = if score >= 0.85 {
            RiskLevel::Critical
        } else if score >= 0.50 {
            RiskLevel::High
        } else if score >= 0.30 {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        };

        let requires_user_confirmation = !mock_res.valid || score >= 0.50;

        RiskAssessment {
            risk_score: score,
            risk_level,
            jev_noul_probability: jev_noul_prob,
            reasons,
            requires_user_confirmation,
        }
    }
}

/// Constructors for the three clarification shapes.
struct Clarification;

impl Clarification {
    fn target(question: String, candidates: Vec<String>) -> JevParseResult {
        JevParseResult {
            status: ParseStatus::NeedsClarification,
            target_user_id: None,
            candidate_user_ids: candidates,
            actions: vec![],
            clarification_question: Some(question),
            summary_vi: "Cần biết người dùng mục tiêu trước khi tạo bản xem trước.".into(),
            clarification_kind: Some(ClarificationKind::Target),
            target_from_context: false,
            notes: vec![],
        }
    }

    fn value(question: String, target: String, summary: String) -> JevParseResult {
        JevParseResult {
            status: ParseStatus::NeedsClarification,
            target_user_id: Some(target),
            candidate_user_ids: vec![],
            actions: vec![],
            clarification_question: Some(question),
            summary_vi: summary,
            clarification_kind: Some(ClarificationKind::Value),
            target_from_context: false,
            notes: vec![],
        }
    }

    fn action(question: String, target: String) -> JevParseResult {
        JevParseResult {
            status: ParseStatus::NeedsClarification,
            target_user_id: Some(target),
            candidate_user_ids: vec![],
            actions: vec![],
            clarification_question: Some(question),
            summary_vi: "Đã biết người dùng, cần biết thay đổi cụ thể.".into(),
            clarification_kind: Some(ClarificationKind::Action),
            target_from_context: true,
            notes: vec![],
        }
    }
}

/// A setting was recognised without a usable value: either it resets (when the
/// message said "đặt lại") or the caller has to ask for the value.
fn missing(
    actions: &mut Vec<ConfigAction>,
    needs: &mut Vec<String>,
    reset_action: Option<ConfigAction>,
    key: &str,
) {
    match reset_action {
        Some(action) => actions.push(action),
        None => needs.push(key.to_string()),
    }
}

fn number_value(v: f64) -> Value {
    if v.fract() == 0.0 {
        json!(v as i64)
    } else {
        json!(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{create_mock_users, load_registry};
    use serde_json::json;

    /// Stands in for the model: answers from a script, or always fails.
    struct FakeJudge {
        answers: BTreeMap<String, Answer>,
        fail_with: Option<String>,
    }

    impl Judge for FakeJudge {
        fn evaluate(&self, _state: &Value, _questions: &Questions) -> Result<Evaluation, String> {
            if let Some(err) = &self.fail_with {
                return Err(err.clone());
            }
            Ok(Evaluation {
                model: "fake".into(),
                answers: self.answers.clone(),
                usage: Default::default(),
            })
        }

        fn label(&self) -> String {
            "fake".into()
        }
    }

    fn parser_with(judge: FakeJudge) -> (JevConfigParser, Vec<UserRecord>) {
        let registry = load_registry(crate::registry_path()).unwrap();
        let users: Vec<UserRecord> = create_mock_users(&registry).into_values().collect();
        (JevConfigParser::with_judge(registry, Box::new(judge)), users)
    }

    fn run(
        parser: &mut JevConfigParser,
        users: &[UserRecord],
        session: &mut Session,
        text: &str,
    ) -> JevParseResult {
        let refs: Vec<&UserRecord> = users.iter().collect();
        parser.parse_command(text, "admin_01", &refs, session, None).1
    }

    #[test]
    fn free_text_phrasings_beyond_the_old_samples() {
        let (mut p, users) = parser_with(FakeJudge { answers: BTreeMap::new(), fail_with: None });
        let mut s = Session::default();
        let cases: [(&str, &str, Value); 9] = [
            ("Đổi theme của Nam sang tối", "ui.theme", json!("dark")),
            ("cho Nam được xuất file đơn mua", "purchasing.order.export", json!(true)),
            ("đặt giới hạn duyệt của Nam là 20 triệu", "purchasing.approval_limit", json!(20_000_000)),
            ("hạn mức duyệt cho Nam 200000000vnd", "purchasing.approval_limit", json!(200_000_000)),
            ("thêm kho HCM cho Nam", "scope.warehouses", json!(["KHO_HCM_01"])),
            ("Nam chỉ xem được chi nhánh Hà Nội", "scope.branches", json!(["HN"])),
            ("bật MFA cho Nam", "security.mfa_required", json!(true)),
            ("timeout 45 phút cho Nam", "security.session_timeout_minutes", json!(45)),
            ("đổi vai trò Nam thành thủ kho", "role.system_role", json!("WAREHOUSE_LEAD")),
        ];
        for (text, key, want) in cases {
            let res = run(&mut p, &users, &mut s, text);
            assert_eq!(res.status, ParseStatus::Ready, "{text}: {:?}", res.summary_vi);
            assert_eq!(res.target_user_id.as_deref(), Some("user_nam"), "{text}");
            let got = res.actions.iter().find(|a| a.key == key).expect(text).value.clone();
            assert_eq!(got, Some(want), "{text}");
        }
    }

    #[test]
    fn conversation_carries_target_and_asks_for_missing_pieces() {
        let (mut p, users) = parser_with(FakeJudge { answers: BTreeMap::new(), fail_with: None });
        let mut s = Session::default();

        // Only a name: remembered, and the parser asks what to change.
        let r1 = run(&mut p, &users, &mut s, "anh Nam");
        assert_eq!(r1.clarification_kind, Some(ClarificationKind::Action));

        // Only a change: it lands on the remembered user and says so.
        let r2 = run(&mut p, &users, &mut s, "tắt email");
        assert_eq!(r2.target_user_id.as_deref(), Some("user_nam"));
        assert!(r2.target_from_context);
        assert_eq!(r2.actions[0].value, Some(json!(false)));

        // A missing value is asked for, and the short answer completes it.
        let r3 = run(&mut p, &users, &mut s, "đặt hạn mức duyệt");
        assert_eq!(r3.clarification_kind, Some(ClarificationKind::Value));
        let r4 = run(&mut p, &users, &mut s, "50 triệu");
        assert_eq!(r4.status, ParseStatus::Ready);
        assert_eq!(r4.actions[0].value, Some(json!(50_000_000)));

        // An unreadable answer is asked again; naming someone else abandons it.
        let r5 = run(&mut p, &users, &mut s, "đặt hạn mức duyệt");
        assert_eq!(r5.clarification_kind, Some(ClarificationKind::Value));
        let r6 = run(&mut p, &users, &mut s, "chị Lan");
        assert_eq!(r6.clarification_kind, Some(ClarificationKind::Action));
        assert!(r6.clarification_question.unwrap().contains("muốn thay đổi gì"));
        assert!(s.awaiting_value.is_none());

        // A change without any target is held until a name arrives.
        let mut fresh = Session::default();
        let r7 = run(&mut p, &users, &mut fresh, "bật dark mode");
        assert_eq!(r7.clarification_kind, Some(ClarificationKind::Target));
        let r8 = run(&mut p, &users, &mut fresh, "cho Bình");
        assert_eq!(r8.status, ParseStatus::Ready);
        assert_eq!(r8.target_user_id.as_deref(), Some("staff_01"));
    }

    #[test]
    fn partial_understanding_is_reported_not_hidden() {
        let (mut p, users) = parser_with(FakeJudge { answers: BTreeMap::new(), fail_with: None });
        let mut s = Session::default();

        let r = run(&mut p, &users, &mut s, "bật dark mode cho Nam và đổi màu nút thành xanh");
        assert_eq!(r.actions.len(), 1);
        assert_eq!(r.notes, vec!["Chưa hiểu và bỏ qua: \"đổi màu nút thành xanh\"".to_string()]);

        // Naming the target in an unusual way is not a missed request.
        let r = run(&mut p, &users, &mut s, "tắt zalo cho chị Lan ở phòng mua hàng");
        assert_eq!(r.status, ParseStatus::Ready);
        assert!(r.notes.is_empty(), "{:?}", r.notes);
    }

    #[test]
    fn same_setting_twice_and_remove_all() {
        let (mut p, users) = parser_with(FakeJudge { answers: BTreeMap::new(), fail_with: None });
        let mut s = Session::default();

        let r = run(&mut p, &users, &mut s, "thêm chi nhánh HN cho Nam và thêm chi nhánh HCM");
        assert_eq!(r.actions.len(), 2, "one action per clause");
        assert_eq!(r.actions[0].value, Some(json!(["HN"])));
        assert_eq!(r.actions[1].value, Some(json!(["HCM"])));

        let r = run(&mut p, &users, &mut s, "xóa tất cả chi nhánh của Nam");
        assert_eq!(r.actions[0].op, PatchOp::Set);
        assert_eq!(r.actions[0].value, Some(json!([])));

        let r = run(&mut p, &users, &mut s, "cho Nam tất cả chi nhánh");
        assert_eq!(r.actions[0].value, Some(json!(["HN", "HCM", "DN", "CT"])));
    }

    #[test]
    fn jev_layer_fills_what_keywords_miss_and_is_marked() {
        let mut answers = BTreeMap::new();
        answers.insert(
            "key.ui.timezone".to_string(),
            Answer::Noul { noul: 0.96 },
        );
        answers.insert(
            "val.ui.timezone".to_string(),
            Answer::Choice {
                choice: "UTC".to_string(),
                probabilities: BTreeMap::from([("UTC".to_string(), 0.8)]),
                confidence: 0.9,
            },
        );
        let (mut p, users) = parser_with(FakeJudge { answers, fail_with: None });
        let mut s = Session::default();

        // No keyword of ui.timezone appears in this sentence.
        let r = run(&mut p, &users, &mut s, "bật chế độ giờ quốc tế cho Nam");
        assert_eq!(r.status, ParseStatus::Ready);
        assert_eq!(r.actions.len(), 1);
        assert_eq!(r.actions[0].origin, "jev");
        assert_eq!(r.actions[0].key, "ui.timezone");
        assert_eq!(r.actions[0].value, Some(json!("UTC")));

        // A weak yes is not enough to act on.
        let mut weak = BTreeMap::new();
        weak.insert("key.ui.theme".to_string(), Answer::Noul { noul: 0.6 });
        let (mut p, users) = parser_with(FakeJudge { answers: weak, fail_with: None });
        let r = run(&mut p, &users, &mut s, "làm cái gì đó cho Nam");
        assert_ne!(r.status, ParseStatus::Ready);
    }

    #[test]
    fn jev_pick_of_the_target_needs_confidence() {
        let mut answers = BTreeMap::new();
        answers.insert(
            "target".to_string(),
            Answer::Choice {
                choice: "user_nam".to_string(),
                probabilities: BTreeMap::from([("user_nam".to_string(), 0.9)]),
                confidence: 0.95,
            },
        );
        let (mut p, users) = parser_with(FakeJudge { answers, fail_with: None });
        let mut s = Session::default();
        let r = run(&mut p, &users, &mut s, "bật dark mode");
        assert_eq!(r.target_user_id.as_deref(), Some("user_nam"));
        assert!(r.summary_vi.contains("JEV suy đoán"));

        // No pick without an answer: the user is asked instead.
        let (mut p, users) = parser_with(FakeJudge { answers: BTreeMap::new(), fail_with: None });
        let mut s = Session::default();
        let r = run(&mut p, &users, &mut s, "bật dark mode");
        assert_eq!(r.clarification_kind, Some(ClarificationKind::Target));
    }

    #[test]
    fn dead_endpoint_falls_back_to_keywords() {
        let (mut p, users) = parser_with(FakeJudge {
            answers: BTreeMap::new(),
            fail_with: Some("HTTP 500: inference failed".into()),
        });
        let mut s = Session::default();
        let refs: Vec<&UserRecord> = users.iter().collect();
        let (group, res, telemetry) =
            p.parse_command("tắt email cho Nam", "admin_01", &refs, &mut s, None);
        assert!(telemetry.contains("không dùng được"), "{telemetry}");
        assert!(telemetry.contains("HTTP 500"), "{telemetry}");
        assert_eq!(res.status, ParseStatus::Ready);
        assert_eq!(group, OperationGroup::Setting);
    }
}

