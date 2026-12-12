//! QWED's canonical JSON encoding (#773): spec v1.0 section 3.3, RFC 8785.
//!
//! An engine's `proof_ref` whose token names `qwed.proof_encoding`
//! `"canonical-json-1"` is SHA-256 of its evidence in this encoding; so is a
//! Verification Context document's bound payload. With these a consumer can
//! rebuild one from the evidence instead of trusting it.
//!
//! Every value the encoding cannot hold as the server reads it is refused
//! ([`CanonicalJsonError`]), never encoded another way. The shared vectors in
//! `sdk-fixtures/encoding/canonical-json.json` are the test.

use crate::statement_hash;
use serde_json::{Map, Number, Value};

/// The `qwed.proof_encoding` of a `proof_ref` in this encoding.
pub const PROOF_ENCODING_CANONICAL_JSON: &str = "canonical-json-1";

/// How many arrays and objects may enclose one another. Scalars do not
/// count. The server's reader stops near 1,000 too.
pub const MAX_CANONICAL_DEPTH: usize = 1000;

/// 767 significant digits settle any halfway case for a double; past them a
/// digit matters only as "something nonzero follows".
const MAX_SIGNIFICANT_DIGITS: usize = 767;

/// Why a value or a text was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalJsonError {
    /// The text is not JSON.
    #[error("canonical JSON refused: not JSON: {0}")]
    NotJson(String),
    /// A number that is not finite.
    #[error("canonical JSON refused: a number that is not finite: {0}")]
    NonFinite(String),
    /// An integer no IEEE-754 double holds exactly.
    #[error("canonical JSON refused: an integer no IEEE-754 double holds exactly: {0}")]
    InexactInteger(String),
    /// A lone UTF-16 surrogate, which has no UTF-8 encoding.
    #[error("canonical JSON refused: a lone UTF-16 surrogate")]
    LoneSurrogate,
    /// A key named twice in one object.
    #[error("canonical JSON refused: key {0:?} is named twice in one object")]
    DuplicateKey(String),
    /// Nesting deeper than [`MAX_CANONICAL_DEPTH`].
    #[error(
        "canonical JSON refused: arrays and objects nested more than {MAX_CANONICAL_DEPTH} deep"
    )]
    TooDeep,
}

impl CanonicalJsonError {
    /// The reason as the shared vectors name it: `not_json`, `non_finite`,
    /// `inexact_integer`, `lone_surrogate`, `duplicate_key`, or
    /// `unsupported_value` (nesting too deep).
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NotJson(_) => "not_json",
            Self::NonFinite(_) => "non_finite",
            Self::InexactInteger(_) => "inexact_integer",
            Self::LoneSurrogate => "lone_surrogate",
            Self::DuplicateKey(_) => "duplicate_key",
            Self::TooDeep => "unsupported_value",
        }
    }
}

/// `value` in the canonical encoding: no whitespace, object keys sorted by
/// UTF-16 code units, non-ASCII kept as it is (no Unicode normalization),
/// numbers as RFC 8785 writes them (`1.0` is `1`, `-0` is `0`). An integer no
/// double holds exactly is refused.
///
/// A `Value` that `serde_json` parsed from text may already differ from the
/// text: it keeps the last value of a key named twice, and reads an integer
/// past `u64` as the nearest `f64`. For JSON text, use
/// [`canonical_json_of_text`].
pub fn canonical_json(value: &Value) -> Result<String, CanonicalJsonError> {
    let mut out = String::new();
    encode(&mut out, value, 0)?;
    Ok(out)
}

/// The canonical encoding of the JSON value `text` holds, read as the server
/// reads it (`canonical_json_of_json_text`).
///
/// Use this, not `serde_json::from_str`, for JSON text. A number written
/// without a fraction or exponent is an integer and must be exact; one with
/// either is the double nearest it, rounded once, at any length.
///
/// Canonical text is not always valid input: the canonical encoding of 2^64
/// is `18446744073709552000`, an integer no double holds exactly. Hash
/// stored canonical text as it is ([`statement_hash`]); do not read it back.
pub fn canonical_json_of_text(text: &str) -> Result<String, CanonicalJsonError> {
    let mut reader = Reader {
        text: text.as_bytes(),
        at: 0,
    };
    reader.space();
    let value = reader.value(0)?;
    reader.space();
    if reader.at != text.len() {
        return Err(reader.fail("text after the JSON value"));
    }
    canonical_json(&value)
}

/// `sha256:<hex>` of [`canonical_json`].
pub fn compute_proof_ref(value: &Value) -> Result<String, CanonicalJsonError> {
    Ok(statement_hash(&canonical_json(value)?))
}

/// `sha256:<hex>` of [`canonical_json_of_text`].
pub fn proof_ref_of_json_text(text: &str) -> Result<String, CanonicalJsonError> {
    Ok(statement_hash(&canonical_json_of_text(text)?))
}

// ---------------------------------------------------------------- encoding

/// `depth` is how many arrays and objects enclose `value`.
fn encode(out: &mut String, value: &Value, depth: usize) -> Result<(), CanonicalJsonError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => encode_number(out, number)?,
        Value::String(text) => encode_string(out, text),
        Value::Array(items) => {
            if depth >= MAX_CANONICAL_DEPTH {
                return Err(CanonicalJsonError::TooDeep);
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode(out, item, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            if depth >= MAX_CANONICAL_DEPTH {
                return Err(CanonicalJsonError::TooDeep);
            }
            // RFC 8785 sorts keys by their UTF-16 code units, not by UTF-8
            // bytes (which order as code points).
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_string(out, key);
                out.push(':');
                encode(out, &members[key], depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn encode_number(out: &mut String, number: &Number) -> Result<(), CanonicalJsonError> {
    if let Some(unsigned) = number.as_u64() {
        let double = unsigned as f64;
        // Through u128: 2^64 as u64 would saturate to u64::MAX.
        if double as u128 != u128::from(unsigned) {
            return Err(CanonicalJsonError::InexactInteger(unsigned.to_string()));
        }
        write_double(out, double);
    } else if let Some(signed) = number.as_i64() {
        let double = signed as f64;
        if double as i128 != i128::from(signed) {
            return Err(CanonicalJsonError::InexactInteger(signed.to_string()));
        }
        write_double(out, double);
    } else {
        match number.as_f64() {
            Some(double) if double.is_finite() => write_double(out, double),
            _ => return Err(CanonicalJsonError::NonFinite(number.to_string())),
        }
    }
    Ok(())
}

/// `value` as ECMAScript's `Number::toString` writes it, RFC 8785's number
/// form: the shortest digits that read back as the same double, fixed-point
/// from 1e-6 up to 1e21, an exponent otherwise. `value` is finite.
fn write_double(out: &mut String, value: f64) {
    if value == 0.0 {
        out.push('0'); // -0 too
        return;
    }
    if value < 0.0 {
        out.push('-');
    }
    // Rust writes the shortest round-trip digits: d.dddde±x.
    let shortest = format!("{:e}", value.abs());
    let (mantissa, exponent) = shortest.split_once('e').unwrap_or((&shortest, "0"));
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let power: i32 = exponent.parse().unwrap_or(0);
    let k = digits.len() as i32;
    let n = power + 1; // the value is 0.digits × 10^n
    if k <= n && n <= 21 {
        out.push_str(&digits);
        out.push_str(&"0".repeat((n - k) as usize));
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.push_str(&"0".repeat((-n) as usize));
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if n > 0 {
            out.push('+');
        }
        out.push_str(&(n - 1).to_string());
    }
}

fn encode_string(out: &mut String, text: &str) {
    // What RFC 8785 asks, as JSON.stringify writes it: " and \ escaped,
    // \b \f \n \r \t, other characters below U+0020 as lowercase \u00xx,
    // everything else as it is. A Rust string holds no lone surrogate.
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------- reading

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn fail(&self, why: &str) -> CanonicalJsonError {
        CanonicalJsonError::NotJson(format!("at byte {}: {why}", self.at))
    }

    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn word(&mut self, word: &[u8]) -> bool {
        if self.text[self.at..].starts_with(word) {
            self.at += word.len();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), CanonicalJsonError> {
        if self.peek() != Some(byte) {
            return Err(self.fail(&format!("expected {}", byte as char)));
        }
        self.at += 1;
        Ok(())
    }

    /// `depth` is how many arrays and objects enclose the value read here.
    fn value(&mut self, depth: usize) -> Result<Value, CanonicalJsonError> {
        match self.peek() {
            None => Err(self.fail("no JSON value")),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(_) if self.word(b"true") => Ok(Value::Bool(true)),
            Some(_) if self.word(b"false") => Ok(Value::Bool(false)),
            Some(_) if self.word(b"null") => Ok(Value::Null),
            Some(_) => self.number(),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, CanonicalJsonError> {
        if depth >= MAX_CANONICAL_DEPTH {
            return Err(CanonicalJsonError::TooDeep);
        }
        self.at += 1;
        let mut members = Map::new();
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.space();
            if self.peek() != Some(b'"') {
                return Err(self.fail("an object key must be a string"));
            }
            let key = self.string()?;
            if members.contains_key(&key) {
                return Err(CanonicalJsonError::DuplicateKey(key));
            }
            self.space();
            self.expect(b':')?;
            self.space();
            let member = self.value(depth + 1)?;
            members.insert(key, member);
            self.space();
            if self.peek() == Some(b',') {
                self.at += 1;
                continue;
            }
            self.expect(b'}')?;
            return Ok(Value::Object(members));
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, CanonicalJsonError> {
        if depth >= MAX_CANONICAL_DEPTH {
            return Err(CanonicalJsonError::TooDeep);
        }
        self.at += 1;
        let mut items = Vec::new();
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.space();
            items.push(self.value(depth + 1)?);
            self.space();
            if self.peek() == Some(b',') {
                self.at += 1;
                continue;
            }
            self.expect(b']')?;
            return Ok(Value::Array(items));
        }
    }

    fn string(&mut self) -> Result<String, CanonicalJsonError> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err(self.fail("a string is not closed"));
            };
            match byte {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                0x00..=0x1f => return Err(self.fail("a control character must be escaped")),
                b'\\' => self.escape(&mut out)?,
                _ => {
                    // One whole UTF-8 character: the text is a &str, so it is
                    // valid UTF-8 and the slice ends on a character boundary.
                    let width = utf8_width(byte);
                    let end = (self.at + width).min(self.text.len());
                    out.push_str(
                        std::str::from_utf8(&self.text[self.at..end])
                            .map_err(|_| self.fail("not UTF-8"))?,
                    );
                    self.at = end;
                }
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), CanonicalJsonError> {
        let simple = match self.text.get(self.at + 1) {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                let unit = self.hex4(self.at + 2)?;
                self.at += 6;
                return self.code_unit(out, unit);
            }
            _ => return Err(self.fail("an unknown escape")),
        };
        out.push(simple);
        self.at += 2;
        Ok(())
    }

    /// The character a \u escape names, joining a surrogate pair; a lone
    /// surrogate is refused, as it has no UTF-8 encoding.
    fn code_unit(&mut self, out: &mut String, unit: u16) -> Result<(), CanonicalJsonError> {
        match unit {
            0xd800..=0xdbff => {
                if !self.text[self.at..].starts_with(b"\\u") {
                    return Err(CanonicalJsonError::LoneSurrogate);
                }
                let low = self.hex4(self.at + 2)?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return Err(CanonicalJsonError::LoneSurrogate);
                }
                self.at += 6;
                let code = 0x10000 + ((u32::from(unit) - 0xd800) << 10) + (u32::from(low) - 0xdc00);
                out.push(char::from_u32(code).ok_or(CanonicalJsonError::LoneSurrogate)?);
            }
            0xdc00..=0xdfff => return Err(CanonicalJsonError::LoneSurrogate),
            _ => {
                out.push(char::from_u32(u32::from(unit)).ok_or(CanonicalJsonError::LoneSurrogate)?)
            }
        }
        Ok(())
    }

    fn hex4(&self, at: usize) -> Result<u16, CanonicalJsonError> {
        let digits = self
            .text
            .get(at..at + 4)
            .ok_or_else(|| self.fail("\\u takes four hex digits"))?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(self.fail("\\u takes four hex digits"));
        }
        let text =
            std::str::from_utf8(digits).map_err(|_| self.fail("\\u takes four hex digits"))?;
        u16::from_str_radix(text, 16).map_err(|_| self.fail("\\u takes four hex digits"))
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Result<Value, CanonicalJsonError> {
        let start = self.at;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.at += 1;
        }
        let int_start = self.at;
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => {
                self.at = start;
                return Err(self.fail("not a JSON value"));
            }
        }
        let int_end = self.at;
        let mut integer = true;
        let (mut frac_start, mut frac_end) = (self.at, self.at);
        if self.peek() == Some(b'.') {
            integer = false;
            self.at += 1;
            frac_start = self.at;
            if self.digits() == 0 {
                return Err(self.fail("a fraction needs digits"));
            }
            frac_end = self.at;
        }
        let (mut exp_start, mut exp_end) = (self.at, self.at);
        if matches!(self.peek(), Some(b'e' | b'E')) {
            integer = false;
            self.at += 1;
            exp_start = self.at;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(self.fail("an exponent needs digits"));
            }
            exp_end = self.at;
        }
        let ascii =
            |from: usize, to: usize| std::str::from_utf8(&self.text[from..to]).unwrap_or("");
        let literal = ascii(start, self.at).to_string();
        let int_digits = ascii(int_start, int_end);
        let value = if integer {
            exact_integer(int_digits)
                .ok_or_else(|| CanonicalJsonError::InexactInteger(literal.clone()))?
        } else {
            nearest_double(
                int_digits,
                ascii(frac_start, frac_end),
                ascii(exp_start, exp_end),
            )
            .ok_or_else(|| CanonicalJsonError::NonFinite(literal.clone()))?
        };
        let value = if negative { -value } else { value };
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or(CanonicalJsonError::NonFinite(literal))
    }
}

fn utf8_width(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

/// The double an integer literal's digits name, if it names it exactly.
fn exact_integer(digits: &str) -> Option<f64> {
    // 310 digits or more is at least 10^309, beyond the largest double; the
    // check comes before any digit is read.
    if digits.len() >= 310 {
        return None;
    }
    let value: f64 = digits.parse().ok()?;
    if !value.is_finite() || exact_decimal(value) != digits {
        return None;
    }
    Some(value)
}

/// The exact decimal digits of a finite, non-negative, whole double.
fn exact_decimal(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    let bits = value.to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (mut mantissa, mut shift) = if exponent == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), exponent - 1075)
    };
    while shift < 0 && mantissa != 0 && mantissa & 1 == 0 {
        mantissa >>= 1;
        shift += 1;
    }
    if shift < 0 {
        return String::new(); // not whole
    }
    // Little-endian decimal digits, doubled `shift` times.
    let mut digits: Vec<u8> = mantissa
        .to_string()
        .bytes()
        .rev()
        .map(|d| d - b'0')
        .collect();
    for _ in 0..shift {
        let mut carry = 0u8;
        for digit in digits.iter_mut() {
            let doubled = *digit * 2 + carry;
            *digit = doubled % 10;
            carry = doubled / 10;
        }
        if carry > 0 {
            digits.push(carry);
        }
    }
    digits.iter().rev().map(|d| (d + b'0') as char).collect()
}

/// The double nearest the decimal `int_digits.frac_digits × 10^exponent`,
/// rounded once, half to even, as Python's float() and JavaScript's Number()
/// give it for any length; None past every double. The literal itself is not
/// given to `str::parse`: the digits are normalised to their significant
/// part and the position of the point, both bounded first.
fn nearest_double(int_digits: &str, frac_digits: &str, exponent: &str) -> Option<f64> {
    let all = format!("{int_digits}{frac_digits}");
    let trimmed_start = all.trim_start_matches('0');
    let significant = trimmed_start.trim_end_matches('0');
    if significant.is_empty() {
        return Some(0.0);
    }
    let leading_zeros = (all.len() - trimmed_start.len()) as i64;
    // The value is 0.significant × 10^point.
    let point = int_digits.len() as i64 - leading_zeros + exponent_of(exponent);
    if point >= 310 {
        return None; // at least 10^309, beyond the largest double
    }
    if point <= -324 {
        return Some(0.0); // below 10^-324, under half the smallest double
    }
    // significant has no trailing zeros, so a dropped tail is nonzero: keep
    // 767 digits and a sticky 1, within the 768 the parser reads exactly.
    let kept = if significant.len() > MAX_SIGNIFICANT_DIGITS {
        format!("{}1", &significant[..MAX_SIGNIFICANT_DIGITS])
    } else {
        significant.to_string()
    };
    let value: f64 = format!("0.{kept}e{point}").parse().ok()?;
    value.is_finite().then_some(value)
}

/// An exponent's value, saturating far beyond any double's range.
fn exponent_of(exponent: &str) -> i64 {
    let (sign, digits) = match exponent.as_bytes().first() {
        Some(b'-') => (-1, &exponent[1..]),
        Some(b'+') => (1, &exponent[1..]),
        _ => (1, exponent),
    };
    let digits = digits.trim_start_matches('0');
    if digits.len() > 9 {
        return sign * 1_000_000_000;
    }
    sign * digits.parse::<i64>().unwrap_or(0)
}
