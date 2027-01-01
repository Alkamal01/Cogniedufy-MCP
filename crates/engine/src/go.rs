// SPDX-License-Identifier: MIT

//! Small helpers that reproduce Go runtime semantics the engine relies on:
//! the zero `time.Time`, saturating `time.Duration` arithmetic, `fmt` verbs
//! used in rationales, Unicode classes of the `unicode` package and a serde
//! codec for non-finite floats.

use chrono::{DateTime, TimeDelta, Utc};

/// Nanoseconds in one Go `time.Hour`.
pub const HOUR_NANOS: i64 = 3_600_000_000_000;
/// Nanoseconds in one day.
pub const DAY_NANOS: i64 = 24 * HOUR_NANOS;
/// Nanoseconds in one minute.
pub const MINUTE_NANOS: i64 = 60_000_000_000;

/// Go's zero `time.Time` (0001-01-01T00:00:00Z). Model fields of Go type
/// `time.Time` default to this value so `IsZero` checks keep their meaning.
pub fn zero_time() -> DateTime<Utc> {
    DateTime::from_timestamp(-62_135_596_800, 0).expect("valid zero time")
}

/// Go's `t.IsZero()`.
pub fn is_zero(t: &DateTime<Utc>) -> bool {
    *t == zero_time()
}

/// Go's `a.Sub(b)` in nanoseconds, saturating like `time.Time.Sub`.
pub fn sub_nanos(a: &DateTime<Utc>, b: &DateTime<Utc>) -> i64 {
    let delta = a.signed_duration_since(*b);
    match delta.num_nanoseconds() {
        Some(n) => n,
        None if a > b => i64::MAX,
        None => i64::MIN,
    }
}

/// Go's `t.Add(d)` for a duration in nanoseconds.
pub fn add_nanos(t: &DateTime<Utc>, nanos: i64) -> DateTime<Utc> {
    t.checked_add_signed(TimeDelta::nanoseconds(nanos))
        .unwrap_or(if nanos >= 0 {
            DateTime::<Utc>::MAX_UTC
        } else {
            DateTime::<Utc>::MIN_UTC
        })
}

/// Go's `time.Duration.Hours()`.
pub fn duration_hours(d: i64) -> f64 {
    let hour = d / HOUR_NANOS;
    let nsec = d % HOUR_NANOS;
    hour as f64 + nsec as f64 / (60.0 * 60.0 * 1e9)
}

/// Serde default for Go `time.Time` fields.
pub fn default_time() -> DateTime<Utc> {
    zero_time()
}

/// Go `float64` to `int` conversion (truncation toward zero). Out-of-range
/// values saturate, which matches Go on amd64 only for in-range inputs.
pub fn f64_to_int(v: f64) -> i64 {
    v as i64
}

/// Shortest `'g'` formatting switches to the exponent form from this decimal
/// exponent upward (Go's `strconv` uses precision 6 for the decision).
const SHORTEST_EXPONENT_PRECISION: i32 = 6;

/// Go's `fmt` `%v`, i.e. `strconv.FormatFloat(v, 'g', -1, 64)`, for a
/// `float64`.
pub fn fmt_v(v: f64) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    let sci = format!("{:e}", v);
    let (mantissa, exp) = sci.split_once('e').expect("scientific format");
    let exp: i32 = exp.parse().expect("exponent");
    let negative = mantissa.starts_with('-');
    let digits: String = mantissa.chars().filter(|c| c.is_ascii_digit()).collect();
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if !(-4..SHORTEST_EXPONENT_PRECISION).contains(&exp) {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp < 0 {
            out.push('-');
        } else {
            out.push('+');
        }
        let abs = exp.unsigned_abs();
        if abs < 10 {
            out.push('0');
        }
        out.push_str(&abs.to_string());
        return out;
    }
    out.push_str(&fixed_from_digits(&digits, exp));
    out
}

/// Shortest round-trip digits of a finite float in plain decimal notation
/// (`strconv.FormatFloat(v, 'f', -1, 64)`).
pub fn fmt_shortest_fixed(v: f64) -> String {
    if v == 0.0 {
        return if v.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    let sci = format!("{:e}", v);
    let (mantissa, exp) = sci.split_once('e').expect("scientific format");
    let exp: i32 = exp.parse().expect("exponent");
    let digits: String = mantissa.chars().filter(|c| c.is_ascii_digit()).collect();
    let body = fixed_from_digits(&digits, exp);
    if mantissa.starts_with('-') {
        format!("-{body}")
    } else {
        body
    }
}

fn fixed_from_digits(digits: &str, exp: i32) -> String {
    // value = 0.d1d2d3... * 10^(exp+1)
    let dp = exp + 1;
    if dp <= 0 {
        let mut s = String::from("0.");
        for _ in 0..(-dp) {
            s.push('0');
        }
        s.push_str(digits);
        s
    } else if dp as usize >= digits.len() {
        let mut s = digits.to_string();
        for _ in 0..(dp as usize - digits.len()) {
            s.push('0');
        }
        s
    } else {
        format!("{}.{}", &digits[..dp as usize], &digits[dp as usize..])
    }
}

/// Go's `fmt` `%.Nf`.
pub fn fmt_fixed(v: f64, prec: usize) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    format!("{:.*}", prec, v)
}

/// Go's `fmt` `%q` for a string (`strconv.Quote`).
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if is_go_printable(c) => out.push(c),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

fn is_go_printable(c: char) -> bool {
    use unicode_general_category::{GeneralCategory as G, get_general_category};
    if c == ' ' {
        return true;
    }
    !matches!(
        get_general_category(c),
        G::Control
            | G::Format
            | G::Surrogate
            | G::PrivateUse
            | G::Unassigned
            | G::SpaceSeparator
            | G::LineSeparator
            | G::ParagraphSeparator
    )
}

/// Go's `unicode.IsLetter`.
pub fn is_letter(c: char) -> bool {
    use unicode_general_category::{GeneralCategory as G, get_general_category};
    matches!(
        get_general_category(c),
        G::UppercaseLetter
            | G::LowercaseLetter
            | G::TitlecaseLetter
            | G::ModifierLetter
            | G::OtherLetter
    )
}

/// Go's `unicode.IsDigit`.
pub fn is_digit(c: char) -> bool {
    use unicode_general_category::{GeneralCategory as G, get_general_category};
    c.is_ascii_digit() || get_general_category(c) == G::DecimalNumber
}

/// Go's `strings.ToLower` (simple per-rune case mapping).
pub fn to_lower(s: &str) -> String {
    s.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// Go's `strings.TrimSpace`.
pub fn trim_space(s: &str) -> &str {
    s.trim_matches(is_go_space)
}

fn is_go_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}'
    ) || (c as u32 > 0xff && c.is_whitespace())
}

/// Serde codec for `f64` fields that may hold NaN or infinities: finite
/// values are JSON numbers, non-finite values the strings `"NaN"`, `"+Inf"`
/// and `"-Inf"`. Plain JSON numbers always deserialize.
pub mod f64_nonfinite {
    use serde::{Deserialize, Deserializer, Serializer, de};

    /// Serializes a possibly non-finite `f64`.
    pub fn serialize<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
        if v.is_nan() {
            s.serialize_str("NaN")
        } else if v.is_infinite() {
            s.serialize_str(if *v > 0.0 { "+Inf" } else { "-Inf" })
        } else {
            s.serialize_f64(*v)
        }
    }

    /// Deserializes a number or one of the non-finite markers.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Num(f64),
            Str(String),
        }
        match Repr::deserialize(d)? {
            Repr::Num(v) => Ok(v),
            Repr::Str(s) => match s.as_str() {
                "NaN" => Ok(f64::NAN),
                "+Inf" | "Inf" => Ok(f64::INFINITY),
                "-Inf" => Ok(f64::NEG_INFINITY),
                other => Err(de::Error::custom(format!("invalid float {other:?}"))),
            },
        }
    }
}

/// Deserializes `null` as the type's default value (Go decodes `null` into
/// the zero value).
pub fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    use serde::Deserialize;
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// Declares a string-backed enum: known values are variants, anything else
/// is preserved in `Other`. Equality, ordering and hashing use the string.
macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => $value:literal ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug)]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )*
            /// Any value not covered by a named variant (including "").
            Other(String),
        }

        impl $name {
            /// The wire value.
            pub fn as_str(&self) -> &str {
                match self {
                    $( Self::$variant => $value, )*
                    Self::Other(s) => s.as_str(),
                }
            }

            /// Parses a wire value; unknown values become `Other`.
            pub fn parse(s: &str) -> Self {
                match s {
                    $( $value => Self::$variant, )*
                    other => Self::Other(other.to_string()),
                }
            }

            /// True for the empty string (Go's zero value).
            pub fn is_empty(&self) -> bool {
                self.as_str().is_empty()
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::Other(String::new())
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.as_str() == other.as_str()
            }
        }

        impl Eq for $name {}

        impl PartialOrd for $name {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for $name {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                self.as_str().cmp(other.as_str())
            }
        }

        impl std::hash::Hash for $name {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.as_str().hash(state)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                Self::parse(s)
            }
        }

        impl From<String> for $name {
            fn from(s: String) -> Self {
                Self::parse(&s)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = Option::<String>::deserialize(d)?.unwrap_or_default();
                Ok(Self::parse(&s))
            }
        }
    };
}

pub(crate) use string_enum;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt_v_matches_go() {
        assert_eq!(fmt_v(10.0), "10");
        assert_eq!(fmt_v(0.5), "0.5");
        assert_eq!(fmt_v(1e21), "1e+21");
        assert_eq!(fmt_v(1e20), "1e+20");
        assert_eq!(fmt_v(1e6), "1e+06");
        assert_eq!(fmt_v(123456.0), "123456");
        assert_eq!(fmt_v(1234567.0), "1.234567e+06");
        assert_eq!(fmt_v(0.0001), "0.0001");
        assert_eq!(fmt_v(0.00001), "1e-05");
        assert_eq!(fmt_v(-2.5), "-2.5");
        assert_eq!(fmt_v(123456789.0), "1.23456789e+08");
    }

    #[test]
    fn zero_time_is_go_zero() {
        assert_eq!(zero_time().to_rfc3339(), "0001-01-01T00:00:00+00:00");
        assert!(is_zero(&zero_time()));
    }

    #[test]
    fn hours_matches_go() {
        assert_eq!(duration_hours(HOUR_NANOS * 25 + 1), 25.0 + 1.0 / 3.6e12);
    }
}
