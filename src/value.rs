//! Perl-like scalar values and the attribute map used for all monitored items.
//!
//! SNMP rows are dynamic by nature: which columns exist depends on the device.
//! Octet strings are kept byte transparent, one char (0-255) per byte.
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Default)]
pub enum Val {
    #[default]
    Undef,
    S(String),
    I(i128),
    N(f64),
    L(Vec<Val>),
}

pub static UNDEF: Val = Val::Undef;

/// Numeric prefix of a string, like perl does it.
pub fn str_num(s: &str) -> f64 {
    let t = s.trim_start();
    let b = t.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        i += 1;
    }
    let ds = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut digits = i - ds;
    if i < b.len() && b[i] == b'.' {
        let mut j = i + 1;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        digits += j - i - 1;
        if digits > 0 {
            i = j;
        }
    }
    if digits == 0 {
        return 0.0;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'-' || b[j] == b'+') {
            j += 1;
        }
        let es = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > es {
            i = j;
        }
    }
    t[..i].trim_end_matches('.').parse().unwrap_or(0.0)
}

/// Stringification of a floating point number (%.15g).
pub fn fmt_num(f: f64) -> String {
    if f == 0.0 {
        return "0".into();
    }
    if !f.is_finite() {
        return if f.is_nan() { "NaN" } else if f > 0.0 { "Inf" } else { "-Inf" }.into();
    }
    if f.fract() == 0.0 && f.abs() < 9.2e18 {
        // integer arithmetic stays integer in perl
        return (f as i64).to_string();
    }
    let e = format!("{f:.14e}");
    let (mant, exp) = e.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let trim = |s: &str| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    };
    if !(-4..15).contains(&exp) {
        format!("{}e{}{:02}", trim(mant), if exp < 0 { '-' } else { '+' }, exp.abs())
    } else {
        trim(&format!("{:.*}", (14 - exp).max(0) as usize, f))
    }
}

pub fn looks_like_number(s: &str) -> bool {
    crate::re::is(r"^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?\s*$", s)
}

impl Val {
    pub fn defined(&self) -> bool {
        !matches!(self, Val::Undef)
    }
    pub fn truthy(&self) -> bool {
        match self {
            Val::Undef => false,
            Val::S(s) => !s.is_empty() && s != "0",
            Val::I(i) => *i != 0,
            Val::N(n) => *n != 0.0,
            Val::L(_) => true,
        }
    }
    pub fn str(&self) -> String {
        match self {
            Val::Undef => String::new(),
            Val::S(s) => s.clone(),
            Val::I(i) => i.to_string(),
            Val::N(n) => fmt_num(*n),
            Val::L(l) => l.iter().map(|v| v.str()).collect::<Vec<_>>().join(" "),
        }
    }
    pub fn num(&self) -> f64 {
        match self {
            Val::Undef => 0.0,
            Val::S(s) => str_num(s),
            Val::I(i) => *i as f64,
            Val::N(n) => *n,
            Val::L(l) => l.len() as f64,
        }
    }
    pub fn int(&self) -> Option<i128> {
        match self {
            Val::I(i) => Some(*i),
            Val::S(s) => s.trim().parse().ok(),
            Val::N(n) if n.fract() == 0.0 && n.abs() < 9e15 => Some(*n as i128),
            _ => None,
        }
    }
    pub fn list(&self) -> &[Val] {
        match self {
            Val::L(l) => l,
            _ => &[],
        }
    }
    /// Difference which stays exact for 64 bit counters.
    pub fn minus(&self, o: &Val) -> Val {
        match (self.int(), o.int()) {
            (Some(a), Some(b)) => Val::I(a - b),
            _ => Val::N(self.num() - o.num()),
        }
    }
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::Value as J;
        match self {
            Val::Undef => J::Null,
            Val::S(s) => J::String(s.clone()),
            Val::I(i) => i64::try_from(*i).map(J::from).unwrap_or_else(|_| J::String(i.to_string())),
            Val::N(n) => serde_json::Number::from_f64(*n).map(J::Number).unwrap_or(J::Null),
            Val::L(l) => J::Array(l.iter().map(|v| v.to_json()).collect()),
        }
    }
    pub fn from_json(j: &serde_json::Value) -> Val {
        use serde_json::Value as J;
        match j {
            J::Null => Val::Undef,
            J::Bool(b) => Val::I(*b as i128),
            J::String(s) => Val::S(s.clone()),
            J::Number(n) => match n.as_i64() {
                Some(i) => Val::I(i as i128),
                None => match n.as_u64() {
                    Some(u) => Val::I(u as i128),
                    None => Val::N(n.as_f64().unwrap_or(0.0)),
                },
            },
            J::Array(a) => Val::L(a.iter().map(Val::from_json).collect()),
            J::Object(_) => Val::Undef,
        }
    }
}

impl From<&str> for Val {
    fn from(s: &str) -> Val {
        Val::S(s.into())
    }
}
impl From<String> for Val {
    fn from(s: String) -> Val {
        Val::S(s)
    }
}
impl From<&String> for Val {
    fn from(s: &String) -> Val {
        Val::S(s.clone())
    }
}
impl From<f64> for Val {
    fn from(n: f64) -> Val {
        Val::N(n)
    }
}
impl From<i32> for Val {
    fn from(n: i32) -> Val {
        Val::I(n as i128)
    }
}
impl From<i64> for Val {
    fn from(n: i64) -> Val {
        Val::I(n as i128)
    }
}
impl From<usize> for Val {
    fn from(n: usize) -> Val {
        Val::I(n as i128)
    }
}
impl From<Vec<String>> for Val {
    fn from(l: Vec<String>) -> Val {
        Val::L(l.into_iter().map(Val::S).collect())
    }
}
impl From<Option<String>> for Val {
    fn from(o: Option<String>) -> Val {
        o.map_or(Val::Undef, Val::S)
    }
}

pub type Attrs = BTreeMap<String, Val>;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers_like_perl() {
        assert_eq!(str_num("12abc"), 12.0);
        assert_eq!(str_num("abc"), 0.0);
        assert_eq!(str_num(" -1.5e2x"), -150.0);
        assert_eq!(fmt_num(0.1 + 0.2), "0.3");
        assert_eq!(fmt_num(1e15), "1000000000000000");
        assert_eq!(fmt_num(1.5e300), "1.5e+300");
        assert_eq!(fmt_num(123456789012345.0), "123456789012345");
        assert_eq!(fmt_num(34531.2116666667), "34531.2116666667");
        assert_eq!(fmt_num(0.00001), "1e-05");
    }
    #[test]
    fn counter64_difference_is_exact() {
        let a = Val::from("18446744073709551615");
        let b = Val::from("18446744073709551000");
        assert_eq!(a.minus(&b), Val::I(615));
    }
}
