//! Cached regular expressions with perl syntax (incl. lookaround).
use fancy_regex::Regex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

thread_local! {
    static CACHE: RefCell<HashMap<String, Option<Rc<Regex>>>> = RefCell::new(HashMap::new());
}

pub fn get(pat: &str) -> Option<Rc<Regex>> {
    CACHE.with(|c| {
        if let Some(r) = c.borrow().get(pat) {
            return r.clone();
        }
        let r = Regex::new(pat).ok().map(Rc::new);
        c.borrow_mut().insert(pat.to_string(), r.clone());
        r
    })
}

pub fn is(pat: &str, s: &str) -> bool {
    get(pat).is_some_and(|r| r.is_match(s).unwrap_or(false))
}

/// Case insensitive match.
pub fn isi(pat: &str, s: &str) -> bool {
    is(&format!("(?i){pat}"), s)
}

/// Capture groups, index 0 is the whole match, missing groups are empty.
pub fn caps(pat: &str, s: &str) -> Option<Vec<String>> {
    let r = get(pat)?;
    let c = r.captures(s).ok()??;
    Some((0..c.len()).map(|i| c.get(i).map_or(String::new(), |m| m.as_str().to_string())).collect())
}

pub fn all(pat: &str, s: &str, repl: &str) -> String {
    get(pat).map_or_else(|| s.to_string(), |r| r.replace_all(s, repl).into_owned())
}

pub fn first(pat: &str, s: &str, repl: &str) -> String {
    get(pat).map_or_else(|| s.to_string(), |r| r.replace(s, repl).into_owned())
}

/// Whitespace of 8 bit strings. char::is_whitespace also knows 0x85 and 0xa0.
pub fn ws(c: char) -> bool {
    matches!(c, ' ' | '\t'..='\r')
}
pub fn trim(s: &str) -> &str {
    s.trim_matches(ws)
}
