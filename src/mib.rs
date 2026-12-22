//! Access to the embedded MIB database (see tools/export_mibs.pl).
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::rc::Rc;

include!(concat!(env!("OUT_DIR"), "/mibs_index.rs"));
static BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mibs.bin"));

pub enum Def {
    Map(HashMap<String, String>),
    Bits(Vec<(usize, String)>),
    Code,
}

#[derive(Default)]
pub struct Mib {
    pub syms: HashMap<String, String>,
    /// value definitions which are stored right beside the oids
    pub inline: HashMap<String, HashMap<String, String>>,
    pub defs: HashMap<String, Def>,
}

thread_local! {
    static LOADED: RefCell<HashMap<String, Option<Rc<Mib>>>> = RefCell::new(HashMap::new());
}

/// The oid which identifies a MIB (used to find out if a device implements it).
pub fn id(name: &str) -> Option<&'static str> {
    entry(name).and_then(|e| e.1)
}

pub fn names() -> impl Iterator<Item = &'static str> {
    INDEX.iter().map(|e| e.0)
}

fn entry(name: &str) -> Option<&'static (&'static str, Option<&'static str>, usize, usize)> {
    INDEX.binary_search_by(|e| e.0.cmp(name)).ok().map(|i| &INDEX[i])
}

fn unesc(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let mut o = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('t') => o.push('\t'),
                Some('n') => o.push('\n'),
                Some(x) => o.push(x),
                None => {}
            }
        } else {
            o.push(c);
        }
    }
    o
}

pub fn load(name: &str) -> Option<Rc<Mib>> {
    if let Some(m) = LOADED.with(|l| l.borrow().get(name).cloned()) {
        return m;
    }
    let mib = entry(name).map(|&(_, _, off, len)| {
        let mut raw = Vec::new();
        flate2::read::DeflateDecoder::new(&BLOB[off..off + len])
            .read_to_end(&mut raw)
            .expect("embedded mib is intact");
        Rc::new(parse(&raw.iter().map(|b| *b as char).collect::<String>()))
    });
    LOADED.with(|l| l.borrow_mut().insert(name.to_string(), mib.clone()));
    mib
}

fn parse(text: &str) -> Mib {
    let mut m = Mib::default();
    let (mut hash, mut def) = (String::new(), String::new());
    for line in text.lines() {
        let mut p = line.splitn(3, '\t');
        let (tag, a, b) = (p.next().unwrap_or(""), p.next().unwrap_or(""), p.next().unwrap_or(""));
        match tag {
            "O" => {
                m.syms.insert(a.into(), unesc(b));
            }
            "H" => {
                hash = a.into();
                m.inline.insert(hash.clone(), HashMap::new());
            }
            "h" => {
                m.inline.get_mut(&hash).unwrap().insert(unesc(a), unesc(b));
            }
            "D" | "B" | "C" => {
                def = a.into();
                let d = match tag {
                    "D" => Def::Map(HashMap::new()),
                    "B" => Def::Bits(vec![]),
                    _ => Def::Code,
                };
                m.defs.insert(def.clone(), d);
            }
            "d" => match m.defs.get_mut(&def).unwrap() {
                Def::Map(h) => {
                    h.insert(unesc(a), unesc(b));
                }
                Def::Bits(v) => v.push((a.parse().unwrap_or(0), unesc(b))),
                Def::Code => {}
            },
            _ => {}
        }
    }
    m
}

pub fn oid(mib: &str, sym: &str) -> Option<String> {
    load(mib)?.syms.get(sym).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_mibs_unpack() {
        assert!(INDEX.len() > 200);
        for n in names() {
            assert!(load(n).is_some(), "{n}");
        }
        assert_eq!(oid("IFMIB", "ifDescr").as_deref(), Some("1.3.6.1.2.1.2.2.1.2"));
        assert_eq!(id("CISCO-PROCESS-MIB"), Some("1.3.6.1.4.1.9.9.109"));
        assert!(load("NOPE-MIB").is_none());
    }
}
