//! Command line handling, compatible to Getopt::Long with "bundling".
use crate::re;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Flag,
    Count,
    Str,
    OptStr,
    Int,
    OptInt,
    Hash,
}

struct Spec {
    name: &'static str,
    short: Option<char>,
    kind: Kind,
    default: Option<&'static str>,
    env: Option<&'static str>,
    decode: bool,
}

const fn s(name: &'static str, short: Option<char>, kind: Kind) -> Spec {
    Spec { name, short, kind, default: None, env: None, decode: false }
}
const fn d(name: &'static str, short: Option<char>, kind: Kind, default: &'static str) -> Spec {
    Spec { name, short, kind, default: Some(default), env: None, decode: false }
}
const fn e(name: &'static str, short: Option<char>, kind: Kind, env: &'static str) -> Spec {
    Spec { name, short, kind, default: None, env: Some(env), decode: false }
}
const fn enc(name: &'static str, short: Option<char>, kind: Kind) -> Spec {
    Spec { name, short, kind, default: None, env: None, decode: true }
}

use Kind::*;
static SPECS: &[Spec] = &[
    s("usage", Some('?'), Flag),
    s("help", Some('h'), Flag),
    s("version", Some('V'), Flag),
    d("timeout", Some('t'), Int, "60"),
    d("verbose", Some('v'), Count, "0"),
    e("hostname", Some('H'), Str, "HOSTNAME"),
    d("port", None, Int, "161"),
    d("domain", None, Str, "udp"),
    d("protocol", Some('P'), Str, "2c"),
    Spec { name: "community", short: Some('C'), kind: Str, default: Some("public"), env: None, decode: true },
    s("username", None, OptStr),
    enc("authpassword", None, OptStr),
    s("authprotocol", None, OptStr),
    enc("privpassword", None, OptStr),
    s("privprotocol", None, Str),
    s("contextengineid", None, Str),
    s("contextname", None, Str),
    enc("community2", None, Str),
    s("join-communities", None, Flag),
    e("snmpwalk", None, Str, "SNMPWALK"),
    s("servertype", None, Str),
    s("oids", None, Str),
    e("offline", None, OptInt, "OFFLINE"),
    s("mode", None, Str),
    s("regexp", None, Flag),
    s("warning", None, Str),
    s("critical", None, Str),
    s("warningx", None, Hash),
    s("criticalx", None, Hash),
    s("units", None, Str),
    enc("name", None, Str),
    enc("name2", None, Str),
    enc("name3", None, Str),
    s("extra-opts", None, Str),
    d("blacklist", Some('b'), Str, ""),
    s("mitigation", None, Str),
    s("lookback", None, Str),
    s("environment", Some('e'), Hash),
    s("negate", None, Hash),
    s("morphmessage", None, Hash),
    s("morphperfdata", None, Hash),
    s("selectedperfdata", None, Str),
    d("report", None, Str, "long"),
    s("multiline", None, Flag),
    s("with-mymodules-dyn-dir", None, Str),
    e("statefilesdir", None, Str, "STATEFILESDIR"),
    d("isvalidtime", None, Int, "1"),
    s("reset", None, Flag),
    s("runas", None, Str),
    s("shell", None, Flag),
    s("drecksptkdb", None, Str),
    s("tracefile", None, Str),
    s("alias", None, Str),
    s("ifspeedin", None, Int),
    s("ifspeedout", None, Int),
    s("ifspeed", None, Int),
    s("role", None, Str),
    s("nosensors", None, Flag),
    s("subsystem", None, Str),
];

#[derive(Default, Clone)]
pub struct Opts {
    pub v: HashMap<String, String>,
    pub h: HashMap<String, Vec<(String, String)>>,
}

pub enum Outcome {
    Run(Opts),
    Help,
    Version,
    Usage,
    Bad(String),
}

fn rfc3986(v: &str) -> String {
    match re::caps(r"^rfc3986://(.*)", v) {
        Some(c) => unpercent(&c[1]),
        None => v.to_string(),
    }
}

/// Decode %XX sequences, one char per byte.
pub fn unpercent(v: &str) -> String {
    let c: Vec<char> = v.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '%' && i + 2 < c.len() && c[i + 1].is_ascii_alphanumeric() && c[i + 2].is_ascii_alphanumeric() {
            let hx: String = c[i + 1..i + 3].iter().collect();
            out.push(char::from(u8::from_str_radix(&hx, 16).unwrap_or(0)));
            i += 3;
        } else {
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

fn is_int(v: &str) -> bool {
    re::is(r"^[-+]?\d+$", v)
}

impl Opts {
    pub fn parse(args: &[String]) -> Outcome {
        let mut o = Opts::default();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            i += 1;
            if a == "--" {
                break;
            } else if let Some(long) = a.strip_prefix("--") {
                let (name, inline) = match long.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (long, None),
                };
                let hits: Vec<&Spec> = match SPECS.iter().find(|s| s.name == name) {
                    Some(s) => vec![s],
                    None => SPECS.iter().filter(|s| !name.is_empty() && s.name.starts_with(name)).collect(),
                };
                if hits.is_empty() {
                    return Outcome::Bad(format!("Unknown option: {name}"));
                }
                if hits.len() > 1 {
                    let l: Vec<_> = hits.iter().map(|s| s.name).collect();
                    return Outcome::Bad(format!("Option {name} is ambiguous ({})", l.join(", ")));
                }
                if let Err(m) = o.take(hits[0], inline, args, &mut i) {
                    return Outcome::Bad(m);
                }
            } else if a.starts_with('-') && a.len() > 1 {
                let cs: Vec<char> = a.chars().skip(1).collect();
                let mut p = 0;
                while p < cs.len() {
                    let Some(sp) = SPECS.iter().find(|s| s.short == Some(cs[p])) else {
                        return Outcome::Bad(format!("Unknown option: {}", cs[p]));
                    };
                    p += 1;
                    if matches!(sp.kind, Flag | Count) {
                        let _ = o.take(sp, None, args, &mut i);
                        continue;
                    }
                    let rest: String = cs[p..].iter().collect();
                    let rest = rest.strip_prefix('=').unwrap_or(&rest).to_string();
                    let inline = if rest.is_empty() { None } else { Some(rest) };
                    if let Err(m) = o.take(sp, inline, args, &mut i) {
                        return Outcome::Bad(m);
                    }
                    break;
                }
            }
        }
        if let Some(f) = o.v.get("extra-opts").cloned() {
            if let Err(m) = o.extra_opts(&f) {
                println!("UNKNOWN - extra-opts are not valid: {m}");
                std::process::exit(3);
            }
        }
        for (flag, res) in [("help", Outcome::Help), ("version", Outcome::Version), ("usage", Outcome::Usage)] {
            if o.v.contains_key(flag) {
                return res;
            }
        }
        for sp in SPECS {
            let up = sp.name.to_uppercase().replace('-', "_");
            let given = if sp.kind == Hash { o.h.contains_key(sp.name) } else { o.v.contains_key(sp.name) };
            if !given && sp.kind != Hash {
                for scope in ["SERVICE", "HOST"] {
                    if let Ok(v) = std::env::var(format!("NAGIOS__{scope}{up}")) {
                        o.v.insert(sp.name.into(), v);
                        break;
                    }
                }
            }
            if sp.name == "mode" && !o.v.contains_key("mode") {
                return Outcome::Usage;
            }
            if let (false, Some(df)) = (o.v.contains_key(sp.name), sp.default) {
                o.v.insert(sp.name.into(), df.into());
            }
            if let Some(en) = sp.env {
                for scope in ["HOST", "SERVICE"] {
                    if let Ok(v) = std::env::var(format!("NAGIOS__{scope}{en}")) {
                        o.v.insert(sp.name.into(), v);
                    }
                }
            }
        }
        if o.t("name").is_none() {
            if let Some(v) = o.v.get("drecksptkdb").cloned() {
                o.v.insert("name".into(), v);
            }
        }
        for sp in SPECS.iter().filter(|s| s.decode) {
            if let Some(v) = o.v.get_mut(sp.name) {
                *v = rfc3986(v);
            }
        }
        Outcome::Run(o)
    }

    fn take(&mut self, sp: &Spec, inline: Option<String>, args: &[String], i: &mut usize) -> Result<(), String> {
        let n = sp.name.to_string();
        let mut next = |cond: &dyn Fn(&str) -> bool| -> Option<String> {
            let v = args.get(*i).filter(|v| cond(v)).cloned();
            if v.is_some() {
                *i += 1;
            }
            v
        };
        match sp.kind {
            Flag => {
                if inline.is_some() {
                    return Err(format!("Option {n} does not take an argument"));
                }
                self.v.insert(n, "1".into());
            }
            Count => {
                let c: i64 = self.v.get(&n).and_then(|v| v.parse().ok()).unwrap_or(0);
                self.v.insert(n, (c + 1).to_string());
            }
            Str | Hash => {
                let v = match inline.or_else(|| next(&|v| v != "--")) {
                    Some(v) => v,
                    None => return Err(format!("Option {n} requires an argument")),
                };
                if sp.kind == Str {
                    self.v.insert(n, v);
                } else {
                    let (k, x) = v.split_once('=').unwrap_or((&v, "1"));
                    let l = self.h.entry(n).or_default();
                    l.retain(|(o, _)| o != k);
                    l.push((k.into(), x.into()));
                }
            }
            OptStr => {
                let v = inline.or_else(|| next(&|v| !v.starts_with('-') || v == "-")).unwrap_or_default();
                self.v.insert(n, v);
            }
            Int | OptInt => {
                let v = match inline {
                    Some(v) => v,
                    None if sp.kind == Int => match next(&|_| true) {
                        Some(v) => v,
                        None => return Err(format!("Option {n} requires an argument")),
                    },
                    None => next(&|v| is_int(v)).unwrap_or_else(|| "0".into()),
                };
                if !is_int(&v) {
                    return Err(format!("Value \"{v}\" invalid for option {n} (integer number expected)"));
                }
                self.v.insert(n, v.trim_start_matches('+').into());
            }
        }
        Ok(())
    }

    fn extra_opts(&mut self, spec: &str) -> Result<(), String> {
        const DEFAULTS: &[&str] = &[
            "/etc/nagios/plugins.ini",
            "/usr/local/nagios/etc/plugins.ini",
            "/usr/local/etc/nagios/plugins.ini",
            "/etc/opt/nagios/plugins.ini",
            "/etc/nagios-plugins.ini",
            "/usr/local/etc/nagios-plugins.ini",
            "/etc/opt/nagios-plugins.ini",
        ];
        let (section, file) = match spec.split_once('@') {
            None => {
                let f = DEFAULTS.iter().find(|f| std::path::Path::new(f).is_file());
                (spec.to_string(), f.map(|f| f.to_string()))
            }
            Some(("", f)) => (crate::NAME.to_string(), Some(f.to_string())),
            Some((s, f)) => (s.to_string(), Some(f.to_string())),
        };
        let file = file.ok_or("no extra-opts file specified and no default file found")?;
        let data = std::fs::read(&file).map_err(|_| format!("could not open {file}"))?;
        let mut cur = "default_no_section".to_string();
        let mut found: Vec<(bool, String, String)> = vec![];
        for line in String::from_utf8_lossy(&data).lines() {
            if let Some(c) = re::caps(r"\[(.*)\]", line) {
                cur = c[1].clone();
            } else if let Some(c) = re::caps(r"(.*?)\s*=\s*(.*)", line) {
                if cur == "default_no_section" || cur == section {
                    found.push((cur == section, c[1].clone(), c[2].clone()));
                }
            }
        }
        found.sort_by_key(|f| f.0);
        for (_, k, v) in found {
            self.v.insert(k, v);
        }
        Ok(())
    }

    /// Option value if it is defined.
    pub fn get(&self, k: &str) -> Option<&str> {
        self.v.get(k).map(|s| s.as_str())
    }
    /// Option value if it is true in the perl sense.
    pub fn t(&self, k: &str) -> Option<&str> {
        self.get(k).filter(|v| !v.is_empty() && *v != "0")
    }
    pub fn set(&mut self, k: &str, v: Option<String>) {
        match v {
            Some(v) => self.v.insert(k.into(), v),
            None => self.v.remove(k),
        };
    }
    pub fn hash(&self, k: &str) -> &[(String, String)] {
        self.h.get(k).map_or(&[], |v| v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(a: &[&str]) -> Opts {
        let v: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        match Opts::parse(&v) {
            Outcome::Run(o) => o,
            _ => panic!("not runnable"),
        }
    }
    #[test]
    fn getopt_compat() {
        let o = run(&["-Hsw1", "-C", "x", "--mode=uptime", "-vvt", "30", "--warningx", "a.*=10:20", "--critical", "-5:5"]);
        assert_eq!(o.get("hostname"), Some("sw1"));
        assert_eq!(o.get("verbose"), Some("2"));
        assert_eq!(o.get("timeout"), Some("30"));
        assert_eq!(o.get("critical"), Some("-5:5"));
        assert_eq!(o.hash("warningx")[0], ("a.*".into(), "10:20".into()));
        assert_eq!(run(&["--mod", "uptime", "--name", "rfc3986://a%20b"]).get("name"), Some("a b"));
    }
    #[test]
    fn rejects_bad_input() {
        let p = |a: &[&str]| Opts::parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(matches!(p(&["--nope"]), Outcome::Bad(_)));
        assert!(matches!(p(&["--mode", "x", "--timeout", "abc"]), Outcome::Bad(_)));
        assert!(matches!(p(&["-H", "x"]), Outcome::Usage));
    }
}
