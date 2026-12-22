//! Plugin context: options, messages, performance data, thresholds, state files.
use crate::opts::Opts;
use crate::re;
use crate::snmp::session::Session;
use crate::value::{fmt_num, str_num, Val};
use crate::item::Item;
use md5::{Digest, Md5};
use serde_json::{Map, Value as J};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const OK: usize = 0;
pub const WARNING: usize = 1;
pub const CRITICAL: usize = 2;
pub const UNKNOWN: usize = 3;
pub const STATUS: [&str; 4] = ["OK", "WARNING", "CRITICAL", "UNKNOWN"];

type Range = Option<String>;

pub struct Cx {
    pub opts: Opts,
    pub mode: String,
    pub msgs: [Vec<String>; 4],
    pub perf: Vec<String>,
    pub info: Vec<String>,
    th: HashMap<String, (Range, Range)>,
    pub statefilesdir: String,
    pub raw: BTreeMap<String, Option<String>>,
    pub session: Option<Session>,
    pub tablecache: HashMap<(String, String), Vec<Item>>,
    pub entrycache: HashMap<String, BTreeMap<String, Vec<String>>>,
    pub implemented: HashMap<(String, String), bool>,
    pub maxrep: i64,
    pub uptime: f64,
    pub productname: String,
    pub sysobjectid: String,
    pub class: &'static str,
}

pub fn level(s: &str) -> Option<usize> {
    if let Ok(n) = s.parse::<usize>() {
        return if n < 4 { Some(n) } else { None };
    }
    STATUS.iter().position(|x| x.eq_ignore_ascii_case(s))
}

pub fn now() -> i64 {
    // debug builds have a fixed clock for the tests
    #[cfg(debug_assertions)]
    if let Some(t) = std::env::var("FAKE_NOW").ok().and_then(|t| t.parse().ok()) {
        return t;
    }
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}
pub fn md5_hex(s: &str) -> String {
    crate::tc::hexstr(&Md5::digest(crate::tc::bytes(s)))
}
/// File name from a string with one char per byte.
pub fn path(s: &str) -> PathBuf {
    #[cfg(unix)]
    return <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(crate::tc::bytes(s)).into();
    #[cfg(not(unix))]
    String::from_utf8_lossy(&crate::tc::bytes(s)).into_owned().into()
}
/// Command line argument as a string with one char per byte
pub fn arg(a: std::ffi::OsString) -> String {
    #[cfg(unix)]
    let b = std::os::unix::ffi::OsStringExt::into_vec(a);
    #[cfg(not(unix))]
    let b = a.to_string_lossy().into_owned().into_bytes();
    b.iter().map(|b| *b as char).collect()
}
pub fn mtime(f: &str) -> Option<i64> {
    let m = std::fs::metadata(path(f)).ok()?;
    Some(m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64)
}
pub fn localtime(t: i64) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(t, 0).single().map_or(String::new(), |d| d.format("%a %b %e %H:%M:%S %Y").to_string())
}
/// Raw output of an 8 bit string.
pub fn out(s: &str) {
    let _ = std::io::stdout().write_all(&crate::tc::bytes(s));
}
pub fn f2(f: f64) -> String {
    format!("{f:.2}")
}
/// %d
pub fn d(f: f64) -> String {
    (f.trunc() as i128).to_string()
}
fn json_ascii(v: &J) -> String {
    let s = serde_json::to_string_pretty(v).unwrap_or_default();
    let mut o = String::with_capacity(s.len() + 1);
    for c in s.chars() {
        if c.is_ascii() {
            o.push(c);
        } else {
            let mut b = [0; 2];
            for u in c.encode_utf16(&mut b) {
                o.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    o.push('\n');
    o
}
/// Perl style replacement text: $1 -> ${1}
fn repl(s: &str) -> String {
    re::all(r"\$(\d+)", s, "$${${1}}")
}

static DEADLINE: AtomicU64 = AtomicU64::new(0);

/// Formats the result and terminates.
pub fn finish(opts: &Opts, code: usize, msg: &str, perf: &[String]) -> ! {
    let mut code = code.min(3);
    let msg = msg.strip_suffix('\n').unwrap_or(msg);
    let orig = code;
    for (from, to) in opts.hash("negate") {
        let word = |s: &str| STATUS.iter().position(|x| x.eq_ignore_ascii_case(s));
        if let (Some(f), Some(t)) = (word(from), word(to)) {
            if f == orig {
                code = t;
            }
        }
    }
    let mut o = STATUS[code].to_string();
    if !msg.is_empty() {
        o = format!("{o} - {msg}");
    }
    for (k, v) in opts.hash("morphmessage") {
        o = re::first(k, &o, &repl(v));
    }
    for (from, to) in opts.hash("negate") {
        let word = |s: &str| STATUS.iter().position(|x| x.eq_ignore_ascii_case(s));
        if let (None, Some(t)) = (word(from), word(to)) {
            if re::is(from, &o) {
                code = t;
                o = re::first(r"^.*? -", &o, &format!("{} -", STATUS[t]));
            }
        }
    }
    o = o.replace('|', "!");
    if !perf.is_empty() {
        o = format!("{o} | {}", perf.join(" "));
    }
    if opts.t("isvalidtime").is_none() {
        code = OK;
        o = format!("OK - outside valid timerange. check results are not relevant now. original message was: {o}");
    }
    o.retain(|c| c.is_ascii());
    out(&o);
    out("\n");
    let _ = std::io::stdout().flush();
    std::process::exit(code as i32)
}

pub struct Perf {
    label: String,
    value: Val,
    uom: String,
    warn: Option<String>,
    crit: Option<String>,
    explicit: bool,
    min: String,
    max: String,
    places: Option<usize>,
}

pub fn perf(label: impl Into<String>, value: impl Into<Val>) -> Perf {
    Perf {
        label: label.into(),
        value: value.into(),
        uom: String::new(),
        warn: None,
        crit: None,
        explicit: false,
        min: String::new(),
        max: String::new(),
        places: None,
    }
}
impl Perf {
    pub fn pct(self) -> Self {
        self.uom("%")
    }
    pub fn uom(mut self, u: &str) -> Self {
        self.uom = u.into();
        self
    }
    /// Explicit warning and critical values, thresholds are ignored.
    pub fn wc(mut self, w: impl Into<Val>, c: impl Into<Val>) -> Self {
        let f = |v: Val| if v.truthy() { Some(v.str()) } else { None };
        self.explicit = true;
        (self.warn, self.crit) = (f(w.into()), f(c.into()));
        self
    }
    pub fn min(mut self, m: impl Into<Val>) -> Self {
        self.min = m.into().str();
        self
    }
    pub fn max(mut self, m: impl Into<Val>) -> Self {
        self.max = m.into().str();
        self
    }
    pub fn places(mut self, p: usize) -> Self {
        self.places = Some(p);
        self
    }
}

const N: &str = r"[-+]?[0-9]*\.?[0-9]+";

/// Evaluates a nagios range, None if it is not a valid one.
fn outside(range: &str, v: f64) -> bool {
    if let Some(c) = re::caps(&format!(r"^({N})$"), range) {
        v > str_num(&c[1]) || v < 0.0
    } else if let Some(c) = re::caps(&format!(r"^({N}):$"), range) {
        v < str_num(&c[1])
    } else if let Some(c) = re::caps(&format!(r"^~:({N})$"), range) {
        v > str_num(&c[1])
    } else if let Some(c) = re::caps(&format!(r"^({N}):({N})$"), range) {
        v < str_num(&c[1]) || v > str_num(&c[2])
    } else if let Some(c) = re::caps(&format!(r"^@({N}):({N})$"), range) {
        v >= str_num(&c[1]) && v <= str_num(&c[2])
    } else {
        false
    }
}

/// Applies a function to the numbers of a range.
pub fn mod_threshold(t: &Range, f: impl Fn(f64) -> f64) -> String {
    let Some(t) = t.as_ref().filter(|t| !t.is_empty() && *t != "0") else { return String::new() };
    let g = |s: &str| fmt_num(f(str_num(s)));
    if let Some(c) = re::caps(&format!(r"^({N})$"), t) {
        g(&c[1])
    } else if let Some(c) = re::caps(&format!(r"^({N}):$"), t) {
        g(&c[1]) + ":"
    } else if let Some(c) = re::caps(&format!(r"^~:({N})$"), t) {
        "~:".to_string() + &g(&c[1])
    } else if let Some(c) = re::caps(&format!(r"^({N}):({N})$"), t) {
        g(&c[1]) + ":" + &g(&c[2])
    } else if let Some(c) = re::caps(&format!(r"^@({N}):({N})$"), t) {
        "@".to_string() + &g(&c[1]) + ":" + &g(&c[2])
    } else {
        t.clone() + "scheise"
    }
}

pub fn number_of_bits(u: &str) -> f64 {
    let (k, i) = (1000f64, 1024f64);
    match u {
        "bit" | "Bit" | "Bits" => 1.0,
        "B" => 8.0,
        "kbit" | "kb" => k,
        "Kibit" => i,
        "kB" => 8.0 * k,
        "KiB" => 8.0 * i,
        "Mbit" | "Mb" => k * k,
        "Mibit" => i * i,
        "MB" => 8.0 * k * k,
        "MiB" => 8.0 * i * i,
        "Gbit" | "Gb" => k * k * k,
        "Gibit" => i * i * i,
        "GB" => 8.0 * k * k * k,
        "GiB" => 8.0 * i * i * i,
        "Tbit" | "Tb" => k * k * k * k,
        "Tibit" => i * i * i * i,
        "TB" => 8.0 * k * k * k * k,
        "KB" | "KBi" => i,
        "MBi" => i * i,
        "GBi" => i * i * i,
        _ => 0.0,
    }
}

impl Cx {
    pub fn new(opts: Opts) -> Cx {
        Cx {
            opts,
            mode: String::new(),
            msgs: Default::default(),
            perf: vec![],
            info: vec![],
            th: HashMap::new(),
            statefilesdir: String::new(),
            raw: BTreeMap::new(),
            session: None,
            tablecache: HashMap::new(),
            entrycache: HashMap::new(),
            implemented: HashMap::new(),
            maxrep: 0,
            uptime: 0.0,
            productname: String::new(),
            sysobjectid: String::new(),
            class: "Device",
        }
    }

    // ---- options
    /// Is this the current mode (or one of its sub modes)?
    pub fn m(&self, part: &str) -> bool {
        self.mode.contains(part)
    }
    /// Option which is true in the perl sense.
    pub fn o(&self, k: &str) -> Option<String> {
        self.opts.t(k).map(|s| s.to_string())
    }
    pub fn regexp(&self) -> bool {
        self.opts.t("regexp").is_some()
    }
    pub fn verbose(&self) -> i64 {
        self.opts.get("verbose").and_then(|v| v.parse().ok()).unwrap_or(0)
    }
    /// Level given with --mitigation or the default.
    pub fn mitigate(&self, default: usize) -> usize {
        self.opts.get("mitigation").map_or(default, |m| level(m).unwrap_or(default))
    }
    pub fn filter_with(&self, opt: Option<&str>, name: &str) -> bool {
        match opt.filter(|o| !o.is_empty() && *o != "0") {
            None => true,
            Some(o) if self.regexp() => re::isi(o, name),
            Some(o) => o.eq_ignore_ascii_case(name),
        }
    }
    pub fn filter_name(&self, name: &str) -> bool {
        self.filter_with(self.opts.get("name"), name)
    }
    pub fn filter_name2(&self, name: &str) -> bool {
        self.filter_with(self.opts.get("name2"), name)
    }
    pub fn filter_name3(&self, name: &str) -> bool {
        self.filter_with(self.opts.get("name3"), name)
    }

    // ---- messages
    pub fn add(&mut self, level: usize, msg: impl Into<String>) {
        self.msgs[level.min(3)].push(msg.into());
    }
    pub fn ok(&mut self, msg: impl Into<String>) {
        self.add(OK, msg)
    }
    pub fn unknown(&mut self, msg: impl Into<String>) {
        self.add(UNKNOWN, msg)
    }
    pub fn code(&self) -> usize {
        [CRITICAL, WARNING, UNKNOWN].into_iter().find(|c| !self.msgs[*c].is_empty()).unwrap_or(OK)
    }
    pub fn message(&self, join: &str) -> String {
        let l: Vec<String> = [CRITICAL, WARNING, UNKNOWN, OK]
            .iter()
            .filter(|c| !self.msgs[**c].is_empty())
            .map(|c| self.msgs[*c].join(join))
            .collect();
        l.join(", ")
    }
    pub fn clear_ok(&mut self) {
        self.msgs[OK].clear();
    }
    pub fn reduce(&mut self, msg: &str) {
        self.clear_ok();
        if self.code() == OK {
            self.ok(msg);
        }
    }
    pub fn reduce_short(&mut self, msg: &str) {
        if self.opts.get("report") == Some("short") {
            self.reduce(msg);
        }
    }
    pub fn exit(&self, code: usize, msg: &str) -> ! {
        finish(&self.opts, code, msg, &self.perf)
    }
    pub fn exit_now(&self) -> ! {
        self.exit(self.code(), &self.message(", "))
    }
    pub fn debug(&self, msg: impl FnOnce() -> String) {
        let trace = self.opts.get("tracefile").filter(|f| path(f).is_file());
        if self.verbose() <= 10 && trace.is_none() {
            return;
        }
        let line = format!("{}: {}", localtime(now()), msg());
        if self.verbose() > 10 {
            out(&format!("{line}\n"));
        }
        if let Some(f) = trace {
            if let Ok(mut h) = std::fs::OpenOptions::new().append(true).open(path(f)) {
                let _ = writeln!(h, "{line}");
            }
        }
    }
    /// (Re)starts the watchdog which ends the plugin after --timeout seconds.
    pub fn set_alarm(&self) {
        let t: u64 = self.opts.get("timeout").and_then(|t| t.parse().ok()).unwrap_or(60);
        if t == 0 {
            return;
        }
        let first = DEADLINE.swap(now() as u64 * 1000 + t * 1000, Ordering::SeqCst) == 0;
        if !first {
            return;
        }
        let opts = self.opts.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(100));
            if now() as u64 * 1000 >= DEADLINE.load(Ordering::SeqCst) {
                finish(&opts, UNKNOWN, &format!("{} timed out after {t} seconds", crate::NAME), &[]);
            }
        });
    }

    // ---- thresholds
    fn from_cmdline(&self, opt: &str, metric: &str) -> Range {
        let l = self.opts.hash(opt);
        if let Some((_, v)) = l.iter().find(|(k, _)| k == metric && !k.contains('*')) {
            return Some(v.clone());
        }
        let mut r: Vec<_> = l.iter().filter(|(k, _)| k.contains('*')).collect();
        r.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
        r.into_iter().find(|(k, _)| re::is(k, metric)).map(|(_, v)| v.clone())
    }
    pub fn set_opt_th(&mut self, metric: &str, w: Range, c: Range) {
        let o = |s: &Cx, x: &str, k: &str, hard: Range| {
            s.from_cmdline(x, metric).or_else(|| s.opts.get(k).map(|v| v.to_string())).or(hard)
        };
        let t = (o(self, "warningx", "warning", w), o(self, "criticalx", "critical", c));
        self.th.insert(metric.into(), t);
    }
    pub fn set_th(&mut self, metric: &str, w: impl Into<Val>, c: impl Into<Val>) {
        self.set_opt_th(metric, Some(w.into().str()), Some(c.into().str()));
    }
    /// Thresholds without a metric.
    pub fn set_default_th(&mut self, w: impl Into<Val>, c: impl Into<Val>) {
        let f = |s: &Cx, k: &str, v: Val| match s.opts.get(k) {
            Some(x) => x.to_string(),
            None if v.defined() => v.str(),
            None => "0".into(),
        };
        let t = (Some(f(self, "warning", w.into())), Some(f(self, "critical", c.into())));
        self.th.insert("default".into(), t);
    }
    pub fn force_th(&mut self, metric: &str, w: &str, c: &str) {
        let f = |s: &str| Some(if s.is_empty() { "0".to_string() } else { s.to_string() });
        self.th.insert(metric.into(), (f(w), f(c)));
    }
    pub fn get_th(&self, metric: &str) -> (Range, Range) {
        self.th.get(metric).cloned().unwrap_or_default()
    }
    pub fn check_range(&self, v: f64, w: &Range, c: &Range) -> usize {
        if c.as_ref().is_some_and(|c| outside(c, v)) {
            CRITICAL
        } else if w.as_ref().is_some_and(|w| outside(w, v)) {
            WARNING
        } else {
            OK
        }
    }
    /// Level for a value, thresholds of the metric win over the default ones.
    pub fn check_th(&self, metric: &str, v: f64) -> usize {
        let t = self.th.get(metric).cloned().unwrap_or_else(|| self.get_th("default"));
        self.check_range(v, &t.0, &t.1)
    }
    pub fn check_default(&self, v: f64) -> usize {
        self.check_th("default", v)
    }

    pub fn perf(&mut self, p: Perf) {
        let mut label = p.label;
        for (k, v) in self.opts.hash("morphperfdata").to_vec() {
            if re::is(&k, &label) {
                let new = re::first(&k, &label, &repl(&v));
                if let Some(t) = self.th.get(&label).cloned() {
                    self.th.insert(new.clone(), t);
                }
                label = new;
            }
        }
        let vs = p.value.str();
        let value = if vs.contains('.') {
            format!("{:.*}", p.places.unwrap_or(2), p.value.num())
        } else {
            p.value.int().map_or_else(|| d(p.value.num()), |i| i.to_string())
        };
        let (mut w, mut c) = (p.warn.unwrap_or_default(), p.crit.unwrap_or_default());
        if !p.explicit {
            let own = self.get_th(&label);
            let def = self.get_th("default");
            w = own.0.or(def.0).unwrap_or_default();
            c = own.1.or(def.1).unwrap_or_default();
        }
        let (mut min, mut max) = (p.min, p.max);
        if p.uom == "%" {
            if min.is_empty() {
                min = "0".into();
            }
            if max.is_empty() {
                max = "100".into();
            }
        }
        if let Some(pl) = p.places {
            for x in [&mut w, &mut c, &mut min, &mut max] {
                *x = round_range(x, 2 * pl);
            }
        }
        if self.opts.t("selectedperfdata").is_none_or(|s| re::isi(s, &label)) {
            self.perf.push(format!("'{label}'={value}{};{w};{c};{min};{max}", p.uom));
        }
    }

    // ---- state files
    pub fn set_statefilesdir(&mut self) {
        let dir = match self.opts.t("statefilesdir") {
            Some(s) => s.to_string(),
            None => match std::env::var("OMD_ROOT") {
                Ok(r) => format!("{r}/var/tmp/{}", crate::NAME),
                Err(_) => format!("/var/tmp/{}", crate::NAME),
            },
        };
        self.opts.set("statefilesdir", Some(dir.clone()));
        self.statefilesdir = dir;
    }
    pub fn create_statefilesdir(&mut self) {
        let dir = path(&self.statefilesdir);
        let existed = dir.is_dir();
        if !existed {
            let _ = std::fs::create_dir_all(&dir);
        }
        if !writable(&dir) {
            let m = format!(
                "cannot {} status dir {}! check your filesystem (permissions/usage/integrity) and disk devices",
                if existed { "write" } else { "create" },
                self.statefilesdir
            );
            self.unknown(m);
        }
    }
    fn walkident(&self) -> String {
        match (self.opts.t("snmpwalk"), self.opts.t("hostname")) {
            (Some(w), None | Some("walkhost")) => format!("snmpwalk.file{}", md5_hex(w)),
            (_, h) => h.unwrap_or("").to_string(),
        }
    }
    pub fn statefile(&self, name: &str) -> String {
        let mut e = String::new();
        if !name.is_empty() && name != "0" {
            e = format!("_{name}");
        }
        if let Some(c) = self.opts.t("community") {
            e += &md5_hex(c);
        }
        if let Some(c) = self.opts.t("contextname") {
            e += c;
        }
        format!("{}/{}_{}{}", self.statefilesdir, self.walkident(), self.mode, sanitize(&e).to_ascii_lowercase())
    }
    pub fn interface_cache_file(&self) -> String {
        let mut e = String::new();
        if let Some(c) = self.opts.t("contextname") {
            e = format!("{c}_");
        }
        if let Some(c) = self.opts.t("community") {
            e += &md5_hex(c);
        }
        format!("{}/{}_interface_cache_{}", self.statefilesdir, self.walkident(), sanitize(&e).to_ascii_lowercase())
    }
    pub fn entry_cache_file(&self, mib: &str, table: &str, key: &str) -> String {
        let f = self.interface_cache_file();
        let base = f[self.statefilesdir.len()..].to_string();
        format!("{}{}", self.statefilesdir, format!("{base}_{mib}_{table}_{key}_cache").to_ascii_lowercase())
    }
    pub fn write_json(&mut self, file: &str, v: &J) -> bool {
        self.create_statefilesdir();
        let tmp = format!("{file}{}.{}", std::process::id(), now());
        let w = std::fs::write(path(&tmp), json_ascii(v));
        let done = w.is_ok() && std::fs::rename(path(&tmp), path(file)).is_ok();
        if !done {
            let _ = std::fs::remove_file(path(&tmp));
        }
        done
    }
    pub fn read_json(&self, file: &str) -> Option<J> {
        let b = std::fs::read(path(file)).ok()?;
        serde_json::from_slice(&b).ok()
    }
    pub fn save_state(&mut self, name: &str, mut v: Map<String, J>) {
        let file = self.statefile(name);
        if let Some(t) = v.get("timestamp").and_then(|t| t.as_i64()) {
            v.insert("localtime".into(), localtime(t).into());
        }
        if !self.write_json(&file, &J::Object(v)) {
            self.unknown(format!(
                "cannot write status file {file}! check your filesystem (permissions/usage/integrity) and disk devices"
            ));
        }
    }
    pub fn load_state(&self, name: &str) -> Option<Map<String, J>> {
        match self.read_json(&self.statefile(name)) {
            Some(J::Object(m)) => Some(m),
            _ => None,
        }
    }
    pub fn reset_state(&self, name: &str) {
        let _ = std::fs::remove_file(path(&self.statefile(name)));
    }

    /// Only one process may refresh a cache file.
    pub fn acquire_lock(&mut self, file: &str, max: u32) -> bool {
        for _ in 0..=max {
            match mtime(file) {
                Some(t) if now() - t > 600 => {
                    let pid = std::fs::read_to_string(path(file)).unwrap_or_default();
                    let pid = pid.split_whitespace().next().unwrap_or("").to_string();
                    if !pid.is_empty() && std::path::Path::new(&format!("/proc/{pid}")).exists() {
                        return false;
                    }
                    let _ = std::fs::remove_file(path(file));
                    continue;
                }
                Some(_) => return false,
                None => {}
            }
            self.create_statefilesdir();
            let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
            let text = format!("{} {}\n", std::process::id(), host.trim());
            if std::fs::write(path(file), text).is_ok() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        false
    }
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if matches!(c, '/' | '(' | ')' | '*') || re::ws(c) { '_' } else { c }).collect()
}

fn writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(format!(".probe{}", std::process::id()));
    let ok = std::fs::write(&probe, "").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Limits the decimals of all numbers inside a range.
fn round_range(r: &str, places: usize) -> String {
    let isnum = |c: char| c.is_ascii_digit() || matches!(c, '+' | '-' | '.');
    let mut o = String::new();
    let cs: Vec<char> = r.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let j = i + cs[i..].iter().take_while(|c| isnum(**c) == isnum(cs[i])).count();
        let part: String = cs[i..j].iter().collect();
        if isnum(cs[i]) {
            let n = format!("{:.*}", places, str_num(&part));
            let n = re::first(r"(\.[1-9]+)0+$", &n, "${1}");
            o += &re::first(r"\.0+$", &n, "");
        } else {
            o += &part;
        }
        i = j;
    }
    o
}

pub fn human(t: f64) -> String {
    let days = (t / 86400.0).trunc();
    let r = t - days * 86400.0;
    let h = (r / 3600.0).trunc();
    let r = r - h * 3600.0;
    let days = if days < 1.0 { String::new() } else { format!("{days}d ") };
    format!("{days}{h}h {}m {}s", (r / 60.0).trunc(), (r.trunc() as i64) % 60)
}

/// Seconds from the many notations of TimeTicks.
pub fn timeticks(s: &str) -> f64 {
    let n = |c: &[String], i: usize| str_num(&c[i]);
    if let Some(c) = re::caps(r"\((\d+)\)", s) {
        n(&c, 1) / 100.0
    } else if let Some(c) = re::caps(r"(\d+)\s*day[s]*.*?(\d+):(\d+):(\d+)\.(\d+)", s) {
        n(&c, 1) * 86400.0 + n(&c, 2) * 3600.0 + n(&c, 3) * 60.0 + n(&c, 4)
    } else if let Some(c) = re::caps(r"(\d+):(\d+):(\d+):(\d+)\.(\d+)", s) {
        n(&c, 1) * 86400.0 + n(&c, 2) * 3600.0 + n(&c, 3) * 60.0 + n(&c, 4)
    } else if let Some(c) = re::caps(r"(\d+):(\d+):(\d+)\.(\d+)", s) {
        n(&c, 1) * 3600.0 + n(&c, 2) * 60.0 + n(&c, 3)
    } else if let Some(c) = re::caps(r"(\d+)\s*hour[s]*.*?(\d+):(\d+)\.(\d+)", s) {
        n(&c, 1) * 3600.0 + n(&c, 2) * 60.0 + n(&c, 3)
    } else if let Some(c) = re::caps(r"(\d+)\s*minute[s]*.*?(\d+)\.(\d+)", s) {
        n(&c, 1) * 60.0 + n(&c, 2)
    } else if let Some(c) = re::caps(r"(\d+)\.\d+\s*second[s]", s) {
        n(&c, 1)
    } else if re::is(r"^(\d+)$", s) {
        str_num(s) / 100.0
    } else {
        str_num(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        for (r, v, out) in [
            ("10", 11.0, true), ("10", -1.0, true), ("10", 10.0, false), ("10:", 9.0, true), ("~:10", -5.0, false),
            ("10:20", 21.0, true), ("@10:20", 15.0, true), ("@10:20", 9.0, false), ("junk", 5.0, false),
        ] {
            assert_eq!(outside(r, v), out, "{r} {v}");
        }
        assert_eq!(mod_threshold(&Some("10:20".into()), |v| v * 2.0), "20:40");
        assert_eq!(mod_threshold(&None, |v| v), "");
    }
    #[test]
    fn decimals() {
        assert_eq!(round_range("800000000", 4), "800000000");
        assert_eq!(round_range("0.123456:7.5", 4), "0.1235:7.5");
        assert_eq!(human(2071892.7), "23d 23h 31m 32s");
        assert_eq!(timeticks("(207189270) 23 days, 23:31:32.70"), 2071892.7);
    }
}
