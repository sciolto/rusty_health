//! Monitored items (table rows, components) with dynamic attributes.
use crate::plugin::{self, Cx, CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::value::{Attrs, Val, UNDEF};
use serde_json::{Map, Value as J};

pub type Method = fn(&mut Item, &mut Cx);

/// Behaviour of a kind of table row. The name is also used for blacklisting.
pub struct Class {
    pub name: &'static str,
    pub finish: Method,
    pub check: Method,
}

pub fn nop(_: &mut Item, _: &mut Cx) {}

/// Rows without behaviour of their own.
pub static TABLEITEM: Class = Class { name: "TableItem", finish: nop, check: nop };

#[derive(Clone)]
pub struct Item {
    pub class: &'static Class,
    pub a: Attrs,
    pub info: String,
    pub blacklisted: bool,
    pub idx: Vec<String>,
    pub flat: Option<String>,
    /// overrides the name used for blacklisting
    pub iname: Option<String>,
    /// text for blacklist patterns like TYPE:(regex)
    pub content: Option<String>,
    /// worst level so far, if somebody is interested in it
    pub failed: Option<usize>,
}

impl Item {
    pub fn new(class: &'static Class) -> Item {
        Item {
            class,
            a: Attrs::new(),
            info: String::new(),
            blacklisted: false,
            idx: vec![],
            flat: None,
            iname: None,
            content: None,
            failed: None,
        }
    }

    // ---- attributes
    pub fn get(&self, k: &str) -> &Val {
        self.a.get(k).unwrap_or(&UNDEF)
    }
    pub fn s(&self, k: &str) -> String {
        self.get(k).str()
    }
    pub fn n(&self, k: &str) -> f64 {
        self.get(k).num()
    }
    /// Integer text (%d)
    pub fn d(&self, k: &str) -> String {
        let v = self.get(k);
        v.int().map_or_else(|| plugin::d(v.num()), |i| i.to_string())
    }
    /// Text with two decimals (%.2f)
    pub fn f2(&self, k: &str) -> String {
        plugin::f2(self.n(k))
    }
    pub fn is(&self, k: &str, v: &str) -> bool {
        match self.get(k) {
            Val::S(s) => s == v,
            o => o.str() == v,
        }
    }
    pub fn has(&self, k: &str) -> bool {
        self.a.contains_key(k)
    }
    pub fn defined(&self, k: &str) -> bool {
        self.get(k).defined()
    }
    pub fn t(&self, k: &str) -> bool {
        self.get(k).truthy()
    }
    pub fn re(&self, k: &str, pat: &str) -> bool {
        re::is(pat, &self.s(k))
    }
    pub fn set(&mut self, k: &str, v: impl Into<Val>) {
        self.a.insert(k.into(), v.into());
    }
    /// ||=
    pub fn or_set(&mut self, k: &str, v: impl Into<Val>) {
        if !self.t(k) {
            self.set(k, v);
        }
    }
    /// First true value of some attributes, else the last one.
    pub fn any(&self, ks: &[&str]) -> String {
        ks.iter().find(|k| self.t(k)).or(ks.last()).map_or(String::new(), |k| self.s(k))
    }
    pub fn i(&self, n: usize) -> String {
        self.idx.get(n).cloned().unwrap_or_default()
    }
    pub fn flat(&self) -> String {
        self.flat.clone().unwrap_or_default()
    }
    pub fn ensure_index(&mut self, k: &str) {
        let f = self.flat();
        self.or_set(k, f);
    }
    pub fn copy_from(&mut self, o: &Item) {
        for (k, v) in &o.a {
            self.a.insert(k.clone(), v.clone());
        }
    }

    // ---- blacklist
    pub fn internal_name(&self) -> String {
        if let Some(n) = &self.iname {
            return n.clone();
        }
        let c = self.class.name.rsplit("::").next().unwrap().to_uppercase();
        match &self.flat {
            Some(f) => format!("{c}_{f}"),
            None => c,
        }
    }
    pub fn is_blacklisted(&mut self, cx: &Cx) -> bool {
        let Some(bl) = cx.opts.t("blacklist").filter(|_| !self.blacklisted) else { return self.blacklisted };
        let me = self.internal_name();
        self.blacklisted = if bl.contains('_') {
            bl.split(',').any(|b| b == me)
        } else {
            bl.split('/').any(|b| {
                if let Some(c) = re::caps(r"^(\w+):([:\d\-.,]+)$", b) {
                    c[2].split(',').any(|n| format!("{}_{n}", c[1]) == me)
                } else if let (Some(c), Some(t)) = (re::caps(r"^(\w+):\((.*)\)$", b), &self.content) {
                    me.starts_with(&format!("{}_", c[1])) && re::is(&c[2], t)
                } else {
                    b == me
                }
            })
        };
        self.blacklisted
    }

    // ---- messages
    pub fn info(&mut self, cx: &mut Cx, text: impl Into<String>) {
        let mut t = text.into();
        if self.is_blacklisted(cx) {
            t += " (blacklisted)";
        }
        self.info = t.clone();
        cx.info.push(t);
    }
    pub fn annotate(&mut self, cx: &mut Cx, text: &str) {
        let t = format!("{} ({text})", cx.info.pop().unwrap_or_default());
        self.info = t.clone();
        cx.info.push(t);
    }
    /// Adds a message, an empty one means the last info.
    pub fn msg(&mut self, cx: &mut Cx, level: usize, text: impl Into<String>) {
        let t = text.into();
        let t = if t.is_empty() || t == "0" { self.info.clone() } else { t };
        if !self.is_blacklisted(cx) {
            cx.add(level, t);
        }
        if let Some(f) = self.failed {
            if (level == UNKNOWN && f == OK) || level > f {
                self.failed = Some(level);
            }
        }
    }
    pub fn add(&mut self, cx: &mut Cx, level: usize) {
        self.msg(cx, level, "");
    }
    pub fn ok(&mut self, cx: &mut Cx) {
        self.add(cx, OK)
    }
    pub fn warning(&mut self, cx: &mut Cx) {
        self.add(cx, WARNING)
    }
    pub fn critical(&mut self, cx: &mut Cx) {
        self.add(cx, CRITICAL)
    }
    pub fn unknown(&mut self, cx: &mut Cx) {
        self.add(cx, UNKNOWN)
    }

    /// A percentage with its own thresholds: level and performance data
    pub fn percent(&mut self, cx: &mut Cx, label: String, key: &str, warn: &str, crit: &str) {
        cx.set_th(&label, warn, crit);
        let l = cx.check_th(&label, self.n(key));
        self.add(cx, l);
        cx.perf(crate::plugin::perf(label, self.get(key).clone()).pct());
    }

    pub fn finish(&mut self, cx: &mut Cx) {
        (self.class.finish)(self, cx)
    }
    pub fn check(&mut self, cx: &mut Cx) {
        (self.class.check)(self, cx)
    }

    pub fn dump(&self) {
        let mut o = format!("[{}]\n", self.internal_name());
        for (k, v) in &self.a {
            if v.defined() && !matches!(v, Val::L(_)) && !k.starts_with('_') {
                o += &format!("{k}: {}\n", v.str());
            }
        }
        if !self.info.is_empty() {
            o += &format!("info: {}\n", self.info);
        }
        plugin::out(&(o + "\n"));
    }

    // ---- persistence
    pub fn valdiff(&mut self, cx: &mut Cx, name: &str, keys: &[&str]) {
        self.valdiff_x(cx, name, keys, false, 0);
    }

    /// Calculates delta_* and *_per_sec since the last run.
    /// last: compare lists with the last run, freeze: see --lookback 99999
    pub fn valdiff_x(&mut self, cx: &mut Cx, name: &str, keys: &[&str], last: bool, freeze: u8) {
        #[derive(PartialEq)]
        enum M {
            Normal,
            Lookback,
            Chill,
            Shock,
            Defrost,
        }
        let now = plugin::now();
        let lookback = cx.opts.t("lookback").map(|l| crate::value::str_num(l) as i64);
        let mode = match (lookback, freeze) {
            (Some(99999), 0) => M::Chill,
            (Some(99999), 1) => M::Shock,
            (Some(99999), 2) => M::Defrost,
            (Some(_), _) => M::Lookback,
            _ => M::Normal,
        };
        let frost = matches!(mode, M::Chill | M::Shock | M::Defrost);
        let is_list = |s: &Item, k: &str| matches!(s.get(k), Val::L(_));
        let empty = |l: bool| if l { J::Array(vec![]) } else { J::from(0) };
        let mut lv = cx.load_state(name).unwrap_or_else(|| {
            let mut m = Map::new();
            for k in keys {
                m.insert(k.to_string(), empty(is_list(self, k)));
            }
            m.insert("timestamp".into(), 0.into());
            m
        });
        let sub = |m: &mut Map<String, J>, k: &str| -> Map<String, J> {
            match m.remove(k) {
                Some(J::Object(o)) => o,
                _ => Map::new(),
            }
        };
        let mut history = sub(&mut lv, "lookback_history");
        let mut cold = sub(&mut lv, "cold");
        let frozen = sub(&mut lv, "frozen");
        let stamp = |v: Option<&J>| v.map_or(0, |v| Val::from_json(v).num() as i64);
        let mut dt = now - stamp(lv.get("timestamp"));
        self.set("delta_timestamp", dt);
        for &k in keys {
            let list = is_list(self, k);
            let mut newest: Option<J> = None;
            if mode == M::Chill {
                cold.insert(k.into(), lv.get(k).cloned().unwrap_or(empty(list)));
                if let Some(f) = frozen.get(k) {
                    lv.insert(k.into(), f.clone());
                }
            } else if mode == M::Lookback {
                if let Some(J::Object(h)) = history.get_mut(k) {
                    let mut dates: Vec<i64> = h.keys().filter_map(|x| x.parse().ok()).collect();
                    dates.sort();
                    newest = dates.last().and_then(|x| h.get(&x.to_string()).cloned());
                    for date in dates {
                        if date >= now - lookback.unwrap_or(0) {
                            lv.insert(k.into(), h[&date.to_string()].clone());
                            lv.insert("timestamp".into(), date.into());
                            dt = now - date;
                            self.set("delta_timestamp", dt);
                            break;
                        }
                        h.remove(&date.to_string());
                    }
                }
            }
            if !matches!(mode, M::Normal | M::Lookback | M::Chill) {
                continue;
            }
            let old = lv.get(k).map(Val::from_json).unwrap_or_default();
            let cur = self.get(k).clone();
            if cur.defined() && !list && re::is(r"^\d+\.*\d*$", &cur.str()) {
                let old = if old.str().is_empty() { cur.clone() } else { old };
                let diff = cur.minus(&old);
                let delta = if cur.str() == old.str() {
                    Val::I(0)
                } else if diff.num() >= 0.0 || frost || last {
                    diff
                } else {
                    // probably a restart, counters begin at 0
                    cur.clone()
                };
                self.set(&format!("{k}_per_sec"), if dt != 0 { delta.num() / dt as f64 } else { 0.0 });
                self.set(&format!("delta_{k}"), delta);
            } else if list {
                let old = if old.defined() { old } else { newest.as_ref().map(Val::from_json).unwrap_or(Val::L(vec![])) };
                let not_in = |a: &Val, b: &Val| {
                    let b: Vec<String> = b.list().iter().map(|v| v.str()).collect();
                    Val::L(a.list().iter().filter(|v| !b.contains(&v.str())).cloned().collect())
                };
                self.set(&format!("delta_found_{k}"), not_in(&cur, &old));
                self.set(&format!("delta_lost_{k}"), not_in(&old, &cur));
            } else {
                if cur.str().is_empty() {
                    self.set(k, 0);
                }
                self.set(&format!("delta_{k}"), 0);
            }
        }
        let mut save = Map::new();
        for &k in keys {
            save.insert(k.into(), self.get(k).to_json());
        }
        if frost {
            let mut c = Map::new();
            for &k in keys {
                c.insert(k.into(), frozen.get(k).or(cold.get(k)).cloned().unwrap_or(J::Null));
            }
            if mode == M::Shock {
                let mut f = c.clone();
                f.insert("timestamp".into(), now.into());
                save.insert("frozen".into(), J::Object(f));
            }
            save.insert("cold".into(), J::Object(c));
        }
        if mode == M::Lookback {
            for &k in keys {
                let h = history.entry(k.to_string()).or_insert_with(|| J::Object(Map::new()));
                if let J::Object(h) = h {
                    h.insert(now.to_string(), self.get(k).to_json());
                }
            }
            save.insert("lookback_history".into(), J::Object(history));
        }
        save.insert("timestamp".into(), now.into());
        cx.save_state(name, save);
    }

    /// Replaces an obviously wrong value by the last good one, but only 5 times.
    pub fn protect_value(&mut self, cx: &mut Cx, ident: &str, key: &str, percent: bool) {
        let v = self.get(key).clone();
        let good = v.defined()
            && re::is(r"^[-+]?([0-9]+(\.[0-9]+)?|\.[0-9]+)$", &v.str())
            && v.num() >= 0.0
            && !(percent && v.num() > 100.0);
        self.protect(cx, ident, key, good);
    }
    /// The same, somebody else decides if the value is a good one.
    pub fn protect(&mut self, cx: &mut Cx, ident: &str, key: &str, good: bool) {
        let v = self.get(key).clone();
        let name = format!("protect_{ident}_{key}");
        let mut m = Map::new();
        if good {
            m.insert(key.into(), v.to_json());
            m.insert("exception".into(), 0.into());
        } else {
            let last = cx.load_state(&name).unwrap_or_default();
            let ex = last.get("exception").map_or(0.0, |e| Val::from_json(e).num()) as i64;
            let old = last.get(key).cloned().unwrap_or(J::Null);
            if ex <= 5 {
                self.set(key, Val::from_json(&old));
            }
            m.insert(key.into(), old);
            m.insert("exception".into(), (ex + 1).into());
        }
        cx.save_state(&name, m);
    }
}

/// A component with lists of items.
pub struct Comp {
    pub me: Item,
    pub l: Vec<(&'static str, Vec<Item>)>,
}

impl Comp {
    pub fn new(class: &'static Class) -> Comp {
        Comp { me: Item::new(class), l: vec![] }
    }
    pub fn add(&mut self, name: &'static str, items: Vec<Item>) {
        match self.l.iter_mut().find(|l| l.0 == name) {
            Some(l) => l.1.extend(items),
            None => self.l.push((name, items)),
        }
    }
    pub fn with(mut self, name: &'static str, items: Vec<Item>) -> Comp {
        self.add(name, items);
        self
    }
    /// Checks all the items of all lists.
    pub fn check(&mut self, cx: &mut Cx) {
        for (name, items) in self.l.iter_mut() {
            self.me.info(cx, format!("checking {name}"));
            for i in items {
                i.blacklisted |= self.me.is_blacklisted(cx);
                i.check(cx);
            }
        }
    }
    pub fn dump(&self) {
        let mut l: Vec<_> = self.l.iter().collect();
        l.sort_by_key(|l| l.0);
        let mut o = format!("[{}]\n", self.me.internal_name());
        for (k, v) in &self.me.a {
            if v.defined() && !matches!(v, Val::L(_)) && !k.starts_with('_') {
                o += &format!("{k}: {}\n", v.str());
            }
        }
        if !self.me.info.is_empty() {
            o += &format!("info: {}\n", self.me.info);
        }
        plugin::out(&o);
        for (_, items) in l {
            items.iter().for_each(|i| i.dump());
        }
        plugin::out("\n");
    }
    /// check() and dump() if somebody wants to see all the details.
    pub fn run(&mut self, cx: &mut Cx) {
        self.check(cx);
        self.dump_if(cx);
    }
    pub fn dump_if(&self, cx: &Cx) {
        if cx.verbose() >= 2 {
            self.dump();
        }
    }
}

/// Defines a named class: class!(FAN, "Fan", finish, check);
#[macro_export]
macro_rules! class {
    ($id:ident, $name:expr) => {
        pub static $id: $crate::item::Class =
            $crate::item::Class { name: $name, finish: $crate::item::nop, check: $crate::item::nop };
    };
    ($id:ident, $name:expr, $finish:expr, $check:expr) => {
        pub static $id: $crate::item::Class = $crate::item::Class { name: $name, finish: $finish, check: $check };
    };
}
