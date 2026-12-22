//! Access to SNMP objects and tables by their symbolic names.
use crate::item::{Class, Item, TABLEITEM};
use crate::mib::{self, Def};
use crate::plugin::{self, now, Cx, CRITICAL, UNKNOWN};
use crate::re;
use crate::snmp::session::{Params, Session, GETNEXT};
use crate::tc;
use crate::value::{str_num, Attrs, Val};
use serde_json::{Map, Value as J};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

/// Selection of table rows.
pub enum Rows {
    All,
    List(Vec<Vec<String>>),
}
pub type Filter<'a> = &'a dyn Fn(&Item, &Cx) -> bool;

pub fn oid_key(o: &str) -> Vec<u64> {
    o.split('.').map(|x| x.parse().unwrap_or(0)).collect()
}

/// Entry oid of a table and its columns (oid, symbol), only the wanted ones.
fn columns(mib: &str, table: &str, rows: &[&str]) -> Option<(String, String, Vec<(String, String)>)> {
    let m = mib::load(mib)?;
    let toid = m.syms.get(table)?.clone();
    let entry = m
        .syms
        .get(&table.replace("Table", "Entry"))
        .or_else(|| m.syms.get(&table.replace("Table", "TableEntry")))?
        .clone();
    let pre = format!("{entry}.");
    let mut c: Vec<(String, String)> = if rows.is_empty() {
        m.syms.iter().filter(|(_, o)| o.starts_with(&pre)).map(|(s, o)| (o.clone(), s.clone())).collect()
    } else {
        rows.iter()
            .filter_map(|r| m.syms.get(*r).map(|o| (o.clone(), r.to_string())))
            .filter(|(o, _)| o.starts_with(&pre))
            .collect()
    };
    c.sort_by_cached_key(|(o, s)| (oid_key(o), s.clone()));
    c.dedup_by(|a, b| a.0 == b.0);
    Some((toid, entry, c))
}

/// Value of a definition like SOME-MIB::Name.
pub fn definition(mib: &str, def: &str, v: &str) -> Val {
    match mib::load(mib).as_ref().and_then(|m| m.defs.get(def)) {
        Some(Def::Map(h)) => h.get(v).cloned().into(),
        Some(Def::Bits(b)) => tc::bits(b, v).into(),
        Some(Def::Code) => tc::call(mib, def, &[v.into()]),
        None => format!("unknown_{def}").into(),
    }
}

/// Translate a raw value. None: there is no translation (only if single).
fn symbolic(mib: &str, sym: &str, raw: &str, single: bool, param: &dyn Fn(&str) -> Val) -> Option<Val> {
    let unknown = || Some(Val::from(format!("unknown_{raw}")));
    let Some(m) = mib::load(mib) else { return Some(raw.into()) };
    let dn = format!("{sym}Definition");
    if let Some(h) = m.inline.get(&dn) {
        return match h.get(raw) {
            Some(v) => Some(v.into()),
            None if single => None,
            None => unknown(),
        };
    }
    let Some(d) = m.syms.get(&dn) else { return Some(raw.into()) };
    let Some((dm, dd)) = d.split_once("::") else { return unknown() };
    // MIB::version refers to its own definitions as MIB
    let dm = if mib.split_once("::").is_some_and(|m| m.0 == dm) { mib } else { dm };
    if dm == "OID" && !single {
        let o = raw.trim_start_matches('.');
        let hit = mib::load(dd).and_then(|m| m.syms.iter().filter(|(_, v)| *v == o).map(|(k, _)| k.clone()).min());
        return hit.map(Val::S).or_else(unknown);
    }
    let (dd, params) = match re::caps(r"^(.*)\((.*)\)", dd) {
        Some(c) => (c[1].clone(), c[2].clone()),
        None => (dd.to_string(), String::new()),
    };
    match mib::load(dm).as_ref().and_then(|m| m.defs.get(&dd)) {
        Some(Def::Map(h)) => h.get(raw).map(|v| v.into()).or_else(unknown),
        Some(Def::Bits(b)) => Some(tc::bits(b, raw).into()),
        Some(Def::Code) => {
            let mut a = vec![Val::from(raw)];
            if !params.is_empty() {
                a.extend(params.split(',').map(param));
            }
            Some(tc::call(dm, &dd, &a))
        }
        None => unknown(),
    }
}

fn no_such(v: &str) -> bool {
    matches!(v, "noSuchObject" | "noSuchInstance" | "endOfMibView")
}

impl Item {
    /// Fetch scalar objects into attributes. Missing ones are skipped.
    pub fn objs(&mut self, cx: &mut Cx, mib: &str, names: &str) {
        for n in names.split_whitespace() {
            let v = cx.object(mib, n, None, Some(&self.a));
            if v.defined() {
                self.set(n, v);
            }
        }
    }
    fn to_json(&self) -> J {
        let mut m: Map<String, J> = self.a.iter().map(|(k, v)| (k.clone(), v.to_json())).collect();
        m.insert("indices".into(), self.idx.clone().into());
        m.insert("flat_indices".into(), self.flat().into());
        J::Object(m)
    }
    fn from_json(j: &J) -> Item {
        let mut i = Item::new(&TABLEITEM);
        for (k, v) in j.as_object().into_iter().flatten() {
            let v = Val::from_json(v);
            match k.as_str() {
                "indices" => i.idx = v.list().iter().map(|x| x.str()).collect(),
                "flat_indices" => i.flat = Some(v.str()),
                _ => i.set(k, v),
            }
        }
        i
    }
}

impl Cx {
    // ---- single objects
    fn live(&self) -> bool {
        self.session.is_some()
    }

    /// Raw value of an oid, with or without .0
    pub fn raw_get(&mut self, oid: &str) -> Option<String> {
        if self.live() && !self.raw.contains_key(oid) {
            let r = self.session.as_mut().unwrap().get(&[oid.to_string()]);
            match r {
                Ok(l) => {
                    for (o, v) in l {
                        if v != "noSuchInstance" {
                            self.raw.insert(o, Some(v));
                        }
                    }
                }
                Err(e) => self.debug(|| format!("get {oid}: {e}")),
            }
        }
        match self.raw.get(oid) {
            Some(v) => v.clone(),
            None => self.raw.get(&format!("{oid}.0")).cloned().flatten(),
        }
    }

    fn next(&mut self, oid: &str) -> Option<(String, String)> {
        self.session.as_mut()?.request(GETNEXT, 0, 0, &[oid.to_string()]).ok()?.into_iter().next()
    }
    pub fn raw_next(&mut self, oid: &str) -> Option<(String, String)> {
        let (o, v) = self.next(oid)?;
        if !no_such(&v) {
            self.raw.insert(o.clone(), Some(v.clone()));
        }
        Some((o, v))
    }

    /// Value of an object. "me" are attributes which were fetched before.
    pub fn object(&mut self, mib: &str, sym: &str, index: Option<&str>, me: Option<&Attrs>) -> Val {
        let Some(oid) = mib::oid(mib, sym) else { return Val::Undef };
        let q = index.map_or(oid.clone(), |i| format!("{oid}.{i}"));
        let mut r = Val::Undef;
        if let Some(raw) = self.raw_get(&q) {
            if raw != "noSuchInstance" && raw != "noSuchObject" {
                let mine = index.is_none_or(|i| i == "0" || i.is_empty());
                let p = |k: &str| me.filter(|_| mine).and_then(|m| m.get(k).cloned()).unwrap_or_default();
                r = symbolic(mib, sym, &raw, index.is_none(), &p).unwrap_or_else(|| raw.into());
            }
        }
        if !r.defined() && index.is_none() {
            return self.object(mib, sym, Some("0"), me);
        }
        r
    }
    pub fn obj(&mut self, mib: &str, sym: &str) -> Val {
        self.object(mib, sym, None, None)
    }
    pub fn obj_i(&mut self, mib: &str, sym: &str, index: &str) -> Val {
        self.object(mib, sym, Some(index), None)
    }
    /// Translate a raw value.
    pub fn symbol(&self, mib: &str, sym: &str, raw: &str) -> Val {
        symbolic(mib, sym, raw, true, &|_| Val::Undef).unwrap_or_default()
    }
    /// Same as obj, but don't wait too long for an answer.
    fn object_maybe(&mut self, mib: &str, sym: &str) -> Val {
        let old = self.session.as_ref().map(|s| s.timeout);
        if let Some(s) = self.session.as_mut() {
            s.timeout = (s.timeout / 10).min(Duration::from_secs(5));
        }
        let v = self.obj(mib, sym);
        if let (Some(s), Some(t)) = (self.session.as_mut(), old) {
            s.timeout = t;
        }
        v
    }

    /// Does any key begin with this oid?
    pub fn has_tree(&self, oid: &str) -> bool {
        let p = format!("{oid}.");
        self.raw.range(p.clone()..).next().is_some_and(|(k, _)| k.starts_with(&p))
    }

    pub fn implements(&mut self, mib: &str) -> bool {
        self.implements_t(mib, "")
    }
    pub fn implements_t(&mut self, mib: &str, table: &str) -> bool {
        let key = (mib.to_string(), table.to_string());
        if let Some(r) = self.implemented.get(&key) {
            return *r;
        }
        let r = self.probe(mib, table);
        self.debug(|| format!("implements {mib} {table}: {r}"));
        self.implemented.insert(key, r);
        r
    }
    fn probe(&mut self, mib: &str, table: &str) -> bool {
        let Some(id) = mib::id(mib) else { return false };
        let check = if table.is_empty() {
            let so = self.obj_i("MIB-2-MIB", "sysObjectID", "0").str();
            let so = so.strip_prefix('.').unwrap_or(&so);
            if !so.is_empty() && so.starts_with(id) {
                return true;
            }
            id.to_string()
        } else {
            match mib::oid(mib, table) {
                Some(o) => o,
                None => return false,
            }
        };
        if !self.live() {
            return self.has_tree(&check) && !(table.is_empty() && self.raw.contains_key(id));
        }
        if self.has_tree(&check) {
            return true;
        }
        let old = self.session.as_ref().unwrap().timeout;
        self.session.as_mut().unwrap().timeout = Duration::from_secs(10);
        // The answer must not be kept: it would become an additional row if
        // only some columns of its table are read later.
        let r = self.next(&check);
        self.session.as_mut().unwrap().timeout = old;
        r.is_some_and(|(o, v)| v != "endOfMibView" && o != id && o.starts_with(&format!("{check}.")))
    }

    // ---- tables
    fn fetch(&mut self, cols: &[String]) {
        let max = self.maxrep;
        let Some(s) = self.session.as_mut() else { return };
        match s.walk(cols, max) {
            Ok(l) => self.raw.extend(l.into_iter().map(|(o, v)| (o, Some(v)))),
            Err(e) => self.debug(|| format!("walk: {e}")),
        }
    }

    fn row(&self, mib: &str, cols: &[(String, String)], idx: &str, single: bool) -> Attrs {
        let mut a = Attrs::new();
        for (oid, sym) in cols {
            if let Some(raw) = self.raw.get(&format!("{oid}.{idx}")) {
                let v = match raw {
                    None => Val::Undef,
                    Some(raw) => {
                        let _ = single;
                        symbolic(mib, sym, raw, false, &|k| a.get(k).cloned().unwrap_or_default())
                            .unwrap_or_default()
                    }
                };
                a.insert(sym.clone(), v);
            }
        }
        a
    }

    /// Rows of a table (a+b: b augments a). No columns: all of them.
    pub fn table(&mut self, mib: &str, table: &str, sel: Rows, want: &[&str]) -> Vec<Item> {
        let mut parts = table.split('+');
        let Some(base) = columns(mib, parts.next().unwrap_or(""), want) else { return vec![] };
        let mut all = vec![base];
        all.extend(parts.filter_map(|t| columns(mib, t, want)));
        let entry = all[0].1.clone();
        let mut cols: Vec<(String, String)> = all.iter().flat_map(|a| a.2.clone()).collect();
        cols.sort_by_cached_key(|c| oid_key(&c.0));
        let idx: Vec<Vec<String>> = match sel {
            Rows::List(l) if !l.is_empty() => {
                if self.live() {
                    for (_, _, c) in &all {
                        self.fetch_rows(c, &l);
                    }
                }
                l
            }
            _ => {
                if self.live() {
                    let mut trees: Vec<String> = vec![];
                    for (t, _, c) in &all {
                        if want.is_empty() || (cols.is_empty() && *t == all[0].0) {
                            trees.push(t.clone());
                        } else {
                            trees.extend(c.iter().map(|c| c.0.clone()));
                        }
                    }
                    self.fetch(&trees);
                }
                let p = format!("{entry}.");
                let mut seen = BTreeSet::new();
                for (k, _) in self.raw.range(p.clone()..).take_while(|(k, _)| k.starts_with(&p)) {
                    if let Some((c, i)) = k[p.len()..].split_once('.') {
                        if c.bytes().all(|b| b.is_ascii_digit()) {
                            seen.insert(i.to_string());
                        }
                    }
                }
                seen.into_iter().map(|i| i.split('.').map(String::from).collect()).collect()
            }
        };
        let one = idx.len() == 1;
        idx.into_iter()
            .map(|i| {
                let flat = i.join(".");
                let mut it = Item::new(&TABLEITEM);
                it.a = self.row(mib, &cols, &flat, one);
                it.idx = i;
                it.flat = Some(flat);
                it
            })
            .collect()
    }

    fn fetch_rows(&mut self, cols: &[(String, String)], rows: &[Vec<String>]) {
        let ask: Vec<String> =
            rows.iter().flat_map(|r| cols.iter().map(move |c| format!("{}.{}", c.0, r.join(".")))).collect();
        match self.session.as_mut().unwrap().get(&ask) {
            Ok(l) => {
                let got: HashMap<String, String> = l.into_iter().collect();
                for r in rows {
                    let oids: Vec<String> = cols.iter().map(|c| format!("{}.{}", c.0, r.join("."))).collect();
                    // The original reads small tables (and rows which seem to
                    // be missing) with single requests. Then there are
                    // attributes without a value, otherwise no attributes.
                    let empty = oids.iter().all(|o| got.get(o).is_none_or(|v| no_such(v))) && r.len() != 2;
                    for o in oids {
                        match got.get(&o) {
                            Some(v) if !no_such(v) => {
                                self.raw.insert(o, Some(v.clone()));
                            }
                            Some(_) if empty || cols.len() < 5 => {
                                self.raw.insert(o, None);
                            }
                            _ => {}
                        }
                    }
                }
            }
            Err(e) => self.debug(|| format!("get rows: {e}")),
        }
    }

    pub fn tab(&mut self, mib: &str, table: &str, class: &'static Class) -> Vec<Item> {
        self.tab_x(mib, table, class, &[], &[], &|_, _| true)
    }
    pub fn tab_f(&mut self, mib: &str, table: &str, class: &'static Class, f: Filter) -> Vec<Item> {
        self.tab_x(mib, table, class, &[], &[], f)
    }
    pub fn tab_r(&mut self, mib: &str, table: &str, class: &'static Class, rows: &[&str]) -> Vec<Item> {
        self.tab_x(mib, table, class, rows, &[], &|_, _| true)
    }
    /// Table rows as items of a class. key: attributes for the --name cache.
    pub fn tab_x(
        &mut self,
        mib: &str,
        table: &str,
        class: &'static Class,
        rows: &[&str],
        key: &[&str],
        f: Filter,
    ) -> Vec<Item> {
        let id = (mib.to_string(), table.to_string());
        if !self.tablecache.contains_key(&id) {
            let l = if key.is_empty() {
                self.table(mib, table, Rows::All, rows)
            } else {
                self.table_with_cache(mib, table, key, rows, 0, None, None)
            };
            self.tablecache.insert(id.clone(), l);
        }
        let raw = self.tablecache[&id].clone();
        self.classed(raw, class, f)
    }
    pub fn classed(&mut self, raw: Vec<Item>, class: &'static Class, f: Filter) -> Vec<Item> {
        let mut out = vec![];
        for mut i in raw {
            i.class = class;
            i.finish(self);
            if f(&i, self) {
                out.push(i);
            }
        }
        out
    }
    pub fn clear_table_cache(&mut self, mib: &str, table: &str) {
        self.tablecache.remove(&(mib.to_string(), table.to_string()));
    }

    /// Loads tables from a cache file, if it is younger than retention seconds.
    pub fn preload_tables(&mut self, mib: &str, tables: &[&str], retention: i64) -> Vec<String> {
        let mut hits = vec![];
        for t in tables {
            let f = self.entry_cache_file(mib, t, "tablecache");
            if plugin::mtime(&f).is_some_and(|m| now() - m < retention) {
                if let Some(J::Array(a)) = self.read_json(&f).filter(|j| j.as_array().is_some_and(|a| !a.is_empty())) {
                    let l = a.iter().map(Item::from_json).collect();
                    self.tablecache.insert((mib.to_string(), t.to_string()), l);
                    hits.push(t.to_string());
                }
            }
        }
        hits
    }
    pub fn store_tables(&mut self, mib: &str, tables: &[&str], hits: &[String]) {
        for t in tables.iter().filter(|t| !hits.iter().any(|h| h == *t)) {
            if let Some(l) = self.tablecache.get(&(mib.to_string(), t.to_string())) {
                let j = J::Array(l.iter().map(|i| i.to_json()).collect());
                let f = self.entry_cache_file(mib, t, "tablecache");
                self.write_json(&f, &j);
            }
        }
    }

    // ---- index caches for --name
    fn key_attrs(&self, mib: &str, table: &str, key: &[&str]) -> Vec<String> {
        if key == ["flat_indices"] {
            return columns(mib, table, &[]).into_iter().flat_map(|c| c.2).map(|c| c.1).take(1).collect();
        }
        key.iter().map(|s| s.to_string()).collect()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn update_entry_cache(
        &mut self,
        force: i32,
        mib: &str,
        table: &str,
        key: &[&str],
        changed: Option<i64>,
        class: Option<&'static Class>,
    ) -> bool {
        let key = self.key_attrs(mib, table, key);
        let keys: Vec<&str> = key.iter().map(|s| s.as_str()).collect();
        let file = self.entry_cache_file(mib, table, &key.join("#"));
        let mut deadline = now() - 3600;
        if let Some(c) = changed.filter(|c| *c > deadline) {
            deadline = c + 60;
        }
        let stale = |f: &str| plugin::mtime(f).is_none_or(|m| m < deadline);
        let there = plugin::mtime(&file).is_some();
        let mut must = force == -1 && there;
        if !must && (force != 0 || stale(&file)) {
            must = true;
            let lock = format!("{file}_updating");
            if self.acquire_lock(&lock, if there { 2 } else { 10 }) {
                if stale(&file) {
                    let mut cache = Map::new();
                    for mut e in self.table(mib, table, Rows::All, &keys) {
                        if let Some(c) = class {
                            e.class = c;
                            e.finish(self);
                        }
                        let k: Vec<String> = keys.iter().map(|k| e.s(k)).collect();
                        cache.insert(format!("{}-//-{}", k.join("#"), e.flat()), e.idx.clone().into());
                    }
                    self.write_json(&file, &J::Object(cache));
                }
                let _ = std::fs::remove_file(plugin::path(&lock));
            }
        }
        let mut c = BTreeMap::new();
        if let Some(J::Object(m)) = self.read_json(&file) {
            for (k, v) in m {
                c.insert(k, Val::from_json(&v).list().iter().map(|x| x.str()).collect());
            }
        }
        self.entrycache.insert(file, c);
        must
    }
    /// All cached entries: (key attributes, index)
    pub fn cache_entries(&self, mib: &str, table: &str, key: &[&str]) -> Vec<(Vec<String>, Vec<String>)> {
        let key = self.key_attrs(mib, table, key);
        let file = self.entry_cache_file(mib, table, &key.join("#"));
        let Some(c) = self.entrycache.get(&file) else { return vec![] };
        c.iter()
            .map(|(k, i)| (k.split("-//-").next().unwrap_or("").split('#').map(String::from).collect(), i.clone()))
            .collect()
    }
    /// Indices of the entries which match --name
    pub fn cache_indices(&self, mib: &str, table: &str, key: &[&str]) -> Vec<Vec<String>> {
        let Some(name) = self.opts.t("name") else { return vec![] };
        let key = self.key_attrs(mib, table, key);
        let file = self.entry_cache_file(mib, table, &key.join("#"));
        let mut out = vec![];
        for (k, i) in self.entrycache.get(&file).into_iter().flatten() {
            let (descr, index) = k.split_once("-//-").unwrap_or((k, ""));
            if self.regexp() {
                if re::isi(name, descr) {
                    out.push(i.clone());
                }
            } else if name.bytes().all(|b| b.is_ascii_digit()) {
                if str_num(index) == str_num(name) {
                    out.push(vec![name.trim_start_matches('0').to_string()]);
                }
            } else if descr.eq_ignore_ascii_case(name) {
                out.push(i.clone());
            }
        }
        out
    }
    #[allow(clippy::too_many_arguments)]
    pub fn table_with_cache(
        &mut self,
        mib: &str,
        table: &str,
        key: &[&str],
        rows: &[&str],
        force: i32,
        changed: Option<i64>,
        class: Option<&'static Class>,
    ) -> Vec<Item> {
        self.update_entry_cache(force, mib, table, key, changed, class);
        let idx = self.cache_indices(mib, table, key);
        if idx.is_empty() && self.opts.t("name").is_some() {
            return vec![];
        }
        self.table(mib, table, Rows::List(idx), rows)
    }

    // ---- time
    /// Seconds since an event for which the agent stored sysUpTime.
    pub fn ago_sysuptime(&mut self, event: f64) -> f64 {
        let up = self.obj_i("MIB-2-MIB", "sysUpTime", "0").num();
        if event > up {
            (up + (4294967296.0 - event)) / 100.0
        } else {
            (up - event) / 100.0
        }
    }

    // ---- session
    fn v2tov3(&mut self) {
        const F: [&str; 7] =
            ["authprotocol", "authpassword", "privprotocol", "privpassword", "username", "contextengineid", "contextname"];
        let split = |c: &str| -> Option<Vec<String>> {
            let r = c.strip_prefix("snmpv3")?;
            let sep = r.chars().next()?;
            let r = &r[sep.len_utf8()..];
            if r.is_empty() { None } else { Some(r.split(sep).map(String::from).collect()) }
        };
        let put = |cx: &mut Cx, l: Vec<String>, suffix: &str| {
            for (k, v) in F.iter().zip(l) {
                if !v.is_empty() && v != "0" {
                    cx.opts.set(&format!("{k}{suffix}"), Some(v));
                }
            }
        };
        if let Some(l) = self.opts.t("community").and_then(split) {
            put(self, l, "");
            self.opts.set("community", None);
            self.opts.set("protocol", Some("3".into()));
        }
        if F[..4].iter().any(|k| self.opts.t(k).is_some()) {
            self.opts.set("protocol", Some("3".into()));
        }
        if let Some(l) = self.opts.t("community2").and_then(split) {
            put(self, l, "2");
            self.opts.set("community2", None);
        }
    }

    pub fn open_session(&mut self) {
        self.set_alarm();
        self.v2tov3();
        let o = |k: &str| self.opts.t(k).unwrap_or("").to_string();
        let v3 = o("protocol") == "3";
        let secret = |proto: &str, pw: &str| self.opts.t(pw).filter(|_| v3).map(|p| (o(proto), p.to_string()));
        let t: i64 = o("timeout").parse().unwrap_or(60);
        let p = Params {
            host: o("hostname"),
            port: self.opts.t("port").and_then(|p| p.parse().ok()).unwrap_or(161),
            domain: self.opts.t("domain").unwrap_or("udp").into(),
            version: o("protocol"),
            community: o("community"),
            username: o("username"),
            auth: secret("authprotocol", "authpassword"),
            privacy: secret("privprotocol", "privpassword"),
            context_engine: self.opts.t("contextengineid").map(|s| s.to_string()),
            context_name: o("contextname"),
            timeout: if t >= 60 { 50 } else { (t - 2).max(1) as u64 },
        };
        self.maxrep = if p.version.trim_start_matches('v') == "1" { 0 } else { 20 };
        match Session::open(&p) {
            Ok(s) => self.session = Some(s),
            Err(e) => {
                let l = if re::is("No response from remote host.*during", &e) { UNKNOWN } else { CRITICAL };
                self.add(l, format!("cannot create session object: {e}"));
            }
        }
    }

    /// Switch to the context given by --community2.
    pub fn secondary_session(&mut self) -> bool {
        const F: [&str; 7] =
            ["authprotocol", "authpassword", "privprotocol", "privpassword", "username", "contextengineid", "contextname"];
        let two: Vec<Option<String>> = F.iter().map(|k| self.opts.get(&format!("{k}2")).map(String::from)).collect();
        if self.opts.get("protocol") == Some("3") && two.iter().any(|v| v.is_some()) {
            let same = F.iter().zip(&two).all(|(k, v)| self.opts.get(k) == v.as_deref());
            if !same {
                for (k, v) in F.iter().zip(two) {
                    self.opts.set(k, v);
                }
                self.switch_session();
            }
            return true;
        }
        match self.o("community2") {
            Some(c) if self.opts.get("community") != Some(&c) => {
                self.opts.set("community", Some(c));
                self.switch_session();
                true
            }
            _ => false,
        }
    }
    pub fn switch_session(&mut self) {
        if self.live() {
            self.session = None;
            // values of the other context
            self.raw.clear();
            self.open_session();
        }
    }

    // ---- first contact
    pub fn check_snmp_and_model(&mut self) {
        if let Some(f) = self.o("snmpwalk") {
            let p = plugin::path(&f);
            if !p.is_file() {
                self.add(CRITICAL, format!("file {f} not found"));
            } else {
                if self.opts.get("mode") != Some("walk") {
                    if let Some(max) = self.opts.get("offline") {
                        if now() - plugin::mtime(&f).unwrap_or(0) > str_num(max) as i64 {
                            self.add(UNKNOWN, format!("snmpwalk file {f} is too old"));
                        }
                    }
                    self.opts.set("hostname", Some("walkhost".into()));
                }
                let b = std::fs::read(&p).unwrap_or_default();
                let text: String = b.iter().map(|b| *b as char).collect();
                self.raw = crate::snmp::walk::parse(&text);
            }
        } else {
            self.open_session();
        }
        if self.code() != 0 || !self.msgs[0].is_empty() {
            return;
        }
        let tic = now();
        let sys = self.obj_i("MIB-2-MIB", "sysUpTime", "0");
        let eng = self.obj("SNMP-FRAMEWORK-MIB", "snmpEngineTime").str();
        let hr = self.object_maybe("HOST-RESOURCES-MIB", "hrSystemUptime").str();
        let descr = self.obj_i("MIB-2-MIB", "sysDescr", "0");
        let tac = now();
        let num = |s: &str| Some(s).filter(|s| re::is(r"^\d+$", s) && str_num(s) > 0.0).map(str_num);
        let best = match (num(&hr).map(|h| h / 100.0), num(&eng)) {
            (Some(h), Some(e)) if e > h => Some(e),
            (Some(h), _) => Some(h),
            (None, Some(e)) => Some(e),
            _ if sys.defined() => Some(plugin::timeticks(&sys.str())),
            _ => None,
        };
        if let (Some(up), true) = (best, descr.defined()) {
            self.uptime = up;
            self.productname = descr.str();
            self.sysobjectid = self.obj_i("MIB-2-MIB", "sysObjectID", "0").str();
            self.debug(|| format!("whoami: {}, uptime: {}", self.productname, self.uptime));
            return;
        }
        let limit = self.session.as_ref().map_or(self.opts.get("timeout").map_or(60, |t| str_num(t) as i64), |s| {
            s.timeout.as_secs() as i64
        });
        if tac - tic >= limit {
            self.unknown("could not contact snmp agent, timeout during snmp-get sysUptime");
        } else if self.implements("UCD-SNMP-MIB") {
            self.productname = "generic_ucd".into();
            self.uptime = 3600.0;
            if !self.obj_i("MIB-2-MIB", "sysObjectID", "0").truthy() {
                self.sysobjectid = "unknown".into();
                self.raw.insert("1.3.6.1.2.1.1.2.0".into(), Some(self.sysobjectid.clone()));
            }
        } else {
            self.unknown(
                "got neither sysUptime and sysDescr nor any other useful information, is this snmp agent working correctly?",
            );
        }
    }
}

/// Copies the attributes of rows with the same index.
pub fn merge(into: &mut [Item], from: Vec<Item>) {
    let m: BTreeMap<String, Item> = from.into_iter().map(|i| (i.flat(), i)).collect();
    for i in into {
        if let Some(f) = m.get(&i.flat()) {
            i.copy_from(f);
        }
    }
}
