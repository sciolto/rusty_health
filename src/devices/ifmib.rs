//! IF-MIB: interfaces, stacks and link aggregations.
use crate::class;
use crate::item::Item;
use crate::plugin::{self, f2, human, md5_hex, mod_threshold, now, number_of_bits, out, perf, timeticks, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::snmpglue::{definition, Rows};
use crate::value::{str_num, Val};
use serde_json::{Map, Value as J};
use std::collections::{BTreeMap, BTreeSet};

pub mod cisco;

class!(SUB, "InterfaceSubsystem");
class!(IF, "Interface", if_finish, if_check);
class!(IF64, "64bit", if_finish, if_check);
class!(STACKSUB, "StackSub", if_finish, stacksub_check);
class!(SVLAN, "SVlan", svlan_finish, crate::item::nop);
class!(CVLAN, "CVlan", cvlan_finish, crate::item::nop);
class!(ADDRESS, "Address", address_finish, crate::item::nop);
class!(RELATION, "Relationship", relation_finish, crate::item::nop);

const SAVI: [&str; 4] = ["no-trust", "dhcp-trust", "ra-trust", "dhcp-ra-trust"];

/// Cut at the first NUL, some agents send trailing ones.
fn z(s: &str) -> String {
    s.split('\0').next().unwrap_or("").to_string()
}

fn descr_from_name2(cx: &Cx, d: String) -> String {
    match cx.opts.t("name2") {
        Some(p) if re::is(r"\(\.\*\?*\)", p) => re::caps(p, &d).and_then(|c| c.get(1).cloned()).unwrap_or(d),
        _ => d,
    }
}

type Cache = BTreeMap<u64, BTreeMap<String, String>>;

pub struct Interfaces {
    pub me: Item,
    pub interfaces: Vec<Item>,
    cache: Cache,
    dups: BTreeMap<String, usize>,
}

impl Interfaces {
    fn empty() -> Interfaces {
        Interfaces { me: Item::new(&SUB), interfaces: vec![], cache: Cache::new(), dups: BTreeMap::new() }
    }

    // ---- cache of names
    fn update_cache(&mut self, cx: &mut Cx, force: bool) -> bool {
        let file = cx.interface_cache_file();
        cx.maxrep = 10;
        let last = timeticks(&cx.obj("IFMIB", "ifTableLastChange").str());
        let changed = plugin::mtime(&file).unwrap_or(0);
        let table_changed = now() as f64 - cx.uptime + last;
        let must = force || changed < now() - 3600 || table_changed >= changed as f64;
        if must {
            let mut j = Map::new();
            for i in cx.table("MINI-IFMIB", "ifTable+ifXTable", Rows::All, &["ifDescr", "ifName", "ifAlias"]) {
                let mut e = Map::new();
                e.insert("ifDescr".into(), z(&descr_from_name2(cx, i.s("ifDescr"))).into());
                for k in ["ifName", "ifAlias"] {
                    if i.has(k) {
                        e.insert(k.into(), z(&i.s(k)).into());
                    }
                }
                j.insert(i.flat(), J::Object(e));
            }
            if cx.class == "FabOS" {
                fc_names(cx, &mut j);
            }
            cx.write_json(&file, &J::Object(j));
        }
        self.cache.clear();
        if let Some(J::Object(m)) = cx.read_json(&file) {
            for (k, v) in m {
                let e = v.as_object().into_iter().flatten().map(|(k, v)| (k.clone(), Val::from_json(v).str())).collect();
                self.cache.insert(k.parse().unwrap_or(0), e);
            }
        }
        self.dups.clear();
        for e in self.cache.values() {
            *self.dups.entry(e.get("ifDescr").cloned().unwrap_or_default()).or_default() += 1;
        }
        let dups = self.dups.clone();
        for (i, e) in self.cache.iter_mut() {
            let d = e.entry("ifDescr".into()).or_default();
            if dups.get(d).is_some_and(|n| *n > 1) {
                *d = format!("{d} {i}");
            }
        }
        must
    }

    fn unique(&self, i: &mut Item) {
        let d = i.s("ifDescr");
        if self.dups.get(&d).is_some_and(|n| *n > 1) {
            i.set("ifDescr", format!("{d} {}", i.flat()));
        }
    }

    /// Names of fibre channel ports, FabOS only
    fn fc_attributes(&self, cx: &mut Cx, i: &mut Item) {
        let e = i.flat().parse().ok().and_then(|n: u64| self.cache.get(&n));
        let Some((name, index)) = e.and_then(|e| Some((e.get("swFCPortName")?, e.get("swFCPortIndex")?))) else { return };
        i.set("swFCPortName", name.clone());
        i.set("swFCPortIndex", index.clone());
        if !i.t("ifAlias") || i.is("ifAlias", "________") {
            i.set("ifAlias", name.clone());
        }
        if cx.m("device::interfaces::operstatus") {
            let v = cx.obj_i("SW-MIB", "swFCPortPhyState", index);
            i.set("swFCPortPhyState", v);
        }
    }

    /// Indices which match --name, --name2 or --name3
    fn indices(&self, cx: &Cx) -> Vec<Vec<String>> {
        let (n1, n2, n3) = (cx.opts.t("name"), cx.opts.t("name2"), cx.opts.t("name3"));
        let mut attr = "ifAlias".to_string();
        let mut want3 = n3.unwrap_or("").to_string();
        if let Some(c) = n3.and_then(|n| re::caps(r"(?s)^(\w+)::(.*)$", n)) {
            if self.cache.values().any(|e| e.contains_key(&c[1])) {
                (attr, want3) = (c[1].clone(), c[2].clone());
            }
        }
        let get = |e: &BTreeMap<String, String>, k: &str| e.get(k).cloned().unwrap_or_default();
        self.cache
            .iter()
            .filter(|(i, e)| {
                if let Some(n) = n1 {
                    if cx.regexp() {
                        re::isi(n, &get(e, "ifDescr"))
                    } else if n.bytes().all(|b| b.is_ascii_digit()) {
                        n.parse::<u64>().ok() == Some(**i)
                    } else {
                        n.eq_ignore_ascii_case(&get(e, "ifDescr"))
                    }
                } else if let Some(n) = n2 {
                    n.eq_ignore_ascii_case(&get(e, "ifName"))
                } else if n3.is_some() {
                    let v = Some(get(e, &attr)).filter(|v| !v.is_empty() && v != "0").unwrap_or("________".into());
                    if cx.regexp() {
                        re::isi(&want3, &v)
                    } else {
                        want3.eq_ignore_ascii_case(&v)
                    }
                } else {
                    true
                }
            })
            .map(|(i, _)| vec![i.to_string()])
            .collect()
    }

    // ---- init
    pub fn new(cx: &mut Cx) -> Interfaces {
        let mut s = Interfaces::empty();
        s.init(cx);
        s
    }

    fn init(&mut self, cx: &mut Cx) {
        let m = cx.mode.clone();
        let is = |p: &str| m.contains(&format!("device::interfaces::{p}"));
        let traffic = "ifInOctets ifOutOctets ifSpeed";
        let traffic_hc = "ifHCInOctets ifHCOutOctets ifHighSpeed";
        let status = "ifOperStatus ifAdminStatus ifHighSpeed";
        let packets = "ifInUcastPkts ifOutUcastPkts ifInMulticastPkts ifOutMulticastPkts ifInBroadcastPkts ifOutBroadcastPkts";
        let packets_hc = "ifHCInUcastPkts ifHCOutUcastPkts ifHCInMulticastPkts ifHCOutMulticastPkts ifHCInBroadcastPkts ifHCOutBroadcastPkts";
        let errors = "ifInErrors ifOutErrors";
        let discards = "ifInDiscards ifOutDiscards";
        let base = "ifDescr ifAlias ifName";
        let mut ether: Vec<&str> = vec![];
        let mut etherhc: Vec<&str> = vec![];
        let mut rmon: Vec<&str> = vec![];
        let cols: String = if is("list") {
            base.into()
        } else if is("complete") {
            [base, status, traffic, packets, traffic_hc, packets_hc, errors, discards].join(" ")
        } else if is("usage") {
            [base, status, traffic, traffic_hc].join(" ")
        } else if is("errors") || is("discards") {
            [base, status, traffic, packets, traffic_hc, packets_hc, errors, discards].join(" ")
        } else if is("broadcast") {
            [base, status, traffic, packets, traffic_hc, packets_hc].join(" ")
        } else if is("operstatus") {
            [base, status].join(" ")
        } else if is("availability") {
            [base, "ifType ifOperStatus ifAdminStatus ifLastChange ifHighSpeed ifSpeed"].join(" ")
        } else if is("etherstats") {
            ether = "dot3StatsAlignmentErrors dot3StatsFCSErrors dot3StatsSingleCollisionFrames \
                dot3StatsMultipleCollisionFrames dot3StatsSQETestErrors dot3StatsDeferredTransmissions \
                dot3StatsLateCollisions dot3StatsExcessiveCollisions dot3StatsInternalMacTransmitErrors \
                dot3StatsCarrierSenseErrors dot3StatsFrameTooLongs dot3StatsInternalMacReceiveErrors"
                .split_whitespace()
                .collect();
            etherhc = vec!["dot3HCStatsFCSErrors"];
            rmon = vec!["etherStatsCRCAlignErrors"];
            let report = cx.opts.get("report").unwrap_or("").to_string();
            if !matches!(report.as_str(), "long" | "short" | "html") {
                for l in [&mut ether, &mut etherhc, &mut rmon] {
                    l.retain(|c| report.split(',').any(|r| r == *c));
                }
            }
            if !rmon.is_empty() {
                rmon.extend(["etherStatsIndex", "etherStatsDataSource"]);
            }
            [base, status, packets, packets_hc, "ifSpeed"].join(" ")
        } else if is("duplex") {
            ether = vec!["dot3StatsDuplexStatus"];
            [base, "ifType ifSpeed ifOperStatus ifAdminStatus ifHighSpeed"].join(" ")
        } else if is("uptime") {
            [base, "ifLastChange"].join(" ")
        } else if is("savi::trust-status") {
            base.into()
        } else {
            String::new()
        };
        let mut seen = BTreeSet::new();
        let cols: Vec<&str> = cols.split_whitespace().filter(|c| seen.insert(*c)).collect();
        if is("list") {
            self.update_cache(cx, true);
            for i in self.indices(cx) {
                let e = &self.cache[&i[0].parse().unwrap_or(0)];
                let g = |k: &str| e.get(k).filter(|v| !v.is_empty() && *v != "0").cloned().unwrap_or("________".into());
                let mut it = Item::new(&IF);
                it.set("ifDescr", e.get("ifDescr").cloned().unwrap_or_default());
                it.set("ifName", g("ifName"));
                it.set("ifAlias", g("ifAlias"));
                it.flat = Some(i[0].clone());
                it.idx = i;
                it.finish(cx);
                self.fc_attributes(cx, &mut it);
                self.interfaces.push(it);
            }
        } else {
            self.load(cx, &cols, &ether, &etherhc, &rmon);
        }
        let report = cx.opts.get("report").unwrap_or("").to_string();
        let plus = re::caps(r"^(\w+)\+vlan", &report);
        if plus.is_some() || is("list") {
            cx.opts.set("report", Some(plus.map_or("list".into(), |c| c[1].clone())));
            self.add_vlans(cx);
        } else if let Some(c) = re::caps(r"^(\w+)\+address", &report) {
            cx.opts.set("report", Some(c[1].clone()));
            if !self.interfaces.is_empty() {
                self.add_addresses(cx);
            }
        }
    }

    fn load(&mut self, cx: &mut Cx, cols: &[&str], ether: &[&str], etherhc: &[&str], rmon: &[&str]) {
        let changed = self.update_cache(cx, false);
        let name = cx.o("name").unwrap_or_default();
        let (only_admin, only_oper) = (name == "_adminup_", name == "_operup_");
        let plus_admin = !only_admin && name.contains("_adminup_");
        let plus_oper = !only_oper && name.contains("_operup_");
        if only_admin || only_oper {
            cx.opts.set("name", None);
            cx.opts.set("drecksptkdb", None);
        }
        let mut idx = self.indices(cx);
        let all = idx.clone();
        let anything = ["name", "name2", "name3"].iter().all(|n| cx.opts.t(n).is_none());
        if anything {
            idx.clear();
            cx.maxrep = 10;
        } else if idx.is_empty() {
            return;
        }
        let saved = idx.clone();
        let up = |i: &Item, k: &str| i.is(k, "up");
        if plus_admin || plus_oper {
            idx = cx
                .table("IFMIB", "ifTable+ifXTable", Rows::List(idx), &["ifOperStatus", "ifAdminStatus", "ifHighSpeed"])
                .into_iter()
                .filter(|i| (!plus_admin || up(i, "ifAdminStatus")) && (!plus_oper || up(i, "ifOperStatus")))
                .map(|i| vec![i.i(0)])
                .collect();
        }
        for mut i in cx.table("IFMIB", "ifTable+ifXTable", Rows::List(idx), cols) {
            if only_admin && !up(&i, "ifAdminStatus") || only_oper && !up(&i, "ifOperStatus") {
                continue;
            }
            self.unique(&mut i);
            self.fc_attributes(cx, &mut i);
            i.class = &IF;
            i.finish(cx);
            i.set("columns", cols.iter().map(|c| c.to_string()).collect::<Vec<_>>());
            self.interfaces.push(i);
        }
        if cx.m("device::interfaces::savi::trust-status") {
            self.load_savi(cx, &all);
        } else if cx.m("device::interfaces::duplex") || cx.m("device::interfaces::etherstats") {
            self.load_ether(cx, changed, (only_admin || only_oper, all.len(), saved.is_empty()), ether, etherhc, rmon);
        }
    }

    fn load_savi(&mut self, cx: &mut Cx, all: &[Vec<String>]) {
        let role = cx.opts.get("role").unwrap_or("").to_lowercase();
        let expected: Vec<String> = role.split(',').map(|r| re::trim(r).to_string()).filter(|r| !r.is_empty()).collect();
        let bad: Vec<String> =
            expected.iter().filter(|e| *e != "missing" && !SAVI.contains(&e.as_str())).cloned().collect();
        if !bad.is_empty() {
            cx.unknown(format!("invalid trust status in --role: {}", bad.join(", ")));
            return;
        }
        if cx.implements("SAVI-MIB") {
            let mut l = vec![];
            for mut e in cx.table("SAVI-MIB", "saviObjectsIfTable", Rows::All, &["saviObjectsIfTrustStatus"]) {
                let i = if e.defined("saviObjectsIfIfIndex") {
                    e.s("saviObjectsIfIfIndex")
                } else {
                    e.idx.last().cloned().unwrap_or_default()
                };
                if all.iter().any(|a| a[0] == i) {
                    e.flat = Some(i);
                    l.push(e);
                }
            }
            crate::snmpglue::merge(&mut self.interfaces, l);
        }
        for i in &mut self.interfaces {
            i.set("savi_expected_trust", expected.clone());
        }
    }

    fn load_ether(
        &mut self,
        cx: &mut Cx,
        changed: bool,
        (only_up, total, unnamed): (bool, usize, bool),
        ether: &[&str],
        etherhc: &[&str],
        rmon: &[&str],
    ) {
        let index = |i: &Item| vec![i.s("ifIndex")];
        let mut ei: Vec<Vec<String>> = self.interfaces.iter().map(index).collect();
        let mut hi: Vec<Vec<String>> = self
            .interfaces
            .iter()
            .filter(|i| !etherhc.is_empty() && i.n("ifSpeed") == 4294967295.0)
            .map(index)
            .collect();
        let mut pats: Vec<String> = ei.iter().map(|i| format!(r"([\.]*1.3.6.1.2.1.2.2.1.1.{})", i[0])).collect();
        let most = |n: usize| n as f64 > total as f64 * 0.7;
        if only_up {
            if most(ei.len()) {
                cx.maxrep = 20;
                ei.clear();
                pats.clear();
            }
            if most(hi.len()) {
                hi.clear();
            }
        } else if unnamed {
            cx.maxrep = 20;
            ei.clear();
            pats.clear();
            if most(hi.len()) {
                hi.clear();
            }
        }
        let add = |l: &mut Vec<Item>, stats: Vec<Item>, prefix: &str| {
            for st in stats {
                if let Some(i) = l.iter_mut().find(|i| i.n("ifIndex") == str_num(&st.flat())) {
                    let mut c = i.get("columns").list().to_vec();
                    for (k, v) in st.a.iter().filter(|(k, _)| k.starts_with(prefix)) {
                        i.set(k, v.clone());
                        c.push(k.into());
                    }
                    i.set("columns", Val::L(c));
                }
            }
        };
        if !ether.is_empty() && cx.implements_t("EtherLike-MIB", "dot3StatsTable") {
            let l = cx.table("EtherLike-MIB", "dot3StatsTable", Rows::List(ei), ether);
            add(&mut self.interfaces, l, "dot3");
        }
        if !etherhc.is_empty() && !hi.is_empty() && cx.implements_t("EtherLike-MIB", "dot3HCStatsTable") {
            let l = cx.table("EtherLike-MIB", "dot3HCStatsTable", Rows::List(hi), etherhc);
            add(&mut self.interfaces, l, "dot3");
            for i in &mut self.interfaces {
                let c = i.get("columns").list().to_vec();
                if c.iter().any(|c| c.str().starts_with("dot3HCStatsFCSErrors")) {
                    i.set("columns", Val::L(c.into_iter().filter(|c| c.str() != "dot3StatsFCSErrors").collect()));
                }
            }
        }
        if !rmon.is_empty() {
            if cx.opts.t("name").is_some() {
                let p = format!("^({})$", pats.join("|"));
                cx.opts.set("drecksptkdb", Some(p.clone()));
                cx.opts.set("name", Some(p));
                cx.opts.set("regexp", Some("1".into()));
            }
            if cx.implements_t("RMON-MIB", "etherStatsTable") {
                let force = if changed { 1 } else { -1 };
                let key = ["etherStatsDataSource"];
                let mut l = cx.table_with_cache("RMON-MIB", "etherStatsTable", &key, rmon, force, None, None);
                for st in &mut l {
                    let src = st.s("etherStatsDataSource");
                    let src = src.strip_prefix('.').unwrap_or(&src);
                    st.flat = Some(src.strip_prefix("1.3.6.1.2.1.2.2.1.1.").unwrap_or("-1").to_string());
                }
                add(&mut self.interfaces, l, "etherStats");
            }
        }
        // only those which have at least one of the wanted counters
        self.interfaces.retain(|i| {
            i.get("columns").list().iter().any(|c| ether.iter().chain(rmon).any(|w| c.str() == *w))
        });
        for i in &mut self.interfaces {
            let c = i.get("columns").list().iter().filter(|c| {
                !matches!(c.str().as_str(), "dot3StatsIndex" | "etherStatsIndex" | "etherStatsDataSource")
            });
            let c = Val::L(c.cloned().collect());
            i.set("columns", c);
            init_etherstats(i, cx);
        }
        if self.interfaces.is_empty() {
            cx.unknown("device probably has no RMON-MIB or EtherLike-MIB");
        }
    }

    fn add_vlans(&mut self, cx: &mut Cx) {
        let key = ["dot1dBasePortIfIndex"];
        cx.update_entry_cache(0, "BRIDGE-MIB", "dot1dBasePortTable", &key, None, None);
        let mine: BTreeSet<String> = self.interfaces.iter().map(|i| i.s("ifIndex")).collect();
        let ports: BTreeMap<String, String> = cx
            .cache_entries("BRIDGE-MIB", "dot1dBasePortTable", &key)
            .into_iter()
            .filter(|(k, _)| mine.contains(&k[0]))
            .map(|(k, i)| (i.join("."), k[0].clone()))
            .collect();
        if ports.is_empty() {
            return;
        }
        let tables = ["dot1qVlanStaticTable", "dot1qVlanCurrentTable"];
        let hits = cx.preload_tables("Q-BRIDGE-MIB", &tables, 3600);
        let sv = cx.tab_r("Q-BRIDGE-MIB", tables[0], &SVLAN, &["dot1qVlanStaticName"]);
        let cv = cx.tab_r(
            "Q-BRIDGE-MIB",
            tables[1],
            &CVLAN,
            &["dot1qVlanCurrentEgressPorts", "dot1qVlanCurrentUntaggedPorts"],
        );
        cx.store_tables("Q-BRIDGE-MIB", &tables, &hits);
        let names: BTreeMap<String, String> =
            sv.iter().map(|s| (s.s("dot1qVlanIndex"), s.s("dot1qVlanStaticName"))).collect();
        let mut by_if: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in cv {
            for p in c.get("dot1qVlanPorts").list() {
                if let Some(i) = ports.get(&p.str()) {
                    let n = names.get(&c.s("dot1qVlanIndex")).cloned().unwrap_or_default();
                    by_if.entry(i.clone()).or_default().push(n);
                }
            }
        }
        for i in &mut self.interfaces {
            i.set("vlans", by_if.remove(&i.s("ifIndex")).unwrap_or_default());
        }
    }

    fn add_addresses(&mut self, cx: &mut Cx) {
        let l: Vec<String> = self.interfaces.iter().map(|i| i.s("ifIndex")).collect();
        let p = format!("^({})$", l.join("|"));
        cx.opts.set("name", Some(p.clone()));
        cx.opts.set("drecksptkdb", Some(p));
        cx.opts.set("regexp", Some("1".into()));
        let v4 = cx.obj("IP-MIB", "ipv4InterfaceTableLastChange").num();
        let v6 = cx.obj("IP-MIB", "ipv6InterfaceTableLastChange").num();
        let changed = now() - cx.uptime as i64 + timeticks(&crate::value::fmt_num(v4.max(v6) / 100.0)) as i64;
        let key = ["ipAddressIfIndex"];
        cx.update_entry_cache(0, "IP-MIB", "ipAddressTable", &key, Some(changed), None);
        let mut by_if: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if !cx.cache_indices("IP-MIB", "ipAddressTable", &key).is_empty() {
            let l = cx.table_with_cache("IP-MIB", "ipAddressTable", &key, &key, 0, None, None);
            for a in cx.classed(l, &ADDRESS, &|_, _| true) {
                by_if.entry(a.s("ipAddressIfIndex")).or_default().push(a.s("ipAddressAddr"));
            }
        }
        for i in &mut self.interfaces {
            i.set("ifAddresses", by_if.remove(&i.s("ifIndex")).unwrap_or_default().join(", "));
        }
    }

    // ---- check
    pub fn check(&mut self, cx: &mut Cx) {
        self.me.info(cx, "checking interfaces");
        if self.interfaces.is_empty() {
            cx.unknown("no interfaces");
            return;
        }
        let by_index = |a: &Item, b: &Item| a.n("ifIndex").total_cmp(&b.n("ifIndex"));
        if cx.m("device::interfaces::list") {
            self.interfaces.sort_by(by_index);
            for i in &self.interfaces {
                list(i, cx);
            }
            cx.ok("have fun");
        } else if cx.m("device::interfaces::availability") {
            for i in &mut self.interfaces {
                i.check(cx);
            }
            self.interfaces.sort_by(by_index);
            self.report_availability(cx);
        } else {
            self.interfaces.sort_by(by_index);
            for i in &mut self.interfaces {
                i.check(cx);
            }
            if cx.opts.get("report").unwrap_or("").starts_with("short") {
                cx.clear_ok();
                if cx.code() == OK {
                    cx.ok("no problems");
                }
            }
        }
    }

    fn report_availability(&mut self, cx: &mut Cx) {
        let l = &self.interfaces;
        let n = l.len();
        let up = l.iter().filter(|i| i.is("ifAdminStatus", "up")).count();
        let av = l.iter().filter(|i| i.is("ifAvailable", "true")).count();
        self.me.info(cx, format!("{av} of {n} ({up} adm. up) interfaces are available"));
        cx.set_default_th("3:", "2:");
        let lv = cx.check_default(av as f64);
        self.me.add(cx, lv);
        cx.perf(perf("num_interfaces", n));
        cx.perf(perf("available_interfaces", av));
        const COLS: [(&str, &str, &str); 8] = [
            ("Index", "ifIndex", "ifIndex"),
            ("Descr", "ifDescr", "ifDescr"),
            ("Type", "ifType", "ifType"),
            ("Speed", "ifSpeed", "ifSpeedText"),
            ("AdminStatus", "ifAdminStatus", "ifAdminStatus"),
            ("OperStatus", "ifOperStatus", "ifOperStatus"),
            ("Duration", "Duration", "ifStatusDuration"),
            ("Available", "ifAvailable", "ifAvailable"),
        ];
        const ALIGN: &str = "text-align: right; padding-left: 4px; padding-right: 6px;";
        let mut o = format!("{}\n<table style=\"border-collapse:collapse; border: 1px solid black;\"><tr>", self.me.info);
        for c in COLS {
            o += &format!("<th style=\"{ALIGN}\">{}</th>", c.0);
        }
        o += "</tr>";
        for i in l {
            o += "<tr><tr style=\"border: 1px solid black;\">";
            let color = if i.is("ifAvailable", "false") { "" } else { " background-color: #00ff33;" };
            for c in COLS {
                o += &format!("<td style=\"{ALIGN}{color}\">{}</td>", i.s(c.2));
            }
            o += "</tr>";
        }
        o += "</table>\n<!--\nASCII_NOTIFICATION_START\n";
        let width: Vec<usize> = COLS
            .iter()
            .map(|c| l.iter().map(|i| i.s(c.2).chars().count()).chain([c.2.len()]).max().unwrap_or(0) + 3)
            .collect();
        for (c, w) in COLS.iter().zip(&width) {
            o += &format!("{:>w$} I", c.1);
        }
        o += "\n";
        for i in l {
            for (c, w) in COLS.iter().zip(&width) {
                o += &format!("{:>w$} I", i.s(c.2));
            }
            o += "\n";
        }
        out(&(o + "ASCII_NOTIFICATION_END\n-->\n"));
    }
}

pub fn run(cx: &mut Cx) {
    let mut s = Interfaces::new(cx);
    s.check(cx);
    if cx.verbose() >= 2 {
        s.me.dump();
        s.interfaces.iter().for_each(|i| i.dump());
    }
}

fn list(i: &Item, cx: &mut Cx) {
    let n = i.n("ifIndex");
    if cx.m("device::interfaces::listdetail") {
        let idx = i.s("ifIndex");
        let mut g = |m: &str, o: &str| Some(cx.obj_i(m, o, &idx)).filter(|v| v.truthy()).map_or("unknown".into(), |v| v.str());
        let l2l3 = g("CISCO-L2L3-INTERFACE-CONFIG-MIB", "cL2L3IfModeOper");
        let trunk = g("CISCO-VTP-MIB", "vlanTrunkPortDynamicStatus");
        out(&format!("{n:06} {} {} {l2l3} {trunk}\n", i.s("ifDescr"), i.s("ifAlias")));
    } else {
        out(&format!("{n:06} {}\n", i.s("ifDescr")));
    }
}

fn svlan_finish(i: &mut Item, _: &mut Cx) {
    i.set("dot1qVlanIndex", i.i(0));
}
fn cvlan_finish(i: &mut Item, _: &mut Cx) {
    i.set("dot1qVlanIndex", i.i(1));
    let mut seen = BTreeSet::new();
    let mut l = vec![];
    for k in ["dot1qVlanCurrentEgressPorts", "dot1qVlanCurrentUntaggedPorts"] {
        l.extend(i.get(k).list().iter().map(|p| p.str()).filter(|p| seen.insert(p.clone())));
    }
    i.set("dot1qVlanPorts", l);
}
fn address_finish(i: &mut Item, _: &mut Cx) {
    let t = definition("INET-ADDRESS-MIB", "InetAddressType", &i.i(0)).str();
    let a = crate::tc::inet_address_maker(&t, i.idx.get(1..).unwrap_or(&[]));
    i.set("ipAddressAddr", a);
}

// ---------------------------------------------------------------- one interface

fn fc_names(cx: &mut Cx, cache: &mut Map<String, J>) {
    let ports = cx.table("SW-MIB", "swFCPortTable", Rows::All, &["swFCPortIndex", "swFCPortName", "swFCPortPhyState"]);
    for e in cache.values_mut().filter_map(|e| e.as_object_mut()) {
        let d = e.get("ifDescr").and_then(|d| d.as_str()).unwrap_or("");
        let Some(c) = re::caps(r"FC port 0/(\d+)", d) else { continue };
        let n = str_num(&c[1]) + 1.0;
        let mine = || ports.iter().filter(|p| p.t("swFCPortName") && p.n("swFCPortIndex") == n);
        // real names are better than port0
        let named = mine().filter(|p| !p.re("swFCPortName", r"^port\d+$")).last();
        let port = named.or_else(|| mine().filter(|p| p.is("swFCPortName", &format!("port{}", &c[1]))).last());
        if let Some(p) = port {
            for k in ["swFCPortName", "swFCPortIndex"] {
                e.insert(k.into(), p.s(k).into());
            }
        }
    }
}

fn fc_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("swFCPortPhyState");
    i.info(cx, format!("{} has physical status {st}", i.s("swFCPortName")));
    if re::is("laserFault|noLight|portFault|diagFault|invalidModule", &st) {
        i.critical(cx);
    } else if re::is("noSync|noSigDet|unknown|noCard|noTransceiver", &st) {
        i.warning(cx);
    }
}

pub fn if_finish(i: &mut Item, cx: &mut Cx) {
    for (k, v) in i.a.iter_mut() {
        if k.starts_with("if") && !v.defined() {
            *v = 0.into();
        }
    }
    if !i.has("ifIndex") {
        i.set("ifIndex", i.flat());
    }
    let d = descr_from_name2(cx, z(&i.s("ifDescr")));
    i.set("ifDescr", d);
    if cx.m("device::interfaces::duplex") || cx.m("device::interfaces::uptime") {
        return init(i, cx);
    }
    if i.t("ifName") && i.has("ifHCInOctets") && i.has("ifHCOutOctets") && !i.is("ifHCInOctets", "noSuchObject") {
        i.or_set("ifAlias", i.s("ifName"));
        i.set("ifName", z(&i.s("ifName")));
        i.set("ifAlias", z(&i.s("ifAlias")).replace('|', "!"));
        i.class = &IF64;
    }
    let none = |a: &str, b: &str| !i.has(a) && !i.has(b);
    let m = |l: &[&str]| l.iter().any(|x| cx.m(&format!("device::interfaces::{x}")));
    let (no_err, no_disc) = (none("ifInErrors", "ifOutErrors"), none("ifInDiscards", "ifOutDiscards"));
    if m(&["broadcast", "complete"]) && no_err && no_disc && i.re("ifDescr", r".*Ethernet[/\d]+\.\d+$") {
        for k in ["ifInErrors", "ifOutErrors", "ifInDiscards", "ifOutDiscards"] {
            i.set(k, 0);
        }
    } else if none("ifInOctets", "ifOutOctets") && m(&["usage", "complete"])
        || no_err && m(&["errors", "complete"])
        || no_disc && m(&["discards", "complete"])
        || none("ifInUcastPkts", "ifOutUcastPkts") && m(&["broadcast", "complete"])
    {
        i.class = &STACKSUB;
    }
    init(i, cx);
}

fn is64(i: &Item) -> bool {
    std::ptr::eq(i.class, &IF64)
}

fn calc_usage(i: &mut Item, cx: &mut Cx) {
    let (kin, kout) = if is64(i) { ("ifHCInOctets", "ifHCOutOctets") } else { ("ifInOctets", "ifOutOctets") };
    let name = format!("{}#{}", i.s("ifIndex"), i.s("ifDescr"));
    i.valdiff(cx, &name, &[kin, kout]);
    let bits_in = i.n(&format!("delta_{kin}")) * 8.0;
    let bits_out = i.n(&format!("delta_{kout}")) * 8.0;
    // two runs in the same second
    let dt = i.n("delta_timestamp").max(1.0);
    let mut speed = i.n("ifSpeed");
    if is64(i) && speed == 4294967295.0 {
        speed = i.n("ifHighSpeed") * 1000000.0;
    }
    let use_ = |bits: f64, speed: f64| if speed == 0.0 { 0.0 } else { 100.0 * bits / (dt * speed) };
    if let Some(s) = cx.opts.get("ifspeed").map(String::from) {
        cx.opts.set("ifspeedin", Some(s.clone()));
        cx.opts.set("ifspeedout", Some(s));
    }
    let sin = cx.opts.get("ifspeedin").map_or(speed, str_num);
    let sout = cx.opts.get("ifspeedout").map_or(speed, str_num);
    if cx.opts.t("units").is_none() {
        cx.opts.set("units", Some("bit".into()));
    }
    let nb = number_of_bits(cx.opts.get("units").unwrap_or("bit"));
    let nb = if nb == 0.0 { 1.0 } else { nb };
    let down = i.is("ifOperStatus", "down");
    for (k, v) in [
        ("inputUtilization", use_(bits_in, sin)),
        ("outputUtilization", use_(bits_out, sout)),
        ("inputRate", bits_in / dt / nb),
        ("outputRate", bits_out / dt / nb),
        ("maxInputRate", sin / nb),
        ("maxOutputRate", sout / nb),
    ] {
        i.set(k, if down { 0.0 } else { v });
    }
}

const DIRS: [&str; 2] = ["In", "Out"];

fn get_mub_pkts(i: &mut Item, cx: &mut Cx) {
    let hc = if is64(i) { "HC" } else { "" };
    let keys: Vec<String> = DIRS
        .iter()
        .flat_map(|d| ["Ucast", "Multicast", "Broadcast"].iter().map(move |t| format!("if{hc}{d}{t}Pkts")))
        .collect();
    for k in &keys {
        if !i.defined(k) {
            i.set(k, 0);
        }
    }
    let name = format!("mub_{}", i.s("ifDescr"));
    i.valdiff(cx, &name, &keys.iter().map(|k| k.as_str()).collect::<Vec<_>>());
    for (d, k) in DIRS.iter().zip(keys.chunks(3)) {
        let sum: f64 = k.iter().map(|k| i.n(&format!("delta_{k}"))).sum();
        i.set(&format!("delta_if{d}Pkts"), sum);
    }
}

pub fn init(i: &mut Item, cx: &mut Cx) {
    if std::ptr::eq(i.class, &STACKSUB) {
        return;
    }
    let m = cx.mode.clone();
    let is = |p: &str| m.contains(&format!("device::interfaces::{p}"));
    if is("complete") {
        if i.is("ifOperStatus", "up") {
            for s in ["usage", "errors", "discards", "broadcasts"] {
                cx.mode = format!("device::interfaces::{s}");
                init(i, cx);
            }
        }
        cx.mode = m;
    } else if is("usage") {
        calc_usage(i, cx);
    } else if is("errors") || is("discards") {
        if !i.defined("inputUtilization") {
            calc_usage(i, cx);
        }
        if !i.defined("delta_ifOutPkts") {
            get_mub_pkts(i, cx);
        }
        let name = i.s("ifDescr");
        let errs = ["ifInErrors", "ifOutErrors", "ifInDiscards", "ifOutDiscards"];
        i.valdiff(cx, &name, &errs);
        let what = if is("errors") { "Errors" } else { "Discards" };
        let one = &what[..what.len() - 1];
        for (d, p) in DIRS.iter().zip(["input", "output"]) {
            let g = |k: &str| i.n(&format!("delta_if{d}{k}"));
            let total = g("Pkts") + g("Errors") + g("Discards");
            let bad = g(what);
            let dt = i.n("delta_timestamp").max(1.0);
            i.set(&format!("{p}{what}Percent"), if total == 0.0 { 0.0 } else { 100.0 * bad / total });
            i.set(&format!("{p}{one}Rate"), bad / dt);
        }
    } else if is("broadcasts") {
        if !i.defined("inputUtilization") {
            calc_usage(i, cx);
        }
        if !i.defined("delta_ifOutPkts") {
            get_mub_pkts(i, cx);
        }
        let hc = if is64(i) { "HC" } else { "" };
        for (d, p) in DIRS.iter().zip(["input", "output"]) {
            let all = i.n(&format!("delta_if{d}Pkts"));
            let bc = i.n(&format!("delta_if{hc}{d}BroadcastPkts"));
            let pct = if all == 0.0 { 0.0 } else { 100.0 * bc / all };
            // the original uses the input utilization for both directions of 64bit interfaces
            let u = i.n(if is64(i) { "inputUtilization".to_string() } else { format!("{p}Utilization") }.as_str());
            i.set(&format!("{p}BroadcastPercent"), pct);
            i.set(&format!("{p}BroadcastUtilizationPercent"), pct * u / 100.0);
        }
    } else if is("availability") {
        let dur = cx.uptime - timeticks(&i.s("ifLastChange"));
        i.set("ifStatusDuration", dur);
        if cx.opts.t("lookback").is_none() {
            cx.opts.set("lookback", Some("1800".into()));
        }
        let long = dur > str_num(cx.opts.get("lookback").unwrap_or("0"));
        let free = i.is("ifAdminStatus", "down") || i.is("ifAdminStatus", "up") && !i.is("ifOperStatus", "up") && long;
        i.set("ifAvailable", if free { "true" } else { "false" });
        let sp = if i.t("ifHighSpeed") { i.n("ifHighSpeed") * 1e6 } else { i.n("ifSpeed") };
        let (f, u) = [(1e9, "GB"), (1e6, "MB"), (1e3, "KB")].into_iter().find(|x| sp >= x.0).unwrap_or((1.0, "B"));
        i.set("ifSpeedText", format!("{:.2}{u}", sp / f).replace(".00", ""));
    } else if is("uptime") {
        // there and back like the original, the last digit depends on it
        let t = crate::plugin::now() as f64;
        let ago = t - (t - cx.ago_sysuptime(i.n("ifLastChange")));
        i.set("ifDuration", ago);
        i.set("ifDurationMinutes", ago / 60.0);
    }
}

pub fn init_etherstats(i: &mut Item, cx: &mut Cx) {
    if std::ptr::eq(i.class, &STACKSUB) {
        return;
    }
    if cx.m("device::interfaces::etherstats") {
        let m = std::mem::replace(&mut cx.mode, "device::interfaces::broadcasts".into());
        init(i, cx);
        cx.mode = m;
        let other = if is64(i) { r"^if(In|Out).*castPkts$" } else { r"^ifHC(In|Out).*castPkts$" };
        let cols: Vec<String> = i
            .get("columns")
            .list()
            .iter()
            .map(|c| c.str())
            .filter(|c| !re::is(other, c) && !re::is("^(ifOperStatus|ifAdminStatus|ifIndex|ifDescr|ifAlias|ifName)$", c))
            .collect();
        let ident = i.s("ifDescr") + &md5_hex(&cols.join("_"));
        i.valdiff(cx, &ident, &cols.iter().map(|c| c.as_str()).collect::<Vec<_>>());
        let hc = if is64(i) { "HC" } else { "" };
        let total: f64 = DIRS
            .iter()
            .flat_map(|d| ["Ucast", "Multicast", "Broadcast"].map(|t| format!("delta_if{hc}{d}{t}Pkts")))
            .map(|k| i.n(&k))
            .sum();
        for c in cols.iter().filter(|c| ["dot3", "etherStats", "locIf"].iter().any(|p| c.starts_with(p))) {
            let v = i.n(&format!("delta_{c}"));
            i.set(&format!("{c}Percent"), if total == 0.0 { 0.0 } else { 100.0 * v / total });
        }
        i.set("columns", cols);
    } else if cx.m("device::interfaces::duplex") && !is64(i) && !i.defined("dot3StatsDuplexStatus") {
        let v = if !re::isi("ether", &i.s("ifType")) {
            "notApplicable"
        } else if cx.implements("EtherLike-MIB") && cx.opts.get("mitigation") == Some("ok") {
            "fullDuplex"
        } else {
            "unknown"
        };
        i.set("dot3StatsDuplexStatus", v);
    }
}

/// AlignmentErrorsPercent -> alignment_errors_percent
fn snake(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let mut o = String::new();
    let mut p = 0;
    while p < c.len() {
        let low = c[p + 1..].iter().take_while(|x| x.is_ascii_lowercase()).count();
        let begin = p == 0;
        if c[p].is_ascii_uppercase() && low > 0 && (begin || c[p - 1].is_ascii_lowercase()) {
            if !begin {
                o.push('_');
            }
            o.extend(c[p..=p + low].iter().map(|x| x.to_ascii_lowercase()));
            p += low + 1;
        } else {
            o.push(c[p]);
            p += 1;
        }
    }
    o
}

pub fn if_check(i: &mut Item, cx: &mut Cx) {
    let descr = i.s("ifDescr");
    let mut details = vec![];
    for (k, t) in [("ifAlias", "alias"), ("ifName", "name")] {
        if i.t(k) && i.s(k) != descr {
            details.push(format!("{t} {}", i.s(k)));
        }
    }
    if i.t("ifAddresses") {
        details.push(format!("addresses {}", i.s("ifAddresses")));
    }
    let vlans: Vec<String> = i.get("vlans").list().iter().map(|v| v.str()).collect();
    if !vlans.is_empty() {
        details.push(format!("vlan(s): {}", vlans.join(",")));
    }
    let full = if details.is_empty() { descr.clone() } else { format!("{descr} ({})", details.join(", ")) };
    let m = cx.mode.clone();
    let is = |p: &str| m.contains(&format!("device::interfaces::{p}"));
    if is("complete") {
        cx.mode = "device::interfaces::operstatus".into();
        i.check(cx);
        if i.is("ifOperStatus", "up") {
            for s in ["usage", "errors", "discards", "broadcast"] {
                cx.mode = format!("device::interfaces::{s}");
                i.check(cx);
            }
        }
        cx.mode = m;
    } else if is("usage") {
        check_usage(i, cx, &descr, &full);
    } else if is("errors") || is("discards") {
        let (what, key, w) = if is("errors") { ("errors", "Errors", 1) } else { ("discards", "Discards", 5) };
        let (kin, kout) = (format!("input{key}Percent"), format!("output{key}Percent"));
        i.info(cx, format!("interface {full} {what} in:{}% out:{}% ", i.f2(&kin), i.f2(&kout)));
        let mut level = OK;
        for (d, k) in [("in", &kin), ("out", &kout)] {
            let metric = format!("{descr}_{what}_{d}");
            cx.set_th(&metric, w, 10);
            level = level.max(cx.check_th(&metric, i.n(k)));
        }
        i.add(cx, level);
        for (d, k) in [("in", &kin), ("out", &kout)] {
            cx.perf(perf(format!("{descr}_{what}_{d}"), i.n(k)).pct());
        }
    } else if is("broadcast") {
        let k = ["inputBroadcastPercent", "outputBroadcastPercent"];
        let u = ["inputBroadcastUtilizationPercent", "outputBroadcastUtilizationPercent"];
        i.info(
            cx,
            format!(
                "interface {full} broadcast in:{}% out:{}% (% of traffic) in:{}% out:{}% (% of bandwidth)",
                i.f2(k[0]),
                i.f2(k[1]),
                i.f2(u[0]),
                i.f2(u[1])
            ),
        );
        let mut level = OK;
        for (keys, l) in [(k, "broadcast"), (u, "broadcast_usage")] {
            for (d, k) in ["in", "out"].iter().zip(keys) {
                let metric = format!("{descr}_{l}_{d}");
                cx.set_th(&metric, 10, 20);
                level = level.max(cx.check_th(&metric, i.n(k)));
                cx.perf(perf(metric, i.n(k)).pct());
            }
        }
        i.add(cx, level);
    } else if is("operstatus") {
        let speed = if i.t("ifHighSpeed") { format!(" ({:.0} Mbps)", i.n("ifHighSpeed")) } else { String::new() };
        i.info(cx, format!("{full} is {}/{}{speed}", i.s("ifOperStatus"), i.s("ifAdminStatus")));
        i.ok(cx);
        let admin_down = i.is("ifAdminStatus", "down");
        if i.is("ifOperStatus", "down") && !admin_down {
            i.msg(cx, CRITICAL, format!("fault condition is presumed to exist on {full}"));
        }
        if admin_down {
            let l = cx.mitigate(CRITICAL);
            i.msg(cx, l, format!("{full} is admin down"));
        }
        if i.t("ifHighSpeed") {
            cx.perf(perf(format!("{descr}_ifspeed_mbps"), i.get("ifHighSpeed").clone()));
        }
        if i.has("swFCPortPhyState") {
            fc_check(i, cx);
        }
    } else if is("availability") {
        i.set("ifStatusDuration", human(i.n("ifStatusDuration")));
        let un = if i.is("ifAvailable", "true") { "" } else { "un" };
        let t = format!(
            "{descr} is {un}available ({}/{}, since {})",
            i.s("ifOperStatus"),
            i.s("ifAdminStatus"),
            i.s("ifStatusDuration")
        );
        i.info(cx, t);
    } else if is("etherstats") {
        for c in i.get("columns").list().to_vec() {
            let k = format!("{}Percent", c.str());
            if !i.defined(&k) || !(k.starts_with("dot3") || k.starts_with("etherStats")) {
                continue;
            }
            let short = k.strip_prefix("dot3Stats").or(k.strip_prefix("etherStats")).unwrap_or(&k);
            let label = format!("{descr}_{}", snake(short));
            i.info(cx, format!("interface {full} {k} is {}%", i.f2(&k)));
            cx.set_th(&label, 1, 10);
            let l = cx.check_th(&label, i.n(&k));
            i.add(cx, l);
            cx.perf(perf(label, i.n(&k)).pct());
        }
    } else if is("duplex") {
        let d = i.s("dot3StatsDuplexStatus");
        i.info(cx, format!("{descr} duplex status is {d}"));
        if !i.is("ifOperStatus", "up") {
            i.annotate(cx, &format!("oper {}", i.s("ifOperStatus")));
            i.ok(cx);
        } else {
            let l = match d.as_str() {
                "notApplicable" | "fullDuplex" => OK,
                "unknown" => UNKNOWN,
                _ => WARNING,
            };
            i.add(cx, l);
        }
    } else if is("uptime") {
        i.info(cx, format!("{full} was changed {} ago", human(i.n("ifDuration"))));
        let metric = format!("{descr}_duration");
        cx.set_th(&metric, "15:", "5:");
        let l = cx.check_th(&metric, i.n("ifDurationMinutes"));
        i.add(cx, l);
        cx.perf(perf(metric, i.n("ifDurationMinutes")));
    } else if is("savi::trust-status") {
        let raw = i.s("saviObjectsIfTrustStatus").to_lowercase();
        let trust = match raw.parse::<usize>() {
            Ok(n) => SAVI.get(n.wrapping_sub(1)).copied(),
            _ => SAVI.iter().find(|s| **s == raw).copied(),
        }
        .unwrap_or("missing");
        let want: Vec<String> = i.get("savi_expected_trust").list().iter().map(|v| v.str()).collect();
        if !want.is_empty() {
            if want.iter().any(|w| w == trust) {
                i.msg(cx, OK, format!("{full} savi trust status is {trust}"));
            } else {
                i.msg(cx, CRITICAL, format!("{full} expected {} but found {trust}", want.join(",")));
            }
        } else {
            i.info(cx, format!("interface {full} savi trust status is {trust}"));
            match trust {
                "missing" => i.unknown(cx),
                "no-trust" => i.ok(cx),
                _ => i.msg(cx, CRITICAL, format!("{full} trust status is {trust}")),
            }
        }
    }
}

fn check_usage(i: &mut Item, cx: &mut Cx, descr: &str, full: &str) {
    let units = cx.opts.get("units").unwrap_or("bit").to_string();
    let text = format!(
        "interface {full} usage is in:{}% ({}{units}/s) out:{}% ({}{units}/s){}",
        i.f2("inputUtilization"),
        f2(i.n("inputRate")),
        i.f2("outputUtilization"),
        f2(i.n("outputRate")),
        if i.is("ifOperStatus", "down") { " (down)" } else { "" }
    );
    i.info(cx, text);
    // The dummy tells if the traffic thresholds were set on purpose or only by --warning/--critical
    let dummy = format!("{descr}_des_gibts_doch_ned");
    cx.set_th(&dummy, "9999:9999", "9999:9999");
    let def = cx.get_th(&dummy);
    let max = i.n("maxInputRate");
    let (mut ul, mut tl) = (OK, OK);
    for (d, p) in [("in", "input"), ("out", "output")] {
        let (um, tm) = (format!("{descr}_usage_{d}"), format!("{descr}_traffic_{d}"));
        cx.set_th(&um, 80, 90);
        let usage = cx.get_th(&um);
        // the original takes the input rate for both directions
        let calc = |t| mod_threshold(t, |v| max / 100.0 * v);
        let (cw, cc) = (calc(&usage.0), calc(&usage.1));
        cx.set_th(&tm, cw.as_str(), cc.as_str());
        let t = cx.get_th(&tm);
        let pick = |t: Option<String>, d: &Option<String>, c: String| {
            let v = if t == *d { c } else { t.unwrap_or_default() };
            if str_num(&v) > 0.0 { v } else { "0:".to_string() }
        };
        cx.force_th(&tm, &pick(t.0, &def.0, cw), &pick(t.1, &def.1, cc));
        ul = ul.max(cx.check_th(&um, i.n(&format!("{p}Utilization"))));
        tl = tl.max(cx.check_th(&tm, i.n(&format!("{p}Rate"))));
    }
    if ul == OK && tl != OK {
        i.annotate(cx, "traffic outside thresholds");
    }
    i.add(cx, ul.max(tl));
    for (d, p) in [("in", "input"), ("out", "output")] {
        cx.perf(perf(format!("{descr}_usage_{d}"), i.n(&format!("{p}Utilization"))).pct());
    }
    let uom = if re::is("^(B|KB|MB|GB|TB)$", &units) { units.as_str() } else { "" };
    for (d, p, m) in [("in", "input", "maxInputRate"), ("out", "output", "maxOutputRate")] {
        let r = i.n(&format!("{p}Rate"));
        cx.perf(perf(format!("{descr}_traffic_{d}"), r).uom(uom).places(2).min(0).max(i.n(m)));
    }
}

fn stacksub_check(i: &mut Item, cx: &mut Cx) {
    if cx.m("device::interfaces::operstatus") || cx.m("device::interfaces::duplex") {
        return if_check(i, cx);
    }
    let d = i.s("ifDescr");
    let mut full = d.clone();
    if i.t("ifAlias") && i.s("ifAlias") != d {
        full += &format!(" (alias {})", i.s("ifAlias"));
    }
    if i.t("ifAddresses") {
        full += &format!(" (addresses {})", i.s("ifAddresses"));
    }
    i.msg(cx, OK, format!("{full} has no traffic"));
}

// ---------------------------------------------------------------- ifStackTable

fn relation_finish(i: &mut Item, _: &mut Cx) {
    i.set("ifStackHigherLayer", i.i(0));
    i.set("ifStackLowerLayer", i.i(1));
}

struct Stack {
    upper: Item,
    status: String,
    /// lower interfaces and their stack status
    lower: Vec<(Item, String)>,
}

pub fn stack(cx: &mut Cx) {
    let mut s = Interfaces::empty();
    s.update_cache(cx, false);
    let named = cx.opts.t("name").is_some();
    let selected: Vec<u64> =
        if named { s.indices(cx).iter().map(|i| i[0].parse().unwrap_or(0)).collect() } else { vec![] };
    if named && selected.is_empty() {
        cx.unknown("no interfaces");
        return;
    }
    let rels: Vec<(u64, u64, String)> = cx
        .tab("IFMIB", "ifStackTable", &RELATION)
        .iter()
        .map(|r| (r.n("ifStackHigherLayer") as u64, r.n("ifStackLowerLayer") as u64, r.s("ifStackStatus")))
        .collect();
    let mut higher: BTreeSet<u64> = BTreeSet::new();
    let mut lower: BTreeSet<u64> = BTreeSet::new();
    for (h, l, _) in &rels {
        if named {
            if selected.contains(h) {
                higher.insert(*h);
                lower.insert(*l);
            }
        } else if *h != 0 {
            if *l != 0 {
                higher.insert(*h);
            }
            lower.insert(*l);
        }
    }
    higher.remove(&0);
    lower.remove(&0);
    if rels.is_empty() && named {
        higher = selected.iter().copied().collect();
    }
    let mut hash: BTreeMap<u64, Item> = BTreeMap::new();
    if !named || !higher.is_empty() {
        let sel = if named {
            let all: BTreeSet<u64> = higher.iter().chain(&lower).chain(&selected).copied().collect();
            Rows::List(all.into_iter().map(|i| vec![i.to_string()]).collect())
        } else {
            Rows::All
        };
        let l = cx.table("IFMIB", "ifTable+ifXTable", sel, &["ifDescr", "ifAlias", "ifOperStatus", "ifAdminStatus"]);
        for i in cx.classed(l, &IF, &|_, _| true) {
            hash.insert(i.n("ifIndex") as u64, i);
        }
    }
    let mut stacks: BTreeMap<u64, Stack> = hash
        .iter()
        .filter(|(k, _)| selected.contains(k) || higher.contains(k))
        .map(|(k, i)| (*k, Stack { upper: i.clone(), status: String::new(), lower: vec![] }))
        .collect();
    for (h, l, st) in &rels {
        let Some(s) = stacks.get_mut(h).filter(|_| higher.contains(h)) else { continue };
        if *l == 0 {
            s.status = st.clone();
        } else {
            s.lower.push((hash.get(l).cloned().unwrap_or_else(|| Item::new(&IF)), st.clone()));
        }
    }
    if stacks.is_empty() {
        let why = if rels.is_empty() { ", ifStackTable is empty or unreadable" } else { "" };
        cx.ok(format!("no portchannels found{why}"));
        return;
    }
    let n = stacks.len();
    for s in stacks.values() {
        check_stack(s, cx);
    }
    cx.reduce_short(&format!("{n} portchannel{} working fine", if n > 1 { "s" } else { "" }));
}

fn check_stack(s: &Stack, cx: &mut Cx) {
    let i = &s.upper;
    let descr = i.s("ifDescr");
    let name = if i.t("ifAlias") { format!("{descr} ({})", i.s("ifAlias")) } else { descr.clone() };
    let oper = i.s("ifOperStatus");
    let bad: Vec<&Item> = s
        .lower
        .iter()
        .filter(|(l, st)| !l.is("ifOperStatus", "up") && !l.is("ifAdminStatus", "down") && st != "notInService")
        .map(|l| &l.0)
        .collect();
    let good = s.lower.len() - bad.len();
    if cx.m("device::interfaces::ifstack::status") {
        if s.lower.is_empty() {
            if i.is("ifAdminStatus", "down") {
                cx.ok(format!("{descr} ({}) is admin down", i.s("ifAlias")));
            } else if oper == "lowerLayerDown" {
                let l = cx.mitigate(CRITICAL);
                cx.add(l, format!("{name} has status lowerLayerDown and no sublayer interfaces"));
            } else if s.status.is_empty() && oper != "up" {
                let t = format!("{name} has no stack status and no sub-layer interfaces. Oper status is {oper}");
                cx.add(WARNING, t);
            } else if !s.status.is_empty() && s.status != "notInService" {
                let t =
                    format!("{name} has stack status {} but no sub-layer interfaces. Oper status is {oper}", s.status);
                cx.add(WARNING, t);
            } else {
                cx.ok(format!("{name} oper status is {oper}"));
            }
        } else if !bad.is_empty() {
            for l in bad {
                let t = format!("{name} has a sub-layer interface {} with status {}", l.s("ifDescr"), l.s("ifOperStatus"));
                cx.add(CRITICAL, t);
            }
        } else if oper == "lowerLayerDown" {
            let l = cx.mitigate(CRITICAL);
            cx.add(l, format!("{name} has status lowerLayerDown"));
        } else {
            cx.ok(format!("interface {name} has {good} sub-layers"));
        }
    } else {
        let all = s.lower.len();
        let av = if all == 0 { 0.0 } else { 100.0 * good as f64 / all as f64 };
        let mut me = Item::new(&SUB);
        me.info(cx, format!("{descr} has {good} of {all} running sub-layer interfaces, availability is {}%", f2(av)));
        availability(&mut me, cx, &descr, av, av);
    }
}

/// Common part of all availability checks of aggregations
fn availability(me: &mut Item, cx: &mut Cx, name: &str, av: f64, least: f64) {
    let metric = format!("aggr_{name}_availability");
    cx.set_th(&metric, "100:", format!("{}:", (least + 1.0).trunc()));
    let l = cx.check_th(&metric, av);
    me.add(cx, l);
    cx.perf(perf(metric, av).pct());
}

pub fn aggregation(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    let name = cx.o("name").unwrap_or_default();
    let mut parts = name.split(',');
    let first = parts.next().unwrap_or("").to_string();
    let anchor = !cx.regexp();
    let l: Vec<String> = parts.map(|p| if anchor { format!("(^{p}$)") } else { format!("({p})") }).collect();
    let mut ifs = vec![];
    if !name.is_empty() {
        cx.opts.set("name", Some(format!("({})", l.join("|"))));
        cx.opts.set("regexp", Some("1".into()));
        ifs = Interfaces::new(cx).interfaces;
    }
    me.info(cx, "checking link aggregation");
    if ifs.is_empty() {
        cx.unknown("no interfaces");
        return;
    }
    let down: Vec<String> = ifs.iter().filter(|i| i.is("ifOperStatus", "down")).map(|i| i.s("ifDescr")).collect();
    let (n, up) = (ifs.len(), ifs.len() - down.len());
    let av = 100.0 * up as f64 / n as f64;
    let d = if down.is_empty() { String::new() } else { format!(" (down: {})", down.join(", ")) };
    me.info(cx, format!("aggregation {first} availability is {}% ({up} of {n}){d}", f2(av)));
    availability(&mut me, cx, &first, av, 100.0 / n as f64);
}

#[cfg(test)]
mod tests {
    #[test]
    fn labels() {
        assert_eq!(super::snake("AlignmentErrorsPercent"), "alignment_errors_percent");
        assert_eq!(super::snake("FCSErrorsPercent"), "FCSErrors_percent");
    }
}
