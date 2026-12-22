//! Load balancer pools of F5 BIG-IP: local (LTM) and global (GTM) traffic manager
//!
//! A node is an ip address (may belong to more than one pool), a pool member
//! is a combination of ip address and port.
use crate::class;
use crate::item::{nop, Comp, Item};
use crate::plugin::{out, perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN};
use crate::re;
use crate::snmpglue::Rows;
use crate::tc;
use std::collections::BTreeMap;

const L: &str = "F5-BIGIP-LOCAL-MIB";
const G: &str = "F5-BIGIP-GLOBAL-MIB";
const OLD: &str = "LOAD-BAL-SYSTEM-MIB";

class!(LTM, "LTMSubsystem9");
class!(GTM, "GTMSubsystem");
class!(WIDEIP, "WideIP", nop, wideip_check);
class!(POOL, "LTMPool");
class!(MEMBER, "LTMPoolMember", member_finish, nop);
class!(GPOOL, "GTMPool");
class!(GMEMBER, "GTMPoolMember");

struct Pool {
    me: Item,
    members: Vec<Item>,
}

fn cached(cx: &mut Cx, mib: &str, table: &str, key: &str) -> Vec<Item> {
    cx.table_with_cache(mib, table, &[key], &[], 0, None, None)
}

/// Copies the rows of other tables to the ones with the same name.
fn enrich(l: &mut [Item], key: &str, from: &[Item], fkey: &str) {
    let m: BTreeMap<String, &Item> = from.iter().map(|i| (i.s(fkey), i)).collect();
    for i in l {
        if let Some(f) = m.get(&i.s(key)) {
            i.copy_from(f);
        }
    }
}

// ---------------------------------------------------------------- LTM

/// Maximum of layer 4 connections, depends on the hardware
fn max_connections(cx: &mut Cx) -> f64 {
    let name = cx.obj("F5-BIGIP-SYSTEM-MIB", "sysPlatformInfoMarketingName").str();
    let millions = if let Some(c) = re::caps(r"(?i)BIG-IP\s*(\d+)", &name) {
        match c[1].as_str() {
            "1500" => 1.5,
            "1600" => 3.0,
            "2000" | "2200" => 5.0,
            "3400" => 4.0,
            "3600" | "8800" | "8400" => 8.0,
            "8900" | "8950" => 12.0,
            "5000" | "5050" | "5200" | "5250" | "7000" | "7050" | "7200" | "7250" | "11050" => 24.0,
            "10000" | "10050" | "10200" | "10250" => 36.0,
            "10350" | "12250" => 80.0,
            "11000" => 30.0,
            _ => 10.0,
        }
    } else if let Some(c) = re::caps(r"(?i)Viprion\s*(\d+)", &name) {
        match c[1].as_str() {
            "2100" => 12.0,
            "2150" => 24.0,
            "2200" | "2250" | "2400" => 48.0,
            "4300" => 36.0,
            "4340" | "4800" => 72.0,
            _ => 10.0,
        }
    } else {
        10.0
    };
    millions * 1e6
}

pub fn ltm(cx: &mut Cx) {
    // 18 and later are version 4 for the original
    let v = cx.obj("F5-BIGIP-SYSTEM-MIB", "sysProductVersion").str();
    let max = max_connections(cx);
    if !re::is(r"^(9|[1-3]\d)\b", &v) {
        return ltm4(cx);
    }
    let pools = ltm_pools(cx, max);
    let mut me = Item::new(&LTM);
    me.info(cx, "checking ltm pools");
    if pools.is_empty() {
        me.msg(cx, UNKNOWN, "no pools");
        return;
    }
    if cx.m("pool::list") {
        return list(pools, "ltmPoolName");
    }
    let mut html = false;
    for mut p in pools {
        html |= ltm_check(&mut p, cx);
    }
    if html {
        std::process::exit(cx.code() as i32);
    }
    cx.reduce_short("pools are in good condition");
}

fn list(pools: Vec<Pool>, key: &str) {
    let mut l: Vec<String> = pools.iter().map(|p| p.me.s(key)).collect();
    l.sort();
    l.iter().for_each(|n| out(&format!("{n}\n")));
}

/// Rows of a second table which describe the same pool member
struct Aux {
    l: BTreeMap<(String, String), Vec<Item>>,
    prefix: &'static str,
}
impl Aux {
    fn new(cx: &mut Cx, table: &str, prefix: &'static str) -> Aux {
        let g = |i: &Item, k: &str| i.s(&format!("{prefix}{k}"));
        let mut m: BTreeMap<_, Vec<Item>> = BTreeMap::new();
        for mut i in cached(cx, L, table, &format!("{prefix}PoolName")) {
            i.set(&format!("{prefix}Addr"), tc::unhex_ip(&g(&i, "Addr")));
            if i.defined(&format!("{prefix}PoolName")) {
                m.entry((g(&i, "PoolName"), g(&i, "Port"))).or_default().push(i);
            }
        }
        Aux { l: m, prefix }
    }
    fn copy_to(&self, i: &mut Item) {
        let k = |k: &str| format!("ltmPoolMember{k}");
        let Some(l) = self.l.get(&(i.s(&k("PoolName")), i.s(&k("Port")))) else { return };
        for a in l {
            let f = |k: &str| format!("{}{k}", self.prefix);
            let same = |n: &str| i.s(&k(n)) == a.s(&f(n));
            // addresses are deprecated, but old versions have no node names
            let node = i.t(&k("NodeName")) && a.t(&f("NodeName"));
            if if node { same("NodeName") } else { same("AddrType") && same("Addr") } {
                i.copy_from(a);
            }
        }
    }
}

fn ltm_pools(cx: &mut Cx, max: f64) -> Vec<Pool> {
    cx.maxrep = 10;
    if cx.m("pool::list") {
        for (t, k) in [
            ("ltmPoolStatusTable", "ltmPoolStatusName"),
            ("ltmPoolTable", "ltmPoolName"),
            ("ltmPoolMbrStatusTable", "ltmPoolMbrStatusPoolName"),
            ("ltmPoolMemberTable", "ltmPoolMemberPoolName"),
            ("ltmPoolStatTable", "ltmPoolStatName"),
        ] {
            cx.update_entry_cache(1, L, t, &[k], None, None);
        }
    }
    let status = cached(cx, L, "ltmPoolStatusTable", "ltmPoolStatusName");
    if !status.iter().any(|i| cx.filter_name(&i.s("ltmPoolStatusName"))) {
        return vec![];
    }
    let mut stats = cached(cx, L, "ltmPoolStatTable", "ltmPoolStatName");
    stats.retain(|i| cx.filter_name(&i.s("ltmPoolStatName")));
    let mut pools = cached(cx, L, "ltmPoolTable", "ltmPoolName");
    enrich(&mut pools, "ltmPoolName", &status, "ltmPoolStatusName");
    enrich(&mut pools, "ltmPoolName", &stats, "ltmPoolStatName");
    let pools = cx.classed(pools, &POOL, &|_, _| true);

    let status = Aux::new(cx, "ltmPoolMbrStatusTable", "ltmPoolMbrStatus");
    let stats = Aux::new(cx, "ltmPoolMemberStatTable", "ltmPoolMemberStat");
    let mut members = cached(cx, L, "ltmPoolMemberTable", "ltmPoolMemberPoolName");
    for i in &mut members {
        status.copy_to(i);
        stats.copy_to(i);
        i.set("_max", max);
    }
    let mut members = cx.classed(members, &MEMBER, &|_, _| true);
    // the name of a member may be only its address, but the node has a real one
    let nameless = |i: &Item| i.s("ltmPoolMemberNodeName") == i.s("ltmPoolMemberAddr");
    if members.iter().any(nameless) {
        let mut names: BTreeMap<(String, String), String> = BTreeMap::new();
        for n in cx.table(L, "ltmNodeAddrStatusTable", Rows::All, &[]) {
            let k = (n.s("ltmNodeAddrStatusAddrType"), n.s("ltmNodeAddrStatusAddr"));
            names.entry(k).or_insert(n.s("ltmNodeAddrStatusName"));
        }
        for i in members.iter_mut().filter(|i| nameless(i)) {
            let n = names.get(&(i.s("ltmPoolMemberAddrType"), i.s("ltmPoolMemberAddr")));
            if let Some(n) = n.filter(|n| !n.is_empty() && *n != "0") {
                i.set("ltmPoolMemberNodeName", n.clone());
            }
        }
    }
    let mut l = assign(pools, "ltmPoolName", members, "ltmPoolMemberPoolName");
    for p in &mut l {
        if !p.me.defined("ltmPoolMemberCnt") {
            p.me.set("ltmPoolMemberCnt", p.members.len());
        }
        completeness(&mut p.me, "ltmPoolActiveMemberCnt", "ltmPoolMemberCnt");
    }
    l
}

fn assign(pools: Vec<Item>, key: &str, members: Vec<Item>, mkey: &str) -> Vec<Pool> {
    let mut m: BTreeMap<String, Vec<Item>> = BTreeMap::new();
    members.into_iter().for_each(|i| m.entry(i.s(mkey)).or_default().push(i));
    pools.into_iter().map(|me| Pool { members: m.get(&me.s(key)).cloned().unwrap_or_default(), me }).collect()
}
fn completeness(p: &mut Item, active: &str, all: &str) {
    let n = p.n(all);
    p.set("completeness", if n != 0.0 { p.n(active) / n * 100.0 } else { 0.0 });
}

fn member_finish(i: &mut Item, cx: &mut Cx) {
    let conns = "ltmPoolMemberStatServerCurConns";
    if cx.m("device::lb::pool::comple") {
        i.or_set("ltmPoolMemberNodeName", i.s("ltmPoolMemberAddr"));
    }
    // members which are forced down have no statistics
    if !i.has("ltmPoolMemberStatPoolName") {
        i.set(conns, 0);
    }
    if connections_wanted(cx) {
        // shortly before a member goes down, its attributes disappear
        let a = i.s("ltmPoolMemberAddr");
        i.protect_value(cx, &a, "ltmPoolMemberConnLimit", false);
        i.protect_value(cx, &a, conns, false);
        i.or_set("ltmPoolMemberConnLimit", i.get("_max").clone());
        i.set("ltmPoolMemberStatServerPctConns", 100.0 * i.n(conns) / i.n("ltmPoolMemberConnLimit"));
    }
}

fn connections_wanted(cx: &Cx) -> bool {
    cx.m("device::lb::pool::connections") || cx.m("device::lb::pool::complections")
}

/// The state of a pool, more than half of the members must be active.
fn check_completeness(p: &mut Item, cx: &mut Cx, name: &str, active: f64) -> String {
    let m = format!("pool_{name}_completeness");
    // only one member left = no more redundancy
    let (w, c) = if active == 1.0 { ("100:", "51:") } else { ("51:", "26:") };
    cx.set_th(&m, w, c);
    let l = cx.check_th(&m, p.n("completeness"));
    p.add(cx, l);
    m
}

/// true if a html table was printed instead of the normal output
fn ltm_check(p: &mut Pool, cx: &mut Cx) -> bool {
    if !cx.m("device::lb::pool::comple") {
        if cx.m("device::lb::pool::connections") {
            p.members.iter_mut().for_each(|m| ltm_member_check(m, cx));
        }
        return false;
    }
    let me = &mut p.me;
    let name = me.s("ltmPoolName");
    let active = me.n("ltmPoolActiveMemberCnt");
    let info = format!(
        "pool {name} is {}, avail state is {}, active members: {} of {}, connections: {}",
        me.s("ltmPoolStatusEnabledState"),
        me.s("ltmPoolStatusAvailState"),
        me.d("ltmPoolActiveMemberCnt"),
        me.d("ltmPoolMemberCnt"),
        me.d("ltmPoolStatServerCurConns")
    );
    me.info(cx, info.clone());
    let label = check_completeness(me, cx, &name, active);
    if me.n("ltmPoolMinActiveMembers") > 0.0 && active < me.n("ltmPoolMinActiveMembers") {
        let t = format!(
            "not enough active members ({}, min is {})",
            me.d("ltmPoolActiveMemberCnt"),
            me.d("ltmPoolMinActiveMembers")
        );
        me.annotate(cx, &t);
        let l = cx.mitigate(CRITICAL);
        me.add(cx, l);
    }
    if cx.code() != OK || connections_wanted(cx) {
        p.members.iter_mut().for_each(|m| ltm_member_check(m, cx));
    }
    cx.perf(perf(label, p.me.get("completeness").clone()).pct());
    cx.perf(perf(format!("pool_{name}_servercurconns"), p.me.get("ltmPoolStatServerCurConns").clone()).wc("", ""));
    html(cx, &info, &mut p.members, "ltmPoolMember", "ltmPoolMbrStatus", "ltmPoolMemberStat")
}

fn ltm_member_check(i: &mut Item, cx: &mut Cx) {
    let (node, port) = (i.s("ltmPoolMemberNodeName"), i.s("ltmPoolMemberPort"));
    if cx.m("device::lb::pool::comple")
        && i.is("ltmPoolMbrStatusEnabledState", "enabled")
        && !i.is("ltmPoolMbrStatusAvailState", "green")
    {
        // info only, because it would ruin thresholds in the pool
        let t = format!(
            "member {node}:{port} is {}/{} ({})",
            i.s("ltmPoolMemberMonitorState"),
            i.s("ltmPoolMbrStatusAvailState"),
            i.s("ltmPoolMbrStatusDetailReason")
        );
        i.msg(cx, OK, t);
    }
    if connections_wanted(cx) {
        let label = format!("member_{node}_{port}_connections");
        let pct = format!("{label}_pct");
        cx.set_th(&pct, 85, 95);
        let (conns, limit) = (i.d("ltmPoolMemberStatServerCurConns"), i.n("ltmPoolMemberConnLimit") / 1e6);
        i.info(cx, format!("member {node}:{port} has {conns} connections (from max {}M)", limit.trunc()));
        let l = cx.check_th(&pct, i.n("ltmPoolMemberStatServerPctConns"));
        i.add(cx, l);
        cx.perf(perf(pct, i.get("ltmPoolMemberStatServerPctConns").clone()).pct());
        cx.perf(perf(label, i.get("ltmPoolMemberStatServerCurConns").clone()).wc("", ""));
    }
}

/// --report html: the members as a table, for notifications
fn html(cx: &Cx, info: &str, members: &mut [Item], member: &str, status: &str, stat: &str) -> bool {
    if cx.opts.get("report") != Some("html") {
        return false;
    }
    let state = ["OK", "WARNING", "CRITICAL", "UNKNOWN"][cx.code()];
    let perf = if cx.perf.is_empty() { String::new() } else { format!(" | {}", cx.perf.join(" ")) };
    out(&format!("{state} - {info}{perf}\n"));
    let mut cols = vec![
        ("Node", format!("{member}NodeName")),
        ("Port", format!("{member}Port")),
        ("Enabled", format!("{status}EnabledState")),
        ("Avail", format!("{status}AvailState")),
        ("Reason", format!("{status}DetailReason")),
    ];
    if cx.m("device::lb::pool::complections") {
        let pct = format!("{stat}ServerPctConns");
        for m in members.iter_mut() {
            m.set(&pct, format!("{:.5}", m.n(&pct)));
        }
        cols.push(("Connections", format!("{stat}ServerCurConns")));
        cols.push(("ConnPct", pct));
    }
    members.sort_by_key(|m| m.s(&cols[0].1));
    let style = "text-align: left; padding-left: 4px; padding-right: 6px;";
    let mut o = "<table style=\"border-collapse:collapse; border: 1px solid black;\"><tr>".to_string();
    for (h, _) in &cols {
        o += &format!("<th style=\"{style}\">{h}</th>");
    }
    o += "</tr>";
    for m in members.iter() {
        o += "<tr><tr style=\"border: 1px solid black;\">";
        let color = match (m.is(&cols[2].1, "enabled"), m.is(&cols[3].1, "green")) {
            (true, true) => "#33ff00",
            (true, false) => "#f83838",
            _ => "#acacac",
        };
        for (_, k) in &cols {
            o += &format!("<td style=\"{style} background-color: {color};\">{}</td>", m.s(k));
        }
        o += "</tr>";
    }
    o += "</table>\n<!--\nASCII_NOTIFICATION_START\n";
    cols.iter().for_each(|(h, _)| o += &format!("{h:>20}"));
    o += "\n";
    for m in members.iter() {
        cols.iter().for_each(|(_, k)| o += &format!("{:>20}", m.s(k)));
        o += "\n";
    }
    out(&(o + "ASCII_NOTIFICATION_END\n-->\n"));
    true
}

// ---------------------------------------------------------------- LTM version 4

fn ltm4(cx: &mut Cx) {
    cx.maxrep = 10;
    let mut pools = cx.table(OLD, "poolTable", Rows::All, &[]);
    pools.retain(|i| cx.filter_name(&i.s("poolName")));
    let mut members = cx.table(OLD, "poolMemberTable", Rows::All, &[]);
    members.retain(|i| cx.filter_name(&i.s("poolMemberPoolName")));
    let mut me = Item::new(&LTM);
    me.info(cx, "checking ltm pools");
    if pools.is_empty() {
        me.msg(cx, UNKNOWN, "no pools");
        return;
    }
    let mut pools = assign(pools, "poolName", members, "poolMemberPoolName");
    if cx.m("pool::list") {
        return list(pools, "poolName");
    }
    for Pool { me: p, members } in &mut pools {
        if !p.defined("poolMemberQty") {
            p.set("poolMemberQty", members.len());
        }
        completeness(p, "poolActiveMemberCount", "poolMemberQty");
        let name = p.s("poolName");
        let active = p.n("poolActiveMemberCount");
        p.info(cx, format!("pool {name} active members: {} of {}", p.d("poolActiveMemberCount"), p.d("poolMemberQty")));
        let (w, c) = if active == 1.0 { ("100:", "51:") } else { ("51:", "26:") };
        cx.set_default_th(w, c);
        let l = cx.check_default(p.n("completeness"));
        p.add(cx, l);
        if p.n("poolMinActiveMembers") > 0.0 && active < p.n("poolMinActiveMembers") {
            // the original wants to tell this, but calls a function which does not exist
            let min = p.d("poolMinActiveMembers");
            let l = cx.mitigate(CRITICAL);
            p.msg(cx, l, format!("pool {name} has not enough active members ({}, min is {min})", crate::plugin::d(active)));
        }
        cx.perf(perf(format!("pool_{name}_completeness"), p.get("completeness").clone()).pct().wc("", ""));
    }
    cx.reduce_short("pools are in good condition");
}

// ---------------------------------------------------------------- GTM

pub fn wideips(cx: &mut Cx) {
    cx.maxrep = 10;
    let l = cx.tab(G, "gtmWideipStatusTable", &WIDEIP);
    let n = l.len();
    Comp::new(&GTM).with("wideips", l).run(cx);
    if n == 0 {
        cx.unknown("no wide IPs found");
    } else {
        cx.reduce_short(&format!("{n} wide IPs working fine"));
    }
}
fn wideip_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("gtmWideipStatus{k}"));
    let (avail, enabled, reason) = (g("AvailState"), g("EnabledState"), g("DetailReason"));
    i.info(cx, format!("wide IP {} has status {avail}, is {enabled}", g("Name")));
    if enabled.starts_with("disabled") || avail == "green" {
        i.ok(cx);
    } else if avail == "blue" {
        i.unknown(cx);
    } else {
        i.critical(cx);
        i.msg(cx, CRITICAL, format!("reason: {reason}"));
    }
}

pub fn gtm(cx: &mut Cx) {
    if !cx.m("device::lb::pool") {
        return;
    }
    cx.maxrep = 10;
    if cx.m("pool::list") {
        for (t, k) in [
            ("gtmPoolStatusTable", "gtmPoolStatusName"),
            ("gtmPoolTable", "gtmPoolName"),
            ("gtmPoolMbrStatusTable", "gtmPoolMbrStatusPoolName"),
            ("gtmPoolMbrTable", "gtmPoolMbrPoolName"),
        ] {
            cx.update_entry_cache(1, G, t, &[k], None, None);
        }
    }
    let status = cached(cx, G, "gtmPoolStatusTable", "gtmPoolStatusName");
    if !status.iter().any(|i| cx.filter_name(&i.s("gtmPoolStatusName"))) {
        cx.unknown("did not find any pools");
        return;
    }
    let mut pools = cached(cx, G, "gtmPoolTable", "gtmPoolName");
    enrich(&mut pools, "gtmPoolName", &status, "gtmPoolStatusName");
    let pools = cx.classed(pools, &GPOOL, &|_, _| true);
    let keys = ["PoolName", "ServerName", "VsName"];
    let id = |i: &Item, p: &str| keys.map(|k| i.s(&format!("{p}{k}")));
    let status = cached(cx, G, "gtmPoolMbrStatusTable", "gtmPoolMbrStatusPoolName");
    let status: BTreeMap<_, &Item> = status.iter().map(|i| (id(i, "gtmPoolMbrStatus"), i)).collect();
    let mut members = cached(cx, G, "gtmPoolMbrTable", "gtmPoolMbrPoolName");
    for i in &mut members {
        if let Some(s) = status.get(&id(i, "gtmPoolMbr")) {
            i.copy_from(s);
        }
    }
    let members = cx.classed(members, &GMEMBER, &|_, _| true);
    let mut pools = assign(pools, "gtmPoolName", members, "gtmPoolMbrPoolName");
    if cx.m("pool::list") {
        return list(pools, "gtmPoolName");
    }
    if !cx.m("device::lb::pool::comple") {
        return;
    }
    let mut table = false;
    for p in &mut pools {
        table |= gtm_check(p, cx);
    }
    if table {
        std::process::exit(cx.code() as i32);
    }
}

fn gtm_check(p: &mut Pool, cx: &mut Cx) -> bool {
    let active = p.members.iter().filter(|m| m.is("gtmPoolMbrStatusAvailState", "green")).count();
    let (me, all) = (&mut p.me, p.members.len());
    me.set("completeness", if all > 0 { active as f64 / all as f64 * 100.0 } else { 0.0 });
    let g = |k: &str| me.s(&format!("gtmPool{k}"));
    let (name, avail, reason) = (g("Name"), g("StatusAvailState"), g("StatusDetailReason"));
    let info = format!(
        "pool {name} is {}, avail state is {avail}, active members: {active} of {all}",
        g("StatusEnabledState")
    );
    me.info(cx, info.clone());
    if avail != "green" {
        me.annotate(cx, &format!("reason: {reason}"));
    }
    let label = check_completeness(me, cx, &name, active as f64);
    if cx.code() != OK || connections_wanted(cx) {
        for m in &mut p.members {
            let g = |k: &str| m.s(&format!("gtmPoolMbrStatus{k}"));
            if g("EnabledState") == "enabled" && g("AvailState") != "green" {
                let t = format!(
                    "member {} ({}) is {} ({})",
                    g("ServerName"),
                    g("VsName"),
                    g("AvailState"),
                    g("DetailReason")
                );
                m.msg(cx, OK, t);
            }
        }
    }
    cx.perf(perf(label, p.me.get("completeness").clone()).pct());
    html(cx, &info, &mut p.members, "gtmPoolMbr", "gtmPoolMbrStatus", "gtmPoolMbrStat")
}
