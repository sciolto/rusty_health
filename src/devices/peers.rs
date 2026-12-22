//! Neighbors and redundancy: BGP4-MIB, OSPF-MIB, VRRP-MIB, CISCO-HSRP-MIB
use crate::class;
use crate::item::{nop, Item};
use crate::plugin::{f2, out, perf, Cx};
use crate::plugin::{CRITICAL, OK, WARNING};
use crate::re;
use crate::snmpglue::Rows;
use crate::tc;
use std::collections::{BTreeMap, BTreeSet};

class!(SUB, "PeerSubsystem");
class!(PEER, "Peer", peer_finish, nop);
class!(NBR, "Neighbor", nbr_finish, nbr_check);
class!(NBR3, "V3Neighbor", nbr3_finish, nbr3_check);
class!(VRRP, "Group", vrrp_finish, vrrp_check);
class!(HSRP, "Group", hsrp_finish, hsrp_check);

/// Compares a list of names with the one of the last run.
pub fn watch(cx: &mut Cx, names: Vec<String>, state: &str, what: &str, label: &str, found_level: Option<usize>) {
    let mut me = Item::new(&SUB);
    let n = names.len();
    // the attribute names are part of the state file
    let (kl, kn) = match what {
        "vips" => ("vipNameList", "numOfVips"),
        w if w.ends_with("peers") => ("peerNameList", "numOfPeers"),
        _ => ("neighborNameList", "numOfNeighbors"),
    };
    me.set(kl, names);
    me.set(kn, n);
    if cx.opts.t("lookback").is_none() {
        cx.opts.set("lookback", Some("3600".into()));
    }
    if cx.opts.t("reset").is_some() {
        cx.reset_state(state);
    }
    me.valdiff_x(cx, state, &[kl, kn], true, 0);
    let l = |me: &Item, k: &str| -> Vec<String> { me.get(&format!("delta_{k}_{kl}")).list().iter().map(|v| v.str()).collect() };
    let (found, lost) = (l(&me, "found"), l(&me, "lost"));
    let mut problem = 0;
    if cx.opts.t("warning").is_some() || cx.opts.t("critical").is_some() {
        cx.set_default_th("", "");
        let before = n as i64 - found.len() as i64 + lost.len() as i64;
        let delta = n as i64 - before;
        let (v, t) = if cx.opts.get("units") == Some("%") {
            let p = if before != 0 { delta as f64 / before as f64 * 100.0 } else { 0.0 };
            (p, format!("{}%", f2(p)))
        } else {
            (delta as f64, delta.to_string())
        };
        problem = cx.check_default(v);
        me.msg(cx, problem, format!("{t} delta, before: {before}, now: {n}"));
        for (t, l) in [("found", &found), ("lost", &lost)] {
            if !l.is_empty() {
                me.msg(cx, OK, format!("{t}: {}", l.join(", ")));
            }
        }
    } else {
        if !found.is_empty() {
            let l = found_level.unwrap_or_else(|| cx.mitigate(WARNING));
            me.msg(cx, l, format!("{} new {what} ({})", found.len(), found.join(", ")));
            problem = 1;
        }
        if !lost.is_empty() {
            let names: Vec<String> = if what == "vips" { lost.iter().map(|v| with_host(v)).collect() } else { lost.clone() };
            me.msg(cx, CRITICAL, format!("{} {what} missing ({})", lost.len(), names.join(", ")));
            problem = 2;
        }
        me.msg(cx, OK, format!("found {n} {what}"));
    }
    me.valdiff_x(cx, state, &[kl, kn], true, if problem > 0 { 1 } else { 2 });
    cx.perf(perf(label, n));
}

/// Compares the names of the access points with the ones of the last run.
pub fn watch_access_points(cx: &mut Cx, names: Vec<String>) {
    let mut me = Item::new(&SUB);
    let n = names.len();
    if cx.opts.t("lookback").is_none() {
        cx.opts.set("lookback", Some("1800".into()));
    }
    let name = cx.obj_i("MIB-2-MIB", "sysName", "0").str();
    me.set("apNameList", names);
    me.set("numOfAPs", n);
    me.valdiff_x(cx, &name, &["apNameList", "numOfAPs"], true, 0);
    for (key, level, what) in [("found", WARNING, "new access points"), ("lost", CRITICAL, "access points missing")] {
        let l: Vec<String> = me.get(&format!("delta_{key}_apNameList")).list().iter().map(|v| v.str()).collect();
        if !l.is_empty() {
            cx.add(level, format!("{} {what} ({})", l.len(), l.join(", ")));
        }
    }
    cx.ok(format!("found {n} access points"));
    cx.perf(perf("num_aps", n));
}

/// Virtual servers often have their address in the name.
fn with_host(vip: &str) -> String {
    let host = re::caps(r"(\d+)[.\-_](\d+)[.\-_](\d+)[.\-_](\d+)", vip)
        .and_then(|c| super::f5::resolve(&format!("{}.{}.{}.{}", c[1], c[2], c[3], c[4])));
    host.map_or(vip.to_string(), |h| format!("{vip} ({h})"))
}

// ---------------------------------------------------------------- BGP

pub fn bgp_error(code: u32, sub: u32) -> Option<&'static str> {
    const E: &[(u32, &[&str])] = &[
        (0, &["No Error"]),
        (1, &["MESSAGE Header Error", "Connection Not Synchronized", "Bad Message Length", "Bad Message Type"]),
        (2, &[
            "OPEN Message Error", "Unsupported Version Number", "Bad Peer AS", "Bad BGP Identifier",
            "Unsupported Optional Parameter", "[Deprecated => see Appendix A]", "Unacceptable Hold Time",
        ]),
        (3, &[
            "UPDATE Message Error", "Malformed Attribute List", "Unrecognized Well-known Attribute",
            "Missing Well-known Attribute", "Attribute Flags Error", "Attribute Length Error", "Invalid ORIGIN Attribute",
            "[Deprecated => see Appendix A]", "Invalid NEXT_HOP Attribute", "Optional Attribute Error",
            "Invalid Network Field", "Malformed AS_PATH",
        ]),
        (4, &["Hold Timer Expired"]),
        (5, &["Finite State Machine Error"]),
        (6, &[
            "Cease", "Maximum Number of Prefixes Reached", "Administrative Shutdown", "Peer De-configured",
            "Administrative Reset", "Connection Rejected", "Other Configuration Change", "Connection Collision Resolution",
            "Out of Resources",
        ]),
    ];
    E.iter().find(|e| e.0 == code).and_then(|e| e.1.get(sub as usize)).copied()
}

/// "00 00" or-ed with the value, that's how the original treats it
pub fn last_error(raw: &str) -> String {
    let a = tc::bytes(raw);
    let b = b"00 00";
    let s: String =
        (0..a.len().max(b.len())).map(|i| (a.get(i).unwrap_or(&0) | b.get(i).unwrap_or(&0)) as char).collect();
    let (mut code, mut sub) = (0, 0);
    if let Some(c) = re::caps(r"([0-9a-f]+)\s+([0-9a-f]+)", &s.to_lowercase()) {
        code = u32::from_str_radix(&c[1], 16).unwrap_or(99);
        sub = u32::from_str_radix(&c[2], 16).unwrap_or(99);
    }
    bgp_error(code, sub).unwrap_or("").to_string()
}

/// Day of the year, hours, minutes and seconds
pub fn since(secs: f64) -> String {
    use chrono::{Datelike, Timelike};
    let t = chrono::DateTime::from_timestamp(secs as i64, 0).unwrap_or_default();
    format!("{}d, {}h, {}m, {}s", t.ordinal0(), t.hour(), t.minute(), t.second())
}

fn peer_finish(i: &mut Item, _: &mut Cx) {
    let e = last_error(&i.s("bgpPeerLastError"));
    i.set("bgpPeerLastError", e);
    i.set("bgpPeerFaulty", 0);
    let t = since(i.n("bgpPeerFsmEstablishedTime"));
    i.set("bgpPeerFsmEstablishedTime", t);
}

/// Attribute names of the different BGP MIBs
pub struct PeerKeys {
    pub addr: &'static str,
    pub remote_as: &'static str,
    pub state: &'static str,
    pub admin: &'static str,
    /// empty: the MIB has no time and no last error
    pub since: &'static str,
    pub error: &'static str,
    pub local: Option<&'static str>,
    /// admin status of a peer which was switched off
    pub down: &'static str,
}
const BGP4: PeerKeys = PeerKeys {
    addr: "bgpPeerRemoteAddr",
    remote_as: "bgpPeerRemoteAs",
    state: "bgpPeerState",
    admin: "bgpPeerAdminStatus",
    since: "bgpPeerFsmEstablishedTime",
    error: "bgpPeerLastError",
    local: None,
    down: "stop",
};

pub fn bgp(cx: &mut Cx) {
    cx.maxrep = 30;
    if re::is("device::bgp::peer::(list|count|watch)", &cx.mode) {
        cx.update_entry_cache(1, "BGP4-MIB", "bgpPeerTable", &["bgpPeerRemoteAddr"], None, None);
    }
    let rows = [
        "bgpPeerAdminStatus", "bgpPeerFsmEstablishedTime", "bgpPeerLastError", "bgpPeerRemoteAddr", "bgpPeerRemoteAs",
        "bgpPeerState",
    ];
    let l = cx.tab_x("BGP4-MIB", "bgpPeerTable", &PEER, &rows, &["bgpPeerRemoteAddr"], &|i, cx| {
        cx.filter_name(&i.s("bgpPeerRemoteAddr"))
    });
    check_peers(cx, l, &BGP4);
}

/// Is there a MIB (or a table of it)? Maybe the other vrf/context knows more.
pub fn implements_somewhere(cx: &mut Cx, mib: &str, table: &str) -> bool {
    if cx.implements_t(mib, table) {
        return true;
    }
    let first = ["community", "authprotocol", "authpassword", "privprotocol", "privpassword", "username", "contextengineid", "contextname"]
        .map(|k| (k, cx.opts.get(k).map(String::from)));
    if cx.secondary_session() {
        cx.implemented.clear();
        if cx.implements_t(mib, table) {
            return true;
        }
        first.into_iter().for_each(|(k, v)| cx.opts.set(k, v));
        cx.implemented.clear();
        cx.switch_session();
    }
    false
}

pub fn check_peers(cx: &mut Cx, mut l: Vec<Item>, k: &PeerKeys) {
    let mut me = Item::new(&SUB);
    me.info(cx, "checking bgp peers");
    if cx.m("peer::list") {
        l.sort_by_key(|i| i.s(k.addr));
        l.iter().for_each(|i| out(&format!("{}\n", i.s(k.addr))));
        cx.ok("have fun");
        return;
    } else if cx.m("peer::count") {
        me.info(cx, format!("found {} peers", l.len()));
        cx.set_default_th("1:", "1:");
        let lv = cx.check_default(l.len() as f64);
        me.add(cx, lv);
        cx.perf(perf("peers", l.len()));
        return;
    } else if cx.m("peer::watch") {
        let names = l.iter().map(|i| i.s(k.addr)).collect();
        return watch(cx, names, "bgppeerlist", "bgp peers", "num_peers", Some(WARNING));
    }
    if l.is_empty() {
        cx.unknown("no peers");
        return;
    }
    // Dell: the original shows every peer twice in this mode
    for _ in 0..if k.since.is_empty() && cx.m("prefix::count") { 2 } else { 1 } {
        l.iter_mut().for_each(|i| check_peer(i, cx, k));
    }
    if let Some(mut n2) = cx.o("name2") {
        cx.clear_ok();
        cx.msgs[CRITICAL].clear();
        if n2 == "_ALL_" {
            let all: BTreeSet<String> = l.iter().map(|i| i.s(k.remote_as)).collect();
            n2 = all.into_iter().collect::<Vec<_>>().join(",");
        }
        for a in n2.split(',') {
            let (num, name) = as_name(a);
            let label = name.unwrap_or(format!("AS{num}"));
            let p: Vec<&Item> = l.iter().filter(|i| i.is(k.remote_as, &num)).collect();
            if p.is_empty() {
                cx.add(CRITICAL, format!("found no peer for {label}"));
                continue;
            }
            let ok = p.iter().filter(|i| i.n("bgpPeerFaulty") == 0.0).count();
            let adm = p.iter().filter(|i| i.is(k.admin, k.down)).count();
            let av = 100.0 * ok as f64 / p.len() as f64;
            cx.set_default_th("100:", "50:");
            let but =
                if adm > 0 { format!(", but {adm} are admin down and counted as up!") } else { String::new() };
            let lv = cx.check_default(av);
            cx.add(lv, format!("{ok} from {} connections to {label} are up ({}%{but})", p.len(), f2(av)));
        }
    }
    if cx.opts.get("report") == Some("short") {
        cx.clear_ok();
        if cx.code() == OK {
            cx.ok("no problems");
        }
    }
}

/// 65001=provider
fn as_name(a: &str) -> (String, Option<String>) {
    match re::caps(r"(\d+)=(\w+)", a) {
        Some(c) => (c[1].clone(), Some(c[2].clone())),
        None => (a.to_string(), None),
    }
}

fn check_peer(i: &mut Item, cx: &mut Cx, k: &PeerKeys) {
    let asn = i.s(k.remote_as);
    let mut name = String::new();
    let mut important = true;
    if let Some(n2) = cx.o("name2") {
        important = false;
        for a in n2.split(',') {
            let (num, n) = as_name(a);
            name = n.map_or(String::new(), |n| format!(", {n}"));
            if num == "_ALL_" || crate::value::str_num(&num) == i.n(k.remote_as) {
                important = true;
            }
        }
    }
    let state = i.s(k.state);
    let t = format!("peer {} (AS{asn}{name}) state is {state}", i.s(k.addr));
    if state == "established" {
        let s = i.s(k.since);
        i.msg(cx, OK, if k.since.is_empty() { t } else { format!("{t} since {s}") });
    } else if i.is(k.admin, k.down) {
        let l = cx.mitigate(if important { WARNING } else { OK });
        i.msg(cx, l, format!("{t} (is admin down)"));
        i.set("bgpPeerFaulty", (important && cx.opts.get("mitigation") != Some("ok")) as i32);
    } else {
        let e = Some(i.s(k.error)).filter(|e| !e.is_empty() && e != "0").unwrap_or("no error".into());
        let local = k.local.map_or(String::new(), |l| format!(", local address: {}", i.s(l)));
        let t = if k.since.is_empty() { t } else { format!("{t} (last error: {e}{local})") };
        i.msg(cx, if important { CRITICAL } else { OK }, t);
        i.set("bgpPeerFaulty", important as i32);
    }
}

// ---------------------------------------------------------------- OSPF

fn nbr_finish(i: &mut Item, _: &mut Cx) {
    let n = i.any(&["ospfNbrIpAddr", "ospfNbrAddressLessIndex"]);
    i.set("name", n);
}
fn nbr3_finish(i: &mut Item, _: &mut Cx) {
    i.set("name", i.s("ospfv3NbrAddress"));
    let id: u32 = i.i(2).parse::<u64>().unwrap_or(0) as u32;
    i.set("ospfv3NbrRtrId", std::net::Ipv4Addr::from(id).to_string());
}
fn check_state(i: &mut Item, cx: &mut Cx, id: &str, st: &str) {
    let st = i.s(st);
    i.info(cx, format!("neighbor {} (Id {}) has status {st}", i.s("name"), i.s(id)));
    i.add(cx, if st == "full" || st == "twoWay" { OK } else { CRITICAL });
}
fn nbr_check(i: &mut Item, cx: &mut Cx) {
    check_state(i, cx, "ospfNbrRtrId", "ospfNbrState");
}
fn nbr3_check(i: &mut Item, cx: &mut Cx) {
    check_state(i, cx, "ospfv3NbrRtrId", "ospfv3NbrState");
}

pub fn ospf(cx: &mut Cx) {
    fn v2(cx: &mut Cx) -> Vec<Item> {
        cx.tab_f("OSPF-MIB", "ospfNbrTable", &NBR, &|i, cx| {
            cx.filter_name(&i.s("ospfNbrIpAddr")) && cx.filter_name2(&i.s("ospfNbrRtrId"))
        })
    }
    fn v3(cx: &mut Cx) -> Vec<Item> {
        cx.tab_f("OSPFV3-MIB", "ospfv3NbrTable", &NBR3, &|i, cx| {
            let a = i.s("ospfv3NbrAddress");
            cx.filter_name2(&i.s("ospfv3NbrRtrId")) && (cx.filter_name(&tc::compact_v6(&a)) || cx.filter_name(&a))
        })
    }
    let (mut l, mut l3) = (v2(cx), v3(cx));
    if cx.secondary_session() {
        cx.clear_table_cache("OSPF-MIB", "ospfNbrTable");
        cx.clear_table_cache("OSPFV3-MIB", "ospfv3NbrTable");
        l.extend(v2(cx));
        l3.extend(v3(cx));
        let mut seen = BTreeSet::new();
        l.retain(|i| seen.insert(i.s("name") + &i.s("ospfNbrRtrId") + &i.s("ospfNbrState")));
        seen.clear();
        l3.retain(|i| seen.insert(i.s("name") + &i.s("ospfv3NbrRtrId") + &i.s("ospfv3NbrState")));
    }
    if l.is_empty() && l3.is_empty() {
        cx.unknown("no neighbors found");
    }
    if cx.m("device::ospf::neighbor::list") {
        for i in &l {
            out(&format!("{} {} {}\n", i.s("name"), i.s("ospfNbrRtrId"), i.s("ospfNbrState")));
        }
        for i in &l3 {
            out(&format!("{} {} {}\n", i.s("name"), i.s("ospfv3NbrRtrId"), i.s("ospfv3NbrState")));
        }
        cx.ok("have fun");
    } else if cx.m("neighbor::watch") {
        let names = l3.iter().chain(&l).map(|i| i.s("name")).collect();
        watch(cx, names, "ospfneighborlist", "ospf neighbors", "num_neighbors", None);
    } else {
        l.iter_mut().chain(&mut l3).for_each(|i| i.check(cx));
    }
}

// ---------------------------------------------------------------- VRRP and HSRP

fn default_role(cx: &mut Cx, mode: &str, role: &str) {
    if cx.m(mode) && cx.opts.t("role").is_none() {
        cx.opts.set("role", Some(role.into()));
    }
}
fn role_ok(cx: &Cx, state: &str) -> bool {
    cx.opts.get("role").unwrap_or("").split(',').any(|r| r == state)
}

fn vrrp_finish(i: &mut Item, cx: &mut Cx) {
    i.set("name", format!("{}:{}", i.i(1), i.i(0)));
    default_role(cx, "device::vrrp::state", "master");
}

pub fn vrrp(cx: &mut Cx) {
    let mut ips: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for i in cx.table("VRRP-MIB", "vrrpAssoIpAddrTable", Rows::All, &[]) {
        let ip = i.idx.get(2..).unwrap_or(&[]).join(".");
        ips.entry(format!("{}.{}", i.i(0), i.i(1))).or_default().push(ip);
    }
    let raw = cx.table("VRRP-MIB", "vrrpOperTable", Rows::All, &[]);
    let mut l = cx.classed(raw, &VRRP, &|i, cx| cx.filter_name(&i.s("name")) && i.is("vrrpOperAdminState", "up"));
    let mut me = Item::new(&SUB);
    me.info(cx, "checking vrrp groups");
    if cx.m("device::vrrp::list") {
        for i in &l {
            let mut a = ips.get(&format!("{}.{}", i.i(0), i.i(1))).cloned().unwrap_or_default();
            a.sort();
            out(&format!(
                "name(grp:if)={} state={}/{} master={} ips={}\n",
                i.s("name"),
                i.s("vrrpOperState"),
                i.s("vrrpOperAdminState"),
                i.s("vrrpOperMasterIpAddr"),
                a.join(",")
            ));
        }
    } else if l.is_empty() {
        cx.unknown("no vrrp groups");
    } else {
        l.iter_mut().for_each(|i| i.check(cx));
    }
}

fn vrrp_check(i: &mut Item, cx: &mut Cx) {
    let (grp, ifx, st, master) = (i.i(1), i.i(0), i.s("vrrpOperState"), i.s("vrrpOperMasterIpAddr"));
    if cx.m("device::vrrp::state") {
        i.info(cx, format!("vrrp group {grp} (interface {ifx}) state is {st} (active router is {master})"));
        if role_ok(cx, &st) {
            i.ok(cx);
        } else {
            let r = cx.opts.get("role").unwrap_or("").to_string();
            i.msg(cx, CRITICAL, format!("state in group {grp} (interface {ifx}) is {st} instead of {r}"));
        }
    } else if cx.m("device::vrrp::failover") {
        i.info(cx, format!("vrrp group {grp}/{ifx}: active node is {master}"));
        let name = i.s("name");
        match cx.load_state(&name) {
            Some(s) => {
                let last = s.get("state").and_then(|s| s.as_str()).unwrap_or("").to_string();
                if last != st {
                    i.msg(cx, CRITICAL, format!("vrrp group {grp}/{ifx}: switched {last} --> {st}"));
                } else if last != "master" && last != "backup" {
                    i.msg(cx, CRITICAL, format!("vrrp group {grp}/{ifx}: in state {st}"));
                } else {
                    i.ok(cx);
                }
            }
            None => i.msg(cx, OK, "initializing...."),
        }
        let mut m = serde_json::Map::new();
        m.insert("state".into(), st.into());
        cx.save_state(&name, m);
    }
}

fn hsrp_finish(i: &mut Item, cx: &mut Cx) {
    i.set("name", format!("{}:{}", i.i(1), i.i(0)));
    default_role(cx, "device::hsrp::state", "active");
}

pub fn hsrp(cx: &mut Cx) {
    let mut l = cx.tab_f("CISCO-HSRP-MIB", "cHsrpGrpTable", &HSRP, &|i, cx| cx.filter_name(&i.s("name")));
    let mut me = Item::new(&SUB);
    me.info(cx, "checking hsrp groups");
    if cx.m("device::hsrp::list") {
        for i in &l {
            let g = |k: &str| i.s(&format!("cHsrpGrp{k}"));
            out(&format!("{} {} {} {}\n", i.s("name"), g("VirtualIpAddr"), g("ActiveRouter"), g("StandbyRouter")));
        }
    } else if l.is_empty() {
        cx.unknown("no hsrp groups");
    } else {
        l.iter_mut().for_each(|i| i.check(cx));
    }
}

fn hsrp_check(i: &mut Item, cx: &mut Cx) {
    let (grp, ifx, st) = (i.i(1), i.i(0), i.s("cHsrpGrpStandbyState"));
    let (active, standby) = (i.s("cHsrpGrpActiveRouter"), i.s("cHsrpGrpStandbyRouter"));
    if cx.m("device::hsrp::state") {
        let t = format!("hsrp group {grp} (interface {ifx}) state is {st} (active router is {active}, standby router is {standby})");
        i.info(cx, t);
        if !role_ok(cx, &st) {
            let r = cx.opts.get("role").unwrap_or("").to_string();
            i.msg(cx, CRITICAL, format!("state in group {grp} (interface {ifx}) is {st} instead of {r}"));
        } else if standby == "0.0.0.0" {
            let l = cx.mitigate(WARNING);
            i.msg(cx, l, format!("standby hsrp router missing in group {grp} (interface {ifx})"));
        } else {
            i.ok(cx);
        }
    } else if cx.m("device::hsrp::failover") {
        i.info(cx, format!("hsrp group {grp}/{ifx}: active node is {active}, standby node is {standby}"));
        let name = i.s("name");
        match cx.load_state(&name) {
            Some(s) => {
                let g = |k: &str| s.get(k).and_then(|s| s.as_str()).unwrap_or("").to_string();
                let (a, b) = (g("active"), g("standby"));
                if a != active {
                    i.msg(cx, CRITICAL, format!("hsrp group {grp}/{ifx}: active node {a} --> {active}"));
                }
                if b != standby {
                    i.msg(cx, WARNING, format!("hsrp group {grp}/{ifx}: standby node {b} --> {standby}"));
                }
                if a == active && b == standby {
                    i.ok(cx);
                }
            }
            None => i.msg(cx, OK, "initializing...."),
        }
        let mut m = serde_json::Map::new();
        m.insert("active".into(), active.into());
        m.insert("standby".into(), standby.into());
        cx.save_state(&name, m);
    }
}

