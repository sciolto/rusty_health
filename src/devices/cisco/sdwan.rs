//! SD-WAN: Viptela and its successors with CISCO-SDWAN-*-MIB
use super::ios::{self, usage};
use crate::class;
use crate::devices::generic::{no_such_mode, not_implemented};
use crate::item::{nop, Class, Item};
use crate::plugin::{d, f2, human, now, path, perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::snmpglue::{definition, Rows};
use crate::value::{str_num, Val};
use serde_json::{json, Map};
use std::collections::BTreeMap;

const VIPTELA: &str = "VIPTELA-OPER-SYSTEM";
const SDWAN: &str = "CISCO-SDWAN-OPER-SYSTEM-MIB";
const ROUTES: &str = "CISCO-SDWAN-APP-ROUTE-MIB";

class!(SUB, "SdwanSubsystem");
class!(SUMMARY, "ControlSummary", nop, summary_check);
class!(CONN, "ControlConnection", conn_finish, nop);
class!(ARSTAT, "ARStat", stat_finish, stat_check);
class!(PRSTAT, "PRStat", stat_finish, nop);

pub fn viptela(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        health(cx, VIPTELA)
    } else if cx.m("device::hardware::load") {
        load(cx, VIPTELA)
    } else if cx.m("device::hardware::memory") {
        memory(cx, VIPTELA)
    } else {
        no_such_mode(cx)
    }
}
pub fn sdwanmib(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        ios::environmental(cx);
        health(cx, SDWAN)
    } else if cx.m("device::hardware::load") {
        load(cx, SDWAN)
    } else if cx.m("device::hardware::memory") {
        memory(cx, SDWAN)
    } else {
        no_such_mode(cx)
    }
}

fn health(cx: &mut Cx, mib: &str) {
    let mut me = Item::new(&SUB);
    me.info(cx, "checking disks");
    let u = cx.obj(mib, "systemStatusDiskUse");
    me.info(cx, format!("disk is {}% full", f2(u.num())));
    cx.set_default_th(80, 90);
    let l = cx.check_default(u.num());
    me.add(cx, l);
    cx.perf(perf("disk_usage", u).pct());
    let descr = cx.obj(mib, "systemStatusSystemStateDescription").str();
    let state = cx.obj(mib, "systemStatusState").str();
    me.info(cx, format!("system state: {descr}"));
    let l = match state.as_str() {
        s if s.contains("green") => OK,
        "yellow" => WARNING,
        "red" => CRITICAL,
        _ => UNKNOWN,
    };
    me.add(cx, l);
}

fn load(cx: &mut Cx, mib: &str) {
    let mut me = Item::new(&SUB);
    let used = 100.0 - cx.obj(mib, "systemStatusCpuIdle").num();
    let mut avg = cx.obj(mib, "systemStatusMin5Avg");
    let (pct, w, c) = if mib == SDWAN {
        let n = cx.obj(mib, "systemStatusLinuxCpuCount").num();
        avg = (avg.num() / if n == 0.0 { 1.0 } else { n }).into();
        ("", 10, 20)
    } else {
        ("%", 80, 90)
    };
    me.info(cx, "checking cpu");
    me.info(cx, format!("cpu load(5m) is {}{pct}, current util is {}%", f2(avg.num()), f2(used)));
    let m = "cpu_5min_avg_load";
    cx.set_th(m, w, c);
    let l = cx.check_th(m, avg.num());
    me.add(cx, l);
    cx.perf(perf(m, avg).uom(pct));
    cx.perf(perf("cpu_usage", used).pct());
}

fn memory(cx: &mut Cx, mib: &str) {
    let mut me = Item::new(&SUB);
    let total = cx.obj(mib, "systemStatusMemTotal").num();
    let used = cx.obj(mib, "systemStatusMemUsed").num();
    let u = if total == 0.0 { 0.0 } else { used / total * 100.0 };
    me.info(cx, "checking memory");
    usage(cx, "memory usage", "memory_usage", u.into());
}

// ---------------------------------------------------------------- sdwan-* modes

pub fn sdwan(cx: &mut Cx, viptela: bool) {
    match cx.mode.as_str() {
        "device::sdwan::control::vedgecount" if viptela => summaries(cx),
        "device::sdwan::control::connections" | "device::sdwan::management::connections" => connections(cx, viptela),
        "device::sdwan::session::availability" if !viptela => availability(cx),
        "device::sdwan::route::quality" if !viptela => routes(cx),
        "device::sdwan::control::vsmartcount" if !viptela => count(cx, "controlSummaryVsmartCounts", "Vsmart"),
        "device::sdwan::control::vmanagecount" if !viptela => count(cx, "controlSummaryVmanageCounts", "Vmanage"),
        _ => not_implemented(cx),
    }
}

fn availability(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, "CISCO-SDWAN-BFD-MIB", "bfdSummaryBfdSessionsTotal bfdSummaryBfdSessionsUp");
    let (all, up) = (me.n("bfdSummaryBfdSessionsTotal"), me.n("bfdSummaryBfdSessionsUp"));
    let pct = if all == 0.0 { 0.0 } else { up / all * 100.0 };
    me.info(cx, format!("{} of {} sessions are up ({}%)", d(up), d(all), f2(pct)));
    let m = "session_availability";
    cx.set_th(m, "100:", "50:");
    let l = cx.check_th(m, pct);
    me.add(cx, l);
    cx.perf(perf(m, pct).pct());
}

fn count(cx: &mut Cx, sym: &str, what: &str) {
    let v = cx.obj("CISCO-SDWAN-SECURITY-MIB", sym);
    if !v.defined() {
        cx.unknown(format!("{sym} not found"));
        return;
    }
    let mut me = Item::new(&SUB);
    me.info(cx, format!("{} {what}Counts", d(v.num())));
    let m = format!("{}_counts", what.to_lowercase());
    cx.set_th(&m, ":0", ":0");
    let l = cx.check_th(&m, v.num());
    me.add(cx, l);
    cx.perf(perf(m, v));
}

fn conn_finish(i: &mut Item, _: &mut Cx) {
    i.set("controlConnectionsPeerType", definition("CISCO-SDWAN-SECURITY-MIB", "PersonalityEnumOper", &i.i(1)));
}
fn connections(cx: &mut Cx, viptela: bool) {
    let mib = if viptela { "VIPTELA-SECURITY" } else { "CISCO-SDWAN-SECURITY-MIB" };
    let rows =
        ["controlConnectionsPeerType", "controlConnectionsSystemIp", "controlConnectionsLocalColor", "controlConnectionsState"];
    let l = cx.tab_r(mib, "controlConnectionsTable", &CONN, &rows);
    if l.is_empty() {
        cx.unknown("did not find any control connections");
        return;
    }
    let up = |l: &[&Item]| l.iter().filter(|i| i.is(rows[3], "up")).count();
    let of = |t: &str| -> Vec<&Item> { l.iter().filter(|i| i.is(rows[0], t)).collect() };
    if cx.m("management::connections") {
        let v = of("vmanage");
        if v.is_empty() {
            cx.unknown("no control connections of type vmanage were found");
        } else if up(&v) == 0 {
            cx.add(CRITICAL, "none of the vmanage control connections is up");
        } else {
            cx.ok(format!("{} of {} vmanage control connections are up", up(&v), v.len()));
        }
        return;
    }
    let all: Vec<&Item> = l.iter().collect();
    let (n, u) = (all.len(), up(&all));
    if n > u {
        cx.add(WARNING, format!("only {u} of {n} control connections are up"));
    } else {
        cx.ok(format!("{u} of {n} control connections are up"));
    }
    let mut colors: BTreeMap<String, Vec<&Item>> = BTreeMap::new();
    for i in of("vsmart") {
        colors.entry(i.s(rows[2])).or_default().push(i);
    }
    for (color, l) in colors {
        let (n, u) = (l.len(), up(&l));
        if n - u >= 2 {
            cx.add(CRITICAL, format!("only {u} of {n} {color}/vsmart control connections are up"));
        }
    }
}

// ---- number of vedges, compared with the history

fn summaries(cx: &mut Cx) {
    if cx.opts.t("lookback").is_none() {
        cx.opts.set("lookback", Some("168".into()));
    }
    let mut l = cx.tab_f("VIPTELA-SECURITY", "controlSummaryTable", &SUMMARY, &|i, cx| cx.filter_name(&i.flat()));
    if l.is_empty() {
        let m = cx.mitigate(UNKNOWN);
        cx.add(m, "this device does not have controlSummary entries");
    }
    l.iter_mut().for_each(|i| i.check(cx));
}
fn summary_check(i: &mut Item, cx: &mut Cx) {
    let n = i.flat();
    if !i.defined("controlSummaryVedgeCounts") {
        let m = cx.mitigate(UNKNOWN);
        i.msg(cx, m, format!("control summary #{n} does not have controlSummaryVedgeCounts"));
        return;
    }
    let v = i.n("controlSummaryVedgeCounts");
    let hours = str_num(cx.opts.get("lookback").unwrap_or("0"));
    let state = format!("csvedgecount_{n}");
    const KEY: &str = "values_with_timestamps";
    let mut old: Vec<(f64, f64)> = cx
        .load_state(&state)
        .and_then(|m| m.get(KEY).and_then(|l| l.as_array().cloned()))
        .unwrap_or_default()
        .iter()
        .map(|e| (Val::from_json(&e["time"]).num(), Val::from_json(&e["value"]).num()))
        .collect();
    let first = old.iter().position(|e| e.0 >= now() as f64 - 3600.0 * hours).unwrap_or(old.len());
    old.drain(..first);
    let cnt = old.len() as f64;
    let mean = if cnt > 0.0 { old.iter().map(|e| e.1).sum::<f64>() / cnt } else { 0.0 };
    let dev: f64 = old.iter().map(|e| (e.1 - mean).powi(2)).sum();
    let std_dev = if cnt > 1.0 { (dev / (cnt - 1.0)).sqrt() } else { 0.0 };
    let z = if std_dev > 0.0 { (v - mean) / std_dev } else { 0.0 };
    old.push((now() as f64, v));
    let l: Vec<_> = old.iter().map(|e| json!({"time": e.0 as i64, "value": Val::from(e.1).to_json()})).collect();
    let mut m = Map::new();
    m.insert(KEY.into(), l.into());
    cx.save_state(&state, m);
    // the most frequent check interval
    let mut buckets: BTreeMap<i64, usize> = BTreeMap::new();
    for w in old.windows(2) {
        *buckets.entry(((w[1].0 - w[0].0) / 10.0) as i64 * 10).or_default() += 1;
    }
    let most = buckets.values().max().copied().unwrap_or(0);
    let interval = buckets.iter().find(|b| *b.1 == most).map_or(0, |b| *b.0);
    let range = interval as f64 * cnt;
    if range <= 3600.0 * hours / 2.0 {
        i.info(cx, format!("no sufficient data collected for #{n} in the last {}", human(range)));
        return i.ok(cx);
    }
    i.info(
        cx,
        format!(
            "index {n} last measurement {} has a z-score of {}. mean is {} based on {cnt} measurements. std_dev is {}",
            d(v),
            f2(z),
            f2(mean),
            f2(std_dev)
        ),
    );
    let m = format!("z_score_{n}");
    cx.set_th(&m, "-2:2", "-3:3");
    let l = cx.check_th(&m, z);
    i.add(cx, l);
    cx.perf(perf(m, z));
    cx.perf(perf(format!("mean_{n}"), mean));
    cx.perf(perf(format!("std_dev_{n}"), std_dev));
}

// ---- quality of routes

const SAME: [&str; 5] = [
    "appRouteStatisticsSrcIp", "appRouteStatisticsSrcPort", "appRouteStatisticsDstIp", "appRouteStatisticsDstPort",
    "appRouteStatisticsProto",
];

fn stat_finish(i: &mut Item, _: &mut Cx) {
    let (len, sep) = match i.i(0).as_str() {
        "4" => (4, "."),
        "6" => (16, ":"),
        _ => return,
    };
    let ip = |i: &Item, from: usize| (from..from + len).map(|n| i.i(n)).collect::<Vec<_>>().join(sep);
    let (src, dst) = (ip(i, 1), ip(i, len + 2));
    let p = 2 * len + 2;
    i.set(SAME[0], src);
    i.set(SAME[2], dst);
    i.set(SAME[1], i.i(p));
    i.set(SAME[3], i.i(p + 1));
    i.set(SAME[4], definition(ROUTES, "appRouteStatisticsProto", &i.i(p + 2)));
}

/// Rows where the destination matches --name and the color --name2
fn stats(cx: &mut Cx, table: &str, key: &[&str; 2], class: &'static Class) -> Vec<Item> {
    cx.update_entry_cache(0, ROUTES, table, key, None, Some(class));
    let mut idx = vec![];
    if cx.opts.t("name").is_some() {
        for (k, i) in cx.cache_entries(ROUTES, table, key) {
            let g = |n: usize| k.get(n).cloned().unwrap_or_default();
            if cx.filter_name(&g(0)) && (key[1] != "appRouteStatisticsLocalColor" || cx.filter_name2(&g(1))) {
                idx.push(i);
            }
        }
        if idx.is_empty() {
            return vec![];
        }
    }
    let raw = cx.table(ROUTES, table, Rows::List(idx), &[]);
    cx.classed(raw, class, &|_, _| true)
}

fn routes(cx: &mut Cx) {
    let mut l =
        stats(cx, "appRouteStatisticsTable", &["appRouteStatisticsDstIp", "appRouteStatisticsLocalColor"], &ARSTAT);
    let (table, key) =
        ("appRouteStatisticsAppProbeClassTable", ["appRouteStatisticsDstIp", "appRouteStatisticsAppProbeClassName"]);
    let probes = stats(cx, table, &key, &PRSTAT);
    if probes.is_empty() && !l.is_empty() {
        let _ = std::fs::remove_file(path(&cx.entry_cache_file(ROUTES, table, &key.join("#"))));
        cx.unknown(format!("{table} is not available/readable"));
        return;
    }
    if l.is_empty() {
        let f: Vec<String> = [("name", "dst ip"), ("name2", "local color")]
            .iter()
            .filter_map(|(o, t)| cx.opts.t(o).map(|v| format!("{t} {v}")))
            .collect();
        cx.unknown(format!("no routes were found{}", if f.is_empty() { String::new() } else { format!(" ({})", f.join(",")) }));
        return;
    }
    for i in &mut l {
        let id = SAME.map(|k| i.s(k));
        for p in probes.iter().filter(|p| SAME.map(|k| p.s(k)) == id) {
            i.copy_from(p);
        }
        i.failed = Some(OK);
        i.check(cx);
    }
    let (n, broken) = (l.len(), l.iter().filter(|i| i.failed != Some(OK)).count());
    let pct = 100.0 * broken as f64 / n as f64;
    let m = "broken_routes_pct";
    cx.set_th(m, 100, 100);
    let (w, c) = cx.get_th(m);
    let is100 = |t: Option<String>| str_num(&t.unwrap_or_default()) == 100.0;
    if !is100(w) || !is100(c) {
        // redundant routes, a single broken one is not that bad
        let l = cx.check_th(m, pct);
        let (code, text) = (cx.code(), cx.message(", "));
        cx.msgs.iter_mut().for_each(|m| m.clear());
        if code != OK {
            cx.ok(format!("{broken} out of {n} routes are broken"));
        }
        cx.add(l, text);
        cx.perf(perf(m, pct).pct());
    }
    if cx.verbose() >= 2 {
        l.iter().for_each(|i| i.dump());
    }
}

fn stat_check(i: &mut Item, cx: &mut Cx) {
    let proto = i.s(SAME[4]);
    let color = i.s("appRouteStatisticsLocalColor");
    let name = format!("{proto}_{color}_{}", i.s(SAME[2])).to_lowercase();
    let g = |i: &Item, k: &str| i.get(&format!("appRouteStatisticsAppProbeClassMean{k}")).clone();
    let (jit, lat, loss) = (g(i, "Jitter"), g(i, "Latency"), g(i, "Loss"));
    let t = format!(
        "{proto} route {}->{} jitter={},latency={},loss={},lcolor={color},rcolor={}",
        i.s(SAME[0]),
        i.s(SAME[2]),
        d(jit.num()),
        d(lat.num()),
        d(loss.num()),
        i.s("appRouteStatisticsRemoteColor")
    );
    i.info(cx, t);
    let all = [("loss", loss, 1, 4), ("latency", lat, 40, 80), ("jitter", jit, 50, 100)];
    let mut worst = OK;
    for (k, v, w, c) in &all {
        let m = format!("{name}_{k}");
        cx.set_th(&m, *w, *c);
        let l = cx.check_th(&m, v.num());
        if l != OK {
            i.annotate(cx, &format!("{k} too high"));
        }
        worst = worst.max(l);
    }
    i.add(cx, worst);
    for (k, v, _, _) in all {
        cx.perf(perf(format!("{name}_{k}"), v));
    }
}
