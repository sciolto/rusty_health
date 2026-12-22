//! IPSec tunnels and remote access sessions
use crate::class;
use crate::item::{Item, TABLEITEM};
use crate::mib;
use crate::plugin::{d, human, perf, Cx};
use crate::plugin::{CRITICAL, OK};
use crate::re;
use crate::snmpglue::Filter;
use crate::tc::unhex_ip;
use crate::value::{fmt_num, str_num, Val};
use serde_json::Map;

const M: &str = "CISCO-IPSEC-FLOW-MONITOR-MIB";

class!(SUB, "VpnSubsystem");
class!(TUNNEL, "cikeTunnel", tunnel_finish, tunnel_check);
class!(IKEFAIL, "cikeFail", ikefail_finish, ikefail_check);
class!(SECFAIL, "cipSecFail", secfail_finish, secfail_check);

/// Index of the first row in a table of failures
fn first_index(cx: &mut Cx, sym: &str) -> f64 {
    let Some(oid) = mib::load(M).and_then(|m| m.syms.get(sym).cloned()) else { return -1.0 };
    match cx.raw_next(&oid) {
        Some((o, _)) => o.strip_prefix(&oid).filter(|r| r.is_empty() || r.starts_with('.')).map_or(-1.0, |r| {
            str_num(r.trim_start_matches('.'))
        }),
        None => 0.0,
    }
}

pub fn tunnels(cx: &mut Cx) {
    if cx.opts.t("lookback").is_none() {
        cx.opts.set("lookback", Some("1800".into()));
    }
    let mut me = Item::new(&SUB);
    let counters =
        ["cikeGlobalActiveTunnels", "cikeGlobalPreviousTunnels", "cipSecGlobalActiveTunnels", "cipSecGlobalPreviousTunnels"];
    me.objs(cx, M, "cipSecFailTableSize");
    me.objs(cx, M, &counters.join(" "));
    me.valdiff(cx, "ipsec_flow_tunnels", &counters);
    let changed = counters.iter().any(|c| me.t(&format!("delta_{c}")));
    let rows = ["cikeTunLocalAddr", "cikeTunLocalName", "cikeTunRemoteAddr", "cikeTunRemoteName", "cikeTunStatus"];
    let key = ["cikeTunRemoteAddr"];
    let raw = cx.table_with_cache(M, "cikeTunnelTable", &key, &rows, changed as i32, None, Some(&TUNNEL));
    let raw = raw.into_iter().filter(|t| t.t("cikeTunLocalAddr")).collect();
    let mut l = cx.classed(raw, &TUNNEL, &|_, _| true);

    // the tables of failures can be very long, read them only if there is something new
    let (ike, sec) = (first_index(cx, "cikeFailReason"), first_index(cx, "cipSecFailReason"));
    let (kike, ksec) = ("first_cikeFailReason_index", "first_cipSecFailReason_index");
    let last = cx.load_state("cipcikefailindices").unwrap_or_default();
    let mut m = Map::new();
    m.insert(kike.into(), ike.into());
    m.insert(ksec.into(), sec.into());
    cx.save_state("cipcikefailindices", m);
    let size = me.n("cipSecFailTableSize");
    let retention = |k: &str, now: f64| {
        let old = last.get(k).map_or(-1.0, |v| Val::from_json(v).num());
        if now != old || now >= 0.0 && now <= size { 1 } else { 3600 }
    };
    let recent = |i: &Item, cx: &Cx, a: &str, t: &str| {
        cx.filter_name(&i.s(a)) && i.n(t) < str_num(cx.opts.get("lookback").unwrap_or("0"))
    };
    let r = retention(kike, ike);
    let mut fails = cached(cx, "cikeFailTable", &IKEFAIL, r, &|i, cx| recent(i, cx, "cikeFailRemoteAddr", "cikeFailTimeAgo"));
    let r = retention(ksec, sec);
    fails.extend(cached(cx, "cipSecFailTable", &SECFAIL, r, &|i, cx| {
        recent(i, cx, "cipSecFailPktDstAddr", "cipSecFailTimeAgo")
    }));

    if l.is_empty() {
        match cx.o("name") {
            Some(n) if !cx.regexp() => cx.add(CRITICAL, format!("tunnel to {n} does not exist")),
            _ => cx.unknown("no tunnels found"),
        }
    } else {
        l.iter_mut().chain(&mut fails).for_each(|i| i.check(cx));
    }
    if cx.verbose() >= 2 {
        me.dump();
        l.iter().chain(&fails).for_each(|i| i.dump());
    }
}

fn cached(cx: &mut Cx, table: &str, class: &'static crate::item::Class, retention: i64, f: Filter) -> Vec<Item> {
    let hits = cx.preload_tables(M, &[table], retention);
    cx.tab(M, table, &TABLEITEM);
    cx.store_tables(M, &[table], &hits);
    cx.tab_f(M, table, class, f)
}

fn tunnel_finish(i: &mut Item, _: &mut Cx) {
    for k in ["cikeTunLocalAddr", "cikeTunRemoteAddr"] {
        i.set(k, unhex_ip(&i.s(k)));
    }
}
fn tunnel_check(i: &mut Item, cx: &mut Cx) {
    let end = |e: &str| {
        let n = format!("cikeTun{e}Name");
        i.s(&format!("cikeTun{e}Addr")) + &if i.t(&n) { format!(" ({})", i.s(&n)) } else { String::new() }
    };
    let st = i.s("cikeTunStatus");
    let t = format!("tunnel {}->{} is {st}", end("Local"), end("Remote"));
    i.info(cx, t);
    i.add(cx, if st == "active" { OK } else { CRITICAL });
}

fn ikefail_finish(i: &mut Item, cx: &mut Cx) {
    let ago = cx.ago_sysuptime(i.n("cikeFailTime"));
    i.set("cikeFailTimeAgo", ago);
    for e in ["Local", "Remote"] {
        let (a, v) = (format!("cikeFail{e}Addr"), i.s(&format!("cikeFail{e}Value")));
        let ip = if i.t(&a) {
            unhex_ip(&i.s(&a))
        } else {
            re::caps(r"^\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*$", &v).map_or("unknown".into(), |_| v)
        };
        i.set(&a, ip);
    }
    i.or_set("cikeFailRemoteValue", "unknown");
}
fn ikefail_check(i: &mut Item, cx: &mut Cx) {
    let t = format!(
        "{} phase1 failure {}->{} {} ago",
        i.s("cikeFailReason"),
        i.s("cikeFailLocalValue"),
        i.s("cikeFailRemoteValue"),
        human(i.n("cikeFailTimeAgo"))
    );
    i.info(cx, t);
    let l = cx.mitigate(CRITICAL);
    i.add(cx, l);
}

fn secfail_finish(i: &mut Item, cx: &mut Cx) {
    for k in ["cipSecFailPktDstAddr", "cipSecFailPktSrcAddr"] {
        let ip = if i.t(k) { unhex_ip(&i.s(k)) } else { "unknown".into() };
        i.set(k, ip);
    }
    // the original never looks at cipSecFailTime because of a typo, which means
    // that every failure is as old as the uptime
    let ago = cx.ago_sysuptime(0.0);
    i.set("cipSecFailTimeAgo", ago);
}
fn secfail_check(i: &mut Item, cx: &mut Cx) {
    let reason = i.s("cipSecFailReason");
    let t = format!(
        "{reason} phase2 failure {}->{} {} ago",
        i.s("cipSecFailPktSrcAddr"),
        i.s("cipSecFailPktDstAddr"),
        human(i.n("cipSecFailTimeAgo"))
    );
    i.info(cx, t);
    if reason != "other" {
        let l = cx.mitigate(CRITICAL);
        i.add(cx, l);
    }
}

// ---------------------------------------------------------------- CISCO-REMOTE-ACCESS-MONITOR-MIB

pub fn sessions(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(
        cx,
        "CISCO-REMOTE-ACCESS-MONITOR-MIB",
        "crasNumUsers crasMaxUsersSupportable crasNumGroups crasMaxGroupsSupportable crasNumSessions crasThrMaxSessions \
         crasMaxSessionsSupportable crasGlobalBwUsage crasNumDeclinedSessions crasThrMaxFailedAuths crasNumTotalFailures \
         crasIPSecNumSessions crasIPSecCumulateSessions",
    );
    let (limit, max) = (me.n("crasThrMaxSessions"), me.n("crasMaxSessionsSupportable"));
    if limit != 0.0 && limit > me.n("crasNumSessions") {
        // yes, this is what the original does
        me.info(cx, format!("session limit of {} has been reached", d(limit)));
        me.critical(cx);
    }
    let session_limit = if limit != 0.0 && max != 0.0 { 100.0 * limit / max } else { 80.0 };
    for (what, metric, num, max, th) in [
        ("sessions", "session_usage", "crasNumSessions", "crasMaxSessionsSupportable", session_limit),
        ("users", "users_usage", "crasNumUsers", "crasMaxUsersSupportable", 80.0),
        ("groups", "groups_usage", "crasNumGroups", "crasMaxGroupsSupportable", 80.0),
    ] {
        let (n, m) = (me.n(num), me.n(max));
        let pct = if m != 0.0 { 100.0 * n / m } else { 0.0 };
        let of = if m != 0.0 { format!(" (of {})", d(m)) } else { String::new() };
        me.info(cx, format!("{} {what}{of}", d(n)));
        cx.set_th(metric, th, th);
        let l = cx.check_th(metric, pct);
        me.add(cx, l);
        cx.perf(perf(metric, pct).pct().places(2));
    }
    me.valdiff(cx, "crasNumTotalFailures", &["crasNumTotalFailures"]);
    let dt = me.n("delta_timestamp");
    let rate = if dt != 0.0 { me.n("delta_crasNumTotalFailures") / dt } else { 0.0 };
    // %.2s, not a typo of mine
    me.info(cx, format!("failure rate {}/s", fmt_num(rate).chars().take(2).collect::<String>()));
    cx.set_th("failure_rate", 0.1, 0.5);
    let l = cx.check_th("failure_rate", rate);
    me.add(cx, l);
    cx.perf(perf("failure_rate", rate).places(2));
    me.valdiff(cx, "crasIPSecCumulateSessions", &["crasIPSecCumulateSessions"]);
    let m = "sessions_per_sec";
    cx.set_th(m, -1, -1);
    let (w, c) = cx.get_th(m);
    let (w, c) = (w.unwrap_or_default(), c.unwrap_or_default());
    if w != "-1" || c != "-1" {
        let f = |t: String| if t == "-1" { "0:".to_string() } else { t };
        cx.set_opt_th(m, Some(f(w)), Some(f(c)));
        let v = me.get("crasIPSecCumulateSessions_per_sec").clone();
        me.info(cx, format!("total connections incrrease rate is {:.5}/s", v.num()));
        let l = cx.check_th(m, v.num());
        me.add(cx, l);
        cx.perf(perf(m, v).places(4));
    }
}
