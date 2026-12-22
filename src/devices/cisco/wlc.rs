//! Wireless LAN controllers
use super::ios::{self, usage};
use crate::class;
use crate::item::{Item, TABLEITEM};
use crate::plugin::{now, out, perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::snmpglue::Rows;
use serde_json::{json, Map};
use std::collections::BTreeMap;

const SW: &str = "AIRESPACE-SWITCHING-MIB";
const WL: &str = "AIRESPACE-WIRELESS-MIB";

class!(SUB, "Subsystem");
class!(AP, "AP", ap_finish, ap_check);
class!(STATION, "MobileStation");

pub fn init(cx: &mut Cx) {
    let switching = cx.implements(SW);
    if cx.m("device::hardware::health") {
        if switching && cx.obj(SW, "agentSwitchInfoPowerSupply1Present").truthy() {
            environmental(cx)
        } else {
            ios::environmental(cx)
        }
    } else if cx.m("device::hardware::load") {
        let u = cx.obj(SW, "agentCurrentCPUUtilization");
        if switching && u.defined() {
            usage(cx, "cpu usage", "cpu_usage", u)
        } else {
            ios::cpu(cx)
        }
    } else if cx.m("device::hardware::memory") {
        let total = cx.obj(SW, "agentTotalMemory");
        if switching && total.truthy() {
            let free = cx.obj(SW, "agentFreeMemory");
            let u = if free.truthy() { (total.num() - free.num()) / total.num() * 100.0 } else { 100.0 };
            usage(cx, "memory usage", "memory_usage", u.into())
        } else {
            ios::mem(cx)
        }
    } else if cx.m("device::wlan") {
        wlan(cx)
    } else if cx.m("device::ha::") {
        ha(cx)
    } else {
        crate::devices::generic::no_such_mode(cx)
    }
}

pub fn pretty_sysdesc(cx: &mut Cx) -> Option<String> {
    let d = cx.obj(SW, "agentInventorySysDescription");
    let m = cx.obj(SW, "agentInventoryMachineModel");
    (d.truthy() && m.truthy()).then(|| format!("{} {}", d.str(), m.str()))
}

fn environmental(cx: &mut Cx) {
    let mut g = |m: &str, k: &str| cx.obj_i(m, k, "0");
    let ps: Vec<(bool, bool)> = (1..=2)
        .map(|n| {
            let mut is = |k: &str| g(SW, &format!("agentSwitchInfoPowerSupply{n}{k}")).str() == "true";
            (is("Present"), is("Operational"))
        })
        .collect();
    let env = g(WL, "bsnOperatingTemperatureEnvironment").str();
    let temp = g(WL, "bsnSensorTemperature");
    let low = g(WL, "bsnTemperatureAlarmLowLimit").str();
    let high = g(WL, "bsnTemperatureAlarmHighLimit").str();
    let mut t = format!("temperature is {:.2}C ({env} env {low}-{high})", temp.num());
    let range = format!("{low}:{high}");
    cx.set_default_th(range.as_str(), range.as_str());
    let l = cx.check_default(temp.num());
    cx.add(l, t.clone());
    cx.perf(perf("temperature", temp));
    for (n, (present, operational)) in ps.iter().enumerate() {
        let not = |b: bool| if b { "" } else { "not " };
        if *present && !operational {
            cx.add(WARNING, format!("Powersupply {} is not operational", n + 1));
        }
        t += &format!(", PS{} is {}present and {}operational", n + 1, not(*present), not(*operational));
    }
    Item::new(&SUB).info(cx, t);
}

/// There are two versions of this mib with different oids
fn ha_mib(cx: &mut Cx) -> &'static str {
    if cx.implements("CISCO-LWAPP-HA-MIB::2017") { "CISCO-LWAPP-HA-MIB::2017" } else { "CISCO-LWAPP-HA-MIB::2012" }
}

fn ha(cx: &mut Cx) {
    let mib = ha_mib(cx);
    let mut me = Item::new(&SUB);
    if cx.m("device::ha::status") {
        me.objs(cx, mib, "cLHaPrimaryUnit cLHaNetworkFailOver cLHaBulkSyncStatus cLHaPeerHotStandbyEvent");
    }
    me.info(cx, "checking ha config");
    if !cx.m("device::ha::status") {
        return;
    }
    if me.is("cLHaNetworkFailOver", "true") {
        let unit = if me.is("cLHaPrimaryUnit", "false") { "secondary" } else { "primary" };
        let st = me.s("cLHaBulkSyncStatus");
        me.info(cx, format!("this is a {unit} unit in a failover setup, bulk sync status is {st}"));
        me.ok(cx);
        if st != "Complete" {
            me.warning(cx);
        }
    } else if me.defined("cLHaPeerHotStandbyEvent") {
        let st = me.s("cLHaPeerHotStandbyEvent");
        me.info(cx, format!("this is a unit in a failover setup, peer status is {st}"));
        me.add(cx, if st == "up" { OK } else { WARNING });
    } else {
        let l = cx.mitigate(CRITICAL);
        me.msg(cx, l, "ha failover is not configured");
    }
}

fn ap_finish(i: &mut Item, _: &mut Cx) {
    let mac: Vec<String> = i.idx.iter().map(|o| format!("{:02X}", o.parse::<u64>().unwrap_or(0))).collect();
    i.set("bsnAPDot3MacAddress", mac.join(":"));
    if !i.t("bsnAPName") {
        i.set("bsnAPName", format!("UNNAMED_{}", i.flat()));
    }
}
fn ap_check(i: &mut Item, cx: &mut Cx) {
    let (adm, op) = (i.s("bsnAPAdminStatus"), i.s("bsnAPOperationStatus"));
    let t = format!(
        "access point {} is {adm}/{op} ({} interfaces with {} clients)",
        i.s("bsnAPName"),
        i.d("NumOfInterfaces"),
        i.d("NumOfClients")
    );
    i.info(cx, t);
    if cx.m("device::wlan::aps::status") {
        let l = match op.as_str() {
            _ if adm == "disable" => OK,
            "disassociating" => CRITICAL,
            "downloading" => WARNING,
            "associated" => OK,
            _ => UNKNOWN,
        };
        i.add(cx, l);
    }
}

fn clients(cx: &mut Cx) {
    let rows = ["bsnMobileStationSsid", "bsnMobileStationMacAddress"];
    let l = cx.tab_x(WL, "bsnMobileStationTable", &STATION, &rows, &[], &|i, cx| {
        cx.filter_name(&i.s("bsnMobileStationSsid"))
    });
    let mut n: BTreeMap<String, i64> = BTreeMap::new();
    for i in l.iter().filter(|i| i.t("bsnMobileStationSsid")) {
        *n.entry(i.s("bsnMobileStationSsid")).or_default() += 1;
    }
    Item::new(&SUB).info(cx, "checking access points");
    for (ssid, n) in n {
        let m = format!("{ssid}_clients");
        cx.set_th(&m, "0:", ":0");
        let l = cx.check_th(&m, n as f64);
        cx.add(l, format!("SSID {ssid} has {n} clients"));
        cx.perf(perf(m, n));
    }
}

pub fn wlan(cx: &mut Cx) {
    if cx.m("device::wlan::aps::clients") {
        return clients(cx);
    }
    let key = ["bsnAPName"];
    let list = cx.m("device::wlan::aps::list");
    let mut me = Item::new(&SUB);
    let mut neighbors = vec![];
    let mut aps;
    if list {
        aps = cx.tab_x(WL, "bsnAPTable", &AP, &key, &key, &|_, _| true);
    } else {
        let mib = ha_mib(cx);
        me.objs(cx, mib, "cLHaPrimaryUnit cLHaNetworkFailOver");
        let rows = ["clcCdpApCacheApName", "clcCdpApCacheNeighName", "clcCdpApCacheNeighInterface"];
        neighbors = cx.tab_x("CISCO-LWAPP-CDP-MIB", "clcCdpApCacheTable", &TABLEITEM, &rows, &rows[..1], &|_, _| true);
        let rows = ["bsnAPName", "bsnAPDot3MacAddress", "bsnAPAdminStatus", "bsnAPOperationStatus"];
        aps = cx.tab_x(WL, "bsnAPTable", &AP, &rows, &key, &|_, _| true);
        if cx.opts.t("name").is_some() && aps.is_empty() {
            // maybe it is a new one
            cx.clear_table_cache(WL, "bsnAPTable");
            cx.update_entry_cache(1, WL, "bsnAPTable", &key, Some(now()), None);
            aps = cx.tab_x(WL, "bsnAPTable", &AP, &rows, &key, &|_, _| true);
        }
        interfaces(cx, &mut aps);
    }
    let known = if cx.opts.get("report") == Some("long") && cx.m("device::wlan::aps::watch") {
        remember_neighbors(cx, &aps, &neighbors)
    } else {
        Map::new()
    };
    me.info(cx, "checking access points");
    let n = aps.len();
    if n == 0 {
        if !me.is("cLHaNetworkFailOver", "true") {
            cx.unknown("no access points found");
        } else if me.is("cLHaPrimaryUnit", "false") {
            cx.ok("no access points found, this is a secondary unit in a failover setup");
        } else {
            cx.unknown("no access points found, this is a primary unit in a failover setup");
        }
        return;
    }
    if list {
        aps.iter().for_each(|a| out(&format!("{}\n", a.s("bsnAPName"))));
        return;
    }
    aps.iter_mut().for_each(|a| a.check(cx));
    if cx.m("device::wlan::aps::watch") {
        if cx.opts.t("lookback").is_none() {
            cx.opts.set("lookback", Some("1800".into()));
        }
        let name = cx.obj_i("MIB-2-MIB", "sysName", "0").str();
        me.set("apNameList", aps.iter().map(|a| a.s("bsnAPName")).collect::<Vec<_>>());
        me.set("numOfAPs", n);
        me.valdiff_x(cx, &name, &["apNameList", "numOfAPs"], true, 0);
        let (new, lost) = (ios::strings(&me, "delta_found_apNameList"), ios::strings(&me, "delta_lost_apNameList"));
        if !new.is_empty() {
            cx.add(WARNING, format!("{} new access points ({})", new.len(), new.join(", ")));
        }
        if !lost.is_empty() {
            cx.add(CRITICAL, format!("{} access points missing ({})", lost.len(), lost.join(", ")));
            for a in lost {
                if let Some(k) = known.get(&a) {
                    let g = |x: &str| k[x].as_str().unwrap_or("").to_string();
                    let (h, i) = (g("clcCdpApCacheNeighName"), g("clcCdpApCacheNeighInterface"));
                    cx.add(CRITICAL, format!("neighbor of {a} was {h}+{i}"));
                }
            }
        }
        cx.ok(format!("found {n} access points"));
        cx.perf(perf("num_aps", n));
    } else if cx.m("device::wlan::aps::count") {
        cx.set_default_th("10:", "5:");
        let l = cx.check_default(n as f64);
        cx.add(l, format!("found {n} access points"));
        cx.perf(perf("num_aps", n));
    } else if cx.m("device::wlan::aps::status") && cx.opts.get("report") == Some("short") {
        cx.clear_ok();
        if cx.code() == OK {
            cx.ok("no problems");
        }
    }
    if cx.verbose() >= 2 {
        aps.iter().for_each(|a| a.dump());
    }
}

/// Counts radios and clients of the access points.
fn interfaces(cx: &mut Cx, aps: &mut [Item]) {
    let mut idx = vec![];
    if cx.opts.t("name").is_some() {
        for a in aps.iter() {
            for n in ["0", "1", "2"] {
                idx.push([a.idx.as_slice(), &[n.to_string()]].concat());
            }
        }
    }
    let ifs = cx.table(WL, "bsnAPIfTable", Rows::List(idx.clone()), &["bsnAPIfSlotId"]);
    let cols = ["bsnAPIfLoadNumOfClients", "bsnAPIfLoadTxUtilization", "bsnAPIfLoadRxUtilization"];
    let loads = cx.table(WL, "bsnAPIfLoadParametersTable", Rows::List(idx), &cols);
    let load: BTreeMap<String, f64> = loads.iter().map(|l| (l.flat(), l.n(cols[0]))).collect();
    for a in aps {
        let prefix = format!("{}.", a.flat());
        let mine: Vec<&Item> =
            ifs.iter().filter(|i| i.defined("bsnAPIfSlotId") && i.flat() == prefix.clone() + &i.s("bsnAPIfSlotId")).collect();
        a.set("NumOfInterfaces", mine.len());
        a.set("NumOfClients", mine.iter().filter_map(|i| load.get(&i.flat())).sum::<f64>());
    }
}

/// Switch ports where the access points are plugged in, kept for a week
fn remember_neighbors(cx: &mut Cx, aps: &[Item], neighbors: &[Item]) -> Map<String, serde_json::Value> {
    const STATE: &str = "bsnaptable+clccdpapcachetable";
    let mut m = cx.load_state(STATE).unwrap_or_default();
    for a in aps {
        let n = a.s("bsnAPName");
        let c = neighbors.iter().rfind(|c| c.is("clcCdpApCacheApName", &n));
        let g = |k: &str| c.map_or(serde_json::Value::Null, |c| c.get(k).to_json());
        let e = json!({
            "refreshed": now(),
            "clcCdpApCacheNeighName": g("clcCdpApCacheNeighName"),
            "clcCdpApCacheNeighInterface": g("clcCdpApCacheNeighInterface"),
        });
        m.insert(n, e);
    }
    m.retain(|_, v| v["refreshed"].as_i64().is_some_and(|t| t >= now() - 7 * 86400));
    cx.save_state(STATE, m.clone());
    m
}
