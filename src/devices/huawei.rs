//! Huawei, and H3C/HP Comware
use super::generic::no_such_mode;
use super::peers;
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{d, out, perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::snmpglue::{definition, merge, Rows};
use crate::tc;
use crate::value::Val;
use std::collections::BTreeMap;

const EXT: &str = "HUAWEI-ENTITY-EXTENT-MIB";
const BGP: &str = "HUAWEI-BGP-VPN-MIB";
const HH3C: &str = "HH3C-ENTITY-EXT-MIB";
const ENTITY: [&str; 3] = ["entPhysicalClass", "entPhysicalDescr", "entPhysicalName"];

class!(SUB, "Subsystem");
class!(MODULE, "Module", nop, entity_check);
class!(FAN, "Fan", nop, entity_check);
class!(POWERSUPPLY, "Powersupply", nop, entity_check);
class!(FANSTATUS, "FanStatus", fanstatus_finish, fanstatus_check);
class!(CPU, "Cpu", nop, cpu_check);
class!(MEM, "Mem", nop, mem_check);
class!(VLAN, "Vlan", vlan_finish, vlan_check);
class!(PEER, "Peer", peer_finish, nop);
class!(AP, "AP", nop, ap_check);
class!(RADIO, "Radio", radio_finish, nop);
class!(BOARD, "Entity", nop, board_check);
class!(HHENTITY, "Entity", nop, hh3c_check);

const KEYS: peers::PeerKeys = peers::PeerKeys {
    addr: "hwBgpPeerRemoteAddr",
    remote_as: "hwBgpPeerRemoteAs",
    state: "hwBgpPeerState",
    admin: "hwBgpPeerAdminStatus",
    since: "hwBgpPeerFsmEstablishedTime",
    error: "hwBgpPeerLastError",
    local: Some("hwBgpPeerSessionLocalAddr"),
    down: "stop",
};

pub fn init(cx: &mut Cx) {
    let id = cx.obj_i("MIB-2-MIB", "sysObjectID", "0").str();
    let cloudengine = re::is(r"^\.*1\.3\.6\.1\.4\.1\.2011\.2\.239", &id);
    if cx.m("device::hardware::health") {
        environmental(cx);
    } else if cx.m("device::hardware::load") {
        usage(cx, "entities", &CPU, &["hwEntityCpuUsage", "hwEntityCpuUsageThreshold"]);
    } else if cx.m("device::hardware::memory") {
        usage(cx, "entities", &MEM, &["hwEntityMemUsage", "hwEntityMemUsageThreshold", "hwEntityMemSizeMega"]);
    } else if cloudengine {
        no_such_mode(cx);
    } else if cx.m("device::wlan") {
        wlan(cx);
    } else if cx.m("device::interfaces::vlan:mac::count") {
        let key = ["hwMacVlanStatistics"];
        let l = cx.tab_x("HUAWEI-L2MAM-MIB", "hwMacVlanStatisticsTable", &VLAN, &key, &key, &|i, cx| {
            cx.filter_name(&i.s("hwMacVlanStatisticsVlanId"))
        });
        Comp::new(&SUB).with("macs", l).run(cx);
    } else if cx.m("device::bgp") && peers::implements_somewhere(cx, BGP, "hwBgpPeerAddrFamilyTable") {
        bgp(cx);
    } else {
        no_such_mode(cx);
    }
}

/// The inventory rarely changes and is slow to read.
fn inventory(cx: &mut Cx) -> Vec<Item> {
    let (m, t) = ("ENTITY-MIB", "entPhysicalTable");
    let hits = cx.preload_tables(m, &[t], 3600);
    let l = cx.tab_r(m, t, &TABLEITEM, &ENTITY);
    cx.store_tables(m, &[t], &hits);
    l
}
fn of_class(l: &[Item], class: &'static crate::item::Class, name: &str) -> Vec<Item> {
    let mut l: Vec<Item> = l.iter().filter(|i| i.is("entPhysicalClass", name)).cloned().collect();
    l.iter_mut().for_each(|i| i.class = class);
    l
}

// ---------------------------------------------------------------- hardware

fn usage(cx: &mut Cx, name: &'static str, class: &'static crate::item::Class, columns: &[&str]) {
    let l = inventory(cx);
    let mut l = of_class(&l, class, "module");
    let states = cx.tab_r(EXT, "hwEntityStateTable", &TABLEITEM, columns);
    merge(&mut l, states);
    Comp::new(&SUB).with(name, l).run(cx);
}
/// The device knows its own threshold.
fn threshold(i: &mut Item, cx: &mut Cx, label: String, key: &str, limit: &str) {
    cx.set_th(&label, i.get(limit).clone(), i.get(limit).clone());
    let l = cx.check_th(&label, i.n(key));
    i.add(cx, l);
    cx.perf(perf(label, i.get(key).clone()).pct());
}
fn cpu_check(i: &mut Item, cx: &mut Cx) {
    let name = i.s("entPhysicalName");
    i.info(cx, format!("CPU {name} usage is {}%", i.s("hwEntityCpuUsage")));
    threshold(i, cx, format!("cpu_{name}"), "hwEntityCpuUsage", "hwEntityCpuUsageThreshold");
}
fn mem_check(i: &mut Item, cx: &mut Cx) {
    let name = i.s("entPhysicalName");
    let of = if i.t("hwEntityMemSizeMega") { format!(" (of {}MB)", i.d("hwEntityMemSizeMega")) } else { String::new() };
    i.info(cx, format!("Memory {name} usage is {}%{of}", i.s("hwEntityMemUsage")));
    threshold(i, cx, format!("memory_usage_{name}"), "hwEntityMemUsage", "hwEntityMemUsageThreshold");
}

fn environmental(cx: &mut Cx) {
    let l = inventory(cx);
    let mut modules = of_class(&l, &MODULE, "module");
    let mut fans = of_class(&l, &FAN, "fan");
    let mut supplies = of_class(&l, &POWERSUPPLY, "powerSupply");
    // This table is enough to check the fans. The ones in the inventory are
    // only used if it is empty.
    let states = cx.tab_f(EXT, "hwFanStatusTable", &FANSTATUS, &|i, _| i.is("hwEntityFanPresent", "present"));
    if !states.is_empty() {
        fans.clear();
    }
    let idx: Vec<Vec<String>> = modules.iter().chain(&fans).chain(&supplies).map(|i| i.idx.clone()).collect();
    if !idx.is_empty() {
        let rows = [
            "hwEntityOperStatus", "hwEntityAdminStatus", "hwEntityAlarmLight", "hwEntityTemperature",
            "hwEntityTemperatureLowThreshold", "hwEntityTemperatureMinorThreshold", "hwEntityTemperatureThreshold",
            "hwEntityFaultLight", "hwEntityDeviceStatus",
        ];
        let l = cx.table(EXT, "hwEntityStateTable", Rows::List(idx), &rows);
        for t in [&mut modules, &mut fans, &mut supplies] {
            merge(t, l.clone());
        }
    }
    let c = Comp::new(&SUB).with("fans", fans).with("fanstates", states);
    c.with("modules", modules).with("powersupplies", supplies).run(cx);
}
fn fanstatus_finish(i: &mut Item, _: &mut Cx) {
    let name = if i.t("hwEntityFanDesc") {
        i.s("hwEntityFanDesc")
    } else {
        format!("FAN {}/{}", i.d("hwEntityFanSlot"), i.d("hwEntityFanSn"))
    };
    i.set("name", name);
}
fn fanstatus_check(i: &mut Item, cx: &mut Cx) {
    let (name, st) = (i.s("name"), i.s("hwEntityFanState"));
    i.info(cx, format!("fan {name} state is {st}"));
    if st != "normal" {
        i.warning(cx);
    }
    cx.perf(perf(format!("rpm_{name}"), i.get("hwEntityFanSpeed").clone()).pct());
}
fn entity_check(i: &mut Item, cx: &mut Cx) {
    if i.n("hwEntityTemperature") == 2147483647.0 {
        i.set("hwEntityTemperature", Val::Undef);
    }
    i.or_set("hwEntityAdminStatus", "up");
    i.or_set("hwEntityOperStatus", "up");
    let (name, oper) = (i.s("entPhysicalName"), i.s("hwEntityOperStatus"));
    let what = i.class.name.to_lowercase();
    i.info(cx, format!("{what} {name} admin status is {}, oper status is {oper}", i.s("hwEntityAdminStatus")));
    if ["down", "disabled", "offline"].contains(&oper.as_str()) {
        i.warning(cx);
    }
    // 0 means that there is no sensor
    if i.t("hwEntityTemperature") {
        i.info(cx, format!("module {name} temperature is {}", i.f2("hwEntityTemperature")));
        let label = format!("temp_{name}");
        let range = format!("{}:{}", i.s("hwEntityTemperatureLowThreshold"), i.s("hwEntityTemperatureThreshold"));
        cx.set_th(&label, range.clone(), range);
        let l = cx.check_th(&label, i.n("hwEntityTemperature"));
        i.add(cx, l);
        cx.perf(perf(label, i.get("hwEntityTemperature").clone()));
    }
    let lights = if i.t("hwEntityAlarmLight") { i.s("hwEntityAlarmLight") } else { String::new() };
    let alarms: Vec<&str> =
        lights.split(',').filter(|a| !a.is_empty() && *a != "indeterminate" && *a != "notSupported").collect();
    if !alarms.is_empty() {
        i.annotate(cx, &format!("alarm light status is {}", alarms.join("+")));
    }
    for a in alarms {
        let l = match a {
            "underRepair" | "minor" | "warning" => WARNING,
            "critical" | "major" | "alarmOutstanding" => CRITICAL,
            _ => continue,
        };
        i.msg(cx, l, format!("{a} alarm at {name}"));
    }
    if i.t("hwEntityFaultLight") && !i.is("hwEntityFaultLight", "notSupported") {
        i.annotate(cx, &format!("fault light is {}", i.s("hwEntityFaultLight")));
    }
    if i.is("hwEntityDeviceStatus", "abnormal") {
        i.msg(cx, CRITICAL, "status is abnormal");
    }
}

// ---------------------------------------------------------------- vlans and BGP

fn vlan_finish(i: &mut Item, _: &mut Cx) {
    i.set("hwMacVlanStatisticsVlanId", i.flat());
}
fn vlan_check(i: &mut Item, cx: &mut Cx) {
    let id = i.d("hwMacVlanStatisticsVlanId");
    let label = format!("vlan_{id}_macs");
    i.info(cx, format!("vlan {id} has {} mac address entries", i.s("hwMacVlanStatistics")));
    cx.set_th(&label, 1, 1);
    let l = cx.check_th(&label, i.n("hwMacVlanStatistics"));
    i.add(cx, l);
    cx.perf(perf(label, i.get("hwMacVlanStatistics").clone()));
}

fn bgp(cx: &mut Cx) {
    let rows = [
        "hwBgpPeerAdminStatus", "hwBgpPeerFsmEstablishedTime", "hwBgpPeerLastError", "hwBgpPeerRemoteAddr",
        "hwBgpPeerRemoteAs", "hwBgpPeerSessionLocalAddr", "hwBgpPeerState",
    ];
    let l = cx.tab_x(BGP, "hwBgpPeerTable", &PEER, &rows, &[], &|i, cx| {
        cx.opts.t("name").is_none() || cx.filter_name(&tc::compact_v6(&i.s(KEYS.addr)))
    });
    peers::check_peers(cx, l, &KEYS);
}
fn peer_finish(i: &mut Item, _: &mut Cx) {
    i.set("hwBgpPeerType", definition("INET-ADDRESS-MIB", "InetAddressType", &i.i(3)));
    i.set(KEYS.error, peers::last_error(&i.s(KEYS.error)));
    i.set(KEYS.since, peers::since(i.n(KEYS.since)));
    i.set("bgpPeerFaulty", 0);
    // it's in another table, which the original does not read
    i.set("hwBgpPeerSessionLocalAddr", "undefined");
}

// ---------------------------------------------------------------- access points

fn wlan(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, "HUAWEI-WLAN-CONFIGURATION-MIB", "hwWlanClusterACRole");
    let role = if me.t("hwWlanClusterACRole") { me.s("hwWlanClusterACRole") } else { String::new() };
    let columns: &[&str] = if re::is("device::wlan::aps::(count|watch)", &cx.mode) {
        &["hwWlanApName"]
    } else {
        &[
            "hwWlanApId", "hwWlanApName", "hwWlanApRunState", "hwWlanApDataLinkState", "hwWlanAPPowerSupplyState",
            "hwWlanApOnlineUserNum",
        ]
    };
    let mut aps = cx.tab_r("HUAWEI-WLAN-AP-MIB", "hwWlanApTable", &AP, columns);
    let clients = cx.m("device::wlan::aps::clients");
    let mut ssids: BTreeMap<String, usize> = BTreeMap::new();
    if clients {
        for i in cx.tab_r("HUAWEI-WLAN-CONFIGURATION-MIB", "hwSsidProfileTable", &TABLEITEM, &["hwSsidText"]) {
            ssids.insert(if i.t("hwSsidText") { i.s("hwSsidText") } else { "huawei-default".into() }, 0);
        }
        for i in cx.tab_r("HUAWEI-WLAN-STATION-MIB", "hwWlanStationTable", &TABLEITEM, &["hwWlanStaSsid"]) {
            *ssids.entry(i.s("hwWlanStaSsid")).or_default() += 1;
        }
    } else if cx.m("device::wlan::aps::status") {
        let columns = ["hwWlanRadioInfoApId", "hwWlanRadioRunState", "hwWlanRadioMac", "hwWlanRadioOnlineStaCnt"];
        let radios = cx.tab_r("HUAWEI-WLAN-AP-RADIO-MIB", "hwWlanRadioInfoTable", &RADIO, &columns);
        for ap in &mut aps {
            let id = ap.s("hwWlanApId");
            let down = radios.iter().filter(|r| r.is("hwWlanRadioInfoApId", &id) && r.is("hwWlanRadioRunState", "down"));
            ap.set("radios_down", down.map(|r| r.s("hwWlanRadioMac")).collect::<Vec<_>>());
            ap.set("hwWlanClusterACRole", role.clone());
        }
    }
    me.info(cx, "checking access points");
    if !role.is_empty() {
        me.annotate(cx, &format!("cluster role is {role}"));
    }
    if clients {
        for (ssid, n) in ssids {
            let label = format!("{ssid}_clients");
            cx.set_th(&label, "0:", ":0");
            let l = cx.check_th(&label, n as f64);
            cx.add(l, format!("SSID {ssid} has {n} clients"));
            cx.perf(perf(label, n));
        }
        return;
    }
    let n = aps.len();
    if n == 0 {
        cx.unknown("no access points found");
    } else if cx.m("device::wlan::aps::watch") {
        peers::watch_access_points(cx, aps.iter().map(|a| a.s("hwWlanApName")).collect());
    } else if cx.m("device::wlan::aps::count") {
        cx.set_th("num_aps", "10:", "5:");
        let l = cx.check_th("num_aps", n as f64);
        cx.add(l, format!("found {n} access points"));
        cx.perf(perf("num_aps", n));
    } else if cx.m("device::wlan::aps::status") {
        aps.iter_mut().for_each(|a| a.check(cx));
        if cx.opts.get("report") == Some("short") {
            cx.clear_ok();
            if cx.code() == OK {
                cx.ok("no problems");
            }
        }
    } else if cx.m("device::wlan::aps::list") {
        aps.iter().for_each(|a| out(&format!("{}\n", a.s("hwWlanApName"))));
    }
}
fn radio_finish(i: &mut Item, _: &mut Cx) {
    let mac = i.s("hwWlanRadioMac");
    let hex = match re::caps(r"0x(\w{12})", &mac) {
        Some(c) => c[1].clone(),
        None => tc::hexstr(&tc::bytes(&format!("{mac} "))),
    };
    if i.t("hwWlanRadioMac") && hex.len() >= 12 {
        let o: Vec<&str> = (0..6).map(|n| &hex[2 * n..2 * n + 2]).collect();
        i.set("hwWlanRadioMac", o.join(":"));
    }
}
fn ap_check(i: &mut Item, cx: &mut Cx) {
    let (st, link, power) = (i.s("hwWlanApRunState"), i.s("hwWlanApDataLinkState"), i.s("hwWlanAPPowerSupplyState"));
    let broken = re::is(
        "^(typeNotMatch|fault|configFailed|commitFailed|verMismatch|nameConflicted|invalid|countryCodeMismatch)",
        &st,
    );
    i.info(cx, format!("access point {} state is {st}", i.s("hwWlanApName")));
    // the standby controller does not know everything
    if i.is("hwWlanClusterACRole", "backup") {
        i.add(cx, if broken { WARNING } else { OK });
        i.annotate(cx, &format!("power supply state is {power}"));
        return;
    }
    i.add(cx, match st.as_str() {
        "standby" => WARNING,
        _ if broken => CRITICAL,
        _ => OK,
    });
    if link == "down" {
        i.annotate(cx, "link state is down");
        i.critical(cx);
    }
    i.annotate(cx, &format!("power supply state is {power}"));
    if power == "invalid" {
        i.critical(cx);
    }
    let radios: Vec<String> = i.get("radios_down").list().iter().map(|v| v.str()).collect();
    for mac in radios {
        i.msg(cx, WARNING, format!("radio {mac} is down"));
    }
}

// ---------------------------------------------------------------- H3C

pub fn hh3c(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        let mut l = cx.tab_r("ENTITY-MIB", "entPhysicalTable", &HHENTITY, &ENTITY);
        let states = cx.tab_r(HH3C, "hh3cEntityExtStateTable", &TABLEITEM, &["hh3cEntityExtErrorStatus"]);
        merge(&mut l, states);
        Item::new(&SUB).info(cx, "checking entities");
        if l.is_empty() {
            cx.unknown("no entities found");
            return;
        }
        l.iter_mut().for_each(|i| i.check(cx));
        if cx.code() == OK {
            cx.reduce_short("environmental hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        boards(cx, "checking cpus", "CPU", "cpu", "hh3cEntityExtCpuAvgUsage");
    } else if cx.m("device::hardware::memory") {
        boards(cx, "checking memory", "Memory", "memory", "hh3cEntityExtMemAvgUsage");
    } else {
        no_such_mode(cx);
    }
}
fn hh3c_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("hh3cEntityExtErrorStatus");
    let name = if i.t("entPhysicalName") { i.s("entPhysicalName") } else { i.s("entPhysicalDescr") };
    i.info(cx, format!("{name} ({}) is {st}", i.s("entPhysicalClass")));
    i.add(cx, match st.as_str() {
        "notSupported" | "normal" => OK,
        s if s == "entityAbsent" || s.starts_with("sfp") => WARNING,
        _ => CRITICAL,
    });
}
fn boards(cx: &mut Cx, checking: &str, what: &str, label: &str, key: &'static str) {
    let mut l = cx.tab_r("ENTITY-MIB", "entPhysicalTable", &BOARD, &ENTITY);
    l.retain(|i| i.is("entPhysicalClass", "module") && re::isi("board", &i.s("entPhysicalName")));
    let states = cx.tab_r(HH3C, "hh3cEntityExtStateTable", &TABLEITEM, &[key]);
    merge(&mut l, states);
    Item::new(&SUB).info(cx, checking);
    if l.is_empty() {
        cx.add(UNKNOWN, "no board found");
    }
    for (n, i) in l.iter_mut().enumerate() {
        i.set("text", format!("{what} {n} usage is {}%", i.s(key)));
        i.set("label", format!("{label}_{}_usage", d(n as f64)));
        i.set("usage", i.get(key).clone());
        i.check(cx);
    }
}
fn board_check(i: &mut Item, cx: &mut Cx) {
    i.info(cx, i.s("text"));
    cx.set_default_th(80, 90);
    let l = cx.check_default(i.n("usage"));
    i.add(cx, l);
    cx.perf(perf(i.s("label"), i.get("usage").clone()).pct());
}
