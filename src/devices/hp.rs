//! HP Procurve, Aruba CX switches and Aruba wireless controllers
use super::cisco::env::{entity_sensors, entity_sensors_without};
use super::generic::no_such_mode;
use super::{host, peers};
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{out, perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;

const CHASSIS: &str = "HP-ICF-CHASSIS";
const VSF: &str = "ARUBAWIRED-VSF-MIB";
const SYS: &str = "WLSX-SYSTEMEXT-MIB";
const WLAN: &str = "WLSX-WLAN-MIB";

class!(SUB, "Subsystem");
class!(SENSOR, "Sensor", nop, sensor_check);
class!(AIRTEMP, "AirTemp", airtemp_finish, airtemp_check);
class!(MEMORY, "Memory", nop, memory_check);
class!(PSU, "Powersupply", nop, psu_check);
class!(FAN, "Fan", nop, fan_check);
class!(TEMP, "Tempsensor", temp_finish, temp_check);
class!(CPU, "Cpu", nop, cpu_check);
class!(MEMBER, "Member", nop, member_check);
class!(OSFAN, "Fan", nop, osfan_check);
class!(OSPSU, "Powersupply", nop, ospsu_check);
class!(OSSTORAGE, "Storageory", nop, osstorage_check);
class!(OSCPU, "Cpu", nop, oscpu_check);
class!(OSMEM, "Memory", nop, osmem_check);
class!(ALARMS, "AlarmStats", nop, alarms_check);
class!(AP, "AP", nop, ap_check);

/// A percentage with the default thresholds
fn usage(i: &mut Item, cx: &mut Cx, label: String, key: &str) {
    cx.set_default_th(80, 90);
    let l = cx.check_default(i.n(key));
    i.add(cx, l);
    cx.perf(perf(label, i.get(key).clone()).pct());
}
fn part(used: f64, total: f64) -> f64 {
    if total == 0.0 { 0.0 } else { 100.0 * used / total }
}

// ---------------------------------------------------------------- Procurve

pub fn procurve(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        let mut known = vec![];
        if cx.implements(CHASSIS) {
            let mut l = cx.tab(CHASSIS, "hpicfSensorTable", &SENSOR);
            let temps = cx.tab(CHASSIS, "hpSystemAirTempTable", &AIRTEMP);
            known = temps.iter().map(|i| i.n("hpSystemAirEntPhysicalIndex")).collect();
            l.extend(temps);
            Comp::new(&SUB).with("sensors", l).run(cx);
        } else {
            entity_sensors(cx);
        }
        if cx.code() == OK {
            cx.ok("environmental hardware working fine");
        }
        if cx.implements("ENTITY-SENSOR-MIB") {
            entity_sensors_without(cx, &known);
        }
        cx.reduce_short("environmental hardware working fine");
    } else if cx.m("device::hardware::load") {
        let mut me = Item::new(&SUB);
        let cpu = "hpSwitchCpuStat";
        me.objs(cx, "STATISTICS-MIB", cpu);
        if !me.defined(cpu) {
            me.objs(cx, "OLD-STATISTICS-MIB", cpu);
        }
        me.info(cx, "checking cpus");
        me.info(cx, format!("cpu usage is {}%", me.f2(cpu)));
        usage(&mut me, cx, "cpu_usage".into(), cpu);
    } else if cx.m("device::hardware::memory") {
        let l = cx.tab("NETSWITCH-MIB", "hpLocalMemTable", &MEMORY);
        Item::new(&SUB).info(cx, "checking memory");
        Comp::new(&SUB).with("mem", l).run(cx);
    } else {
        no_such_mode(cx);
    }
}
fn sensor_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("hpicfSensorStatus");
    i.info(cx, format!("sensor {} ({}) is {st}", i.s("hpicfSensorIndex"), i.s("hpicfSensorDescr")));
    match st.as_str() {
        "notPresent" | "good" => {}
        "bad" => i.critical(cx),
        "warning" => i.warning(cx),
        _ => i.unknown(cx),
    }
}
fn airtemp_finish(i: &mut Item, _: &mut Cx) {
    for k in ["hpSystemAirCurrentTemp", "hpSystemAirThresholdTemp"] {
        if i.defined(k) {
            i.set(k, i.s(k).replace('C', ""));
        }
    }
}
fn airtemp_check(i: &mut Item, cx: &mut Cx) {
    let name = i.s("hpSystemAirName");
    i.info(cx, format!("temperature {name} is {}C", i.s("hpSystemAirCurrentTemp")));
    let label = format!("temp_{name}");
    cx.set_th(&label, i.get("hpSystemAirThresholdTemp").clone(), i.n("hpSystemAirThresholdTemp") + 10.0);
    let l = cx.check_th(&label, i.n("hpSystemAirCurrentTemp"));
    i.add(cx, l);
    if i.is("hpSystemAirOverTemp", "yes") {
        i.msg(cx, CRITICAL, "too hot");
    }
    cx.perf(perf(label, i.get("hpSystemAirCurrentTemp").clone()));
}
fn memory_check(i: &mut Item, cx: &mut Cx) {
    i.set("usage", part(i.n("hpLocalMemAllocBytes"), i.n("hpLocalMemTotalBytes")));
    let n = i.s("hpLocalMemSlotIndex");
    i.info(cx, format!("memory {n} usage is {}", i.f2("usage")));
    usage(i, cx, format!("memory_{n}_usage"), "usage");
}

// ---------------------------------------------------------------- Aruba CX

pub fn aruba_cx(cx: &mut Cx) {
    let load = cx.m("device::hardware::load");
    if cx.m("device::hardware::health") {
        for (name, mib, table, class) in [
            ("powersupplies", "ARUBAWIRED-POWERSUPPLY-MIB", "arubaWiredPowerSupplyTable", &PSU),
            ("fans", "ARUBAWIRED-FAN-MIB", "arubaWiredFanTable", &FAN),
            ("temps", "ARUBAWIRED-TEMPSENSOR-MIB", "arubaWiredTempSensorTable", &TEMP),
        ] {
            let l = cx.tab(mib, table, class);
            Comp::new(&SUB).with(name, l).run(cx);
        }
        cx.reduce("hardware working fine");
        host::hr_disks(cx, "");
        cx.reduce_short("environmental hardware working fine");
    } else if load || cx.m("device::hardware::memory") {
        // The original looks for a table which does not exist, so it checks
        // nothing on a stack and always says OK.
        let members = if cx.implements(VSF) { cx.tab(VSF, "arubaWiredVsfMemberTable", &TABLEITEM) } else { vec![] };
        if !members.is_empty() {
            Item::new(&SUB).info(cx, if load { "checking cpus" } else { "checking memory" });
            for mut i in members {
                i.class = if load { &CPU } else { &MEMBER };
                i.check(cx);
            }
        } else if load {
            host::hr_cpu(cx);
        } else {
            host::hr_mem(cx);
        }
    } else {
        no_such_mode(cx);
    }
}
fn psu_check(i: &mut Item, cx: &mut Cx) {
    let (slot, st) = (i.d("arubaWiredPSUSlotIndex"), i.s("arubaWiredPSUState"));
    i.info(cx, format!("power supply {slot}/{} status is {st}", i.s("arubaWiredPSUName")));
    i.add(cx, if st == "ok" { OK } else { CRITICAL });
    let max = i.s("arubaWiredPSUMaximumPower");
    cx.perf(perf(format!("ps_{slot}_power"), i.get("arubaWiredPSUInstantaneousPower").clone()).max(max));
}
fn fan_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("arubaWiredFanState");
    i.info(cx, format!("fan {}/{} status is {st}", i.flat(), i.s("arubaWiredFanName")));
    i.add(cx, if st == "ok" { OK } else { CRITICAL });
    cx.perf(perf(format!("fan_{}_rpm", i.flat()), i.get("arubaWiredFanRPM").clone()));
}
fn temp_finish(i: &mut Item, _: &mut Cx) {
    i.set("arubaWiredTempSensorTemperature", i.n("arubaWiredTempSensorTemperature") / 1000.0);
}
fn temp_check(i: &mut Item, cx: &mut Cx) {
    let (st, t) = (i.s("arubaWiredTempSensorState"), "arubaWiredTempSensorTemperature");
    i.info(cx, format!("temperature {}/{} is {}C, {st}", i.flat(), i.s("arubaWiredTempSensorName"), i.f2(t)));
    i.add(cx, if st == "normal" { OK } else { CRITICAL });
    cx.perf(perf(format!("temp_{}", i.flat()), i.get(t).clone()));
}
fn cpu_check(i: &mut Item, cx: &mut Cx) {
    let n = i.flat();
    i.info(cx, format!("cpu {n} usage is {}", i.f2("arubaWiredVsfMemberCpuUtil")));
    usage(i, cx, format!("cpu{n}_usage"), "arubaWiredVsfMemberCpuUtil");
}
fn member_check(i: &mut Item, cx: &mut Cx) {
    i.set("usage", part(i.n("arubaWiredVsfMemberCurrentUsage"), i.n("arubaWiredVsfMemberTotalMemory")));
    let n = if i.defined("arubaWiredVsfMemberIndex") { i.s("arubaWiredVsfMemberIndex") } else { i.flat() };
    i.info(cx, format!("member {n} memory usage is {}", i.f2("usage")));
    usage(i, cx, format!("memory_{n}_usage"), "usage");
}

// ---------------------------------------------------------------- Aruba controllers

pub fn aruba_os(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        controller_health(cx);
    } else if cx.m("device::hardware::load") {
        let l = cx.tab(SYS, "wlsxSysExtProcessorTable", &OSCPU);
        Comp::new(&SUB).with("memories", l).run(cx);
    } else if cx.m("device::hardware::memory") {
        let l = cx.tab(SYS, "wlsxSysExtMemoryTable", &OSMEM);
        Comp::new(&SUB).with("memories", l).run(cx);
    } else if cx.m("device::wlan") {
        wlan(cx);
    } else if cx.m("device::ha::") {
        let mut me = Item::new(&SUB);
        if cx.m("device::ha::role") {
            me.objs(cx, SYS, "wlsxSysExtSwitchRole");
            if cx.opts.t("role").is_none() {
                cx.opts.set("role", Some("master".into()));
            }
        }
        let role = cx.o("role").unwrap_or_default();
        me.info(cx, "checking ha");
        me.info(cx, format!("ha role is {}", me.s("wlsxSysExtSwitchRole")));
        if me.s("wlsxSysExtSwitchRole") == role {
            me.ok(cx);
        } else {
            me.warning(cx);
            me.msg(cx, WARNING, format!("expected role {role}"));
        }
    } else {
        no_such_mode(cx);
    }
}
fn controller_health(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    let t = "wlsxSysExtInternalTemparature";
    me.objs(cx, SYS, t);
    for (name, table, class) in [
        ("fans", "wlsxSysExtFanTable", &OSFAN),
        ("powersupplies", "wlsxSysExtPowerSupplyTable", &OSPSU),
        ("storage", "wlsxSysExtStorageTable", &OSSTORAGE),
    ] {
        let l = cx.tab(SYS, table, class);
        Comp::new(&SUB).with(name, l).run(cx);
    }
    me.info(cx, format!("temperature is {}", me.s(t)));
    // 28.50 degrees Celsius (Normal)
    if me.re(t, r"\(.*\)") && !re::isi("invalid|normal", &me.s(t)) {
        me.warning(cx);
    }
    cx.reduce("environmental hardware working fine");
    // access points and interfaces have their own modes
    let n = cx
        .tab("ALARM-MIB", "alarmActiveTable", &TABLEITEM)
        .iter()
        .filter(|i| i.re("alarmActiveDescription", "Temperature is out of range|Out of range voltage|failed"))
        .count();
    let mut l = cx.tab("ALARM-MIB", "alarmActiveStatsTable", &ALARMS);
    if l.is_empty() {
        // the original dies here
        l.push(Item::new(&ALARMS));
    }
    l[0].set("alarmActiveStatsActiveCurrent", n);
    Comp::new(&SUB).with("stats", l).run(cx);
}
fn alarms_check(i: &mut Item, cx: &mut Cx) {
    let n = i.n("alarmActiveStatsActiveCurrent");
    i.info(cx, format!("there are {} active alarms", i.d("alarmActiveStatsActiveCurrent")));
    i.add(cx, if n > 0.0 { CRITICAL } else { OK });
}
fn osfan_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("sysExtFanStatus");
    i.info(cx, format!("fan {} status is {st}", i.flat()));
    if st != "active" {
        i.warning(cx);
    }
}
fn ospsu_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("sysExtPowerSupplyStatus");
    i.info(cx, format!("power supply {} status is {st}", i.flat()));
    if st != "active" {
        i.warning(cx);
    }
}
fn osstorage_check(i: &mut Item, cx: &mut Cx) {
    i.set("usage", part(i.n("sysExtStorageUsed"), i.n("sysExtStorageSize")));
    let name = i.s("sysExtStorageName");
    i.info(cx, format!("storage {name} usage is {}%", i.f2("usage")));
    i.percent(cx, re::all(r"\s+", &format!("storage_{name}_usage"), "_"), "usage", "80", "90");
}
fn oscpu_check(i: &mut Item, cx: &mut Cx) {
    let (descr, load) = (i.s("sysExtProcessorDescr"), "sysExtProcessorLoad");
    i.info(cx, format!("{descr} usage is {}%", i.f2(load)));
    i.percent(cx, re::all(r"\s+", &format!("{}_usage", descr.to_lowercase()), "_"), load, "80", "90");
}
fn osmem_check(i: &mut Item, cx: &mut Cx) {
    i.set("usage", part(i.n("sysExtMemoryUsed"), i.n("sysExtMemorySize")));
    let n = i.flat();
    i.info(cx, format!("memory {n} usage is {}%", i.f2("usage")));
    i.percent(cx, format!("memory_{n}_usage"), "usage", "80", "90");
}

fn wlan(cx: &mut Cx) {
    const T: &str = "wlsxWlanAPTable";
    let key = ["wlanAPName"];
    let list = cx.m("device::wlan::aps::list");
    let columns: &[&str] = if list { &key } else { &["wlanAPName", "wlanAPStatus", "wlanAPMacAddress"] };
    let mut aps = cx.tab_x(WLAN, T, &AP, columns, &key, &|_, _| true);
    if !list && aps.is_empty() && cx.opts.t("name").is_some() {
        // maybe it's new
        cx.clear_table_cache(WLAN, T);
        cx.update_entry_cache(1, WLAN, T, &key, Some(crate::plugin::now()), None);
        aps = cx.tab_x(WLAN, T, &AP, columns, &key, &|_, _| true);
    }
    Item::new(&SUB).info(cx, "checking access points");
    let n = aps.len();
    if n == 0 {
        cx.add(UNKNOWN, "no access points found");
        return;
    }
    if list {
        aps.iter().for_each(|a| out(&format!("{}\n", a.s("wlanAPName"))));
        return;
    }
    aps.iter_mut().for_each(|a| a.check(cx));
    if cx.m("device::wlan::aps::watch") {
        peers::watch_access_points(cx, aps.iter().map(|a| a.s("wlanAPName")).collect());
    } else if cx.m("device::wlan::aps::count") {
        cx.set_default_th("10:", "5:");
        let l = cx.check_default(n as f64);
        cx.add(l, format!("found {n} access points"));
        cx.perf(perf("num_aps", n));
    } else if cx.m("device::wlan::aps::status") {
        cx.reduce("no problems");
        let down = aps.iter().filter(|a| a.is("wlanAPStatus", "down")).count();
        cx.perf(perf("num_aps", n));
        cx.perf(perf("num_up_aps", n - down));
        cx.perf(perf("num_down_aps", down));
    }
}
fn ap_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("wlanAPStatus");
    i.info(cx, format!("access point {} is {st}", i.s("wlanAPName")));
    if cx.m("device::wlan::aps::status") {
        i.add(cx, if st == "down" { CRITICAL } else { OK });
    }
}
