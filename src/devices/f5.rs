//! F5 BIG-IP, without the load balancer modes
use super::generic::{no_such_mode, not_ported};
use super::host;
use crate::class;
use crate::item::{nop, Comp, Item};
use crate::plugin::{f2, perf, Cx};
use crate::plugin::{CRITICAL, WARNING};
use crate::re;

const M: &str = "F5-BIGIP-SYSTEM-MIB";

class!(SUB, "Subsystem");
class!(CPU, "Cpu", nop, cpu_check);
class!(FAN, "Fan", nop, fan_check);
class!(TEMPERATURE, "Temperature", nop, temperature_check);
class!(POWERSUPPLY, "Powersupply", nop, powersupply_check);
class!(DISK, "Disk", nop, disk_check);

pub fn init(cx: &mut Cx) {
    let bigip = re::isi("Linux.*((el6.f5.x86_64)|(el5.1.0.f5app)) .*", &cx.productname)
        || cx.sysobjectid.contains("1.3.6.1.4.1.3375.");
    let own = ["lb", "wideip", "users::count", "connections::count", "config", "ha::", "vip"];
    if own.iter().any(|m| cx.m(&format!("device::{m}"))) || !bigip && cx.m("device::hardware") {
        not_ported(cx, "F5");
    } else if cx.m("device::hardware::health") {
        health(cx);
    } else if cx.m("device::hardware::load") {
        load(cx);
    } else if cx.m("device::hardware::memory") {
        memory(cx);
    } else {
        no_such_mode(cx);
    }
}

fn health(cx: &mut Cx) {
    // virtual editions have no fans and power supplies
    if !cx.obj(M, "sysChassisFanNumber").truthy() && !cx.obj(M, "sysChassisPowerSupplyNumber").truthy() {
        host::hr_environmental(cx);
    } else {
        // the original checks real hardware twice
        components(cx);
    }
    components(cx);
}
fn components(cx: &mut Cx) {
    cx.maxrep = 5;
    for (name, table, class) in [
        ("cpus", "sysCpuTable", &CPU),
        ("fans", "sysChassisFanTable", &FAN),
        ("temperatures", "sysChassisTempTable", &TEMPERATURE),
        ("powersupplies", "sysChassisPowerSupplyTable", &POWERSUPPLY),
        ("disks", "sysPhysicalDiskTable", &DISK),
    ] {
        let l = cx.tab(M, table, class);
        Comp::new(&SUB).with(name, l).run(cx);
    }
    cx.reduce("environmental hardware working fine");
}
fn cpu_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("sysCpuIndex");
    let t = format!("cpu {} has {}C ({}rpm)", i.d("sysCpuIndex"), i.d("sysCpuTemperature"), i.d("sysCpuFanSpeed"));
    i.info(cx, t);
    cx.perf(perf(format!("temp_c{n}"), i.get("sysCpuTemperature").clone()));
    cx.perf(perf(format!("fan_c{n}"), i.get("sysCpuFanSpeed").clone()));
}
fn fan_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("sysChassisFanStatus");
    i.info(cx, format!("chassis fan {} is {st} ({}rpm)", i.d("sysChassisFanIndex"), i.d("sysChassisFanSpeed")));
    if st != "notpresent" {
        if st != "good" {
            i.critical(cx);
        }
        cx.perf(perf(format!("fan_{}", i.s("sysChassisFanIndex")), i.get("sysChassisFanSpeed").clone()));
    }
}
fn temperature_check(i: &mut Item, cx: &mut Cx) {
    i.info(cx, format!("chassis temperature {} is {}C", i.d("sysChassisTempIndex"), i.s("sysChassisTempTemperature")));
    cx.perf(perf(format!("temp_{}", i.s("sysChassisTempIndex")), i.get("sysChassisTempTemperature").clone()));
}
fn powersupply_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("sysChassisPowerSupplyStatus");
    i.info(cx, format!("chassis powersupply {} is {st}", i.d("sysChassisPowerSupplyIndex")));
    if st != "notpresent" && st != "good" {
        i.critical(cx);
    }
}
fn disk_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("sysPhysicalDiskArrayStatus");
    i.info(cx, format!("disk {} is {st}", i.s("sysPhysicalDiskName")));
    if st == "failed" {
        match i.s("sysPhysicalDiskIsArrayMember").as_str() {
            "false" => i.add(cx, CRITICAL),
            "true" => i.add(cx, WARNING),
            _ => {}
        }
    }
}

fn load(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    let k = ["sysStatTmTotalCycles", "sysStatTmIdleCycles", "sysStatTmSleepCycles"];
    me.objs(cx, M, &k.join(" "));
    me.valdiff(cx, "cpu", &k);
    let [total, idle, sleep] = k.map(|k| me.n(&format!("delta_{k}")));
    me.set("cpu_usage", if total == 0.0 { 0.0 } else { (total - (idle + sleep)) / total * 100.0 });
    me.protect_value(cx, "f5_cpu_usage", "cpu_usage", true);
    me.info(cx, "checking cpus");
    me.info(cx, format!("tmm cpu usage is {}%", me.f2("cpu_usage")));
    cx.set_default_th(80, 90);
    let l = cx.check_default(me.n("cpu_usage"));
    me.add(cx, l);
    cx.perf(perf("cpu_tmm_usage", me.get("cpu_usage").clone()).pct());
}

fn memory(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "sysStatMemoryTotal sysStatMemoryUsed sysHostMemoryTotal sysHostMemoryUsed");
    me.info(cx, "checking memory");
    for (key, src, w, c) in [("stat", "Stat", 80, 90), ("host", "Host", 100, 100)] {
        let what = if key == "stat" { "tmm" } else { "host" };
        let total = me.n(&format!("sys{src}MemoryTotal"));
        if total == 0.0 {
            // the original dies here
            cx.unknown(format!("cannot read {what} memory usage"));
            continue;
        }
        let k = format!("{key}_mem_usage");
        me.set(&k, me.n(&format!("sys{src}MemoryUsed")) / total * 100.0);
        me.protect_value(cx, &format!("f5_{k}"), &k, true);
        let v = me.n(&k);
        let m = format!("{what}_usage");
        me.info(cx, format!("{what} memory usage is {}%", f2(v)));
        cx.set_th(&m, w, c);
        let l = cx.check_th(&m, v);
        me.add(cx, l);
        cx.perf(perf(m, me.get(&k).clone()).pct());
    }
}
