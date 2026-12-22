//! Foundry, Brocade IronWare and FastIron
use super::generic::{no_such_mode, not_ported};
use crate::class;
use crate::item::{nop, Comp, Item};
use crate::plugin::{perf, Cx, UNKNOWN};
use crate::value::Val;

const M: &str = "FOUNDRY-SN-AGENT-MIB";

class!(SUB, "Subsystem");
class!(CPU, "Cpu", nop, cpu_check);
class!(POWERSUPPLY, "Powersupply", nop, powersupply_check);
class!(FAN, "Fan", fan_finish, fan_check);
class!(TEMPERATURE, "Temperature", temperature_finish, temperature_check);
class!(MODULE, "Module", nop, module_check);

pub fn init(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        health(cx);
    } else if cx.m("device::hardware::load") {
        load(cx);
    } else if cx.m("device::hardware::memory") {
        let mut me = Item::new(&SUB);
        me.objs(cx, M, "snAgGblDynMemUtil");
        me.info(cx, "checking memory");
        if me.defined("snAgGblDynMemUtil") {
            usage(&mut me, cx, "memory", "snAgGblDynMemUtil", 80, 99);
        } else {
            me.msg(cx, UNKNOWN, "cannot aquire memory usage");
        }
    } else if cx.m("device::lb") {
        not_ported(cx, "Foundry");
    } else {
        no_such_mode(cx);
    }
}

fn usage(me: &mut Item, cx: &mut Cx, what: &str, key: &str, warn: i32, crit: i32) {
    me.info(cx, format!("{what} usage is {}%", me.f2(key)));
    cx.set_default_th(warn, crit);
    let l = cx.check_default(me.n(key));
    me.add(cx, l);
    cx.perf(perf(format!("{what}_usage"), me.get(key).clone()).pct());
}

fn load(cx: &mut Cx) {
    let cpus = cx.tab(M, "snAgentCpuUtilTable", &CPU);
    if cpus.is_empty() {
        let mut me = Item::new(&SUB);
        me.objs(cx, M, "snAgGblCpuUtil1MinAvg");
        return usage(&mut me, cx, "cpu", "snAgGblCpuUtil1MinAvg", 50, 90);
    }
    // averages of 1, 5, 60 and 300 seconds
    let interval = cx.opts.t("lookback").unwrap_or("300").to_string();
    cpus.into_iter().filter(|i| i.is("snAgentCpuUtilInterval", &interval)).for_each(|mut i| i.check(cx));
}
fn cpu_check(i: &mut Item, cx: &mut Cx) {
    let k = "snAgentCpuUtilValue";
    if i.defined("snAgentCpuUtil100thPercent") {
        i.set(k, i.n("snAgentCpuUtil100thPercent") / 100.0);
    }
    // the unit is a 100th of a percent, but sometimes it's percent in reality
    if i.n(k) > 100.0 {
        i.set(k, i.n(k) / 100.0);
    }
    let slot = i.s("snAgentCpuUtilSlotNum");
    i.info(cx, format!("cpu {slot} usage is {}", i.f2(k)));
    cx.set_default_th(80, 90);
    let l = cx.check_default(i.n(k));
    i.add(cx, l);
    cx.perf(perf(format!("cpu_{slot}"), i.get(k).clone()).pct());
}

fn health(cx: &mut Cx) {
    let supplies = cx.tab(M, "snChasPwrSupplyTable", &POWERSUPPLY);
    let fans = cx.tab(M, "snChasFanTable", &FAN);
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "snChasActualTemperature snChasWarningTemperature snChasShutdownTemperature");
    let temperatures = cx.tab(M, "snAgentTempTable", &TEMPERATURE);
    let rows = ["snAgentBrdMainBrdDescription", "snAgentBrdMainBrdId", "snAgentBrdExpBrdDescription", "snAgentBrdModuleStatus", "snAgentBrdRedundantStatus"];
    let modules = cx.tab_r(M, "snAgentBrdTable", &MODULE, &rows);

    Comp::new(&SUB).with("powersupplies", supplies).run(cx);
    Comp::new(&SUB).with("fans", fans).run(cx);
    // half degrees
    let half = |k: &str| Val::from(me.n(k) / 2.0);
    let chassis = me.defined("snChasActualTemperature");
    let (actual, warn, crit) =
        (half("snChasActualTemperature"), half("snChasWarningTemperature").str(), half("snChasShutdownTemperature").str());
    if chassis {
        let m = "temperature_chassis";
        me.info(cx, format!("chassis temperature is {}C", crate::plugin::f2(actual.num())));
        cx.set_th(m, &warn, &crit);
        let l = cx.check_th(m, actual.num());
        me.add(cx, l);
        cx.perf(perf(m, actual));
    }
    for t in &temperatures {
        let (w, c) = if chassis { (warn.as_str(), crit.as_str()) } else { ("60", "70") };
        cx.set_th(&t.s("label"), w, c);
    }
    Comp::new(&SUB).with("temperatures", temperatures).run(cx);
    Comp::new(&SUB).with("boards", modules).run(cx);
    cx.reduce("hardware working fine");
}
fn powersupply_check(i: &mut Item, cx: &mut Cx) {
    let (d, st) = (i.s("snChasPwrSupplyDescription"), i.s("snChasPwrSupplyOperStatus"));
    i.info(cx, format!("{d} oper status {st}"));
    if st == "failure" && !d.contains("not present") {
        i.critical(cx);
    }
}
fn fan_finish(i: &mut Item, _: &mut Cx) {
    i.or_set("snChasFanDescription", format!("fan {}", i.s("snChasFanIndex")));
}
fn fan_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("snChasFanOperStatus");
    i.info(cx, format!("{} status is {st}", i.s("snChasFanDescription")));
    if st == "failure" {
        i.critical(cx);
    }
}
fn temperature_finish(i: &mut Item, _: &mut Cx) {
    i.set("label", format!("temperature_{}:{}", i.i(1), i.i(0)));
    if i.t("snAgentTempValue") {
        i.set("snAgentTempValue", i.n("snAgentTempValue") / 2.0);
    }
}
fn temperature_check(i: &mut Item, cx: &mut Cx) {
    let k = "snAgentTempValue";
    if !i.t(k) {
        return;
    }
    i.info(cx, format!("temperature {} in slot {} is {}C", i.i(1), i.i(0), i.f2(k)));
    let label = i.s("label");
    let l = cx.check_th(&label, i.n(k));
    i.add(cx, l);
    cx.perf(perf(label, i.get(k).clone()));
}
fn module_check(i: &mut Item, cx: &mut Cx) {
    let (st, red) = (i.s("snAgentBrdModuleStatus"), i.s("snAgentBrdRedundantStatus"));
    i.info(cx, format!("module {} status is {st}, redundancy status is {red}", i.s("snAgentBrdMainBrdDescription")));
    if red == "crashed" || st == "moduleRejected" {
        i.warning(cx);
    } else if st == "moduleBad" {
        i.critical(cx);
    }
}
