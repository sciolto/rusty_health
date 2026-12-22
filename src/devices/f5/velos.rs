//! F5 VELOS and rSeries (F5OS)
use super::super::generic::{no_such_mode, wanted_subsystems};
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{perf, Cx};

const M: &str = "F5-PLATFORM-STATS-MIB";

class!(SUB, "Subsystem");
class!(PROCESSOR, "Processorstat", nop, cpu_check);
class!(MEM, "Mem", nop, mem_check);
class!(TEMPERATURE, "Temperature", nop, temperature_check);
class!(DISK, "Disk", nop, disk_check);

pub fn init(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        health(cx);
    } else if cx.m("device::hardware::load") {
        let mut l = cx.tab(M, "cpuProcessorStatsTable", &PROCESSOR);
        let usage = cx.tab(M, "cpuUtilizationStatsTable", &TABLEITEM);
        for i in &mut l {
            let flat = i.flat();
            usage.iter().filter(|u| flat == format!("{}.1", u.flat())).for_each(|u| i.copy_from(u));
        }
        Comp::new(&SUB).with("processorstats", l).run(cx);
    } else if cx.m("device::hardware::memory") {
        let l = cx.tab(M, "memoryStatsTable", &MEM);
        let l = named(cx, l);
        Comp::new(&SUB).with("memories", l).run(cx);
    } else {
        no_such_mode(cx);
    }
}

/// The index of all the tables is a component, only this table has the names.
fn names(cx: &mut Cx) -> Vec<Item> {
    cx.tab_r(M, "cpuProcessorStatsTable", &TABLEITEM, &["index"])
}
fn named(cx: &mut Cx, mut l: Vec<Item>) -> Vec<Item> {
    let names = names(cx);
    for i in &mut l {
        let flat = format!("{}.1", i.flat());
        names.iter().filter(|n| n.flat() == flat).for_each(|n| i.copy_from(n));
    }
    l
}

fn health(cx: &mut Cx) {
    let known = ["temperature_subsystem", "disk_subsystem"];
    let wanted = wanted_subsystems(cx, &known);
    let want = |s: &str| wanted.as_ref().is_none_or(|w| w.iter().any(|w| w == s));
    if want(known[0]) {
        let l = cx.tab(M, "temperatureStatsTable", &TEMPERATURE);
        let l = named(cx, l);
        Comp::new(&SUB).with("temperatures", l).run(cx);
    }
    if want(known[1]) {
        let mut l = cx.tab(M, "diskInfoTable", &DISK);
        let names = names(cx);
        let usage = cx.tab(M, "diskUtilizationStatsTable", &TABLEITEM);
        for i in &mut l {
            let flat = i.flat();
            for n in &names {
                let n1 = n.flat();
                if n1.strip_suffix('1').is_some_and(|p| p.ends_with('.') && flat.starts_with(p)) {
                    i.copy_from(n);
                }
            }
            usage.iter().filter(|u| u.flat() == flat).for_each(|u| i.copy_from(u));
        }
        Comp::new(&SUB).with("disks", l).run(cx);
    }
    if let Some(w) = wanted {
        cx.reduce_short(&w.iter().map(|w| format!("{w} working fine")).collect::<Vec<_>>().join(", "));
    }
    cx.reduce_short("hardware working fine");
}

fn usage(i: &mut Item, cx: &mut Cx, label: String, key: &str, uom: &str) {
    cx.set_th(&label, 80, 90);
    let l = cx.check_th(&label, i.n(key));
    i.add(cx, l);
    cx.perf(perf(label, i.get(key).clone()).uom(uom));
}
fn cpu_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("index");
    i.info(cx, format!("cpu {n} usage is {}", i.f2("cpuCurrent")));
    usage(i, cx, format!("cpu_{n}_usage"), "cpuCurrent", "%");
}
fn mem_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("index");
    i.info(cx, format!("memory {n} usage is {}%", i.f2("memPercentageUsed")));
    usage(i, cx, format!("mem_{n}_usage"), "memPercentageUsed", "%");
}
fn temperature_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("index");
    i.info(cx, format!("{n} temperature is {}", i.f2("tempCurrent")));
    usage(i, cx, format!("temp_{n}"), "tempCurrent", "");
}
fn disk_check(i: &mut Item, cx: &mut Cx) {
    if i.defined("diskPercentageUsed") {
        let n = format!("{}/{}", i.s("index"), i.s("diskName"));
        i.info(cx, format!("disk {n} usage is {}%", i.d("diskPercentageUsed")));
        usage(i, cx, format!("disk_{n}_usage"), "diskPercentageUsed", "%");
    }
}
