//! Unified Computing System and Firepower appliances
use super::{env, ios};
use crate::class;
use crate::devices::{generic::no_such_mode, host};
use crate::item::{nop, Class, Comp, Item, TABLEITEM};
use crate::plugin::{perf, Cx};
use crate::plugin::{CRITICAL, OK, WARNING};
use crate::re;

class!(SUB, "Subsystem");
class!(CPUTEMP, "CpuEnvStat", nop, cputemp_check);
class!(CPU, "ProcessorUnit", nop, cpu_check);
class!(MEM, "Mem", nop, mem_check);
class!(RACK, "RackUnit", nop, rack_check);
class!(RACKTEMP, "RackUnitTempStat", nop, racktemp_check);
class!(FAN, "Fan", nop, fan_check);
class!(PSU, "Powersupply", nop, psu_check);
class!(LED, "HealthLed", nop, led_check);
class!(CTRL, "Controller", nop, ctrl_check);
class!(DISK, "LocalDisk", nop, disk_check);
class!(LUN, "LocalLun", nop, lun_check);
class!(BATTERY, "LocalRaidBattery", nop, battery_check);

/// list, table, class, text in the summary
type List = (&'static str, &'static str, &'static Class, &'static str);

pub fn init(cx: &mut Cx) {
    if !cx.m("device::hardware::health") {
        return no_such_mode(cx);
    }
    let subsystems: [(&str, &str, Vec<List>); 5] = [
        ("cpu_subsystem", "PROCESSOR", vec![
            ("cpuenvstats", "cucsProcessorEnvStatsTable", &CPUTEMP, ""),
            ("processorunits", "cucsProcessorUnitTable", &CPU, "cpus"),
        ]),
        ("mem_subsystem", "MEMORY", vec![("memorys", "cucsMemoryUnitTable", &MEM, "dimms")]),
        ("rackunit_subsystem", "COMPUTE", vec![
            ("rackunits", "cucsComputeRackUnitTable", &RACK, "rack units"),
            ("rackunittemps", "cucsComputeRackUnitMbTempStatsTable", &RACKTEMP, ""),
        ]),
        ("equipment_subsystem", "EQUIPMENT", vec![
            ("fans", "cucsEquipmentFanTable", &FAN, "fans"),
            ("powersupplies", "cucsEquipmentPsuTable", &PSU, "powersupplies"),
            ("healthleds", "cucsEquipmentHealthLedTable", &LED, "leds"),
        ]),
        ("storage_subsystem", "STORAGE", vec![
            ("controllers", "cucsStorageControllerTable", &CTRL, "controllers"),
            ("localdisks", "cucsStorageLocalDiskTable", &DISK, "local disks"),
            ("localluns", "cucsStorageLocalLunTable", &LUN, "local luns"),
            ("localraidbatteries", "cucsStorageRaidBatteryTable", &BATTERY, "raid batteries"),
        ]),
    ];
    let wanted: Option<Vec<String>> =
        cx.opts.t("subsystem").map(|s| s.split(',').map(|x| re::trim(x).to_string()).collect());
    if let Some(w) = &wanted {
        let bad: Vec<&str> =
            w.iter().filter(|w| !subsystems.iter().any(|s| s.0 == w.as_str())).map(|w| w.as_str()).collect();
        if !bad.is_empty() {
            let known: Vec<&str> = subsystems.iter().map(|s| s.0).collect();
            let s = if bad.len() == 1 { "" } else { "s" };
            let t = format!("unknown subsystem{s} {}, implemented subsystems are: {}", bad.join(", "), known.join(", "));
            cx.exit(3, &t);
        }
    }
    let mut summary = vec![];
    let mut all = vec![];
    for (name, mib, lists) in subsystems {
        if wanted.as_ref().is_some_and(|w| !w.iter().any(|w| w == name)) {
            continue;
        }
        let mib = format!("CISCO-UNIFIED-COMPUTING-{mib}-MIB");
        let mut c = Comp::new(&SUB);
        for (list, table, class, text) in lists {
            let l = cx.tab(&mib, table, class);
            if !text.is_empty() {
                summary.push(format!("{} {text} checked", l.len()));
            }
            c.add(list, l);
        }
        all.push(c);
    }
    env::check_all(cx, &mut all);
    if let Some(w) = wanted {
        let l: Vec<String> = w.iter().map(|w| format!("{w} working fine")).collect();
        cx.reduce_short(&l.join(", "));
    }
    cx.reduce_short(&summary.join(", "));
}

fn cputemp_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("cucsProcessorEnvStatsDn");
    i.info(cx, format!("{n} temperature is {}C", i.f2("cucsProcessorEnvStatsTemperature")));
    i.ok(cx);
    cx.perf(perf(format!("temp_{n}"), i.get("cucsProcessorEnvStatsTemperature").clone()));
}
/// Is it operable?
fn state(i: &mut Item, cx: &mut Cx, text: String, st: &str) {
    i.info(cx, text);
    i.add(cx, if st == "operable" { OK } else { WARNING });
}
fn cpu_check(i: &mut Item, cx: &mut Cx) {
    if i.is("cucsProcessorUnitPresence", "equipped") {
        let st = i.s("cucsProcessorUnitOperability");
        state(i, cx, format!("cpu {} is {st}", i.s("cucsProcessorUnitRn")), &st);
    }
}
/// Dn, Presence and a status column of cucs*
fn part(i: &mut Item, cx: &mut Cx, prefix: &str, st: &str) {
    if !i.is(&format!("{prefix}Presence"), "missing") {
        let st = i.s(&format!("{prefix}{st}"));
        state(i, cx, format!("{} is {st}", i.s(&format!("{prefix}Dn"))), &st);
    }
}
fn mem_check(i: &mut Item, cx: &mut Cx) {
    part(i, cx, "cucsMemoryUnit", "OperState")
}
fn fan_check(i: &mut Item, cx: &mut Cx) {
    part(i, cx, "cucsEquipmentFan", "OperState")
}
fn psu_check(i: &mut Item, cx: &mut Cx) {
    part(i, cx, "cucsEquipmentPsu", "OperState")
}
fn ctrl_check(i: &mut Item, cx: &mut Cx) {
    part(i, cx, "cucsStorageController", "OperState")
}
fn lun_check(i: &mut Item, cx: &mut Cx) {
    part(i, cx, "cucsStorageLocalLun", "Operability")
}
fn battery_check(i: &mut Item, cx: &mut Cx) {
    part(i, cx, "cucsStorageRaidBattery", "Operability")
}
fn disk_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("cucsStorageLocalDisk{k}"));
    let st = g("Operability");
    if g("Presence") != "missing" {
        let t = format!("{} is {}/{}/{st}", g("Dn"), g("DiskState"), g("PowerState"));
        state(i, cx, t, &st);
    }
}
fn led_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("cucsEquipmentHealthLedHealthLedState");
    let t = format!("{} is {st}/{}", i.s("cucsEquipmentHealthLedName"), i.s("cucsEquipmentHealthLedColor"));
    i.info(cx, t);
    i.add(cx, match st.as_str() {
        "normal" => OK,
        "minor" => WARNING,
        _ => CRITICAL,
    });
}
fn rack_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("cucsComputeRackUnit{k}"));
    let st = g("OperState");
    i.info(cx, format!("rack unit {} is {} and {st}", g("Name"), g("Operability")));
    i.add(cx, if st == "ok" { OK } else { WARNING });
}
fn racktemp_check(i: &mut Item, cx: &mut Cx) {
    for t in ["Ambient", "Front", "Ioh1", "Ioh2", "Rear"] {
        let v = i.get(&format!("cucsComputeRackUnitMbTempStats{t}Temp")).clone();
        if v.truthy() {
            let label = format!("temp_{t}_{}", i.s("cucsComputeRackUnitMbTempStatsDn")).to_lowercase();
            cx.perf(perf(label, v));
        }
    }
}

// ---------------------------------------------------------------- Firepower

const FP: &str = "CISCO-FIREPOWER-AP-EQUIPMENT-MIB";
class!(FCHASSIS, "Chassis", nop, fchassis_check);
class!(FPOST, "POST", nop, fpost_check);
class!(FCARD, "SwitchCard", nop, fcard_check);
class!(FMODULE, "FanModule", nop, fmodule_check);
class!(FFAN, "Fan", nop, ffan_check);
class!(FPSU, "Psu", nop, fpsu_check);

pub fn firepower(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        let chassis = cx.tab(FP, "cfprApEquipmentChassisStatsTable", &FCHASSIS);
        let posts = cx.tab(FP, "cfprApEquipmentPOSTTable", &FPOST);
        let cards = cx.tab(FP, "cfprApEquipmentSwitchCardTable", &FCARD);
        let modules = cx.tab(FP, "cfprApEquipmentFanModuleTable", &FMODULE);
        let fans = with_stats(cx, "Fan", &FFAN);
        let psus = with_stats(cx, "Psu", &FPSU);
        Comp::new(&SUB)
            .with("chassisstats", chassis)
            .with("posts", posts)
            .with("switchcards", cards)
            .with("fanmodules", modules)
            .with("fans", fans)
            .with("psus", psus)
            .run(cx);
        env::alarms(cx);
        cx.reduce("hardware working fine");
    } else if cx.m("device::hardware::load") {
        host::ucd_load(cx)
    } else if cx.m("device::hardware::memory") {
        ios::mem(cx)
    } else if cx.m("device::connections") {
        ios::connections(cx)
    } else {
        no_such_mode(cx)
    }
}
fn with_stats(cx: &mut Cx, what: &str, class: &'static Class) -> Vec<Item> {
    let mut l = cx.tab(FP, &format!("cfprApEquipment{what}Table"), class);
    let stats = cx.tab(FP, &format!("cfprApEquipment{what}StatsTable"), &TABLEITEM);
    for i in &mut l {
        let dn = i.s(&format!("cfprApEquipment{what}Dn")) + "/stats";
        for s in stats.iter().filter(|s| s.is(&format!("cfprApEquipment{what}StatsDn"), &dn)) {
            i.copy_from(s);
        }
    }
    l
}
fn fchassis_check(i: &mut Item, cx: &mut Cx) {
    i.info(cx, format!("chassis {}", i.s("cfprApEquipmentChassisStatsDn")));
    if i.is("cfprApEquipmentChassisStatsSuspect", "true") {
        i.annotate(cx, "chassis stats are suspect");
        i.warning(cx);
    }
}
fn fpost_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("cfprApEquipmentPOST{k}"));
    let sev = g("Severity");
    i.info(cx, format!("{} {} has severity {sev}", g("Code"), g("Descr")));
    match sev.as_str() {
        "warning" | "minor" | "condition" => i.warning(cx),
        "major" | "critical" => i.critical(cx),
        _ => {}
    }
}
/// Attributes which must have a certain value: (attribute, name for the text, value)
fn expect(i: &mut Item, cx: &mut Cx, prefix: &str, name: &str, l: &[(&str, &str)]) {
    for (k, good) in l {
        let v = i.s(&format!("{prefix}{k}"));
        if v != *good {
            let short = prefix.trim_start_matches("cfprApEquipment");
            i.annotate(cx, &format!("{name} {}{} is {v}", short, k.trim_start_matches("Psu")));
            i.warning(cx);
        }
    }
}
fn fcard_check(i: &mut Item, cx: &mut Cx) {
    const P: &str = "cfprApEquipmentSwitchCard";
    let n = i.s("cfprApEquipmentSwitchCardDn");
    i.info(cx, format!("switch card {n} has state {}", i.s("cfprApEquipmentSwitchCardOperability")));
    expect(i, cx, P, &n, &[("Operability", "operable"), ("Act2FailState", "false")]);
}
fn fmodule_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("cfprApEquipmentFanModule{k}"));
    let (thermal, power) = (g("Thermal"), g("Power"));
    i.info(cx, format!("fan module {} has state {}", g("Rn"), g("OperState")));
    if thermal != "ok" {
        i.annotate(cx, "thermal problems");
        i.warning(cx);
    }
    if power != "on" {
        i.annotate(cx, "power is off");
        i.warning(cx);
    }
}
fn ffan_check(i: &mut Item, cx: &mut Cx) {
    const P: &str = "cfprApEquipmentFan";
    let g = |k: &str| i.s(&format!("{P}{k}"));
    let dn = g("Dn");
    i.info(cx, format!("{} fan {}@mod-{} has state {}", g("IntType"), g("Rn"), g("Module"), g("OperState")));
    expect(i, cx, P, &dn, &[("OperState", "operable"), ("Perf", "ok"), ("Thermal", "ok")]);
    cx.perf(perf(format!("{dn}_rpm"), i.get("cfprApEquipmentFanStatsSpeed").clone()));
}
fn fpsu_check(i: &mut Item, cx: &mut Cx) {
    const P: &str = "cfprApEquipmentPsu";
    let g = |k: &str| i.s(&format!("{P}{k}"));
    let (dn, rn) = (g("Dn"), g("Rn"));
    i.info(cx, format!("{} power supply {rn} has state {}", g("PsuType"), g("OperState")));
    expect(i, cx, P, &dn, &[("OperState", "operable")]);
    let l = [("Perf", "ok"), ("PsuFanStatus", "ok"), ("Power", "on"), ("Thermal", "ok"), ("Voltage", "ok")];
    expect(i, cx, P, &rn, &l);
    for (label, k) in [
        ("fan_rpm", "FanSpeed"),
        ("input210v", "Input210v"),
        ("input_power", "InputPower"),
        ("temp1", "PsuTemp1"),
        ("temp2", "PsuTemp2"),
        ("temp3", "PsuTemp3"),
    ] {
        cx.perf(perf(format!("{dn}_{label}"), i.get(&format!("{P}Stats{k}")).clone()));
    }
}
