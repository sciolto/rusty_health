//! Arista EOS
use super::generic::{no_such_mode, not_ported};
use super::host;
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::snmpglue::merge;
use crate::value::Val;

class!(ENV, "EnvironmentalSubsystem");
class!(SUB, "Subsystem");
class!(ENTITY, "Entity");
class!(CHASSIS, "Chassis");
class!(CONTAINER, "Container");
class!(MODULE, "Module");
class!(PORT, "Port");
class!(FAN, "Fan", nop, state);
class!(POWERSUPPLY, "Powersupply", nop, powersupply_check);
class!(SENSOR, "Sensor", sensor_finish, sensor_check);

const THRESHOLDS: [&str; 4] = [
    "aristaEntSensorThresholdLowWarning",
    "aristaEntSensorThresholdHighWarning",
    "aristaEntSensorThresholdLowCritical",
    "aristaEntSensorThresholdHighCritical",
];

pub fn init(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        environmental(cx);
        let l = cx.tab_f("HOST-RESOURCES-MIB", "hrStorageTable", &host::STORAGE, &|i, _| {
            i.re("hrStorageDescr", "^(Log|Core)$") || i.is("hrStorageType", "hrStorageFixedDisk")
        });
        Comp::new(&SUB).with("storages", l).run(cx);
        cx.reduce("environmental hardware working fine");
    } else if cx.m("device::hardware::load") {
        host::hr_cpu(cx);
    } else if cx.m("device::hardware::memory") {
        host::hr_mem(cx);
    } else if cx.m("device::bgp") || cx.m("device::ha::") || cx.m("device::interfacex::errdisabled") {
        not_ported(cx, "Arista");
    } else {
        no_such_mode(cx);
    }
}

fn environmental(cx: &mut Cx) {
    const M: &str = "ENTITY-MIB";
    const T: &str = "entPhysicalTable";
    let hits = cx.preload_tables(M, &[T], 3600);
    let mut l = cx.tab_r(M, T, &TABLEITEM, &["entPhysicalClass", "entPhysicalDescr", "entPhysicalName"]);
    cx.store_tables(M, &[T], &hits);
    let values = cx.tab("ENTITY-SENSOR-MIB", "entPhySensorTable", &TABLEITEM);
    let states = cx.tab("ENTITY-STATE-MIB", "entStateTable", &TABLEITEM);
    cx.maxrep = 5;
    let thresholds = cx.tab("ARISTA-ENTITY-SENSOR-MIB", "aristaEntSensorThresholdTable", &TABLEITEM);
    for t in [values, states, thresholds] {
        merge(&mut l, t);
    }
    for i in &mut l {
        i.class = match i.s("entPhysicalClass").as_str() {
            "chassis" => &CHASSIS,
            "container" => &CONTAINER,
            "fan" => &FAN,
            "module" => &MODULE,
            "port" => &PORT,
            "powerSupply" => &POWERSUPPLY,
            "sensor" => &SENSOR,
            _ => &ENTITY,
        };
        i.finish(cx);
    }
    l.retain(|i| !i.has("valid") || i.t("valid"));

    // a power supply which was pulled out is no longer in the table
    let mut c = Comp::new(&ENV);
    let supplies: Vec<String> =
        l.iter().filter(|i| i.is("entPhysicalClass", "powerSupply")).map(|i| i.s("entPhysicalDescr")).collect();
    c.me.set("powerSupplyList", supplies);
    if cx.opts.t("lookback").is_none() {
        cx.opts.set("lookback", Some("1800".into()));
    }
    c.me.valdiff_x(cx, "powersupplies", &["powerSupplyList"], true, 0);
    let list = |i: &Item, k: &str| -> Vec<String> { i.get(k).list().iter().map(|v| v.str()).collect() };
    let new = list(&c.me, "delta_found_powerSupplyList");
    let lost = list(&c.me, "delta_lost_powerSupplyList");
    if !new.is_empty() {
        c.me.msg(cx, OK, format!("{} new power supply ({})", new.len(), new.join(", ")));
    }
    if !lost.is_empty() {
        c.me.msg(cx, CRITICAL, format!("{} power supply missing ({})", lost.len(), lost.join(", ")));
    }
    c.add("entities", l);
    c.run(cx);
}

fn state(i: &mut Item, cx: &mut Cx) {
    let (usage, admin, oper) = (i.s("entStateUsage"), i.s("entStateAdmin"), i.s("entStateOper"));
    i.info(cx, format!("{} is {usage} (admin {admin}, oper {oper})", i.s("entPhysicalDescr")));
    let level = match (admin.as_str(), oper.as_str()) {
        ("unlocked", "enabled") => match usage.as_str() {
            "idle" | "active" => OK,
            "busy" => WARNING,
            _ => UNKNOWN,
        },
        ("unlocked", "disabled") => CRITICAL,
        ("unlocked", _) => UNKNOWN,
        ("locked", _) => OK,
        // the sensor has no value at the moment, this is not a failure
        ("unknown", "unknown") if i.is("entPhySensorOperStatus", "unavailable") => OK,
        (_, o) if o != "enabled" && i.is("entStateStandby", "providingService") && i.t("entPhySensorValue") => CRITICAL,
        _ => OK,
    };
    i.add(cx, level);
}

fn powersupply_check(i: &mut Item, cx: &mut Cx) {
    state(i, cx);
    let descr = i.s("entPhysicalDescr");
    let providing = i.is("entStateStandby", "providingService");
    if i.is("entStateAdmin", "locked") && i.is("entStateOper", "disabled") && providing && i.is("entStateUsage", "active") {
        let l = cx.mitigate(WARNING);
        i.msg(cx, l, format!("{descr} is down (pulled cable?)"));
    } else if i.is("entStateOper", "unknown") && i.is("entStateAdmin", "unknown") && providing {
        let l = cx.mitigate(CRITICAL);
        i.msg(cx, l, format!("{descr} is in an unknown state"));
    }
}

fn sensor_finish(i: &mut Item, _: &mut Cx) {
    // The unit (mA, mW) and the thresholds belong to the value before it was
    // scaled. The original compares amperes with milliamperes here.
    let exp = crate::tc::exponent(&i.s("entPhySensorScale")).filter(|e| *e != 0 && *e != -24);
    if let (Some(e), true) = (exp, i.t("entPhySensorValue")) {
        i.set("entPhySensorValue", (i.n("entPhySensorValue") * 10f64.powi(-e)).round());
    }
    let limit = |i: &Item, k: &str| i.n(k).abs() == 1e9;
    i.set("valid", !limit(i, "entPhySensorValue") as i32);
    for k in THRESHOLDS {
        if limit(i, k) {
            i.a.remove(k);
        }
    }
    if i.t("entPhySensorPrecision") {
        let div = 10f64.powf(i.n("entPhySensorPrecision"));
        for k in ["entPhySensorValue"].into_iter().chain(THRESHOLDS) {
            if i.t(k) {
                i.set(k, i.n(k) / div);
            }
        }
    }
}

fn sensor_check(i: &mut Item, cx: &mut Cx) {
    state(i, cx);
    let range = |low: &str, high: &str| {
        let f = |k: &str| if i.t(k) { i.s(k) } else { String::new() };
        let r = format!("{}:{}", f(low), f(high));
        if r == ":" { Val::default() } else { r.into() }
    };
    let (w, c) = if re::isi("no thresholds", &i.s("aristaEntSensorStatusDescr")) {
        (Val::default(), Val::default())
    } else {
        (range(THRESHOLDS[0], THRESHOLDS[1]), range(THRESHOLDS[2], THRESHOLDS[3]))
    };
    let label = format!("{}_{}", i.s("entPhysicalDescr"), i.s("entPhySensorUnitsDisplay"));
    cx.perf(perf(label, i.get("entPhySensorValue").clone()).wc(w, c));
}
