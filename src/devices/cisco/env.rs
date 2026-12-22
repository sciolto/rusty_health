//! Fans, power supplies, sensors, modules and alarms:
//! CISCO-ENVMON-MIB, CISCO-ENTITY-FRU-CONTROL-MIB, CISCO-ENTITY-SENSOR-MIB,
//! CISCO-ENTITY-ALARM-MIB, ENTITY-SENSOR-MIB
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::value::{str_num, Val};

class!(SUB, "Subsystem");

/// Copies the description of the entity with the same index to the items.
pub fn describe(cx: &mut Cx, items: &mut [Item], class: &str) {
    let l = cx.tab_r("ENTITY-MIB", "entPhysicalTable", &TABLEITEM, &["entPhysicalDescr", "entPhysicalClass"]);
    for e in l.iter().filter(|e| e.is("entPhysicalClass", class)) {
        for i in items.iter_mut().filter(|i| i.flat == e.flat) {
            i.set("_descr", e.s("entPhysicalDescr"));
        }
    }
}
/// " (description)" if there is an entity
pub fn descr(i: &Item) -> String {
    if i.has("_descr") { format!(" ({})", i.s("_descr")) } else { String::new() }
}

pub fn check_all(cx: &mut Cx, l: &mut [Comp]) {
    l.iter_mut().for_each(|c| c.check(cx));
    l.iter().for_each(|c| c.dump_if(cx));
}

// ---------------------------------------------------------------- CISCO-ENVMON-MIB

class!(EFAN, "Fan", nop, efan_check);
class!(ETEMP, "Temperature", etemp_finish, etemp_check);
class!(ETEMPS, "Simple", nop, etemps_check);
class!(EPS, "Powersupply", nop, eps_check);
class!(EVOLT, "Voltage", nop, evolt_check);

pub fn envmon(cx: &mut Cx) -> Vec<Comp> {
    const M: &str = "CISCO-ENVMON-MIB";
    let one = |n, l| Comp::new(&SUB).with(n, l);
    let fans = cx.tab(M, "ciscoEnvMonFanStatusTable", &EFAN);
    let temps = cx.tab_f(M, "ciscoEnvMonTemperatureStatusTable", &ETEMP, &|i, _| {
        !i.is("ciscoEnvMonTemperatureState", "notPresent") && !i.is("ciscoEnvMonTemperatureState", "notFunctioning")
    });
    let ps = cx.tab(M, "ciscoEnvMonSupplyStatusTable", &EPS);
    let volts = cx.tab(M, "ciscoEnvMonVoltageStatusTable", &EVOLT);
    vec![one("fans", fans), one("temperatures", temps), one("supplies", ps), one("voltages", volts)]
}

fn efan_check(i: &mut Item, cx: &mut Cx) {
    i.ensure_index("ciscoEnvMonFanStatusIndex");
    let st = i.s("ciscoEnvMonFanState");
    i.info(cx, format!("fan {} ({}) is {st}", i.d("ciscoEnvMonFanStatusIndex"), i.s("ciscoEnvMonFanStatusDescr")));
    if st != "notPresent" && st != "normal" {
        i.critical(cx);
    }
}

fn evolt_check(i: &mut Item, cx: &mut Cx) {
    i.ensure_index("ciscoEnvMonVoltageStatusIndex");
    let st = i.s("ciscoEnvMonVoltageState");
    let t = format!("voltage {} ({}) is {st}", i.d("ciscoEnvMonVoltageStatusIndex"), i.s("ciscoEnvMonVoltageStatusDescr"));
    i.info(cx, t);
    if st != "notPresent" && st != "normal" {
        i.critical(cx);
    }
    let v = |k: &str| i.get(&format!("ciscoEnvMonVoltage{k}")).clone();
    let p = perf(format!("mvolt_{}", i.s("ciscoEnvMonVoltageStatusIndex")), v("StatusValue"));
    cx.perf(p.wc(v("ThresholdLow"), v("ThresholdHigh")));
}

fn eps_check(i: &mut Item, cx: &mut Cx) {
    i.ensure_index("ciscoEnvMonSupplyStatusIndex");
    let st = i.s("ciscoEnvMonSupplyState");
    let t = format!("powersupply {} ({}) is {st}", i.d("ciscoEnvMonSupplyStatusIndex"), i.s("ciscoEnvMonSupplyStatusDescr"));
    i.info(cx, t);
    if st == "notPresent" {
    } else if st == "warning" {
        i.warning(cx);
    } else if st == "shutdown" && i.is("ciscoEnvMonSupplySource", "ac") {
        // https://communities.ca.com/thread/241748773
        let stack = cx.obj_i("ENTITY-MIB", "entPhysicalModelName", "1").str();
        if re::isi("C(3850|3750|3560)", &stack) {
            i.blacklisted = true;
            i.annotate(cx, "Bug CSCuv18572");
        }
        i.critical(cx);
    } else if st != "normal" {
        i.critical(cx);
    } else if i.re("ciscoEnvMonSupplyStatusDescr", r"Sw\d+, PS\d+ Normal, RPS Critical") {
        i.warning(cx);
    }
}

fn etemp_finish(i: &mut Item, _: &mut Cx) {
    if !i.has("ciscoEnvMonTemperatureStatusValue") {
        i.class = &ETEMPS;
    }
    i.ensure_index("ciscoEnvMonTemperatureStatusIndex");
    i.or_set("ciscoEnvMonTemperatureLastShutdown", 0);
    let v = i.n("ciscoEnvMonTemperatureStatusValue");
    if v > 200.0 {
        i.set("ciscoEnvMonTemperatureStatusValue", v - 255.0);
    }
}
fn etemp_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.d(&format!("ciscoEnvMonTemperature{k}"));
    let st = i.s("ciscoEnvMonTemperatureState");
    let (n, descr) = (g("StatusIndex"), i.s("ciscoEnvMonTemperatureStatusDescr"));
    let (v, max) = (g("StatusValue"), g("Threshold"));
    if i.n("ciscoEnvMonTemperatureStatusValue") > i.n("ciscoEnvMonTemperatureThreshold") {
        i.info(cx, format!("temperature {n} {descr} is too high ({v} of {max} max = {st})"));
        match st.as_str() {
            "warning" => i.warning(cx),
            "critical" => i.critical(cx),
            _ => {}
        }
    } else {
        i.info(cx, format!("temperature {n} {descr} is {v} (of {max} max = normal)"));
        i.ok(cx);
    }
    let p = perf(
        format!("temp_{}", i.s("ciscoEnvMonTemperatureStatusIndex")),
        i.get("ciscoEnvMonTemperatureStatusValue").clone(),
    );
    cx.perf(p.wc(i.get("ciscoEnvMonTemperatureThreshold").clone(), Val::Undef));
}
fn etemps_check(i: &mut Item, cx: &mut Cx) {
    i.or_set("ciscoEnvMonTemperatureStatusDescr", 0);
    let st = i.s("ciscoEnvMonTemperatureState");
    let (n, descr) = (i.d("ciscoEnvMonTemperatureStatusIndex"), i.s("ciscoEnvMonTemperatureStatusDescr"));
    i.info(cx, format!("temperature {n} {descr} is {st}"));
    match st.as_str() {
        "normal" => i.ok(cx),
        "warning" => i.warning(cx),
        "critical" => i.critical(cx),
        _ => {}
    }
}

// ---------------------------------------------------------------- CISCO-ENTITY-FRU-CONTROL-MIB

class!(FFAN, "Fan", nop, ffan_check);
class!(FPS, "Powersupply", fps_finish, fps_check);
class!(FMOD, "Module", nop, fmod_check);

pub fn fru(cx: &mut Cx) -> Vec<Comp> {
    const M: &str = "CISCO-ENTITY-FRU-CONTROL-MIB";
    let mut fans = cx.tab_r(M, "cefcFanTrayStatusTable", &FFAN, &["cefcFanTrayOperStatus"]);
    cx.maxrep = 40;
    describe(cx, &mut fans, "fan");
    cx.maxrep = 25;
    let mut ps =
        cx.tab_r(M, "cefcFRUPowerStatusTable", &FPS, &["cefcFRUPowerAdminStatus", "cefcFRUPowerOperStatus"]);
    describe(cx, &mut ps, "powerSupply");
    let mut mods = cx.tab_r(M, "cefcModuleTable", &FMOD, &["cefcModuleAdminStatus", "cefcModuleOperStatus"]);
    describe(cx, &mut mods, "module");
    let one = |n, l| Comp::new(&SUB).with(n, l);
    vec![one("fans", fans), one("powersupplies", ps), one("modules", mods)]
}
pub fn fru_check(cx: &mut Cx, l: &mut [Comp]) {
    l.iter_mut().for_each(|c| c.check(cx));
    if cx.code() == OK {
        cx.ok("environmental hardware working fine");
    }
}

fn mitigated(cx: &Cx) -> bool {
    cx.mitigate(CRITICAL + 9) == OK
}
fn ffan_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("cefcFanTrayOperStatus");
    i.info(cx, format!("fan/tray {}{} status is {st}", i.flat(), descr(i)));
    match st.as_str() {
        "unknown" => i.unknown(cx),
        "down" | "warning" => i.warning(cx),
        _ => {}
    }
}
fn fps_finish(i: &mut Item, _: &mut Cx) {
    i.or_set("cefcFRUPowerAdminStatus", "on");
}
fn fps_check(i: &mut Item, cx: &mut Cx) {
    let (adm, op) = (i.s("cefcFRUPowerAdminStatus"), i.s("cefcFRUPowerOperStatus"));
    let d = if i.has("_descr") { format!(" ({} )", i.s("_descr")) } else { String::new() };
    i.info(cx, format!("power supply {}{d} admin status is {adm}, oper status is {op}", i.flat()));
    if adm == "off" && mitigated(cx) {
        i.ok(cx);
    } else {
        match op.as_str() {
            "on" => {}
            "unknown" => i.unknown(cx),
            "onButFanFail" => i.warning(cx),
            _ => i.critical(cx),
        }
    }
}
fn fmod_check(i: &mut Item, cx: &mut Cx) {
    let (adm, op) = (i.s("cefcModuleAdminStatus"), i.s("cefcModuleOperStatus"));
    i.info(cx, format!("module {}{} admin status is {adm}, oper status is {op}", i.flat(), descr(i)));
    if adm != "enabled" && mitigated(cx) {
        i.ok(cx);
    }
    match op.as_str() {
        "unknown" => i.unknown(cx),
        "failed" | "missing" | "okButPowerOverCritical" | "powerDenied" => i.critical(cx),
        "mismatchWithParent" | "mismatchConfig" | "diagFailed" | "outOfServiceAdmin" | "outOfServiceEnvTemp"
        | "powerDown" | "okButPowerOverWarning" | "okButAuthFailed" => i.warning(cx),
        _ => {}
    }
}

// ---------------------------------------------------------------- CISCO-ENTITY-SENSOR-MIB

class!(SENSOR, "Sensor", sensor_finish, sensor_check);

pub fn sensors(cx: &mut Cx) -> Comp {
    const M: &str = "CISCO-ENTITY-SENSOR-MIB";
    cx.maxrep = 128;
    let mut l = cx.tab_x(
        M,
        "entSensorValueTable",
        &SENSOR,
        &["entSensorType", "entSensorScale", "entSensorStatus", "entSensorValue"],
        &[],
        &|i, cx| cx.filter_name(&i.flat()),
    );
    cx.maxrep = 96;
    let th = cx.tab_r(
        M,
        "entSensorThresholdTable",
        &TABLEITEM,
        &["entSensorThresholdSeverity", "entSensorThresholdValue", "entSensorThresholdEvaluation"],
    );
    for s in &mut l {
        let f = s.flat();
        let mine: Vec<&Item> = th.iter().filter(|t| t.i(0) == f).collect();
        s.set("_thresholds", mine.len());
        for (n, t) in mine.iter().enumerate() {
            for k in ["Severity", "Value", "Evaluation"] {
                s.set(&format!("_{k}{n}"), t.get(&format!("entSensorThreshold{k}")).clone());
            }
        }
    }
    describe(cx, &mut l, "sensor");
    Comp::new(&SUB).with("sensors", l)
}

fn sensor_finish(i: &mut Item, _: &mut Cx) {
    i.set("entPhysicalIndex", i.flat());
    i.or_set("entSensorMeasuredEntity", "undef");
}

fn sensor_check(i: &mut Item, cx: &mut Cx) {
    let (typ, idx, st) = (i.s("entSensorType"), i.flat(), i.s("entSensorStatus"));
    i.info(cx, format!("{typ} sensor {idx}{} is {st}", descr(i)));
    match st.as_str() {
        "nonoperational" => i.critical(cx),
        "unknown_10" | "unavailable" => return,
        _ if typ == "truthvalue" => {
            if st != "ok" {
                i.critical(cx);
            }
            return;
        }
        _ => {}
    }
    let label = format!("sens_{typ}_{idx}");
    let own = cx.get_th(&label);
    let n = i.n("_thresholds") as usize;
    let val = i.get("entSensorValue").clone();
    let v = val.num();
    let fires = |i: &Item, sev: &str| (0..n).any(|t| i.is(&format!("_Severity{t}"), sev) && i.is(&format!("_Evaluation{t}"), "true"));
    let what = format!("{typ} sensor {idx} threshold evaluation is true");
    if n == 2 {
        for (a, b) in [(0, 1), (1, 0)] {
            if !i.defined(&format!("_Severity{a}")) {
                match i.s(&format!("_Severity{b}")).as_str() {
                    "minor" => i.set(&format!("_Severity{a}"), "major"),
                    "major" => i.set(&format!("_Severity{a}"), "minor"),
                    _ => {}
                }
            }
        }
        let limit = |sev: &str| {
            (0..2).find(|t| i.is(&format!("_Severity{t}"), sev)).map_or(Val::Undef, |t| i.get(&format!("_Value{t}")).clone())
        };
        let (minor, major) = (limit("minor"), limit("major"));
        cx.set_th(&label, minor.clone(), major.clone());
        let hit = |own: &Option<String>, sev: &str, l: usize, cx: &Cx| match own {
            Some(_) => cx.check_th(&label, v) == l,
            None => fires(i, sev),
        };
        let or = |own: &Option<String>, t: Val| own.clone().map_or(t, Val::from);
        let (w, c) = (or(&own.0, minor), or(&own.1, major));
        if hit(&own.1, "major", CRITICAL, cx) {
            i.msg(cx, CRITICAL, format!("{what} (value: {}, major threshold: {})", val.str(), c.str()));
        } else if hit(&own.0, "minor", WARNING, cx) {
            i.msg(cx, WARNING, format!("{what} (value: {}, minor threshold: {})", val.str(), w.str()));
        }
        cx.perf(perf(label, val).wc(w, c));
    } else if val.defined() {
        let l = if own.0.is_some() || own.1.is_some() { cx.check_th(&label, v) } else { OK };
        let hit = l == CRITICAL && own.1.is_some() || l == WARNING && own.0.is_some();
        let p = perf(label, val.clone());
        if hit {
            i.msg(cx, l, format!("{what} (value: {})", val.str()));
            cx.perf(p.wc(own.0, own.1));
        } else {
            cx.perf(p);
        }
    } else if (0..n).any(|t| i.is(&format!("_Evaluation{t}"), "true")) {
        i.msg(cx, WARNING, what);
    }
}

// ---------------------------------------------------------------- CISCO-ENTITY-ALARM-MIB

class!(ALARM, "Alarm", alarm_finish, nop);

pub fn alarms(cx: &mut Cx) {
    const M: &str = "CISCO-ENTITY-ALARM-MIB";
    let l = cx.tab_f(M, "ceAlarmTable", &ALARM, &|i, cx| cx.filter_name(&i.flat()));
    let map = cx.tab(M, "ceAlarmDescrMapTable", &TABLEITEM);
    let descr = cx.tab(M, "ceAlarmDescrTable", &TABLEITEM);
    let ents = cx.tab("ENTITY-MIB", "entPhysicalTable", &TABLEITEM);
    let mut me = Item::new(&SUB);
    let l: Vec<Item> =
        l.into_iter().filter(|i| !i.is("ceAlarmSeverity", "none") && !i.is("ceAlarmSeverity", "info")).collect();
    let none = l.is_empty();
    for mut i in l {
        let e = ents.iter().rfind(|e| e.flat == i.flat);
        let vendor = e.map_or(String::new(), |e| e.s("entPhysicalVendorType"));
        let location = e.map_or("unknown".into(), |e| e.s("entPhysicalDescr"));
        let Some(m) = map.iter().find(|m| m.is("ceAlarmDescrVendorType", &vendor)) else { continue };
        for t in i.s("ceAlarmTypes").split(',').filter(|t| !t.is_empty()) {
            for a in descr.iter().filter(|a| a.i(0) == m.i(0) && a.i(1) == t) {
                let sev = a.s("ceAlarmDescrSeverity");
                let t = format!("{sev} alarm '{}' in entity {} ({location})", a.s("ceAlarmDescrText"), i.d("entPhysicalIndex"));
                i.info(cx, t);
                match sev.as_str() {
                    "critical" | "major" => i.critical(cx),
                    "minor" => i.warning(cx),
                    "info" => i.ok(cx),
                    _ => {}
                }
            }
        }
        if cx.verbose() >= 2 {
            i.dump();
        }
    }
    if none || cx.code() == OK {
        me.info(cx, "no alarms");
        me.ok(cx);
    }
}
fn alarm_finish(i: &mut Item, _: &mut Cx) {
    i.set("entPhysicalIndex", i.flat());
    // the original only looks at the first octet
    let o = i.s("ceAlarmList").chars().next().filter(|_| i.t("ceAlarmList")).map_or(0, |c| c as u32);
    let l: Vec<String> = (0..8).filter(|b| o & (1 << b) != 0).map(|b| b.to_string()).collect();
    i.set("ceAlarmTypes", l.join(","));
}

// ---------------------------------------------------------------- ENTITY-SENSOR-MIB

class!(PSENSOR, "Sensor", psensor_finish, psensor_check);
class!(PFAN, "Fan", nop, psensor_check);
class!(PDUMBFAN, "DumbFan", nop, psensor_check);
class!(PTEMP, "Temperature", nop, psensor_check);
class!(PPOWER, "Power", nop, psensor_check);

pub fn entity_sensors(cx: &mut Cx) {
    entity_sensors_without(cx, &[]);
}
/// skip: indices of entities which were already checked
pub fn entity_sensors_without(cx: &mut Cx, skip: &[f64]) {
    let ents = cx.tab("ENTITY-MIB", "entPhysicalTable", &TABLEITEM);
    let mut l = cx.tab("ENTITY-SENSOR-MIB", "entPhySensorTable", &PSENSOR);
    if l.iter().any(|s| !ents.iter().any(|e| e.flat == s.flat)) {
        // no relation between sensors and entities. simply count them
        let mut o = vec![];
        for (typ, class, some) in
            [("rpm", "fan", "some_fan"), ("watts", "powerSupply", "some_powersupply"), ("celsius", "sensor", "some_sensor")]
        {
            let mut names = ents.iter().filter(|e| e.is("entPhysicalClass", class));
            for mut s in l.iter().filter(|s| s.is("entPhySensorType", typ)).cloned() {
                let n = names.next().map_or(some.into(), |e| e.s("entPhysicalName"));
                s.set("entPhySensorEntityName", n);
                o.push(s);
            }
        }
        l = o;
    } else {
        for s in &mut l {
            let n = ents.iter().rfind(|e| e.flat == s.flat).map_or(String::new(), |e| e.s("entPhysicalName"));
            if n.starts_with("Fan") && s.is("entPhySensorType", "other") {
                s.class = &PDUMBFAN;
            }
            s.set("entPhySensorEntityName", n);
            s.set("entPhysicalIndex", s.flat());
        }
    }
    l.retain(|i| !skip.contains(&i.n("entPhysicalIndex")));
    l.iter_mut().for_each(|i| i.check(cx));
    if cx.code() == OK {
        cx.ok("environmental hardware working fine");
    }
    if cx.verbose() >= 2 {
        l.iter().for_each(|i| i.dump());
    }
}
fn psensor_finish(i: &mut Item, _: &mut Cx) {
    match i.s("entPhySensorType").as_str() {
        "rpm" => i.class = &PFAN,
        "celsius" => i.class = &PTEMP,
        "watts" => i.class = &PPOWER,
        _ => {}
    }
}
fn psensor_check(i: &mut Item, cx: &mut Cx) {
    let (typ, name, st) = (i.s("entPhySensorType"), i.s("entPhySensorEntityName"), i.s("entPhySensorOperStatus"));
    if st != "ok" {
        i.info(cx, format!("{typ} sensor {name} has status {st}"));
        i.add(cx, if st == "nonoperational" { CRITICAL } else { UNKNOWN });
    } else {
        i.info(cx, format!("{typ} sensor {name} reports {}{}", i.s("entPhySensorValue"), i.s("entPhySensorUnitsDisplay")));
    }
    let label = match typ.as_str() {
        "celsius" => format!("temp_{}", re::first(r"[Tt]emperature\s*@\s*(.*)", &name, "$1")),
        "rpm" => format!("fan_{}", re::all(r"Fan #(\d+)", &re::all(" RPM$", &name, ""), "$1")),
        "watts" => format!("power_{name}"),
        _ => return,
    };
    cx.perf(perf(label, i.get("entPhySensorValue").clone()));
}

/// a.b.c is at least x.y.z
pub fn version_is_minimum(version: &str, min: &str) -> bool {
    let n = |s: &str| s.split('.').map(|x| str_num(x) as i64).collect::<Vec<_>>();
    let (mut a, mut b) = (n(version), n(min));
    let l = a.len().max(b.len());
    a.resize(l, 0);
    b.resize(l, 0);
    a >= b
}
