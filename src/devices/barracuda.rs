//! Barracuda firewalls (phion)
use super::generic::no_such_mode;
use super::host;
use crate::class;
use crate::item::{nop, Comp, Item};
use crate::plugin::{perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;

const M: &str = "PHION-MIB";

class!(SUB, "Subsystem");
class!(SENSOR, "Sensor", sensor_finish, sensor_check);
class!(PARTITION, "Partition", nop, partition_check);
class!(RAIDEVENT, "RaidEvent", nop, raidevent_check);
class!(FWSTAT, "FWStat", nop, fwstat_check);
class!(SERVICE, "Service", nop, service_check);

pub fn init(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        cx.maxrep = 5;
        let sensors = cx.tab(M, "hwSensorsTable", &SENSOR);
        let partitions = cx.tab(M, "diskSpaceTable", &PARTITION);
        let events = cx.tab(M, "raidEventsTable", &RAIDEVENT);
        Comp::new(&SUB).with("sensors", sensors).with("partitions", partitions).with("raidevents", events).run(cx);
    } else if cx.m("device::hardware::load") {
        host::ucd_cpu(cx);
    } else if cx.m("device::hardware::memory") {
        host::ucd_mem(cx);
    } else if cx.m("device::fw::policy::connections") {
        let l = cx.tab(M, "fwStatsTable", &FWSTAT);
        Comp::new(&SUB).with("fwstats", l).run(cx);
    } else if cx.m("device::ha::") {
        ha(cx);
    } else {
        // reading the routes runs into a timeout otherwise
        if cx.m("device::routes") {
            cx.maxrep = 5;
        }
        no_such_mode(cx);
    }
}

fn sensor_finish(i: &mut Item, _: &mut Cx) {
    let what = match i.s("hwSensorType").as_str() {
        "temperature" => {
            i.set("hwSensorValue", i.n("hwSensorValue") / 1000.0);
            "temp"
        }
        "psu-status" => {
            let st = if i.n("hwSensorValue") == 1.0 { "ok" } else { "failed" };
            i.set("hwSensorValue", st);
            return;
        }
        "fan" => "fan",
        _ => return,
    };
    let word = if what == "fan" { "fan" } else { "temperature" };
    let name = i.s("hwSensorName").to_lowercase().replace(word, "");
    i.set("label", format!("{what}_{}", re::all(r"\s+", name.trim(), "_")));
}
fn sensor_check(i: &mut Item, cx: &mut Cx) {
    let (name, v) = (i.s("hwSensorName"), "hwSensorValue");
    let (text, warn, crit) = match i.s("hwSensorType").as_str() {
        "psu-status" => {
            i.info(cx, format!("{name} status is {}", i.s(v)));
            i.add(cx, if i.is(v, "ok") { OK } else { CRITICAL });
            return;
        }
        "temperature" => (format!("{name} temperature is {}C", i.f2(v)), "50", "60"),
        "fan" => (format!("{name} rpm is {}", i.f2(v)), "1000:5500", "100:6000"),
        _ => return,
    };
    i.info(cx, text);
    let label = i.s("label");
    cx.set_th(&label, warn, crit);
    let l = cx.check_th(&label, i.n(v));
    i.add(cx, l);
    cx.perf(perf(label, i.get(v).clone()));
}
fn partition_check(i: &mut Item, cx: &mut Cx) {
    let (name, v) = (i.s("partitionName"), "partitionUsedSpacePercent");
    i.info(cx, format!("partition {name} usage is {}%", i.f2(v)));
    i.percent(cx, format!("{}_usage", name.to_lowercase()), v, "80", "90");
}
fn raidevent_check(i: &mut Item, cx: &mut Cx) {
    let sev = i.s("raidEventSev");
    i.info(cx, format!("level {sev} raid event: {} at {}", i.s("raidEventText"), i.s("raidEventTime")));
    i.add(cx, match sev.as_str() {
        "error" => CRITICAL,
        "warning" | "unknown" => WARNING,
        _ => OK,
    });
}

fn fwstat_check(i: &mut Item, cx: &mut Cx) {
    let v = "firewallSessions64";
    cx.set_default_th(300000, 400000);
    let l = cx.check_default(i.n(v));
    cx.add(l, format!("fw has {} open sessions", i.s(v)));
    cx.perf(perf("fw_sessions", i.get(v).clone()));
}

/// The nodes of a cluster only differ in the state of their services.
fn ha(cx: &mut Cx) {
    let l = cx.tab(M, "serverServicesTable", &SERVICE);
    let none = l.is_empty();
    if cx.m("device::ha::role") {
        if cx.opts.t("role").is_none() {
            cx.opts.set("role", Some("active".into()));
        }
        Comp::new(&SUB).with("services", l).run(cx);
        cx.ok(format!("{} node", cx.opts.get("role").unwrap_or("")));
        if none {
            cx.unknown("no failover service found. (only )");
        }
    } else if cx.m("device::ha::status") {
        let bad = ["blocked", "wild", "unknown_3"];
        if none || l.iter().any(|i| bad.contains(&i.s("serverServiceState").as_str())) {
            cx.add(WARNING, "no failover service found or blovked services found");
        } else {
            cx.ok("failover services are running, no blocked services found");
        }
    }
}
fn service_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("serverServiceState");
    i.info(cx, format!("service {} is {st}", i.s("serverServiceName")));
    let active = cx.opts.get("role") == Some("active");
    i.add(cx, match st.as_str() {
        "blocked" => CRITICAL,
        "started" | "stopped" if (st == "started") == active => OK,
        "started" | "stopped" => WARNING,
        _ => UNKNOWN,
    });
}
