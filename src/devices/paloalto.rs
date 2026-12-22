//! Palo Alto firewalls
use super::cisco::env::entity_sensors;
use super::generic::no_such_mode;
use super::host;
use crate::class;
use crate::item::Item;
use crate::plugin::{human, now, perf, Cx};
use crate::plugin::{OK, WARNING};
use crate::value::Val;
use serde_json::{json, Map};

const M: &str = "PAN-COMMON-MIB";

class!(SUB, "Subsystem");

pub fn init(cx: &mut Cx) {
    cx.class = "PaloAlto";
    if cx.m("device::hardware::health") {
        entity_sensors(cx);
        host::hr_environmental(cx);
    } else if cx.m("device::hardware::load") {
        host::hr_cpu(cx);
    } else if cx.m("device::hardware::memory") {
        host::hr_mem(cx);
    } else if cx.m("device::ha::") {
        ha(cx);
    } else if cx.m("device::lb::session") {
        let mut me = Item::new(&SUB);
        me.objs(cx, M, "panSessionUtilization");
        me.info(cx, "checking sessions");
        me.info(cx, format!("session table usage is {}%", me.f2("panSessionUtilization")));
        cx.set_th("session_usage", 80, 90);
        let l = cx.check_th("session_usage", me.n("panSessionUtilization"));
        me.add(cx, l);
        cx.perf(perf("session_usage", me.get("panSessionUtilization").clone()).pct());
    } else if cx.m("device::security") {
        security(cx);
    } else {
        no_such_mode(cx);
    }
}

/// For the uptime mode
pub fn pretty_sysdesc(cx: &mut Cx) -> String {
    let sw = cx.obj(M, "panSysSwVersion").str();
    let hw = cx.obj(M, "panSysHwVersion").str();
    format!("{}, sw version {sw}, hw version: {hw}", cx.productname)
}

fn ha(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "panSysHAMode panSysHAState panSysHAPeerState");
    if cx.m("device::ha::role") && cx.opts.t("role").is_none() {
        cx.opts.set("role", Some("active".into()));
    }
    let role = cx.o("role").unwrap_or_default();
    let state = me.s("panSysHAState");
    me.info(cx, "checking ha");
    let t = format!("ha mode is {}, state is {state}, peer state is {}", me.s("panSysHAMode"), me.s("panSysHAPeerState"));
    me.info(cx, t.clone());
    let l = cx.mitigate(WARNING);
    if me.is("panSysHAMode", "disabled") {
        me.msg(cx, l, "ha was not started");
    } else if state == "non-functional" {
        me.warning(cx);
    } else if cx.m("device::ha::role") && state != role {
        me.msg(cx, l, t);
        me.msg(cx, l, format!("expected role {role}"));
    } else {
        me.add(cx, OK);
    }
}

/// Age of the signatures: time since the last change which was seen here
fn security(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    let kinds = ["panSysAvVersion", "panSysThreatVersion", "panSysWildfireVersion"];
    me.objs(cx, M, &kinds.join(" "));
    let now = now();
    let old = cx.load_state("versions");
    let mut state = Map::new();
    let mut ages = vec![];
    for k in kinds {
        let version = if me.t(k) { me.s(k) } else { "unknown".into() };
        let old = old.as_ref().and_then(|o| o.get(k));
        let same = version != "unknown" && old.is_some_and(|o| Val::from_json(&o["version"]).str() == version);
        let changed = if same { old.map_or(now, |o| Val::from_json(&o["changed"]).num() as i64) } else { now };
        state.insert(k.into(), json!({"version": version, "changed": changed, "age": now - changed}));
        ages.push((k, version, (now - changed) as f64));
    }
    cx.save_state("versions", state);
    if cx.opts.t("units").is_none() {
        cx.opts.set("units", Some("hours".into()));
    }
    let unit = cx.o("units").unwrap_or_default();
    for (k, version, age) in ages {
        me.info(cx, format!("{k} {version} was updated {} ago", human(age)));
        let (age, warn, crit) = match unit.as_str() {
            "hours" | "hour" | "h" => (age / 3600.0, Val::from(36), Val::from(48)),
            "days" | "day" | "d" => (age / 86400.0, Val::from(1.5), Val::from(2)),
            _ => (age, Val::Undef, Val::Undef),
        };
        let m = format!("{}_age_{unit}", k.to_lowercase());
        cx.set_th(&m, warn, crit);
        let l = cx.check_th(&m, age);
        me.add(cx, l);
        cx.perf(perf(m, age));
    }
}
