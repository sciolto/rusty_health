//! Brocade fibre channel switches with FabOS
use super::generic::{no_such_mode, not_implemented};
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{perf, Cx};
use crate::plugin::{OK, UNKNOWN};
use crate::re;
use crate::value::Val;

const M: &str = "SW-MIB";

class!(SUB, "Subsystem");
class!(SENSOR, "Sensor", nop, sensor_check);

pub fn init(cx: &mut Cx) {
    if cx.m("device::uptime") {
        return no_such_mode(cx);
    }
    let name = cx.productname.clone();
    let is = |p: &str| re::isi(p, &name);
    let fabos = cx
        .tab_r("ENTITY-MIB", "entPhysicalTable", &TABLEITEM, &["entPhysicalDescr"])
        .iter()
        .any(|i| i.re("entPhysicalDescr", "Brocade"))
        || old_firmware(cx);
    if !fabos && is(r"EMC\s*DS.*4700M|EMC\s*DS-24M2") {
        meos(cx);
    } else if !fabos && !is("FabOS") && is("ICX6|FastIron") {
        super::foundry::init(cx);
    } else if !fabos && !is("FabOS") && !cx.implements(M) {
        no_such_mode(cx);
    } else if cx.m("device::hardware::health") {
        cx.maxrep = 10;
        let l = cx.tab(M, "swSensorTable", &SENSOR);
        Comp::new(&SUB).with("sensors", l).run(cx);
        if cx.code() == OK {
            cx.ok("environmental hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        usage(cx, "cpu", "swCpuUsage", ["swCpuUsageLimit", "swCpuUsageLimit"]);
    } else if cx.m("device::hardware::memory") {
        usage(cx, "memory", "swMemUsage", ["swMemUsageLimit1", "swMemUsageLimit3"]);
    } else if cx.m("device::interfaces") {
        cx.class = "FabOS";
        super::ifmib::run(cx);
    } else {
        no_such_mode(cx);
    }
}

fn meos(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        // the original dies here
        not_implemented(cx);
    } else if cx.m("device::hardware::load") {
        super::host::ucd_cpu(cx);
    } else if cx.m("device::hardware::memory") {
        super::host::ucd_mem(cx);
    } else {
        no_such_mode(cx);
    }
}

fn old_firmware(cx: &mut Cx) -> bool {
    cx.obj(M, "swFirmwareVersion").str().starts_with("v6")
}

fn sensor_check(i: &mut Item, cx: &mut Cx) {
    let (t, n, st) = (i.s("swSensorType"), i.s("swSensorIndex"), i.s("swSensorStatus"));
    i.info(cx, format!("{t} sensor {n} ({}) is {st}", i.s("swSensorInfo")));
    if st == "absent" {
        return;
    }
    if st != "nominal" {
        i.critical(cx);
    }
    if st != "faulty" && st != "unknown" && t != "power-supply" {
        cx.perf(perf(format!("sensor_{t}_{n}"), i.get("swSensorValue").clone()));
    }
}

fn usage(cx: &mut Cx, what: &str, key: &str, limits: [&str; 2]) {
    let mut me = Item::new(&SUB);
    for k in [key, limits[0], limits[1], "swFwFabricWatchLicense"] {
        let v = cx.obj(M, k);
        me.set(k, v);
    }
    me.info(cx, format!("checking {}", if what == "cpu" { "cpus" } else { what }));
    if me.defined(key) {
        let maps = limits.iter().all(|k| me.n(k) == 0.0);
        me.info(cx, format!("maps is {}", if maps { "enabled" } else { "disabled" }));
        me.info(cx, format!("{what} usage is {}%", me.f2(key)));
        let m = format!("{what}_usage");
        let limit = |k: &str, default: i32| {
            let v: Val = if maps { default.into() } else { me.get(k).clone() };
            v.defined().then(|| v.str())
        };
        cx.set_opt_th(&m, limit(limits[0], 80), limit(limits[1], 90));
        let l = cx.check_th(&m, me.n(key));
        me.add(cx, l);
        cx.perf(perf(m, me.get(key).clone()).pct());
    } else if me.is("swFwFabricWatchLicense", "swFwNotLicensed") {
        me.msg(cx, UNKNOWN, "please install a fabric watch license");
    } else if old_firmware(cx) {
        me.msg(cx, OK, format!("{what} usage is not implemented"));
    } else {
        me.msg(cx, UNKNOWN, format!("cannot aquire {what} usage"));
    }
}
