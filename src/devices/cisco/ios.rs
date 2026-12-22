//! Components of IOS and NX-OS (and of all the others which can do the same).
use super::env::{self, check_all, version_is_minimum};
use super::super::generic::no_such_mode;
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{d, f2, now, perf, timeticks, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::snmpglue::definition;
use crate::value::Val;

class!(SUB, "Subsystem");

fn sysdescr(cx: &mut Cx) -> String {
    cx.obj_i("MIB-2-MIB", "sysDescr", "0").str()
}

/// The only value of a component in percent
pub fn usage(cx: &mut Cx, what: &str, label: &str, v: Val) {
    let mut me = Item::new(&SUB);
    me.info(cx, format!("{what} is {}%", f2(v.num())));
    cx.set_default_th(80, 90);
    let l = cx.check_default(v.num());
    me.add(cx, l);
    cx.perf(perf(label, v).pct());
}

/// One value in percent with the metric specific thresholds 80 and 90
fn percent(i: &mut Item, cx: &mut Cx, text: String, metric: String, v: f64) {
    i.info(cx, text);
    cx.set_th(&metric, 80, 90);
    let l = cx.check_th(&metric, v);
    i.add(cx, l);
    cx.perf(perf(metric, v).pct());
}

// ---------------------------------------------------------------- hardware-health

pub fn environmental(cx: &mut Cx) {
    let present = cx.obj("CISCO-ENVMON-MIB", "ciscoEnvMonPresent");
    let present = if present.truthy() { present.str() != "oldAgs" } else { cx.implements("CISCO-ENVMON-MIB") };
    let mut l = if present { env::envmon(cx) } else { vec![] };
    if l.iter().all(|c| c.l[0].1.is_empty()) {
        l.clear();
    }
    if !l.is_empty() {
        check_all(cx, &mut l);
    } else if cx.implements("CISCO-ENTITY-FRU-CONTROL-MIB") {
        let mut fru = env::fru(cx);
        let mut s = if cx.implements("CISCO-ENTITY-SENSOR-MIB") { vec![env::sensors(cx)] } else { vec![] };
        env::fru_check(cx, &mut fru);
        s.iter_mut().for_each(|c| c.check(cx));
        fru.iter().chain(&s).for_each(|c| c.dump_if(cx));
    } else if cx.implements("CISCO-ENTITY-SENSOR-MIB") {
        env::sensors(cx).run(cx);
    } else if sysdescr(cx).contains("C1700 Software") {
        cx.ok("environmental hardware working fine");
        cx.ok("soho device, hopefully too small to fail");
    } else {
        env::alarms(cx);
    }
    if cx.code() == OK {
        cx.reduce("environmental hardware working fine");
    }
}

pub fn nxos_environmental(cx: &mut Cx) {
    let nosensors = cx.opts.t("nosensors").is_some();
    let mut s = if nosensors { vec![] } else { vec![env::sensors(cx)] };
    if cx.implements("CISCO-ENTITY-FRU-CONTROL-MIB") {
        let mut fru = env::fru(cx);
        // L3 cards may look like failed ones if a nexus is used without any
        // routing. The original tries to count the routes, but it always
        // comes to the conclusion that there are none.
        let off: Vec<String> =
            fru[2].l[0].1.iter().filter(|m| m.re("_descr", "L3 DAUGHTER CARD")).map(|m| m.flat()).collect();
        for c in &mut fru[1..] {
            c.l[0].1.iter_mut().filter(|i| off.contains(&i.flat())).for_each(|i| i.blacklisted = true);
        }
        s.iter_mut().for_each(|c| c.check(cx));
        env::fru_check(cx, &mut fru);
        s.extend(fru);
    } else {
        s.iter_mut().for_each(|c| c.check(cx));
        if nosensors {
            cx.unknown("please run without --nosensors, there is no other MIB available");
        }
    }
    if cx.code() == OK {
        cx.reduce("environmental hardware working fine");
    }
    s.iter().for_each(|c| c.dump_if(cx));
}

// ---------------------------------------------------------------- cpu-load

class!(CPU, "Cpu", cpu_finish, cpu_check);
class!(QCPU, "Cpu", qcpu_finish, cpu_check);

pub fn cpu(cx: &mut Cx) {
    let mut l = cx.tab("CISCO-PROCESS-MIB", "cpmCPUTotalTable", &CPU);
    if l.is_empty() {
        // maybe it's too old
        let one = cx.obj("OLD-CISCO-CPU-MIB", "avgBusy1");
        let five = cx.obj("OLD-CISCO-CPU-MIB", "avgBusy5");
        if one.defined() {
            let mut i = Item::new(&CPU);
            i.flat = Some("0".into());
            i.set("cpmCPUTotalPhysicalIndex", 0);
            i.set("cpmCPUTotal5minRev", five);
            i.finish(cx);
            l.push(i);
        }
    }
    let names: Vec<String> = l.iter().map(|i| i.s("name")).collect();
    for i in &mut l {
        let n = i.s("name");
        if names.iter().filter(|x| **x == n).count() > 1 {
            i.set("name", format!("{n}.{}", i.flat()));
        }
    }
    if cx.implements("CISCO-ENTITY-QFP-MIB") {
        let q = cx.tab_x(
            "CISCO-ENTITY-QFP-MIB",
            "ceqfpUtilizationTable",
            &QCPU,
            &["ceqfpUtilTimeInterval", "ceqfpUtilProcessingLoad"],
            &[],
            &|i, _| i.is("ceqfpUtilTimeInterval", "fiveMinutes"),
        );
        Comp::new(&SUB).with("cpus", q).run(cx);
    }
    Comp::new(&SUB).with("cpus", l).run(cx);
}

/// Name of the physical entity a cpu belongs to
fn entity_name(i: &mut Item, cx: &mut Cx) {
    let e = i.s("cpmCPUTotalPhysicalIndex");
    for k in ["entPhysicalName", "entPhysicalAssetID", "entPhysicalDescr"] {
        let v = if e.is_empty() { Default::default() } else { cx.obj_i("ENTITY-MIB", k, &e) };
        i.set(k, v);
    }
    i.set("cpmCPUTotalIndex", i.flat());
    i.set("name", i.any(&["entPhysicalName", "entPhysicalDescr", "cpmCPUTotalIndex"]));
}
fn cpu_finish(i: &mut Item, cx: &mut Cx) {
    i.set("cpmCPUTotalIndex", i.flat());
    if !i.has("cpmCPUTotalPhysicalIndex") {
        i.set("cpmCPUTotalPhysicalIndex", 0);
    }
    let u = if i.has("cpmCPUTotal5minRev") { "cpmCPUTotal5minRev" } else { "cpmCPUTotal5min" };
    i.set("usage", i.get(u).clone());
    let id = i.flat() + &i.s("cpmCPUTotalPhysicalIndex");
    i.protect_value(cx, &id, "usage", true);
    if i.t("cpmCPUTotalPhysicalIndex") {
        entity_name(i, cx);
    } else {
        i.set("name", i.flat());
    }
}
fn qcpu_finish(i: &mut Item, cx: &mut Cx) {
    i.set("ceqfpUtilTimeInterval", definition("CISCO-ENTITY-QFP-MIB", "CiscoQfpTimeInterval", &i.i(1)));
    let n = cx.obj_i("ENTITY-MIB", "entPhysicalName", &i.i(0));
    i.set("name", if n.truthy() { n.str() } else { i.flat() });
    i.set("usage", i.get("ceqfpUtilProcessingLoad").clone());
}
fn cpu_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("name");
    i.info(cx, format!("cpu {n} usage (5 min avg.) is {}%", i.f2("usage")));
    cx.set_default_th(80, 90);
    let l = cx.check_default(i.n("usage"));
    i.add(cx, l);
    cx.perf(perf(format!("cpu_{n}_usage"), i.get("usage").clone()).pct());
}

// ---------------------------------------------------------------- memory-usage

class!(POOL, "Mem", pool_finish, pool_check);
class!(ENHPOOL, "EnhMem", enhpool_finish, enhpool_check);
class!(CPUMEM, "Mem", cpumem_finish, cpumem_check);
class!(QMEM, "QfpMem", qmem_finish, qmem_check);

fn share(used: f64, free: f64) -> f64 {
    if used + free == 0.0 { 0.0 } else { 100.0 * used / (free + used) }
}

pub fn mem(cx: &mut Cx) {
    let mut l = vec![];
    if cx.implements("CISCO-ENHANCED-MEMPOOL-MIB") {
        l = cx.tab("CISCO-ENHANCED-MEMPOOL-MIB", "cempMemPoolTable", &ENHPOOL);
    }
    if l.is_empty() {
        l = cx.tab("CISCO-MEMORY-POOL-MIB", "ciscoMemoryPoolTable", &POOL);
    }
    Comp::new(&SUB).with("mems", l).run(cx);
    if cx.implements("CISCO-STACKWISE-MIB")
        && cx.tab_r("CISCO-STACKWISE-MIB", "cswSwitchInfoTable", &TABLEITEM, &["cswSwitchNumCurrent"]).len() > 1
    {
        let l = cx.tab_f("CISCO-PROCESS-MIB", "cpmCPUTotalTable", &CPUMEM, &|i, _| i.has("cpmCPUMemoryUsed"));
        Comp::new(&SUB).with("cpumems", l).run(cx);
    }
    if cx.implements("CISCO-ENTITY-QFP-MIB") {
        let mut l = cx.tab("CISCO-ENTITY-QFP-MIB", "ceqfpMemoryResourceTable", &QMEM);
        if !l.is_empty() {
            let e = cx.tab_x(
                "ENTITY-MIB",
                "entPhysicalTable",
                &TABLEITEM,
                &["entPhysicalIndex", "entPhysicalName", "entPhysicalClass"],
                &[],
                &|i, _| i.is("entPhysicalClass", "cpu"),
            );
            for i in &mut l {
                let f = i.idx[..i.idx.len().saturating_sub(1)].join(".");
                e.iter().filter(|e| e.flat() == f).for_each(|e| i.copy_from(e));
            }
            l.retain(|i| i.t("ceqfpMemoryResType"));
        }
        Comp::new(&SUB).with("qmems", l).run(cx);
    }
}

fn pool_finish(i: &mut Item, _: &mut Cx) {
    i.set("usage", share(i.n("ciscoMemoryPoolUsed"), i.n("ciscoMemoryPoolFree")));
    i.or_set("ciscoMemoryPoolType", "generic memory");
    i.or_set("ciscoMemoryPoolName", "ram");
    i.set("type", i.s("ciscoMemoryPoolType"));
    i.set("name", i.s("ciscoMemoryPoolName"));
}
fn pool_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("name");
    let sys = sysdescr(cx);
    let full = n.starts_with("lsmpi_io") && re::isi("IOS.*(XE|ASR1000)", &sys)
        || (n == "reserved" || n == "image") && re::isi("IOS.*XR", &sys);
    pool(i, cx, full);
}
/// Some pools are always at 100%
fn pool(i: &mut Item, cx: &mut Cx, full: bool) {
    let n = i.s("name");
    let m = format!("{n}_usage");
    i.info(cx, format!("mempool {n} usage is {}%", i.f2("usage")));
    if full {
        cx.force_th(&m, "100", "100");
    } else {
        cx.set_th(&m, 80, 90);
    }
    let l = cx.check_th(&m, i.n("usage"));
    i.add(cx, l);
    cx.perf(perf(m, i.get("usage").clone()).pct());
}
fn enhpool_finish(i: &mut Item, _: &mut Cx) {
    let hc = if i.defined("cempMemPoolHCUsed") { "HC" } else { "" };
    i.set("usage", share(i.n(&format!("cempMemPool{hc}Used")), i.n(&format!("cempMemPool{hc}Free"))));
    i.or_set("cempMemPoolType", 0);
    i.set("type", i.s("cempMemPoolType"));
    i.set("name", format!("{}_{}", i.s("cempMemPoolName"), i.i(0)));
}
fn enhpool_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("name");
    let sys = sysdescr(cx);
    let full = if n.starts_with("lsmpi_io") && re::isi("IOS.*(XE|ASR1000)", &sys) {
        true
    } else if re::isi("global.*shared", &n) && re::isi("(asa|adaptive security appliance)", &sys) {
        re::caps(r"Version ([\d\.]+)", &sys).is_some_and(|c| version_is_minimum(&c[1], "9.3.2"))
    } else if (n.starts_with("reserved") || n.starts_with("image")) && re::isi("IOS.*XR", &sys) {
        true
    } else {
        re::isi("heapcache", &n) && re::isi("adaptive", &sys)
    };
    pool(i, cx, full);
}

fn cpumem_finish(i: &mut Item, cx: &mut Cx) {
    if !i.has("cpmCPUMemoryUsed") {
        return;
    }
    entity_name(i, cx);
    let g = |k: &str| i.n(&format!("cpmCPUMemory{k}"));
    let pct = |v: f64, total: f64| if total == 0.0 { 0.0 } else { 100.0 * v / total };
    let (used, committed);
    if g("HCUsed") != 0.0 && g("HCFree") != 0.0 {
        let total = g("HCUsed") + g("HCFree");
        used = pct(g("HCUsed"), total);
        committed = Some(pct(g("HCCommitted"), total));
    } else {
        let lc = |k: &str| g(&format!("{k}Ovrflw")) * 4294967296.0 + g(k);
        used = pct(lc("Used"), lc("Used") + lc("Free"));
        // a typo in the original leads to 0% if there is a committed value
        committed = i.has("cpmCPUMemoryCommitted").then_some(0.0);
    }
    i.set("usage", committed.filter(|c| *c < used).unwrap_or(used));
}
fn cpumem_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("name");
    percent(i, cx, format!("{n} memory usage is {}%", i.f2("usage")), format!("cpumem_{n}_usage"), i.n("usage"));
}

fn qmem_finish(i: &mut Item, _: &mut Cx) {
    let t = definition("CISCO-ENTITY-QFP-MIB", "CiscoQfpMemoryResource", &i.i(1));
    i.set("name", format!("{}_{}", t.str(), i.flat()));
    i.set("ceqfpMemoryResType", t);
    let hc = if i.defined("ceqfpMemoryHCResInUse") { "HC" } else { "" };
    i.set("usage", share(i.n(&format!("ceqfpMemory{hc}ResInUse")), i.n(&format!("ceqfpMemory{hc}ResFree"))));
}
fn qmem_check(i: &mut Item, cx: &mut Cx) {
    let n = if i.t("entPhysicalName") { re::all(r"\s+", &i.s("entPhysicalName"), "_") } else { i.s("name") };
    let t = format!("{} {n} usage is {}%", i.s("ceqfpMemoryResType"), i.f2("usage"));
    percent(i, cx, t, format!("{n}_usage"), i.n("usage"));
}

pub fn nxos_mem(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, "CISCO-SYSTEM-EXT-MIB", "cseSysMemoryUtilization");
    me.info(cx, "checking memory");
    if !me.defined("cseSysMemoryUtilization") {
        cx.unknown("cannot aquire memory usage");
        return;
    }
    me.info(cx, format!("memory usage is {}%", me.f2("cseSysMemoryUtilization")));
    cx.set_default_th(80, 90);
    let l = cx.check_default(me.n("cseSysMemoryUtilization"));
    me.add(cx, l);
    cx.perf(perf("memory_usage", me.get("cseSysMemoryUtilization").clone()).pct());
}

// ---------------------------------------------------------------- firewall connections and failover

class!(CONN, "ConnectionState", nop, conn_check);

pub fn connections(cx: &mut Cx) {
    let l = cx.tab("CISCO-FIREWALL-MIB", "cfwConnectionStatTable", &CONN);
    Comp::new(&SUB).with("connectionstates", l).run(cx);
}
fn conn_check(i: &mut Item, cx: &mut Cx) {
    if !re::isi("number of connections currently in use", &i.s("cfwConnectionStatDescription")) {
        let k = if i.t("cfwConnectionStatValue") { "cfwConnectionStatValue" } else { "cfwConnectionStatCount" };
        i.info(cx, format!("{} connections currently in use", i.d(k)));
        return;
    }
    i.info(cx, format!("{} connections currently in use", i.d("cfwConnectionStatValue")));
    cx.set_default_th(500000, 750000);
    let l = cx.check_default(i.n("cfwConnectionStatValue"));
    i.add(cx, l);
    cx.perf(perf("connections", i.get("cfwConnectionStatValue").clone()));
}

class!(HA, "Resource", ha_finish, nop);
class!(HALAN, "LAN", nop, ha_check);
class!(HAPRI, "Primary", nop, ha_check);
class!(HASEC, "Secondary", nop, ha_check);

pub fn ha(cx: &mut Cx) {
    let l = cx.tab("CISCO-FIREWALL-MIB", "cfwHardwareStatusTable", &HA);
    if cx.opts.t("role").is_none() {
        cx.opts.set("role", Some("active".into()));
    }
    Comp::new(&SUB).with("resources", l).run(cx);
}
fn ha_finish(i: &mut Item, _: &mut Cx) {
    let t = i.s("cfwHardwareInformation");
    i.set("cfwHardwareInformationShort", re::all(r"\s*\(this device\).*", &t, ""));
    if t.contains("Failover LAN Interface") {
        i.class = &HALAN;
    } else if t.contains("Primary") {
        i.class = &HAPRI;
    } else if t.contains("Secondary") {
        i.class = &HASEC;
    }
}
fn ha_check(i: &mut Item, cx: &mut Cx) {
    let (st, detail) = (i.s("cfwHardwareStatusValue"), i.s("cfwHardwareStatusDetail"));
    i.info(cx, format!("resource {} has status {st} ({detail})", i.s("cfwHardwareInformationShort")));
    let (me, want) = if i.class.name == "Primary" { ("Primary", "active") } else { ("Secondary", "standby") };
    if detail == "Failover Off" {
        i.ok(cx);
    } else if i.class.name == "LAN" {
        let l = cx.mitigate(WARNING);
        if st == "error" {
            i.msg(cx, l, "cluster has lost redundancy");
        } else if st != "up" {
            i.msg(cx, l, "LAN interface has a problem");
        }
    } else if i.re("cfwHardwareInformation", "this device") {
        let role = cx.opts.get("role").unwrap_or("").to_string();
        if role.split(',').any(|r| r == want) {
            i.ok(cx);
        } else {
            i.critical(cx);
            i.info(cx, format!("this device should be {role}"));
            i.critical(cx);
        }
    } else if st == "error" {
        let l = cx.mitigate(CRITICAL);
        i.msg(cx, l, format!("{me} has failed"));
    } else if st != want {
        let l = cx.mitigate(WARNING);
        i.msg(cx, l, format!("{me} is not the {want} node"));
    } else {
        i.msg(cx, OK, format!("{me} is {want}"));
    }
}

// ---------------------------------------------------------------- check-config

pub fn config(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    let k = ["ccmHistoryRunningLastChanged", "ccmHistoryRunningLastSaved", "ccmHistoryStartupLastChanged"];
    me.objs(cx, "CISCO-CONFIG-MAN-MIB", &k.join(" "));
    for k in k {
        if !me.defined(k) {
            cx.unknown(format!("{k} is not defined"));
        }
        me.set(k, now() as f64 - cx.uptime + timeticks(&me.s(k)));
    }
    me.info(cx, "checking config");
    if cx.code() != OK {
        return;
    }
    cx.set_default_th(3600, 86400);
    let running = now() as f64 - me.n(k[0]);
    let startup = now() as f64 - me.n(k[2]);
    if running >= startup {
        cx.ok("saved config is up to date");
    } else if running + 300.0 > cx.uptime {
        cx.ok("running config has not changed since reload (using a 300 second margin)");
    } else {
        let mut l = cx.check_default(running);
        if l != OK {
            l = cx.mitigate(l);
        }
        me.info(
            cx,
            format!(
                "running config is ahead of startup config since {} minutes. changes will be lost in case of a reboot",
                d(running / 60.0)
            ),
        );
        me.add(cx, l);
    }
}

// ---------------------------------------------------------------- nat

class!(NATPROTO, "CnatProtocolStats", nat_finish, nat_check);

pub fn nat(cx: &mut Cx) {
    const M: &str = "CISCO-IETF-NAT-MIB";
    if cx.m("nat::rejects") {
        cx.tab(M, "cnatProtocolStatsTable", &NATPROTO).iter_mut().for_each(|i| i.check(cx));
        return;
    }
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "cnatAddrBindNumberOfEntries cnatAddrPortBindNumberOfEntries");
    let (a, p) = (me.n("cnatAddrBindNumberOfEntries"), me.n("cnatAddrPortBindNumberOfEntries"));
    me.info(cx, format!("{} bind entries ({} addr, {} port)", d(a + p), d(a), d(p)));
    me.ok(cx);
    cx.perf(perf("nat_bindings", a + p));
    cx.perf(perf("nat_addr_bindings", me.get("cnatAddrBindNumberOfEntries").clone()));
    cx.perf(perf("nat_port_bindings", me.get("cnatAddrPortBindNumberOfEntries").clone()));
}
fn nat_finish(i: &mut Item, cx: &mut Cx) {
    let n = cx.symbol("CISCO-IETF-NAT-MIB", "cnatProtocolStatsName", &i.flat()).str();
    i.set("cnatProtocolStatsName", n.clone());
    let k = ["cnatProtocolStatsInTranslate", "cnatProtocolStatsOutTranslate", "cnatProtocolStatsRejectCount"];
    i.valdiff(cx, &n, &k);
    let g = |n: usize| i.n(&format!("delta_{}", k[n]));
    let all = g(0) + g(1);
    i.set("rejects", if all != 0.0 { 100.0 * g(2) / all } else { 0.0 });
    let id = i.s("rejects");
    i.protect_value(cx, &id, "rejects", true);
}
fn nat_check(i: &mut Item, cx: &mut Cx) {
    let t = format!("{}% of all {} packets have been dropped/rejected", i.f2("rejects"), i.s("cnatProtocolStatsName"));
    i.info(cx, t);
    cx.set_default_th(30, 50);
    let l = cx.check_default(i.n("rejects"));
    i.add(cx, l);
    cx.perf(perf("nat_packets_rejected_pct", i.get("rejects").clone()).pct());
}

// ---------------------------------------------------------------- chassis-hardware-health

class!(STACKMOD, "Module", nop, stackmod_check);
class!(SWITCH, "Switch", nop, switch_check);
class!(STACKPORT, "Port");

pub fn chassis(cx: &mut Cx) {
    let old = cx.implements("CISCO-STACK-MIB");
    let new = cx.implements("CISCO-STACKWISE-MIB");
    if old {
        stack(cx);
    } else if new {
        stackwise(cx);
    } else {
        let l = cx.mitigate(UNKNOWN);
        cx.add(l, "this is not a stacked device");
    }
}

pub fn strings(i: &Item, k: &str) -> Vec<String> {
    i.get(k).list().iter().map(|v| v.str()).collect()
}
/// Compares with the last run: modules or switches, and the ports
fn stack_changes(me: &mut Item, cx: &mut Cx, name: &str, list: &str, num: &str, what: &str, short: &str) {
    if cx.opts.t("lookback").is_none() {
        cx.opts.set("lookback", Some("1800".into()));
    }
    me.valdiff_x(cx, name, &[list, num, "numPorts"], true, 0);
    let (new, lost) = (strings(me, &format!("delta_found_{list}")), strings(me, &format!("delta_lost_{list}")));
    if !new.is_empty() {
        me.msg(cx, WARNING, format!("{} new {short}(s) ({})", new.len(), new.join(", ")));
    }
    if !lost.is_empty() {
        me.msg(cx, CRITICAL, format!("{} {short}(s) missing ({})", lost.len(), lost.join(", ")));
    }
    let p = me.n("delta_numPorts");
    if p > 0.0 {
        me.msg(cx, WARNING, format!("{} new ports", d(p)));
    } else if p < 0.0 {
        me.msg(cx, CRITICAL, format!("{} missing ports", d(-p)));
    }
    if cx.code() == OK {
        me.msg(cx, OK, "chassis is ok");
    }
    me.info(cx, format!("found {} {what} with {} ports", me.d(num), me.d("numPorts")));
    me.ok(cx);
}

fn stack(cx: &mut Cx) {
    const M: &str = "CISCO-STACK-MIB";
    let mut me = Item::new(&SUB);
    me.objs(
        cx,
        M,
        "sysStatus chassisSysType chassisPs1Type chassisPs1Status chassisPs1TestResult chassisPs2Type \
         chassisPs2Status chassisPs2TestResult chassisPs3Type chassisPs3Status chassisPs3TestResult chassisFanStatus \
         chassisFanTestResult chassisMinorAlarm chassisMajorAlarm chassisTempAlarm chassisModel \
         chassisSerialNumberString",
    );
    cx.maxrep = 10;
    let mut mods = cx.tab(M, "moduleTable", &STACKMOD);
    me.set("numModules", mods.len());
    me.set("moduleSerialList", mods.iter().map(|m| m.s("moduleSerialNumberString")).collect::<Vec<_>>());
    if !mods.is_empty() {
        me.set("numPorts", mods.iter().map(|m| m.n("moduleNumPorts")).sum::<f64>());
    }
    if me.is("chassisSysType", "other") && !me.t("chassisSerialNumberString") {
        let l = cx.mitigate(UNKNOWN);
        me.msg(cx, l, "this is probably not a stacked device");
        return;
    }
    mods.iter_mut().for_each(|m| m.check(cx));
    if me.defined("sysStatus") {
        let st = me.s("sysStatus");
        me.info(cx, format!("chassis sys status is {st}"));
        fault(&mut me, cx, &st);
    }
    let st = me.s("chassisFanStatus");
    me.info(cx, format!("chassis fan status is {st}"));
    if st != "ok" && st != "other" {
        me.critical(cx);
    }
    for (what, k, l) in [
        ("minor", "chassisMinorAlarm", WARNING),
        ("major", "chassisMajorAlarm", CRITICAL),
        ("temperature", "chassisTempAlarm", CRITICAL),
    ] {
        me.info(cx, format!("chassis {what} alarm is {}", me.s(k)));
        if !me.is(k, "off") {
            me.add(cx, l);
        }
    }
    for n in 1..=3 {
        let st = me.s(&format!("chassisPs{n}Status"));
        if me.has(&format!("chassisPs{n}Type")) && st != "other" {
            me.info(cx, format!("power supply {n} status is {st}"));
            fault(&mut me, cx, &st);
        }
    }
    let name = me.s("chassisSerialNumberString");
    stack_changes(&mut me, cx, &name, "moduleSerialList", "numModules", "modules", "module");
}
fn fault(me: &mut Item, cx: &mut Cx, st: &str) {
    match st {
        "minorFault" => me.warning(cx),
        "majorFault" => me.critical(cx),
        _ => me.ok(cx),
    }
}
fn stackmod_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("moduleStatus");
    i.info(cx, format!("module {} (serial {}) is {st}", i.d("moduleIndex"), i.s("moduleSerialNumberString")));
    if st == "minorFault" && i.n("moduleTestResult") == 0.0 {
        i.annotate(cx, "but all tests passed");
        i.ok(cx);
    } else if st == "minorFault" {
        i.warning(cx);
    } else if st != "ok" {
        i.critical(cx);
    }
}

fn stackwise(cx: &mut Cx) {
    const M: &str = "CISCO-STACKWISE-MIB";
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "cswMaxSwitchNum cswRingRedundant cswStackBandWidth");
    let mut sw = cx.tab(M, "cswSwitchInfoTable", &SWITCH);
    let mut ports = vec![];
    if me.t("cswStackBandWidth") {
        ports = cx.tab(M, "cswDistrStackPhyPortInfoTable", &STACKPORT);
    }
    if ports.is_empty() {
        ports = cx.tab(M, "cswStackPortInfoTable", &STACKPORT);
    }
    me.set("numSwitches", sw.len());
    me.set("switchSerialList", sw.iter().map(|m| m.flat()).collect::<Vec<_>>());
    me.set("numPorts", ports.len());
    sw.iter_mut().for_each(|m| m.check(cx));
    if me.t("cswStackBandWidth") {
        me.info(cx, format!("this is a distributed stack with bandwidth {} Gbit/s", me.d("cswStackBandWidth")));
    } else {
        let red = me.is("cswRingRedundant", "true");
        me.info(cx, format!("ring is {}redundant", if red { "" } else { "not " }));
        if !red && sw.len() > 1 {
            me.warning(cx);
        }
    }
    stack_changes(&mut me, cx, "stackwise", "switchSerialList", "numSwitches", "switches", "switch");
}
fn switch_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("cswSwitchState");
    i.info(cx, format!("{} switch {} is {st}", i.s("cswSwitchRole"), i.flat()));
    if st != "ready" {
        i.warning(cx);
    }
}

// ---------------------------------------------------------------- watch-fexes

class!(FEX, "Fex", fex_finish, nop);

pub fn fexes(cx: &mut Cx) {
    let f = cx.tab("CISCO-FEATURE-CONTROL-MIB", "cfcFeatureCtrlTable", &TABLEITEM);
    let mut l = cx.tab("CISCO-ETHERNET-FABRIC-EXTENDER-MIB", "cefexConfigTable", &FEX);
    let mut me = Item::new(&SUB);
    me.info(cx, "counting fexes");
    let never = |f: &Item| f.is("cfcFeatureCtrlName", "fex") && f.re("cfcFeatureCtrlOpStatusReason", "feature never enabled");
    if f.iter().any(never) {
        cx.ok("feature fex is not enabled");
        return;
    }
    if l.is_empty() {
        let all = cx.tab("ENTITY-MIB", "entPhysicalTable", &FEX);
        let of = |class: &str, p: &str| -> Vec<Item> {
            all.iter()
                .filter(|e| e.is("entPhysicalClass", class) && re::isi(p, &e.s("entPhysicalDescr")))
                .cloned()
                .collect()
        };
        l = of("chassis", "fex");
        if l.is_empty() {
            let mut seen = std::collections::BTreeSet::new();
            l = of("other", "fex.*cable");
            l.retain(|e| seen.insert(e.s("cefexConfigExtenderName")));
        }
    }
    if l.is_empty() {
        cx.unknown("no FEXes found");
        return;
    }
    me.set("numOfFexes", l.len());
    me.set("fexNameList", l.iter().map(|e| e.s("cefexConfigExtenderName")).collect::<Vec<_>>());
    if cx.opts.t("lookback").is_none() {
        cx.opts.set("lookback", Some("1800".into()));
    }
    me.valdiff_x(cx, "", &["fexNameList", "numOfFexes"], true, 0);
    let (new, lost) = (strings(&me, "delta_found_fexNameList"), strings(&me, "delta_lost_fexNameList"));
    if !new.is_empty() {
        cx.add(WARNING, format!("{} new FEX(es) ({})", new.len(), new.join(", ")));
    }
    if !lost.is_empty() {
        cx.add(CRITICAL, format!("{} FEXes missing ({})", lost.len(), lost.join(", ")));
    }
    cx.ok(format!("found {} FEXes", l.len()));
    cx.perf(perf("num_fexes", l.len()));
}
fn fex_finish(i: &mut Item, _: &mut Cx) {
    let ent = i.has("entPhysicalClass");
    let n = i.s(if ent { "entPhysicalDescr" } else { "cefexConfigExtenderName" });
    let n = re::caps(r"(?i)^FEX[^\d]*(\d+)", &n).map_or(n, |c| format!("FEX{}", c[1]));
    i.set("cefexConfigExtenderName", n);
}

// ---------------------------------------------------------------- dispatchers

pub fn init(cx: &mut Cx) {
    if cx.m("device::hardware::chassis::health") {
        chassis(cx)
    } else if cx.m("device::hardware::health") {
        environmental(cx)
    } else if cx.m("device::hardware::load") {
        cpu(cx)
    } else if cx.m("device::hardware::memory") {
        mem(cx)
    } else if cx.m("device::hsrp") {
        crate::devices::peers::hsrp(cx)
    } else if cx.m("device::connections") || cx.m("device::users") {
        connections(cx)
    } else if cx.m("device::config") {
        config(cx)
    } else if cx.m("device::interfaces::nat") {
        nat(cx)
    } else if cx.m("device::bgp") {
        crate::devices::peers::bgp(cx)
    } else if cx.m("device::wlan") && cx.implements("AIRESPACE-WIRELESS-MIB") {
        super::wlc::wlan(cx)
    } else if cx.m("device::vpn::status") {
        super::vpn::tunnels(cx)
    } else if cx.m("device::vpn::sessions") {
        super::vpn::sessions(cx)
    } else {
        no_such_mode(cx)
    }
}

pub fn nxos(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        nxos_environmental(cx)
    } else if cx.m("device::cisco::fex::watch") {
        fexes(cx)
    } else if cx.m("device::hardware::load") {
        cpu(cx)
    } else if cx.m("device::hardware::memory") {
        nxos_mem(cx)
    } else if cx.m("device::config") {
        config(cx)
    } else if cx.m("device::hsrp") {
        crate::devices::peers::hsrp(cx)
    } else {
        no_such_mode(cx)
    }
}

pub fn asa(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        env::alarms(cx);
        env::sensors(cx).run(cx);
        env::entity_sensors(cx);
    } else if cx.m("device::ha::role") {
        ha(cx)
    } else if cx.m("device::hardware::chassis") || cx.m("device::bgp") || cx.m("device::wlan") {
        no_such_mode(cx)
    } else {
        init(cx)
    }
}
