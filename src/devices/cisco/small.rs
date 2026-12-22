//! Devices with only a few checks: AsyncOS (IronPort), Unified Communications
//! Manager, Small Business switches. And licenses and IP SLA of all the others.
use super::ios::usage;
use crate::class;
use crate::devices::generic::no_such_mode;
use crate::devices::host;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{d, f2, now, perf, Cx};
use crate::plugin::{CRITICAL, OK, WARNING};
use crate::re;
use crate::snmpglue::merge;
use crate::tc::unhex_ip;
use crate::value::Val;

class!(SUB, "Subsystem");

// ---------------------------------------------------------------- AsyncOS

const ASYNC: &str = "ASYNCOS-MAIL-MIB";
class!(AFAN, "Fan", nop, afan_check);
class!(ATEMP, "Temperature", nop, atemp_check);
class!(APS, "Powersupply", nop, aps_check);
class!(ARAID, "Raid", nop, araid_check);
class!(AKEY, "Key", nop, akey_check);

pub fn asyncos(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        let mut l: Vec<Comp> = vec![];
        for (n, t, c) in [
            ("fans", "fanTable", &AFAN),
            ("temperatures", "temperatureTable", &ATEMP),
            ("supplies", "powerSupplyTable", &APS),
            ("raids", "raidTable", &ARAID),
        ] {
            l.push(Comp::new(&SUB).with(n, cx.tab(ASYNC, t, c)));
        }
        super::env::check_all(cx, &mut l);
        if cx.code() == OK {
            cx.ok("environmental hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        Item::new(&SUB).info(cx, "checking cpus");
        let u = cx.obj(ASYNC, "perCentCPUUtilization");
        usage(cx, "cpu usage", "cpu_usage", u);
    } else if cx.m("device::hardware::memory") {
        async_mem(cx)
    } else if cx.m("device::licenses::") {
        let l = cx.tab(ASYNC, "keyExpirationTable", &AKEY);
        Comp::new(&SUB).with("keys", l).run(cx);
    } else {
        no_such_mode(cx)
    }
}
fn afan_check(i: &mut Item, cx: &mut Cx) {
    i.info(cx, format!("fan {} ({}) has {} rpm", i.d("fanIndex"), i.s("fanName"), i.s("fanRPMs")));
    cx.perf(perf(format!("fan_c{}", i.s("fanIndex")), i.get("fanRPMs").clone()));
}
fn atemp_check(i: &mut Item, cx: &mut Cx) {
    cx.set_default_th(60, 70);
    let t = format!("temperature {} ({}) is {} degree C", i.d("temperatureIndex"), i.s("temperatureName"), i.s("degreesCelsius"));
    i.info(cx, t);
    let l = cx.check_default(i.n("degreesCelsius"));
    if l != OK {
        i.add(cx, l);
    }
    cx.perf(perf(format!("temp_{}", i.s("temperatureIndex")), i.get("degreesCelsius").clone()));
}
fn aps_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("powerSupplyStatus");
    i.info(cx, format!("powersupply {} ({}) has status {st}", i.d("powerSupplyIndex"), i.s("powerSupplyName")));
    if st != "powerSupplyNotInstalled" && st != "powerSupplyHealthy" {
        i.critical(cx);
    }
}
fn araid_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("raidStatus");
    i.info(cx, format!("raid {} has status {st}", i.d("raidIndex")));
    match st.as_str() {
        "driveRebuild" => i.warning(cx),
        "driveFailure" => i.critical(cx),
        _ => {}
    }
}
fn akey_check(i: &mut Item, cx: &mut Cx) {
    let days = (i.n("keySecondsUntilExpire") / 86400.0).trunc();
    let (n, descr) = (i.d("keyExpirationIndex"), i.s("keyDescription"));
    if i.is("keyIsPerpetual", "true") {
        i.info(cx, format!("perpetual key {n} ({descr}) never expires"));
        i.ok(cx);
    } else {
        i.info(cx, format!("key {n} ({descr}) expires in {} days", d(days)));
        cx.set_default_th("14:", "7:");
        let l = cx.check_default(days);
        i.add(cx, l);
    }
    let descr = re::all("(?i)Ironport", &descr, "");
    let descr = descr.strip_prefix(' ').unwrap_or(&descr).replace(' ', "_");
    cx.perf(perf(format!("lifetime_{descr}"), days));
}
fn async_mem(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, ASYNC, "perCentMemoryUtilization memoryAvailabilityStatus");
    me.info(cx, "checking memory");
    let v = me.get("perCentMemoryUtilization").clone();
    me.info(cx, format!("memory usage is {}%", f2(v.num())));
    cx.set_default_th(80, 90);
    let l = cx.check_default(v.num());
    me.add(cx, l);
    if me.t("memoryAvailabilityStatus") {
        let st = me.s("memoryAvailabilityStatus");
        me.info(cx, format!("memoryAvailabilityStatus is {st}"));
        if st == "memoryShortage" {
            me.warning(cx);
            cx.set_default_th(v.clone(), 90);
        } else if st == "memoryFull" {
            me.critical(cx);
            cx.set_default_th(80, v.clone());
        } else {
            me.ok(cx);
        }
    }
    cx.perf(perf("memory_usage", v).pct());
}

// ---------------------------------------------------------------- Unified Communications Manager

class!(CM, "Cm", nop, cm_check);

/// ncs: Prime NCS, the same without telephony
pub fn ccm(cx: &mut Cx, ncs: bool) {
    if cx.m("device::hardware::health") {
        host::hr_environmental(cx)
    } else if cx.m("device::hardware::load") {
        host::hr_cpu(cx)
    } else if cx.m("device::hardware::memory") {
        host::hr_mem(cx)
    } else if ncs {
        no_such_mode(cx)
    } else if cx.m("device::phone::cm") {
        let mut l = cx.tab("CISCO-CCM-MIB", "ccmTable", &CM);
        l.iter_mut().for_each(|i| i.check(cx));
        if l.is_empty() {
            let m = cx.mitigate(CRITICAL);
            cx.add(m, "local callmanager is down");
        }
    } else if cx.m("device::phone") {
        phones(cx)
    } else {
        no_such_mode(cx)
    }
}
fn cm_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("ccmStatus");
    i.info(cx, format!("cm {} is {st}", i.s("ccmName")));
    i.add(cx, if st == "up" { OK } else { CRITICAL });
}
fn phones(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    let k = ["ccmRegisteredPhones", "ccmUnregisteredPhones", "ccmRejectedPhones"];
    me.objs(cx, "CISCO-CCM-MIB", &k.join(" "));
    if !me.defined(k[0]) {
        k.iter().for_each(|k| me.set(k, 0));
        if cx.tab("CISCO-CCM-MIB", "ccmTable", &CM).is_empty() {
            cx.ok("cm is down");
        } else {
            cx.unknown("unable to count phones");
        }
    }
    let t = format!("phones: {} registered, {} unregistered, {} rejected", me.d(k[0]), me.d(k[1]), me.d(k[2]));
    me.info(cx, t);
    let mut worst = OK;
    let names = ["registered", "unregistered", "rejected"];
    for ((m, k), (w, c)) in names.iter().zip(k).zip([("0:", "0:"), ("11", "22"), ("110", "120")]) {
        cx.set_th(m, w, c);
        worst = worst.max(cx.check_th(m, me.n(k)));
    }
    me.add(cx, worst);
    for (m, k) in names.iter().zip(k) {
        cx.perf(perf(*m, me.get(k).clone()));
    }
}

// ---------------------------------------------------------------- Small Business

class!(SBFAN, "Fan", nop, sb_check);
class!(SBPS, "Powersupply", nop, sb_check);

pub fn sb(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        const M: &str = "CISCOSB-HWENVIROMENT";
        let fans = cx.tab(M, "rlEnvMonFanStatusTable", &SBFAN);
        let ps = cx.tab(M, "rlEnvMonSupplyStatusTable", &SBPS);
        Comp::new(&SUB).with("fans", fans).with("powersupplies", ps).run(cx);
        if cx.code() == OK {
            cx.reduce("environmental hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        let u = cx.obj("CISCOSB-RNDMNG", "rlCpuUtilDuringLast5Minutes");
        if u.num() == 101.0 {
            cx.unknown("cpu measurement disabled");
        } else {
            usage(cx, "cpu usage", "cpu_usage", u);
        }
    } else {
        no_such_mode(cx)
    }
}
fn sb_check(i: &mut Item, cx: &mut Cx) {
    let (what, k) = if i.class.name == "Fan" { ("fan", "rlEnvMonFanState") } else { ("supply", "rlEnvMonSupplyState") };
    let st = i.s(k);
    i.info(cx, format!("status of {what} {} is {st}", i.flat()));
    match st.as_str() {
        "notPresent" => {}
        "normal" => i.ok(cx),
        "warning" => i.warning(cx),
        _ => i.critical(cx),
    }
}

// ---------------------------------------------------------------- licenses

class!(LICENSE, "License", nop, license_check);
class!(ENTITLEMENT, "Entitlement", nop, entitlement_check);
class!(REGINFO, "RegStatusInfo", nop, reginfo_check);
class!(AUTHINFO, "AuthInfo", nop, authinfo_check);

pub fn licenses(cx: &mut Cx) {
    let l = cx.tab("CISCO-LICENSE-MGMT-MIB", "clmgmtLicenseInfoTable", &LICENSE);
    if l.is_empty() {
        cx.ok("licensing is not enabled or no licenses were installed");
    } else {
        Comp::new(&SUB).with("licenses", l).run(cx);
    }
}
fn license_check(i: &mut Item, cx: &mut Cx) {
    let (n, t) = (i.s("clmgmtLicenseFeatureName"), i.s("clmgmtLicenseType"));
    i.info(cx, format!("feature {n} license type is {t}"));
    if t.starts_with("permanent") {
        i.ok(cx);
    } else {
        let days = (i.n("clmgmtLicenseValidityPeriodRemaining") / 86400.0).trunc();
        let label = format!("expiration_{}", re::all(r"\s+", &n, "")).to_lowercase();
        remaining(i, cx, label, days);
    }
}
fn remaining(i: &mut Item, cx: &mut Cx, label: String, days: f64) {
    cx.set_th(&label, "7:", "2:");
    let l = cx.check_th(&label, days);
    i.add(cx, l);
    cx.perf(perf(label, days));
}

pub fn smart_licenses(cx: &mut Cx) {
    const M: &str = "CISCO-SMART-LIC-MIB";
    let enabled = cx.obj(M, "ciscoSlaEnabled").str();
    let mut l = cx.tab(M, "ciscoSlaEntitlementInfoTable", &ENTITLEMENT);
    l.extend(cx.tab_f(M, "ciscoSlaRegistrationStatusInfoTable", &REGINFO, &|i, _| i.has("ciscoSlaRegistrationStatus")));
    l.extend(cx.tab_f(M, "ciscoSlaAuthorizationInfoTable", &AUTHINFO, &|i, _| i.has("ciscoSlaAuthComplianceStatus")));
    if enabled == "false" {
        cx.ok("smart licensing is not enabled");
    } else {
        Comp::new(&SUB).with("keys", l).run(cx);
    }
}
fn entitlement_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("ciscoSlaEntitlement{k}"));
    let m = g("EnforceMode");
    i.info(cx, format!("entitlement {} for feature {} mode is {m}", g("Tag"), g("FeatureName")));
    if re::is("(outOfCompliance|gracePeriodExpired|disabled|notAuthorized)", &m) {
        i.critical(cx);
    } else if re::is("(waiting|evaluationExpired|gracePeriod|authorizationExpired|invalidTag)", &m) {
        i.warning(cx);
    } else {
        i.ok(cx);
    }
}
fn reginfo_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("ciscoSlaRegistrationStatus");
    i.info(cx, format!("Registration status is {st}"));
    if re::is("(notRegistered|registrationFailed)", &st) {
        i.warning(cx);
    }
    if i.t("ciscoSlaRegisterSuccess") && !i.is("ciscoSlaRegisterSuccess", "true") {
        let why = i.s("ciscoSlaRegisterFailureReason");
        i.msg(cx, WARNING, format!("registration failed with {why}"));
    }
}
fn authinfo_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("ciscoSlaAuthComplianceStatus");
    i.info(cx, format!("compliance status is {st}"));
    i.add(cx, if st.contains("AUTHORIZED") { OK } else { CRITICAL });
    let t = now() as f64;
    let left = |k: &str| ((i.n(k) - t) / 86400.0).trunc().max(0.0);
    let (auth, eval) = (left("ciscoSlaAuthExpireTime"), left("ciscoSlaAuthEvalPeriodLeft"));
    if i.t("ciscoSlaAuthOOCStartTime") {
        let ago = if i.n("ciscoSlaAuthOOCStartTime") > 0.0 { (t - i.n("ciscoSlaAuthExpireTime")) / 86400.0 } else { 0.0 };
        i.msg(cx, CRITICAL, format!("smart agent entered out of compliance {} days ago", d(ago)));
    }
    for (check, what, label, days) in [
        (st != "AUTHORIZED - RESERVED", "authorization", "sla_remaining_days", auth),
        (i.is("ciscoSlaAuthEvalPeriodInUse", "true"), "evaluation", "eval_remaining_days", eval),
    ] {
        if check {
            i.info(cx, if days != 0.0 { format!("{what} will expire in {} days", d(days)) } else { format!("{what} has expired") });
            remaining(i, cx, label.into(), days);
        }
    }
}

// ---------------------------------------------------------------- IP SLA

class!(PROBE, "Probe", nop, probe_check);

pub fn rtt(cx: &mut Cx) {
    const M: &str = "CISCO-RTTMON-MIB";
    let mut l = cx.tab(M, "rttMonCtrlAdminTable+rttMonCtrlOperTable", &PROBE);
    for t in ["rttMonLatestRttOperTable", "rttMonEchoAdminTable", "rttMonLatestJitterOperTable"] {
        let more = cx.tab(M, t, &TABLEITEM);
        merge(&mut l, more);
    }
    l.retain(|i| i.re("rttMonCtrlAdminRttType", "^(echo|pathEcho|jitter)$"));
    l.iter_mut().for_each(probe_finish);
    l.retain(|i| cx.filter_name(&i.s("name")));
    Comp::new(&SUB).with("rttmons", l).run(cx);
}
const DIRS: [&str; 4] = ["PositivesSD", "NegativesSD", "PositivesDS", "NegativesDS"];
fn probe_finish(i: &mut Item) {
    let target = unhex_ip(&i.s("rttMonEchoAdminTargetAddress"));
    let name = if i.t("rttMonCtrlAdminLongTag") || i.t("rttMonCtrlAdminTag") {
        i.any(&["rttMonCtrlAdminLongTag", "rttMonCtrlAdminTag"])
    } else if !target.is_empty() && target != "0" {
        format!("target_{target}")
    } else {
        i.flat()
    };
    i.set("rttMonEchoAdminTargetAddress", target);
    i.set("name", name);
    let g = |k: &str| i.n(&format!("rttMonLatestJitterOper{k}"));
    let n = g("NumOfRTT");
    let sum = g("RTTSum") + g("RTTSumHigh") * 4294967296.0;
    let sum2 = g("RTTSum2") + g("RTTSum2High") * 4294967296.0;
    let var = if n > 1.0 { sum2 / (n - 1.0) } else { 0.0 };
    let loss = g("PacketLossSD") + g("PacketLossDS") + g("PacketMIA");
    for (k, v) in
        [("avg", if n != 0.0 { sum / n } else { 0.0 }), ("variance", var), ("stddev", var.sqrt()), ("mos", g("MOS") / 100.0), ("loss", loss)]
    {
        i.set(k, v);
    }
}
fn probe_check(i: &mut Item, cx: &mut Cx) {
    let (typ, name) = (i.s("rttMonCtrlAdminRttType"), i.s("name"));
    let probe = format!("{typ} probe {name}");
    let st = i.s("rttMonCtrlOperState");
    if st != "active" {
        i.info(cx, format!("{probe} has oper status {st}"));
        return i.unknown(cx);
    }
    let sense = i.s("rttMonLatestRttOperSense");
    let more = if typ == "jitter" {
        format!(" (target {}, codec {})", i.s("rttMonEchoAdminTargetAddress"), i.s("rttMonEchoAdminCodecType"))
    } else {
        String::new()
    };
    i.info(cx, format!("{probe}{more} has status {sense}"));
    for (k, t) in [
        ("ConnectionLost", "lost connection"),
        ("OverThreshold", "is over threshold"),
        ("Timeout", "timed out"),
        ("VerifyError", "shows data corruption"),
    ] {
        if i.is(&format!("rttMonCtrlOper{k}Occurred"), "true") {
            i.info(cx, format!("{probe} {t}"));
            return i.warning(cx);
        }
    }
    if typ == "jitter" {
        jitter(i, cx, &name, &sense);
    }
    if cx.code() == OK {
        i.ok(cx);
    }
}
fn jitter(i: &mut Item, cx: &mut Cx, name: &str, sense: &str) {
    i.add(cx, if sense == "ok" { OK } else { CRITICAL });
    let time = i.get("rttMonLatestRttOperCompletionTime").clone();
    cx.perf(perf(format!("{name}_jitter_rtt_completion_time"), time).uom("ms"));
    const J: &str = "rttMonLatestJitterOper";
    let g = |i: &Item, k: &str| i.get(&format!("{J}{k}")).clone();
    if !g(i, "NumOfRTT").defined() {
        return;
    }
    let st = g(i, "Sense").str();
    i.info(cx, format!("{name} latest jitter status is {st}"));
    if st != "ok" {
        i.critical(cx);
    }
    if g(i, "NTPState").str() != "sync" {
        i.msg(cx, WARNING, format!("{name} NTP not in sync"));
    }
    let mut one = |i: &mut Item, label: &str, text: String, v: &Val, w: &str, c: &str| {
        let m = format!("{name}_{label}");
        i.info(cx, text);
        cx.set_th(&m, w, c);
        let l = cx.check_th(&m, v.num());
        i.add(cx, l);
        let p = perf(m, v.clone());
        match label {
            "latest_jitter_rtt_avg" => {
                cx.perf(p.uom("ms").min(g(i, "RTTMin")).max(g(i, "RTTMax")));
                for k in ["variance", "stddev"] {
                    cx.perf(perf(format!("{name}_latest_jitter_rtt_{k}"), i.get(k).clone()));
                }
            }
            "jitter_mos" => cx.perf(p.min(0).max(6)),
            "jitter_icpif" => cx.perf(p.min(0).max(60)),
            _ => cx.perf(p),
        }
    };
    let (avg, mos, icpif) = (i.get("avg").clone(), i.get("mos").clone(), g(i, "ICPIF"));
    one(i, "latest_jitter_rtt_avg", format!("average jitter RTT was {}ms", f2(avg.num())), &avg, "", "5000");
    one(i, "jitter_mos", format!("MOS value was {}", f2(mos.num())), &mos, "4:", "3.5:");
    one(i, "jitter_icpif", format!("ICPIF value was {}", f2(icpif.num())), &icpif, "20", "30");
    for k in DIRS {
        let v = g(i, &format!("SumOf{k}"));
        let (label, sign, c) = if k.starts_with('P') { ("pos", "positive", "50") } else { ("neg", "negative", "-50:") };
        let dir = k[k.len() - 2..].to_lowercase();
        // both directions have the same text in the original
        let t = format!("Avg. {sign} jitter from source to dest was {}", f2(v.num()));
        one(i, &format!("{label}_jitter_{dir}"), t, &v, "", c);
    }
    let loss = i.get("loss").clone();
    one(i, "jitter_packet_loss_count", format!("Avg. jitter packet loss was {}", d(loss.num())), &loss, "0", "0");
}
