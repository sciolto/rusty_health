//! Interface checks which need Cisco MIBs: port security, err-disabled ports
//! and the counters of OLD-CISCO-INTERFACES-MIB
use super::*;
use crate::item::{nop, TABLEITEM};
use crate::snmpglue::merge;
use crate::tc::unhex_mac;

class!(SECURE, "Interface", if_finish, secure_check);
class!(DISABLED, "Interface", nop, disabled_check);
class!(OLDIF, "Interface", if_finish, old_check);

const PS: &str = "CISCO-PORT-SECURITY-MIB";

/// Interfaces selected with --name*. only: nothing else but these.
/// None if there is a --name and nothing was found.
fn select(cx: &mut Cx, cols: &[&str], only: Option<&BTreeSet<String>>) -> Option<Vec<Item>> {
    let mut s = Interfaces::empty();
    s.update_cache(cx, false);
    let name = cx.o("name").unwrap_or_default();
    let (admin, oper) = (name == "_adminup_", name == "_operup_");
    if admin || oper {
        cx.opts.set("name", None);
    }
    let mut idx = s.indices(cx);
    if let Some(o) = only {
        idx.retain(|i| o.contains(&i[0]));
    } else if cx.opts.t("name").is_none() && cx.opts.t("name3").is_none() {
        idx.clear();
    }
    if cx.opts.t("name").is_some() && idx.is_empty() {
        return None;
    }
    let mut l = cx.table("IFMIB", "ifTable+ifXTable", Rows::List(idx), cols);
    l.retain(|i| (!admin || i.is("ifAdminStatus", "up")) && (!oper || i.is("ifOperStatus", "up")));
    Some(l)
}

fn full_descr(i: &Item) -> String {
    let d = i.s("ifDescr");
    if i.t("ifAlias") && i.s("ifAlias") != d { format!("{d} (alias {})", i.s("ifAlias")) } else { d }
}

const BASE: [&str; 5] = ["ifDescr", "ifAlias", "ifName", "ifOperStatus", "ifAdminStatus"];

pub fn port_security(cx: &mut Cx) {
    let enabled = cx.obj(PS, "cpsGlobalPortSecurityEnable").str();
    if enabled != "true" {
        cx.ok("port security is not enabled on this device");
        return;
    }
    let mut s = Interfaces::empty();
    if let Some(l) = select(cx, &BASE, None) {
        let l = cx.classed(l, &SECURE, &|_, _| true);
        let all = cx.opts.t("name").is_none() && cx.opts.t("name3").is_none();
        let idx = if all { vec![] } else { l.iter().map(|i| vec![i.s("ifIndex")]).collect() };
        let cols =
            ["cpsIfPortSecurityEnable", "cpsIfPortSecurityStatus", "cpsIfViolationCount", "cpsIfSecureLastMacAddress"];
        let sec = cx.table(PS, "cpsIfConfigTable", Rows::List(idx), &cols);
        s.interfaces = l;
        merge(&mut s.interfaces, sec);
        s.interfaces.retain(|i| i.is("cpsIfPortSecurityEnable", "true"));
    }
    s.check(cx);
}
fn secure_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("cpsIfPortSecurityStatus");
    i.info(cx, format!("interface {} security status is {st}", full_descr(i)));
    let mac = if i.t("cpsIfSecureLastMacAddress") { unhex_mac(&i.s("cpsIfSecureLastMacAddress")) } else { "-unknown-".into() };
    match st.as_str() {
        "secureup" => i.ok(cx),
        "securedown" => {
            i.annotate(cx, &format!("last mac address was {mac}"));
            let l = cx.mitigate(UNKNOWN);
            i.add(cx, l);
        }
        "shutdown" => {
            i.annotate(cx, &format!("last mac address was {mac}"));
            i.critical(cx);
        }
        _ => {}
    }
}

pub fn err_disabled(cx: &mut Cx) {
    let st = cx.tab("CISCO-ERR-DISABLE-MIB", "cErrDisableIfStatusTable", &TABLEITEM);
    disabled(cx, st, "cErrDisableIfStatusCause", true);
}
pub fn arista_err_disabled(cx: &mut Cx) {
    let reason = "aristaIfErrDisabledReason";
    let mut st = cx.tab_r("ARISTA-IF-MIB", "aristaIfTable", &TABLEITEM, &[reason]);
    st.retain(|i| i.t(reason));
    disabled(cx, st, reason, false);
}
fn disabled(cx: &mut Cx, st: Vec<Item>, cause: &str, vlan: bool) {
    if st.is_empty() {
        cx.ok("no disabled interfaces on this device");
        return;
    }
    let idx: BTreeSet<String> = st.iter().map(|i| i.i(0)).collect();
    for mut i in select(cx, &BASE, Some(&idx)).unwrap_or_default() {
        i.class = &DISABLED;
        let index = i.flat();
        for s in st.iter().filter(|s| s.i(0) == index) {
            if vlan {
                i.set("_vlan", s.i(1));
            }
            i.set("_cause", s.get(cause).clone());
            i.check(cx);
        }
    }
}
fn disabled_check(i: &mut Item, cx: &mut Cx) {
    let vlan = if i.has("_vlan") { format!("/vlan {}", i.d("_vlan")) } else { String::new() };
    let t = format!("{}{vlan} is disabled, reason: {}", full_descr(i), i.s("_cause"));
    i.msg(cx, CRITICAL, t);
}

/// The original asks for ETHERLIKE-MIB, which does not exist (EtherLike-MIB
/// does), so there is only one counter left.
pub fn old_etherstats(cx: &mut Cx) {
    const STAT: &str = "locIfInCRC";
    let report = cx.opts.get("report").unwrap_or("").to_string();
    let wanted = matches!(report.as_str(), "long" | "short" | "html") || report.split(',').any(|r| r == STAT);
    let cols: Vec<&str> = "ifDescr ifAlias ifName ifOperStatus ifAdminStatus ifInMulticastPkts ifOutMulticastPkts \
        ifInBroadcastPkts ifOutBroadcastPkts ifInUcastPkts ifOutUcastPkts ifHCInMulticastPkts ifHCOutMulticastPkts \
        ifHCInBroadcastPkts ifHCOutBroadcastPkts ifHCInUcastPkts ifHCOutUcastPkts"
        .split_whitespace()
        .collect();
    let mut s = Interfaces::empty();
    if let Some(l) = select(cx, &cols, None) {
        s.interfaces = cx.classed(l, &OLDIF, &|_, _| true);
        if wanted {
            let all = cx.opts.t("name").is_none() && cx.opts.t("name3").is_none();
            let idx = if all { vec![] } else { s.interfaces.iter().map(|i| vec![i.s("ifIndex")]).collect() };
            let l = cx.table("OLD-CISCO-INTERFACES-MIB", "lifTable", Rows::List(idx), &[STAT]);
            merge(&mut s.interfaces, l);
            s.interfaces.retain(|i| i.has(STAT));
        }
        for i in &mut s.interfaces {
            if !i.has("ifInUcastPkts") && !i.has("ifOutUcastPkts") {
                i.class = &STACKSUB;
                continue;
            }
            if i.t("ifName") && i.defined("ifHCInUcastPkts") && i.defined("ifHCOutUcastPkts") {
                i.or_set("ifAlias", i.s("ifName"));
                i.set("ifAlias", z(&i.s("ifAlias")).replace('|', "!"));
                i.class = &IF64;
            }
            let mut c = cols.clone();
            if wanted {
                c.push(STAT);
            }
            i.set("columns", c.iter().map(|c| c.to_string()).collect::<Vec<_>>());
            init_etherstats(i, cx);
            i.class = &OLDIF;
        }
    }
    s.check(cx);
}
fn old_check(i: &mut Item, cx: &mut Cx) {
    let v = i.get("locIfInCRCPercent").clone();
    if !v.defined() {
        return;
    }
    i.info(cx, format!("interface {} locIfInCRCPercent is {}%", full_descr(i), f2(v.num())));
    let label = format!("{}_{}", i.s("ifDescr"), snake("InCRCPercent"));
    cx.set_th(&label, 1, 10);
    let l = cx.check_th(&label, v.num());
    i.add(cx, l);
    cx.perf(perf(label, v).pct());
}
