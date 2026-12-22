//! Cisco devices
mod env;
mod ios;
mod peers;
mod sdwan;
mod small;
mod ucs;
mod vpn;
mod wlc;

use super::generic::no_such_mode;
use super::ifmib::cisco as interfaces;
use crate::plugin::{Cx, WARNING};
use crate::re;

/// What kind of Cisco device is it?
fn classify(cx: &mut Cx) -> Option<(&'static str, fn(&mut Cx))> {
    let name = cx.productname.clone();
    let n = |p: &str| re::isi(p, &name);
    let so = cx.sysobjectid.trim_start_matches('.').to_string();
    Some(if n("Cisco NX-OS") {
        ("Cisco::NXOS", ios::nxos)
    } else if n("Cisco Controller") || name.contains("C9800 ") || cx.implements("AIRESPACE-SWITCHING-MIB") {
        ("Cisco::WLC", wlc::init)
    } else if n("IronPort|AsyncOS") {
        ("Cisco::AsyncOS", small::asyncos)
    } else if n("Cisco.*Prime Network Control System") {
        ("Cisco::PrimeNCS", |cx| small::ccm(cx, true))
    } else if n("UCOS ") {
        ("Cisco::UCOS", |cx| small::ccm(cx, false))
    } else if cx.implements("CISCO-FIREPOWER-AP-MIB") {
        ("Cisco::Firepower::AP", ucs::firepower)
    } else if n("Cisco (PIX|Adaptive) Security Appliance") {
        ("Cisco::ASA", ios::asa)
    } else if cx.implements("VIPTELA-OPER-SYSTEM") {
        ("Cisco::Viptela", sdwan::viptela)
    } else if cx.implements("CISCO-SDWAN-OPER-SYSTEM-MIB") {
        ("Cisco::CISCOSDWANMIB", sdwan::sdwanmib)
    } else if cx.implements("CISCO-UNIFIED-COMPUTING-COMPUTE-MIB") {
        ("Cisco::UCS", ucs::init)
    } else if n("Cisco|Fujitsu Intelligent Blade Panel 30/12") {
        ("Cisco::IOS", ios::init)
    } else if so == "1.3.6.1.4.1.9.1.1348" || so == "1.3.6.1.4.1.9.1.746" {
        ("Cisco::CCM", |cx| small::ccm(cx, false))
    } else if so.contains("1.3.6.1.4.1.9.6.1.83") {
        ("Cisco::SB", small::sb)
    } else {
        return None;
    })
}

pub fn init(cx: &mut Cx) {
    let Some((class, device)) = classify(cx) else { return no_such_mode(cx) };
    cx.class = class;
    cx.debug(|| format!("using {class}"));
    if cx.m("device::bgp") {
        bgp(cx)
    } else if cx.m("device::eigrp") {
        if cx.implements("CISCO-EIGRP-MIB") { peers::eigrp(cx) } else { no_such_mode(cx) }
    } else if cx.m("device::interfacex::errdisabled") {
        interfaces::err_disabled(cx)
    } else if cx.m("device::interfaces::etherstats") {
        if cx.implements("OLD-CISCO-INTERFACES-MIB") { interfaces::old_etherstats(cx) } else { no_such_mode(cx) }
    } else if cx.m("device::interfaces::portsecurity") {
        if cx.implements("CISCO-PORT-SECURITY-MIB") { interfaces::port_security(cx) } else { no_such_mode(cx) }
    } else if cx.m("device::licenses::") {
        if cx.implements("CISCO-SMART-LIC-MIB") {
            small::smart_licenses(cx)
        } else if cx.implements("CISCO-LICENSE-MGMT-MIB") {
            small::licenses(cx)
        } else {
            no_such_mode(cx)
        }
    } else if cx.m("device::rtt::check") {
        if cx.implements("CISCO-RTTMON-MIB") { small::rtt(cx) } else { no_such_mode(cx) }
    } else if cx.m("device::sdwan::") {
        if cx.implements("CISCO-SDWAN-OPER-SYSTEM-MIB") {
            sdwan::sdwan(cx, false)
        } else if cx.implements("VIPTELA-SECURITY") {
            sdwan::sdwan(cx, true)
        } else {
            no_such_mode(cx)
        }
    } else {
        device(cx);
        const OLD: &str = r"IOS.*((12.0\(25\)SX3)|(12.0S)|(12.1E)|(12.2)|(12.2S)|(12.3))";
        const NO_SUB: &str = r"^(([^,]+? has stack status active but no sub-layer interfaces(, )*)+)$";
        if cx.m("device::interfaces::ifstack::status")
            && re::is(OLD, &cx.productname)
            && cx.code() == WARNING
            && re::is(NO_SUB, &cx.message(", "))
        {
            // a bug in old releases
            cx.opts.h.insert("negate".into(), vec![("warning".into(), "ok".into())]);
        }
    }
}

fn bgp(cx: &mut Cx) {
    const M: &str = "CISCO-BGP4-MIB";
    if cx.implements_t(M, "cbgpPeer2Table") {
        return peers::bgp(cx);
    }
    // maybe the other vrf/context knows more
    let first = ["community", "authprotocol", "authpassword", "privprotocol", "privpassword", "username", "contextengineid", "contextname"]
        .map(|k| (k, cx.opts.get(k).map(String::from)));
    if cx.secondary_session() {
        cx.implemented.clear();
        if cx.implements_t(M, "cbgpPeer2Table") {
            return peers::bgp(cx);
        }
        first.into_iter().for_each(|(k, v)| cx.opts.set(k, v));
        cx.implemented.clear();
        cx.switch_session();
    }
    no_such_mode(cx)
}

/// Shorter text than sysDescr for the uptime mode
pub fn pretty_sysdesc(cx: &mut Cx) -> Option<String> {
    match cx.class {
        "Cisco::NXOS" => {
            let c = re::caps(r"(Cisco NX-OS.*? n\d+),.*(Version .*), RELEASE SOFTWARE", &cx.productname)?;
            Some(format!("{} {}", c[1], c[2]))
        }
        "Cisco::WLC" => wlc::pretty_sysdesc(cx),
        _ => None,
    }
}
