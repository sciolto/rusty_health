//! Textual conventions and definitions which need code instead of a lookup table.
use crate::re;
use crate::value::Val;
use chrono::{Local, NaiveDate, Offset};

pub fn bytes(s: &str) -> Vec<u8> {
    s.chars().map(|c| c as u32 as u8).collect()
}
pub fn hexstr(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn unhex(s: &str) -> Vec<u8> {
    let d: Vec<u8> = s.chars().filter_map(|c| c.to_digit(16)).map(|x| x as u8).collect();
    d.chunks(2).map(|c| (c[0] << 4) | c.get(1).copied().unwrap_or(0)).collect()
}
pub fn bitstr(s: &str) -> String {
    bytes(s).iter().map(|b| format!("{b:08b}")).collect()
}
fn join<T: ToString>(l: impl IntoIterator<Item = T>, sep: &str) -> String {
    l.into_iter().map(|x| x.to_string()).collect::<Vec<_>>().join(sep)
}

pub fn unhex_ip(v: &str) -> String {
    if v.is_empty() || v == "0" {
        return v.to_string();
    }
    if let Some(c) = re::caps(r"^\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*$", v) {
        return c[1].clone();
    }
    for p in [r"^0x(\w{8})", r"^0x(\w{2} \w{2} \w{2} \w{2})", r"^((?:[A-Za-z0-9]{2} ){3}[A-Za-z0-9]{2})"] {
        if let Some(c) = re::caps(p, v) {
            return join(unhex(&c[1]), ".");
        }
    }
    let b = bytes(v);
    if b.len() >= 4 {
        return join(&b[..4], ".");
    }
    v.to_string()
}

pub fn unhex_ipv6(v: &str) -> String {
    let mut o: Vec<String> = vec![];
    let hex = |s: &str| unhex(s).iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>();
    if let Some(c) = re::caps(r"^0x(\w{32})", v) {
        o = hex(&c[1]);
    } else if let Some(c) = re::caps(r"^0x((?:\w{2} ){15}\w{2})", v) {
        o = c[1].split(' ').map(|s| s.to_string()).collect();
    } else if let Some(c) = re::caps(r"^((?:[A-Za-z0-9]{2} ){15}[A-Za-z0-9]{2})", v) {
        o = hex(&c[1]);
    } else {
        let b = bytes(v);
        if b.len() >= 16 {
            o = b[..16].iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let g = |i: usize| o.get(i).cloned().unwrap_or_default();
    join((0..8).map(|i| g(2 * i) + &g(2 * i + 1)), ":")
}

/// Shortens the longest run of zero groups to ::
pub fn compact_v6(addr: &str) -> String {
    let o: Vec<&str> = addr.split(':').collect();
    let zero = |s: &str| !s.is_empty() && s.bytes().all(|b| b == b'0');
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < o.len() {
        let n = o[i..].iter().take_while(|s| zero(s)).count();
        if n > 0 && best.is_none_or(|b| n > b.1) {
            best = Some((i, n));
        }
        i += n.max(1);
    }
    let Some((start, len)) = best else { return addr.to_string() };
    let a = format!("{}::{}", o[..start].join(":"), o[start + len..].join(":"));
    crate::re::all(r"(^|:)0{1,3}", &a, "${1}")
}

pub fn unhex_mac(v: &str) -> String {
    if v.is_empty() || v == "0" {
        return v.to_string();
    }
    if let Some(c) = re::caps(r"^0x(\w{12})", v) {
        return join(unhex(&c[1]), ".");
    }
    if let Some(c) = re::caps(r"^0x(\w{2}\s*\w{2}\s*\w{2}\s*\w{2}\s*\w{2}\s*\w{2})", v) {
        return join(unhex(&c[1]), ":");
    }
    let b = bytes(v);
    if b.len() >= 6 {
        return join(b[..6].iter().map(|b| format!("{b:02x}")), ":");
    }
    v.to_string()
}

/// INET-ADDRESS-MIB: address type, length and octets as found in table indices.
pub fn inet_address_maker(typ: &str, idx: &[String]) -> String {
    let len: usize = idx.first().and_then(|l| l.parse().ok()).unwrap_or(0);
    let o = |i: usize| idx.get(i + 1).cloned().unwrap_or_default();
    match typ {
        "ipv6" => join(
            (0..len / 2).map(|i| {
                let h = |s: String| format!("{:02x}", s.parse::<i64>().unwrap_or(0));
                h(o(2 * i)) + &h(o(2 * i + 1))
            }),
            ":",
        ),
        "ipv4" => join((0..len).map(o), "."),
        _ => format!("type={typ}, len={}", idx.first().cloned().unwrap_or_default()),
    }
}

/// Epoch from a DateAndTime octet string (binary, hex or display-hint format).
pub fn date_and_time(v: &str) -> i64 {
    let mut value = v.to_string();
    let truthy = !v.is_empty() && v != "0";
    if truthy && !re::is(r"^[ \w,:\-+.]+$", v) {
        value = hexstr(&bytes(v));
    }
    let hexpat = [
        r"^0x((\w{2} ){8,})",
        r"^0x((\w{2} ){7,}(\w{2}){1,})",
        r"^((\w{2}){8,})",
        r"^((\w{2} ){8,})",
        r"^((\w{2} ){7,}(\w{2}){1,})",
        r"^(([0-9a-fA-F][0-9a-fA-F]){6,})$",
    ];
    let now = chrono::Utc::now();
    let epoch = |y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64| -> i64 {
        NaiveDate::from_ymd_opt(y as i32, mo.max(1) as u32, d.max(1) as u32)
            .map_or(0, |x| x.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp())
            + h * 3600
            + mi * 60
            + s
    };
    let shift = |t: i64, dir: &str, h: i64, m: i64| match dir {
        "+" => t - (h * 3600 + m),
        "-" => t + (h * 3600 + m),
        _ => t,
    };
    if let Some(c) = hexpat.iter().filter(|_| truthy).find_map(|p| re::caps(p, &value)) {
        let hx = c[1].replace(' ', "");
        let b: Vec<i64> = unhex(&hx).iter().map(|b| *b as i64).collect();
        let g = |i: usize| b.get(i).copied().unwrap_or(0);
        let year = g(0) * 256 + g(1);
        if hx.len() - 4 > 12 {
            if hx[4..] == *"000000000000000000" {
                return 0;
            }
            let t = epoch(year, g(2), g(3), g(4), g(5), g(6));
            return shift(t, if g(8) == 45 { "-" } else { "+" }, g(9), g(10));
        }
        let off = Local::now().offset().fix().local_minus_utc() as i64;
        return epoch(year, g(2), g(3), g(4), g(5), g(6)) - off;
    }
    if let Some(c) = re::caps(r"(\d+)-(\d+)-(\d+),(\d+):(\d+):(\d+)(?:\.(\d+),([+\-]*)(\d+):(\d+))?", &value) {
        let n = |i: usize| c[i].parse::<i64>().unwrap_or(0);
        return shift(epoch(n(1), n(2), n(3), n(4), n(5), n(6)), &c[8], n(9), n(10));
    }
    now.timestamp()
}

/// Power of ten of an EntitySensorDataScale
pub fn exponent(scale: &str) -> Option<i32> {
    Some(match scale {
        "yocto" => -24,
        "zepto" => -21,
        "atto" => -18,
        "femto" => -15,
        "pico" => -12,
        "nano" => -9,
        "micro" => -6,
        "milli" => -3,
        "units" => 0,
        "kilo" => 3,
        "mega" => 6,
        "giga" => 9,
        "tera" => 12,
        "exa" => 15,
        "peta" => 18,
        "zetta" => 21,
        "yotta" => 24,
        _ => return None,
    })
}

fn scaled(value: &Val, scale: &str, typ: &str, special: bool) -> Val {
    if typ == "truthvalue" {
        return Val::from(if value.truthy() { "true" } else { "false" });
    }
    if special && typ == "specialEnum" {
        return value.clone();
    }
    let exp = match exponent(scale) {
        Some(-24) if !special => return value.clone(),
        Some(e) => e,
        None => return value.clone(),
    };
    if exp == 0 {
        // keeps integers integers
        return value.int().map_or_else(|| Val::N(value.num()), Val::I);
    }
    Val::N(value.num() * 10f64.powi(exp))
}

fn eigrp_uptime(u: &str) -> Val {
    let n = |c: &[String], i: usize| c[i].parse::<i64>().unwrap_or(0);
    for (p, a, b) in [
        (r"(\d+)y(\d+)w", 365 * 86400, 7 * 86400),
        (r"(\d+)w(\d+)d", 7 * 86400, 86400),
        (r"(\d+)d(\d+)h", 86400, 3600),
    ] {
        if let Some(c) = re::caps(p, u) {
            return Val::from(n(&c, 1) * a + n(&c, 2) * b);
        }
    }
    match re::caps(r"(\d+):(\d+):(\d+)", u) {
        Some(c) => Val::from(n(&c, 1) * 3600 + n(&c, 2) * 60 + n(&c, 3)),
        None => Val::from(""),
    }
}

/// Bit list given as raw octets, hex bytes or bit string (CISCO-FIREPOWER-AP-TC-MIB).
pub fn bits(map: &[(usize, String)], v: &str) -> String {
    let bs = if re::is(r"^([0-9A-Fa-f]{2}\s+){7}[0-9A-Fa-f]{2}$", v) {
        unhex(v).iter().map(|b| format!("{b:08b}")).collect()
    } else if (1..=8).contains(&v.chars().count()) {
        bitstr(v)
    } else if re::is(r"^[01]+$", v) {
        v.to_string()
    } else {
        return "unknown bit".into();
    };
    let on: Vec<char> = bs.chars().collect();
    let l: Vec<&str> = map.iter().filter(|(i, _)| on.get(*i) == Some(&'1')).map(|(_, n)| n.as_str()).collect();
    l.join(",")
}

fn alarm_status(v: &str) -> String {
    const C: [&str; 8] = ["notSupported", "underRepair", "critical", "major", "minor", "alarmOutstanding", "warning", "indeterminate"];
    let b = if re::is(r"^[01]+$", v) { v.to_string() } else { bitstr(v) };
    b.chars().zip(C).filter(|(x, _)| *x == '1').map(|(_, n)| n).collect::<Vec<_>>().join(",")
}

fn printer_state(v: &str) -> String {
    const C: [&str; 8] = ["lowPaper", "noPaper", "lowToner", "noToner", "doorOpen", "jammed", "offline", "serviceRequested"];
    let l: Vec<&str> = bitstr(v).chars().zip(C).filter(|(x, _)| *x == '1').map(|(_, n)| n).collect();
    if l.is_empty() { "good".into() } else { l.join("|") }
}

fn port_list(v: &str) -> Val {
    let mut l = vec![];
    for (i, b) in bytes(v).iter().enumerate() {
        for bit in 0..8 {
            if b & (128 >> bit) != 0 {
                l.push(Val::from(i * 8 + bit + 1));
            }
        }
    }
    Val::L(l)
}

/// Evaluate a code definition.
pub fn call(mib: &str, def: &str, args: &[Val]) -> Val {
    let v = &args[0];
    let a = |i: usize| args.get(i).map(|v| v.str()).unwrap_or_default();
    match (mib, def) {
        ("ARISTA-BGP4V2-TC-MIB", "AristaBgp4V2IdentifierTC") => unhex_ip(&v.str()).into(),
        ("SNMPv2-TC" | "MIB-2-MIB", "DateAndTime") => date_and_time(&v.str()).into(),
        ("ENTITY-STATE-TC-MIB", "EntityAlarmStatus") => {
            let n = ["unknown", "underRepair", "critical", "major", "minor", "warning", "indeterminate"];
            let b = bitstr(&v.str());
            (0..7).find(|i| b == i.to_string()).map_or(Val::Undef, |i| Val::from(n[i]))
        }
        ("CISCO-EIGRP-MIB", "cEigrpUpTime") => eigrp_uptime(&v.str()),
        ("HOST-RESOURCES-MIB", "hrPrinterDetectedErrorState") => printer_state(&v.str()).into(),
        ("ENTITY-SENSOR-MIB", "entPhySensorValue") => scaled(v, &a(1), &a(2), false),
        ("CISCO-ENTITY-SENSOR-MIB", "entSensorValue") => scaled(v, &a(1), &a(2), true),
        ("INET-ADDRESS-MIB", "InetAddress") => match a(1).as_str() {
            "ipv6" => unhex_ipv6(&v.str()).into(),
            "ipv4" => unhex_ip(&v.str()).into(),
            "dns" => v.clone(),
            t => format!("unsupported_address_format: {t}").into(),
        },
        ("HUAWEI-ENTITY-EXTENT-MIB", "HwAlarmStatus") => alarm_status(&v.str()).into(),
        ("Q-BRIDGE-MIB", "PortList") => port_list(&v.str()),
        _ => format!("unknown_{}", v.str()).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses() {
        assert_eq!(unhex_ip("\u{0a}\u{00}\u{00}\u{01}"), "10.0.0.1");
        assert_eq!(unhex_ip("0x0a000001"), "10.0.0.1");
        assert_eq!(unhex_ip("10.0.0.1 "), "10.0.0.1");
        let idx: Vec<String> = "4.10.1.2.3".split('.').map(String::from).collect();
        assert_eq!(inet_address_maker("ipv4", &idx), "10.1.2.3");
        assert_eq!(unhex_ipv6("0x20010db8000000000000000000000001"), "2001:0db8:0000:0000:0000:0000:0000:0001");
    }
    #[test]
    fn dates() {
        // 2024-02-29 12:30:15.0 +1:0
        assert_eq!(date_and_time("\u{07}\u{e8}\u{02}\u{1d}\u{0c}\u{1e}\u{0f}\u{00}\u{2b}\u{01}\u{00}"), 1709206215);
        assert_eq!(date_and_time("2024-2-29,12:30:15.0,+1:0"), 1709206215);
    }
    #[test]
    fn eigrp() {
        assert_eq!(eigrp_uptime("1d02h").num(), 93600.0);
        assert_eq!(eigrp_uptime("00:01:05").num(), 65.0);
    }
}
