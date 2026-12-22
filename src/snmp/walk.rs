//! Reader for snmpwalk output (snmpwalk -ObentU), used by --snmpwalk.
use crate::re;
use std::collections::BTreeMap;

pub fn parse(text: &str) -> BTreeMap<String, Option<String>> {
    let mut r: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut multi: Vec<String> = vec![];
    let mut cur: Option<String> = None;
    let trimmed = |s: &str| s.trim_end_matches(re::ws).to_string();
    for line in text.split('\n') {
        if line.contains("No Such Object available on this agent at this OID") {
            continue;
        }
        let head = re::caps(r"^([\d.]+) = (.*)$", line);
        let mut put = |o: &str, v: String| {
            r.insert(o.trim_start_matches('.').to_string(), Some(re::trim(&v).to_string()));
        };
        if let Some(h) = &head {
            let (o, v) = (h[1].as_str(), h[2].as_str());
            if let Some(c) = re::caps(r"^.*?INTEGER: .*\((-*\d+)\)", v) {
                put(o, c[1].clone());
            } else if let Some(c) = re::caps(r"^.*?Opaque:.*?Float:.*?([-.\d]+)", v) {
                put(o, c[1].clone());
            } else if re::is(r"^STRING:\s*$", v) {
                put(o, String::new());
            } else if let Some(c) = re::caps(r#"^STRING: "([^"]*)$"#, v) {
                cur = Some(o.to_string());
                multi.push(c[1].clone());
            } else if let Some(c) = re::caps(r"^Network Address: (.*)", v) {
                put(o, c[1].clone());
            } else if let Some(c) = re::caps(r"^Hex-STRING: (.*)", v) {
                put(o, crate::tc::unhex(&c[1]).iter().map(|b| format!("{b:08b}")).collect());
            } else if let Some(c) = re::caps(r"^\w+: (-*\d+)\s*$", v) {
                put(o, c[1].clone());
            } else if let Some(c) = re::caps(r#"^\w+: "(.*?)""#, v) {
                put(o, trimmed(&c[1]));
            } else if let Some(c) = re::caps(r"^\w+: (.*)", v) {
                put(o, trimmed(&c[1]));
            } else if let Some(c) = re::caps(r"^(-*\d+)", v) {
                put(o, c[1].clone());
            } else if let Some(c) = re::caps(r#"^"(.*?)""#, v) {
                put(o, trimmed(&c[1]));
            } else if cur.is_some() {
                multi.push(line.to_string());
            }
        } else if let Some(o) = cur.clone() {
            if let Some(c) = re::caps(r#"^([^"]*)"$"#, line) {
                multi.push(c[1].clone());
                put(&o, multi.join("\n"));
                multi.clear();
                cur = None;
            } else {
                multi.push(line.to_string());
            }
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn value_types() {
        let t = concat!(
            ".1.1 = INTEGER: down(2)\n.1.2 = STRING: \"a b \"\n.1.3 = Hex-STRING: 00 FF\n",
            ".1.4 = Timeticks: (100) 0:00:01.00\n1.5 = Counter64: 18446744073709551615\n",
            ".1.6 = STRING: \"line1\nline2\nline3\"\n.1.7 = \"\"\n.1.8 = OID: .1.3.6\n",
            ".1.9 = No Such Object available on this agent at this OID\n",
        );
        let r = parse(t);
        let g = |k: &str| r.get(k).cloned().flatten();
        assert_eq!(g("1.1").as_deref(), Some("2"));
        assert_eq!(g("1.2").as_deref(), Some("a b"));
        assert_eq!(g("1.3").as_deref(), Some("0000000011111111"));
        assert_eq!(g("1.4").as_deref(), Some("(100) 0:00:01.00"));
        assert_eq!(g("1.5").as_deref(), Some("18446744073709551615"));
        assert_eq!(g("1.6").as_deref(), Some("line1\nline2\nline3"));
        assert_eq!(g("1.7").as_deref(), Some(""));
        assert_eq!(g("1.8").as_deref(), Some(".1.3.6"));
        assert_eq!(g("1.9"), None);
    }
}
