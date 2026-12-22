//! --servertype solarislocal and windowslocal with commands which only print a
//! file. Where the original works, the expected results are the ones of it.
#![cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

struct Server {
    dir: PathBuf,
    kind: &'static str,
}

impl Server {
    fn new(kind: &'static str, command: &str, test: &str) -> Server {
        let dir = std::env::temp_dir().join(format!("nwc-{kind}-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(command);
        std::fs::write(&f, format!("#!/bin/sh\nexec cat '{}/data'\n", dir.display())).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        Server { dir, kind }
    }
    fn run(&self, now: i64, data: &str, mode: &str, args: &[&str]) -> (Option<i32>, String) {
        std::fs::write(self.dir.join("data"), data).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_check_nwc_health"))
            .args(["--hostname", "localhost", "--servertype", self.kind, "--mode", mode, "--statefilesdir"])
            .arg(self.dir.join("state"))
            .args(args)
            .env("PATH", format!("{}:/usr/bin:/bin", self.dir.display()))
            .env("FAKE_NOW", now.to_string())
            .output()
            .unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stdout).trim_end().to_string())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const NOW: i64 = 2000000000;

/// Two interfaces, 5 minutes per step
fn kstat(n: u64) -> String {
    let mut s = String::new();
    let mut add = |k: &str, l: &[(&str, u64)]| {
        s += &format!("{k}:class\tnet\n{k}:snaptime\t{}.123456\n", 1000 + 300 * n);
        l.iter().for_each(|(x, v)| s += &format!("{k}:{x}\t{v}\n"));
    };
    let (rx, tx) = (5000000 + n * 3000000000, 7000000 + n * 32000000000);
    add("e1000g:0:e1000g0", &[
        ("ifspeed", 1000000000),
        ("rbytes64", rx),
        ("obytes64", tx),
        ("ierrors", n * 600),
        ("oerrors", 0),
    ]);
    add("lo:0:lo0", &[("ipackets", 0), ("opackets", 0)]);
    s
}

#[test]
fn solaris_usage_and_errors() {
    let s = Server::new("solarislocal", "kstat", "usage");
    assert_eq!(s.run(NOW, &kstat(0), "list-interfaces", &[]).1, "e1000g0\nlo0\nOK");
    s.run(NOW, &kstat(0), "interface-usage", &["--name", "e1000g0"]);
    let (code, text) = s.run(NOW + 300, &kstat(1), "interface-usage", &["--name", "e1000g0"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        text,
        "WARNING - interface e1000g0 usage is in:8.00% (80000000.00bit/s) out:85.33% (853333333.33bit/s) | \
         'e1000g0_usage_in'=8%;80;90;0;100 'e1000g0_usage_out'=85.33%;80;90;0;100 \
         'e1000g0_traffic_in'=80000000;800000000;900000000;0;1000000000 \
         'e1000g0_traffic_out'=853333333.33;800000000;900000000;0;1000000000"
    );
    s.run(NOW, &kstat(0), "interface-errors", &["--name", "e1000g0"]);
    let (code, text) = s.run(NOW + 300, &kstat(1), "interface-errors", &["--name", "e1000g0"]);
    assert_eq!(code, Some(1));
    assert!(text.starts_with("WARNING - interface e1000g0 errors in:2.00/s out:0.00/s"), "{text}");
}

/// The original always shows zeros.
#[test]
fn solaris_health() {
    let s = Server::new("solarislocal", "kstat", "health");
    s.run(NOW, &kstat(0), "interface-health", &[]);
    let (code, text) = s.run(NOW + 300, &kstat(1), "interface-health", &[]);
    assert_eq!(code, Some(1));
    assert!(text.contains("interface e1000g0 usage is in:8.00% (80000000.00bit/s) out:85.33%"), "{text}");
    assert!(text.contains("interface e1000g0 errors in:2.00/s"), "{text}");
}

/// The original says OK without a check.
#[test]
fn solaris_has_no_interface_status() {
    let s = Server::new("solarislocal", "kstat", "status");
    assert_eq!(s.run(NOW, &kstat(0), "interface-status", &[]).0, Some(3));
}

fn wmi(n: u64) -> String {
    let (rx, tx) = (1000000 + n * 32000000000, 1000000 + n * 3000000000);
    format!(
        r#"[{{"Name":"Intel[R] Gigabit","CurrentBandwidth":1000000000,"BytesReceivedPersec":{rx},"BytesSentPersec":{tx},
        "PacketsReceivedDiscarded":0,"PacketsReceivedErrors":{},"PacketsReceivedUnicastPersec":{},
        "PacketsReceivedNonUnicastPersec":0,"PacketsOutboundDiscarded":0,"PacketsOutboundErrors":0,
        "PacketsSentUnicastPersec":{},"PacketsSentNonUnicastPersec":0}}]"#,
        n * 20,
        n * 980,
        n * 1000
    )
}

/// The original takes the bits per second for megabits: 0.00%
#[test]
fn windows_usage() {
    let s = Server::new("windowslocal", "powershell", "usage");
    assert_eq!(s.run(NOW, &wmi(0), "list-interfaces", &[]).1, "000000 Intel[R] Gigabit\nOK");
    s.run(NOW, &wmi(0), "interface-usage", &[]);
    let (code, text) = s.run(NOW + 300, &wmi(1), "interface-usage", &[]);
    assert_eq!(code, Some(1));
    assert!(text.contains("usage is in:85.33% (853333333.33bit/s) out:8.00% (80000000.00bit/s)"), "{text}");
}

/// The original does not know the number of packets: 100%
#[test]
fn windows_errors() {
    let s = Server::new("windowslocal", "powershell", "errors");
    s.run(NOW, &wmi(0), "interface-errors", &[]);
    let (code, text) = s.run(NOW + 300, &wmi(1), "interface-errors", &[]);
    assert_eq!(code, Some(1));
    assert!(text.contains("errors in:2.00% out:0.00%"), "{text}");
}

#[test]
fn problems_with_the_command() {
    let s = Server::new("windowslocal", "powershell", "problems");
    assert_eq!(s.run(NOW, "nonsense", "interface-usage", &[]).0, Some(3));
    assert_eq!(s.run(NOW, "[]", "interface-usage", &[]), (Some(3), "UNKNOWN - no interfaces".into()));
    std::fs::remove_file(s.dir.join("powershell")).unwrap();
    let (code, text) = s.run(NOW, "[]", "interface-usage", &[]);
    assert_eq!(code, Some(3));
    assert!(text.starts_with("UNKNOWN - cannot run powershell"), "{text}");
}
