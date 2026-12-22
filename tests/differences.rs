//! Results which are different from the original on purpose, so they are not in
//! tests/golden.
use std::process::Command;

fn run(walk: &str, mode: &str) -> (Option<i32>, String) {
    run_with(walk, mode, &[])
}
fn run_with(walk: &str, mode: &str, args: &[&str]) -> (Option<i32>, String) {
    let state = std::env::temp_dir().join(format!("nwc-{mode}-{}", std::process::id()));
    let o = Command::new(env!("CARGO_BIN_EXE_check_nwc_health"))
        .args(["--mode", mode, "--snmpwalk"])
        .arg(format!("{}/tests/fixtures/{walk}.walk", env!("CARGO_MANIFEST_DIR")))
        .args(args)
        .arg("--statefilesdir")
        .arg(&state)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&state);
    (o.status.code(), String::from_utf8_lossy(&o.stdout).trim_end().to_string())
}

#[test]
fn arista_transceivers_have_the_unit_of_their_thresholds() {
    let (code, text) = run("arista-optics", "hardware-health");
    assert_eq!(code, Some(0));
    assert_eq!(
        text,
        "OK - environmental hardware working fine | \
         'Cpu temp sensor_Celsius'=65.60;:90;:95;; \
         'DOM TX Bias Sensor for Ethernet49_mA'=7;5:12.5;4:13;; \
         'DOM TX Power Sensor for Ethernet49_mW'=0.56;0.3162:0.7943;0.2512:1;; \
         'DOM TX Bias Sensor for Ethernet53_mA'=0;5:12.5;4:13;;"
    );
}

#[test]
fn pools_of_new_bigip_versions() {
    let (code, text) = run("f5-v21", "pool-completeness");
    assert_eq!(code, Some(0));
    assert!(text.starts_with("OK - pool /Common/web is enabled, avail state is green, active members: 2 of 2"), "{text}");
}

/// The original reads a table which does not exist and always says OK.
#[test]
fn members_of_an_aruba_cx_stack() {
    let (code, text) = run("aruba-cx-stack", "cpu-load");
    assert_eq!(code, Some(1));
    assert_eq!(
        text,
        "WARNING - cpu 2 usage is 85.00, cpu 1 usage is 20.00 | 'cpu1_usage'=20%;80;90;0;100 'cpu2_usage'=85%;80;90;0;100"
    );
    let (code, text) = run("aruba-cx-stack", "memory-usage");
    assert_eq!(code, Some(0));
    assert_eq!(
        text,
        "OK - member 1 memory usage is 50.00, member 2 memory usage is 50.00 | \
         'memory_1_usage'=50%;80;90;0;100 'memory_2_usage'=50%;80;90;0;100"
    );
}

/// The original loses the AS numbers if there is a --name2.
#[test]
fn dell_peers_by_as() {
    let (code, text) = run_with("dell-bgp", "bgp-peer-status", &["--name2", "65001=provider,65002"]);
    assert_eq!(code, Some(1));
    assert!(text.contains("1 from 2 connections to provider are up (50.00%)"), "{text}");
    assert!(text.contains("1 from 1 connections to AS65002 are up (100.00%)"), "{text}");
    let (code, text) = run_with("dell-bgp", "bgp-peer-status", &["--name2", "65009"]);
    assert_eq!(code, Some(2));
    assert!(text.contains("found no peer for AS65009"), "{text}");
}
