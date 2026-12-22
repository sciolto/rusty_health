//! Results which are different from the original on purpose, so they are not in
//! tests/golden.
use std::process::Command;

fn run(walk: &str, mode: &str) -> (Option<i32>, String) {
    let state = std::env::temp_dir().join(format!("nwc-{mode}-{}", std::process::id()));
    let o = Command::new(env!("CARGO_BIN_EXE_check_nwc_health"))
        .args(["--mode", mode, "--snmpwalk"])
        .arg(format!("{}/tests/fixtures/{walk}.walk", env!("CARGO_MANIFEST_DIR")))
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
