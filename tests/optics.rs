//! Results which are different from the original on purpose, so they are not in
//! tests/golden.
use std::process::Command;

#[test]
fn arista_transceivers_have_the_unit_of_their_thresholds() {
    let state = std::env::temp_dir().join(format!("nwc-optics-{}", std::process::id()));
    let o = Command::new(env!("CARGO_BIN_EXE_check_nwc_health"))
        .args(["--mode", "hardware-health", "--snmpwalk"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/arista-optics.walk"))
        .arg("--statefilesdir")
        .arg(&state)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&state);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&o.stdout).trim_end(),
        "OK - environmental hardware working fine | \
         'Cpu temp sensor_Celsius'=65.60;:90;:95;; \
         'DOM TX Bias Sensor for Ethernet49_mA'=7;5:12.5;4:13;; \
         'DOM TX Power Sensor for Ethernet49_mW'=0.56;0.3162:0.7943;0.2512:1;; \
         'DOM TX Bias Sensor for Ethernet53_mA'=0;5:12.5;4:13;;"
    );
}
