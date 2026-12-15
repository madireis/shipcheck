use std::process::Command;

#[test]
fn cli_version_and_rules_json_smoke() {
    let exe = env!("CARGO_BIN_EXE_shipcheck");
    let ver = Command::new(exe).arg("--version").output().expect("run --version");
    assert!(ver.status.success());
    assert_eq!(String::from_utf8_lossy(&ver.stdout).trim(), "1.0.0");

    let rules = Command::new(exe).args(["rules", "--json"]).output().expect("run rules --json");
    assert!(rules.status.success());
    let body = String::from_utf8_lossy(&rules.stdout);
    assert!(body.contains("SHIP-001"));
    assert!(body.contains("SHIP-015"));
}
