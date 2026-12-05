fn main() {
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-12.1.4-analysed");
    let req = serde_json::json!({"id":"t","action":"decompile","address":"0x1400014f0","limit":5,"cursor":"","contains":"","timeout_s":30,"options":{},"expected_sha256":""});
    let out = hy_static::call_json("answer", &[serde_json::json!(project.to_string_lossy()), serde_json::json!("/flow_fixture.exe"), req]);
    println!("{}", serde_json::to_string_pretty(&out).unwrap().chars().take(400).collect::<String>());
}
