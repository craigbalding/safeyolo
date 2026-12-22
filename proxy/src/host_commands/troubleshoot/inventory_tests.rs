use super::*;
use std::fs;

#[tokio::test]
async fn adviser_can_follow_inventory_and_recognize_an_unavailable_approval_store() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config.toml");
    fs::write(&config, "policy_file='saved.toml'\ndata_dir='data'\n").unwrap();
    fs::write(
        root.path().join("saved.toml"),
        "[agents.adviser]\nagent_id='ag-adviser'\nfolder='/private-project'\n",
    )
    .unwrap();
    host_platform::in_config(config, async {
        let listing = answer("read agents").await;
        let reference = listing["data"][0]["reference"].as_str().unwrap();
        let live = answer(&format!("read {reference}")).await;
        assert_eq!(live["data"]["agent_id"], "ag-adviser");
        assert_eq!(live["evidence"], "host-observed");
        assert!(!live.to_string().contains("private-project"));
        assert_eq!(answer("read policy/support").await["data"], json!([]));
        assert_eq!(answer("read approvals").await["status"], "unavailable");
    })
    .await;
}
