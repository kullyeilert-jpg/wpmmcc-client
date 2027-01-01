//! Gap 1c regression test: `diagnostics.export` dispatched through Owner must include
//! its OWN `trace_id` inside the exported `profile-logs.txt` (via `owner.dispatch.started`),
//! closing the live B1 `9/10 -> 10/10` trace self-inclusion gap without any subscriber race.

use std::fs;
use std::io::Read as _;
use std::time::Duration;

use reqwest::StatusCode;
use uuid::Uuid;
use wpmmcc_core_bus::{
    CallerContext, ProfileConfig,
    owner::{
        OWNER_LOG_MAX_BYTES, OWNER_LOG_MAX_FILES, OwnerDispatchRequest, OwnerDispatchResponse,
        OwnerServer, init_sanitized_file_tracing,
    },
};
use wpmmcc_protocol::{CommandRequest, PROTOCOL_VERSION};

#[tokio::test]
async fn gap_1c_diagnostics_export_includes_its_own_dispatch_trace_id_in_owner_log() {
    let home = std::env::temp_dir().join(format!(
        "wpmmcc-gap1c-diag-self-trace-{}",
        Uuid::new_v4().simple()
    ));
    let cfg = ProfileConfig::resolve_with_home(&home, Some("gap1c-diag"));
    cfg.ensure_dirs().unwrap();

    // Install the real production sanitized file tracing writer into this test process.
    init_sanitized_file_tracing(
        &cfg.logs_dir,
        "owner.log",
        OWNER_LOG_MAX_BYTES,
        OWNER_LOG_MAX_FILES,
    );

    let mut owner = OwnerServer::start(cfg.clone(), None).unwrap();
    let addr = owner.info().listen_addr.clone();
    let tok = owner.info().token.clone();

    let export_path = home.join("diag-self-trace.tar.gz");
    let self_tid = "tr_1234567890abcdef1234567890abcdef";
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let resp = http
        .post(format!("http://{addr}/v1/dispatch"))
        .bearer_auth(&tok)
        .header(wpmmcc_protocol::channel::CHANNEL_TRACE_ID_HEADER, self_tid)
        .json(&OwnerDispatchRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            caller: CallerContext::LocalCli {
                interactive_tty: false,
                ui_nonce: None,
            },
            project_dir: None,
            request: CommandRequest::DiagnosticsExport {
                output_path: export_path.to_string_lossy().to_string(),
                preview_only: false,
                excluded_entries: vec![],
            },
            idempotency_key: None,
            wait_ms: None,
            trace_id: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let parsed: OwnerDispatchResponse = resp.json().await.unwrap();
    assert!(
        parsed.envelope.ok,
        "diagnostics export failed: {:?}",
        parsed.envelope.error
    );
    assert_eq!(parsed.envelope.meta.trace_id.as_deref(), Some(self_tid));

    let gz = flate2::read::GzDecoder::new(fs::File::open(&export_path).unwrap());
    let mut archive = tar::Archive::new(gz);
    let mut profile_logs = String::new();
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        if e.path().unwrap().to_string_lossy() == "profile-logs.txt" {
            e.read_to_string(&mut profile_logs).unwrap();
        }
    }
    assert!(
        profile_logs.contains(self_tid),
        "exported profile-logs.txt must already include diagnostics.export's own trace_id {self_tid}, got:\n{profile_logs}"
    );
    assert!(
        profile_logs.contains("owner.dispatch.started"),
        "exported profile-logs.txt must contain owner.dispatch.started, got:\n{profile_logs}"
    );

    owner.shutdown().await;
    let _ = fs::remove_dir_all(home);
}
