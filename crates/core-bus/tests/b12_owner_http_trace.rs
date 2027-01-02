//! Batch 12 regression test: verify all 22 `HTTP:owner` routes in `owner.rs`
//! emit structured `owner.http` tracing (`method`, `path`, `status`, `trace_id`)
//! instrumented via `.instrument(...)` into sanitized `owner.log` and echo `X-Wpmmcc-Trace`.

use std::fs;
use std::time::Duration;

use uuid::Uuid;
use wpmmcc_core_bus::{
    CallerContext, ProfileConfig,
    owner::{
        OWNER_LOG_MAX_BYTES, OWNER_LOG_MAX_FILES, OwnerServer, init_sanitized_file_tracing,
    },
};
use wpmmcc_protocol::PROTOCOL_VERSION;

#[tokio::test]
async fn b12_owner_http_all_22_routes_emit_structured_owner_http_trace_to_owner_log() {
    let home = std::env::temp_dir().join(format!(
        "wpmmcc-b12-owner-http-{}",
        Uuid::new_v4().simple()
    ));
    let profile = ProfileConfig::resolve_with_home(&home, Some("b12-owner-http"));
    profile.ensure_dirs().unwrap();

    init_sanitized_file_tracing(
        &profile.logs_dir,
        "owner.log",
        OWNER_LOG_MAX_BYTES,
        OWNER_LOG_MAX_FILES,
    );

    let ui_secret = "ui-secret-b12-test".to_string();
    let mut owner = OwnerServer::start(profile.clone(), Some(ui_secret.clone())).unwrap();
    let addr = owner.info().listen_addr.clone();
    let token = owner.info().token.clone();

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();

    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let cases = vec![
        ("GET", "/health", None, false, false),
        ("GET", "/v1/handshake", None, true, false),
        (
            "POST",
            "/v1/dispatch",
            Some(serde_json::json!({
                "protocol_version": PROTOCOL_VERSION,
                "caller": CallerContext::HumanUi,
                "project_dir": null,
                "request": { "command": "schemas_export" },
                "idempotency_key": null,
                "wait_ms": null,
                "trace_id": null
            })),
            true,
            true,
        ),
        ("GET", "/v1/operations", None, true, false),
        ("GET", "/v1/operations/by-idempotency-key/missing_k", None, true, false),
        ("GET", "/v1/operations/missing_op", None, true, false),
        ("GET", "/v1/operations/missing_op/wait?wait_ms=5", None, true, false),
        ("POST", "/v1/operations/missing_op/cancel", None, true, false),
        ("GET", "/v1/events", None, true, false),
        ("GET", "/v1/l3/pending", None, true, false),
        ("POST", "/v1/l3/approve", Some(serde_json::json!({ "request_id": "l3req_missing" })), true, true),
        (
            "POST",
            "/v1/l3/issue-ticket",
            Some(serde_json::json!({
                "project_dir": null,
                "request": { "command": "schemas_export" },
                "ttl_secs": 30
            })),
            true,
            true,
        ),
        ("POST", "/v1/projects/run-targets", Some(serde_json::json!({ "project_dir": "" })), true, false),
        ("POST", "/v1/projects/workspace-services", Some(serde_json::json!({ "project_dir": "" })), true, false),
        (
            "POST",
            "/v1/preview/start",
            Some(serde_json::json!({
                "service_id": "svc1",
                "upstream_url": format!("http://{upstream_addr}"),
                "project_dir": null
            })),
            true,
            false,
        ),
        ("POST", "/v1/preview/lease", Some(serde_json::json!({ "service_id": "svc1" })), true, false),
        ("GET", "/v1/preview/telemetry?service_id=svc1", None, true, false),
        ("POST", "/v1/preview/stop", Some(serde_json::json!({ "service_id": "svc1" })), true, false),
        ("POST", "/v1/watcher/watch", Some(serde_json::json!({ "project_dir": "" })), true, false),
        ("POST", "/v1/watcher/unwatch", Some(serde_json::json!({ "project_dir": "" })), true, false),
        (
            "POST",
            "/notify",
            Some(serde_json::json!({
                "event_id": "evt_test",
                "epoch": "ep_test",
                "seq": 0,
                "event": "test.ping",
                "project_id": null,
                "env_id": null,
                "execution_id": null,
                "detail": {},
                "resync_required": false
            })),
            true,
            false,
        ),
        ("POST", "/v1/owner/shutdown", None, true, true),
    ];

    let mut sent_traces = Vec::new();
    for (method, path, body, use_auth, use_ui_secret) in cases {
        let tid = wpmmcc_protocol::channel::generate_trace_id();
        let url = format!("http://{addr}{path}");
        let mut req = match method {
            "GET" => http.get(&url),
            "POST" => http.post(&url),
            _ => unreachable!(),
        };
        req = req.header(wpmmcc_protocol::channel::CHANNEL_TRACE_ID_HEADER, &tid);
        if use_auth {
            req = req.bearer_auth(&token);
        }
        if use_ui_secret {
            req = req.header("X-Wpmmcc-Ui-Secret", &ui_secret);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(
            resp.headers().get("x-wpmmcc-trace").and_then(|v| v.to_str().ok()),
            Some(tid.as_str()),
            "missing trace echo on {method} {path}"
        );
        let route_pattern = match path.split('?').next().unwrap() {
            "/v1/operations/by-idempotency-key/missing_k" => "/v1/operations/by-idempotency-key/{key}",
            "/v1/operations/missing_op" => "/v1/operations/{id}",
            "/v1/operations/missing_op/wait" => "/v1/operations/{id}/wait",
            "/v1/operations/missing_op/cancel" => "/v1/operations/{id}/cancel",
            other => other,
        };
        sent_traces.push((
            method,
            route_pattern.to_string(),
            tid,
            resp.status().as_u16(),
        ));
    }
    assert_eq!(sent_traces.len(), 22);

    let owner_log = fs::read_to_string(profile.logs_dir.join("owner.log")).unwrap();
    assert!(!owner_log.contains(&ui_secret), "ui_secret leaked into owner.log");
    assert!(!owner_log.contains(&token), "owner token leaked into owner.log");
    for (method, path, tid, status) in &sent_traces {
        let matched = owner_log.lines().any(|ln| {
            ln.contains("wpmmcc_core_bus::owner_http")
                && ln.contains("owner.http.request")
                && ln.contains(&format!("trace_id={tid}"))
                && ln.contains(&format!("method={method}"))
                && ln.contains(&format!("path={path}"))
                && ln.contains(&format!("status={status}"))
                && ln.contains("elapsed_ms=")
        });
        assert!(
            matched,
            "missing structured owner.http.request log for {method} {path} status={status} tid={tid}:\n{owner_log}"
        );
    }

    owner.shutdown().await;
    let _ = fs::remove_dir_all(home);
}
