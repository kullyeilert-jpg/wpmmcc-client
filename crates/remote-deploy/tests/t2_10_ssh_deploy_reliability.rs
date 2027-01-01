use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::PathBuf;

use wpmmcc_protocol::RemoteServiceBindingDto;
use wpmmcc_remote_deploy::drivers::ssh_container::{
    collect_bundle_entries, evaluate_compose_ps_json_health, honest_direct_ssh_public_urls,
};
use wpmmcc_remote_deploy::drivers::NodeDeploySlice;

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("wpmmcc-t2-10-{label}-{nanos}"));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn t2_10_collect_bundle_entries_includes_large_file_over_32mib_without_silent_skip() {
    let dir = TempDir::new("large-bundle");
    fs::create_dir_all(dir.0.join("app")).unwrap();
    fs::create_dir_all(dir.0.join("deploy")).unwrap();
    fs::write(dir.0.join("deploy/docker-compose.prod.yml"), "services: {}\n").unwrap();
    // Create a 34 MiB sparse regular file (> old 32 MiB silent-skip cutoff!)
    let large_path = dir.0.join("app/model.bin");
    let f = File::create(&large_path).unwrap();
    f.set_len(34 * 1024 * 1024).unwrap();
    // `.env` and `secrets/` are still intentionally excluded from bundle upload
    fs::write(dir.0.join(".env"), "LOCAL_SECRET=1\n").unwrap();

    let mut entries = Vec::new();
    collect_bundle_entries(&dir.0, "", &mut entries).unwrap();
    assert!(
        entries.iter().any(|e| e.rel_path == "app/model.bin" && e.size_bytes == 34 * 1024 * 1024),
        "34 MiB bundle deliverable MUST NOT be silently skipped: {entries:?}"
    );
    assert!(entries.iter().any(|e| e.rel_path == "deploy/docker-compose.prod.yml"));
    assert!(!entries.iter().any(|e| e.rel_path == ".env"));
}

#[test]
fn t2_10_evaluate_compose_ps_json_health_strictly_checks_every_service() {
    // Empty output MUST be unhealthy (old `!contains("\"exited\"")` falsely returned healthy!)
    assert!(evaluate_compose_ps_json_health("").is_err());
    assert!(evaluate_compose_ps_json_health("[]").is_err());

    // Exited / restarting / unhealthy / starting MUST fail
    assert!(
        evaluate_compose_ps_json_health(r#"{"Service":"api","State":"exited","Health":""}"#)
            .is_err()
    );
    assert!(
        evaluate_compose_ps_json_health(r#"{"Service":"api","State":"restarting","Health":""}"#)
            .is_err()
    );
    assert!(
        evaluate_compose_ps_json_health(
            r#"{"Service":"api","State":"running","Health":"unhealthy"}"#
        )
        .is_err()
    );
    assert!(
        evaluate_compose_ps_json_health(
            r#"{"Service":"api","State":"running","Health":"starting"}"#
        )
        .is_err()
    );

    // NDJSON all running + healthy/empty passes
    let ndjson = concat!(
        r#"{"Service":"db","State":"running","Health":"healthy"}"#,
        "\n",
        r#"{"Service":"web","State":"running","Health":""}"#,
        "\n"
    );
    assert_eq!(evaluate_compose_ps_json_health(ndjson).unwrap(), 2);

    // JSON array format passes
    let arr = r#"[{"Service":"web","State":"running","Health":"healthy"}]"#;
    assert_eq!(evaluate_compose_ps_json_health(arr).unwrap(), 1);
}

#[test]
fn t2_10_honest_public_urls_never_fabricates_https_without_proxy_config() {
    let dir = TempDir::new("urls");
    fs::create_dir_all(dir.0.join("deploy")).unwrap();

    let mk_slice = |compose_yaml: Option<&str>| NodeDeploySlice {
        deploy_slug: "demo".into(),
        release_id: "rel_1".into(),
        bundle_dir: dir.0.clone(),
        binding: RemoteServiceBindingDto {
            service_id: "web".into(),
            target_id: "srv_1".into(),
            runtime_mode: "container".into(),
            panel_driver: None,
            domain: Some("app.example.com".into()),
            public_route: None,
            tls_mode: Some("auto".into()),
            expose_policy: "public_tls".into(),
            depends_on: vec![],
            cross_node_env_map: BTreeMap::new(),
        },
        service_spec: None,
        sharded_env: BTreeMap::new(),
        preserve_volumes: true,
        preserve_remote_env: true,
        tls_mode: "auto".into(),
        compose_yaml: compose_yaml.map(ToString::to_string),
    };

    // Without proxy config or Caddy/Nginx/Traefik in compose -> MUST NOT fabricate https://app.example.com!
    let raw_slice = mk_slice(Some("services:\n  web:\n    image: node:22-alpine\n"));
    assert!(
        honest_direct_ssh_public_urls(&raw_slice).is_empty(),
        "must not fabricate public HTTPS URL when no proxy/TLS was configured"
    );

    // With actual deploy/Caddyfile present -> honestly emits https://app.example.com
    fs::write(dir.0.join("deploy/Caddyfile"), "app.example.com {\n  reverse_proxy web:3000\n}\n")
        .unwrap();
    assert_eq!(
        honest_direct_ssh_public_urls(&raw_slice),
        vec!["https://app.example.com".to_string()]
    );
}
