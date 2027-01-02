#[cfg(unix)]
mod unix_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use wpmmcc_hw_advisor::probe_docker_engine_status;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = std::env::temp_dir().join(format!("wpmmcc-t2-15-{label}-{nanos}"));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_script(dir: &Path, name: &str, body: &str) {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn t2_15_slow_startup_over_1500ms_still_probes_ready_with_probe_id() {
        let dir = TempDir::new("slow-ready");
        write_script(
            &dir.0,
            "docker",
            r#"#!/bin/sh
case "$1" in
  compose) echo "2.27.0" ;;
  context) echo "default|unix:///var/run/docker.sock" ;;
  info) sleep 1.8; echo "26.1.0" ;;
  *) exit 0 ;;
esac
"#,
        );
        let st = probe_docker_engine_status("linux", "x86_64", 16384, 8, None, std::slice::from_ref(&dir.0));
        assert_eq!(st.state, "ready");
        assert_eq!(st.detailed_state.as_deref(), Some("ready"));
        assert_eq!(st.server_version.as_deref(), Some("26.1.0"));
        assert!(st.probe_id.as_deref().is_some_and(|s| s.starts_with("probe-")));
        assert!(st.probed_at.is_some());
    }

    #[test]
    fn t2_15_distinguishes_permission_denied_and_redacts_secrets_in_stderr() {
        let dir = TempDir::new("perm-denied");
        write_script(
            &dir.0,
            "docker",
            r#"#!/bin/sh
case "$1" in
  compose) echo "2.27.0" ;;
  context) echo "default|unix:///var/run/docker.sock" ;;
  info)
    echo "Authorization: Bearer super_secret_token_xyz" >&2
    echo "Got permission denied while trying to connect to the Docker daemon socket" >&2
    exit 1
    ;;
esac
"#,
        );
        let st = probe_docker_engine_status("linux", "x86_64", 16384, 8, None, std::slice::from_ref(&dir.0));
        assert_eq!(st.detailed_state.as_deref(), Some("permission_denied"));
        let err = st.stderr_redacted.as_deref().unwrap_or("");
        assert!(err.contains("permission denied"), "stderr={err}");
        assert!(!err.contains("super_secret_token_xyz"), "secret leaked in stderr={err}");
    }

    #[test]
    fn t2_15_detects_authentic_podman_without_spoofing_docker_cli() {
        let dir = TempDir::new("podman-only");
        write_script(
            &dir.0,
            "podman",
            r#"#!/bin/sh
if [ "$1" = "info" ]; then
  echo "5.1.0"
  exit 0
fi
exit 0
"#,
        );
        let st = probe_docker_engine_status("linux", "x86_64", 16384, 8, None, std::slice::from_ref(&dir.0));
        assert!(st.podman_available);
        assert!(st.podman_daemon_reachable);
        assert!(st.detected_providers.iter().any(|p| p == "podman"));
    }
}
