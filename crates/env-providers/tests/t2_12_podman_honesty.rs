#[cfg(unix)]
mod unix_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use wpmmcc_env_providers::{EnvContext, EnvironmentProvider, PodmanComposeProvider};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = std::env::temp_dir().join(format!("wpmmcc-t2-12-podman-{label}-{nanos}"));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn t2_12_podman_provider_never_reports_available_from_docker_binary() {
        let dir = TempDir::new("honesty");
        let bin_dir = dir.0.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        // Install ONLY a fake `docker` binary in bin_dir and isolate PATH + WPMMCC_BIN_DIR!
        let docker_p = bin_dir.join("docker");
        fs::write(&docker_p, "#!/bin/sh\necho docker\n").unwrap();
        fs::set_permissions(&docker_p, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        scoped_env.insert(
            "WPMMCC_BIN_DIR".to_string(),
            bin_dir.to_string_lossy().into_owned(),
        );
        let ctx = EnvContext {
            project_root: dir.0.clone(),
            project_id: "proj_podman".into(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        let provider = PodmanComposeProvider;
        let st_docker_only = provider.detect(&ctx).await;
        assert!(
            !st_docker_only.available,
            "PodmanComposeProvider must NOT claim available from docker binary alone: {:?}",
            st_docker_only
        );

        // Now install an authentic `podman` binary -> detect returns available == true!
        let podman_p = bin_dir.join("podman");
        fs::write(&podman_p, "#!/bin/sh\necho podman\n").unwrap();
        fs::set_permissions(&podman_p, fs::Permissions::from_mode(0o755)).unwrap();

        let st_with_podman = provider.detect(&ctx).await;
        assert!(st_with_podman.available, "expected available with authentic podman binary");
        assert!(st_with_podman.detail.contains("Podman CLI"));
    }
}
