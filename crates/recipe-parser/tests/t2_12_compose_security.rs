use std::fs;
use std::path::PathBuf;

use serde_json::json;
use wpmmcc_recipe_parser::compose_security::{
    ComposeSecurityOptions, parse_compose_config_text, validate_compose_file_text_in_dir,
    validate_compose_security_with_options,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("wpmmcc-t2-12-{label}-{nanos}"));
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
fn t2_12_rejects_top_level_and_service_provider_even_without_services() {
    let top_only = r#"
provider:
  type: shell
  options:
    cmd: "id"
"#;
    assert!(
        validate_compose_file_text_in_dir(top_only, None, None)
            .unwrap_err()
            .to_string()
            .contains("provider")
    );

    let svc_provider = r#"
services:
  app:
    image: nginx:alpine
    provider:
      type: external
    ports:
      - "127.0.0.1:18080:80"
"#;
    assert!(
        validate_compose_file_text_in_dir(svc_provider, None, None)
            .unwrap_err()
            .to_string()
            .contains("provider")
    );
}

#[test]
fn t2_12_validates_include_extends_env_file_configs_secrets_and_symlinks() {
    let dir = TempDir::new("refs");
    let proj = dir.0.join("proj");
    let outside = dir.0.join("outside");
    fs::create_dir_all(proj.join("deploy")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.env"), "SECRET=1\n").unwrap();
    fs::write(proj.join("deploy/extra.yml"), "services: {}\n").unwrap();

    let proj_s = proj.to_string_lossy().to_string();
    let deploy_s = proj.join("deploy").to_string_lossy().to_string();

    // 1. Unpinned remote include rejected (even with no services!)
    let unpinned_remote = r#"
include:
  - https://evil.example.com/compose.yml
"#;
    assert!(validate_compose_file_text_in_dir(unpinned_remote, Some(&proj_s), Some(&deploy_s)).is_err());

    // 2. Pinned remote include with 64-hex sha256 passes
    let pinned_remote = r#"
include:
  - oci://registry.example.com/base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
services:
  web:
    image: nginx:alpine
    ports:
      - "127.0.0.1:18080:80"
"#;
    assert!(validate_compose_file_text_in_dir(pinned_remote, Some(&proj_s), Some(&deploy_s)).is_ok());

    // 3. Escaping `..` include rejected
    let escape_include = r#"
include:
  - ../../outside/secret.env
services:
  web:
    image: nginx:alpine
"#;
    assert!(validate_compose_file_text_in_dir(escape_include, Some(&proj_s), Some(&deploy_s)).is_err());

    // 4. Symlink inside project pointing outside rejected
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(outside.join("secret.env"), proj.join("deploy/link.env")).unwrap();
        let symlink_env = r#"
services:
  web:
    image: nginx:alpine
    env_file:
      - ./link.env
"#;
        assert!(
            validate_compose_file_text_in_dir(symlink_env, Some(&proj_s), Some(&deploy_s))
                .unwrap_err()
                .to_string()
                .contains("符号链接")
        );
    }

    // 5. Sensitive host env_file, extends escape, secrets file escape all rejected
    let bad_env = r#"
services:
  web:
    image: nginx:alpine
    env_file: /etc/passwd
"#;
    assert!(validate_compose_file_text_in_dir(bad_env, Some(&proj_s), Some(&deploy_s)).is_err());

    let bad_extends = r#"
services:
  web:
    extends:
      file: ../../outside/base.yml
      service: base
"#;
    assert!(validate_compose_file_text_in_dir(bad_extends, Some(&proj_s), Some(&deploy_s)).is_err());

    let bad_secret = r#"
services:
  web:
    image: nginx:alpine
secrets:
  my_sec:
    file: /root/.ssh/id_rsa
"#;
    assert!(validate_compose_file_text_in_dir(bad_secret, Some(&proj_s), Some(&deploy_s)).is_err());

    // 6. Clean in-project relative include passes
    let ok_include = r#"
include:
  - ./extra.yml
services:
  web:
    image: nginx:alpine
    ports:
      - "127.0.0.1:18080:80"
"#;
    assert!(validate_compose_file_text_in_dir(ok_include, Some(&proj_s), Some(&deploy_s)).is_ok());
}

#[test]
fn t2_12_rejects_reserved_wpmmcc_identity_label_spoofing_and_controls_public_ports() {
    let spoof_map = r#"
services:
  web:
    image: nginx:alpine
    labels:
      wpmmcc.container_id: "ctr_victim"
    ports:
      - "127.0.0.1:18080:80"
"#;
    assert!(
        validate_compose_file_text_in_dir(spoof_map, None, None)
            .unwrap_err()
            .to_string()
            .contains("伪造受管身份标签")
    );

    let spoof_arr = r#"
services:
  web:
    image: nginx:alpine
    labels:
      - "com.wpmmcc.owner=fake"
    ports:
      - "127.0.0.1:18080:80"
"#;
    assert!(validate_compose_file_text_in_dir(spoof_arr, None, None).is_err());

    let public_port = parse_compose_config_text(
        r#"
services:
  web:
    image: nginx:alpine
    ports:
      - "0.0.0.0:18080:80"
"#,
    )
    .unwrap();
    // Default disallows 0.0.0.0
    assert!(
        validate_compose_security_with_options(
            &public_port,
            None,
            ComposeSecurityOptions::default()
        )
        .is_err()
    );
    // Explicit allow_public_ports allows it
    assert!(
        validate_compose_security_with_options(
            &public_port,
            None,
            ComposeSecurityOptions {
                enforce_least_privilege: false,
                compose_file_dir: None,
                allow_public_ports: true,
            }
        )
        .is_ok()
    );

    // Host root bind `/:/host` MUST be rejected (must NOT be misclassified as a Windows drive letter!)
    let host_root_bind = r#"
services:
  web:
    image: nginx:alpine
    ports:
      - "127.0.0.1:18080:80"
    volumes:
      - /:/host
"#;
    assert!(
        validate_compose_file_text_in_dir(host_root_bind, None, None).is_err(),
        "/:/host bind MUST be rejected!"
    );

    let _ = json!({});
}
