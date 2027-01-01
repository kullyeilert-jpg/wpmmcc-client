use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    CommandRequest, FadeWorkspace, OrgInstanceLicensePayload, PERSONAL_WORKSPACE_ID,
    ProjectPublicationSourceKind, SignedOrgInstanceLicense,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("dev5-restore-wc-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn channel_binary() -> Option<PathBuf> {
    std::env::var_os("WPMMCC_CHANNEL_SERVER_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../wpmmcc-channel/target/debug/wpmmcc-channel-server");
            path.is_file().then_some(path)
        })
}

fn spawn_channel(
    binary: &Path,
    data_dir: &Path,
    instance_id: &str,
    cloud_pubkey: &str,
    bootstrap_token: Option<&str>,
) -> (ChildGuard, String) {
    let port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut command = Command::new(binary);
    command
        .env("WPMMCC_ORG_LISTEN", format!("127.0.0.1:{port}"))
        .env("WPMMCC_ORG_DATA_DIR", data_dir)
        .env("WPMMCC_ORG_INSTANCE_ID", instance_id)
        .env("WPMMCC_ORG_LICENSE_PUBKEY_B64", cloud_pubkey)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(token) = bootstrap_token {
        command.env("WPMMCC_ORG_BOOTSTRAP_TOKEN", token);
    }
    (
        ChildGuard(command.spawn().unwrap()),
        format!("http://127.0.0.1:{port}"),
    )
}

async fn wait_ready(base: &str) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(15) {
        if client
            .get(format!("{base}/v1/channel/info"))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("restored channel did not become ready");
}

fn copy_dir(source: &Path, destination: &Path) {
    fs::create_dir(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn project_archive() -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(encoder);
    for (path, bytes) in [
        ("README.md", b"restored revision one".as_slice()),
        (
            "src/app.txt",
            b"working copy from recovered bytes".as_slice(),
        ),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        tar.append_data(&mut header, path, bytes).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

#[tokio::test]
async fn restored_channel_creates_readable_working_copy_without_source_data() {
    let Some(binary) = channel_binary() else {
        eprintln!("skipped: build wpmmcc-channel-server or set WPMMCC_CHANNEL_SERVER_BIN");
        return;
    };
    let temp = TempDirGuard::new();
    let instance_id = "inst_restored_working_copy";
    let organization_id = "org_restored_working_copy";
    let project_id = "proj_restored_working_copy";
    let owner_password = "OwnerPassword#2026";
    let developer_password = "DeveloperPassword#2026";
    let developer_login = "developer@restore.invalid";

    let rng = SystemRandom::new();
    let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let cloud_key = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();
    let cloud_pubkey = B64.encode(cloud_key.public_key().as_ref());
    let license = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_restored_working_copy".into(),
            order_id: "ord_restored_working_copy".into(),
            org_instance_id: instance_id.into(),
            organization_id: Some(organization_id.into()),
            plan_sku: "org_node_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2028-12-01T00:00:00Z".into(),
            seat_limit: None,
            included_features: vec![],
        },
        &cloud_key,
    )
    .unwrap();

    let source_data = temp.0.join("source-data");
    let bootstrap = format!("boot_{}", Uuid::new_v4().simple());
    let (source_server, source_base) = spawn_channel(
        &binary,
        &source_data,
        instance_id,
        &cloud_pubkey,
        Some(&bootstrap),
    );
    wait_ready(&source_base).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let boot: Value = http
        .post(format!("{source_base}/v1/channel/bootstrap"))
        .header("x-org-bootstrap-token", &bootstrap)
        .json(&json!({
            "organization_name": "Restored Working Copy",
            "organization_id": organization_id,
            "first_admin_login": "owner@restore.invalid",
            "first_admin_password": owner_password,
            "first_admin_display_name": "Owner",
            "signed_license": license,
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(boot["ok"], true);
    let login: Value = http
        .post(format!("{source_base}/v1/channel/auth/login"))
        .json(&json!({
            "login_handle": "owner@restore.invalid",
            "password": owner_password,
            "device_id": "owner_restore_device",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_token = login["access_token"].as_str().unwrap();

    let archive = project_archive();
    let submitted: Value = http
        .post(format!("{source_base}/v1/channel/project-publications"))
        .bearer_auth(owner_token)
        .json(&json!({
            "source_kind": "channel_template",
            "project_id": project_id,
            "display_name": "Recovered Source",
            "archive_base64": B64.encode(&archive),
            "archive_sha256": format!("{:x}", Sha256::digest(&archive)),
            "archive_size_bytes": archive.len(),
            "note": "source submission note",
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let publication_id = submitted["publication"]["publication_id"].as_str().unwrap();
    http.post(format!(
        "{source_base}/v1/channel/project-publications/{publication_id}/review"
    ))
    .bearer_auth(owner_token)
    .json(&json!({"action": "approve", "note": "source review note"}))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();

    let member: Value = http
        .post(format!("{source_base}/v1/channel/members"))
        .bearer_auth(owner_token)
        .json(&json!({
            "login_handle": developer_login,
            "display_name": "Developer",
            "password": developer_password,
            "role": "developer",
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let member_id = member["member"]["member_id"].as_str().unwrap();
    http.put(format!(
        "{source_base}/v1/channel/members/{member_id}/grants"
    ))
    .bearer_auth(owner_token)
    .json(&json!({"granted_project_ids": [project_id]}))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();

    let restore_set: Value = http
        .post(format!("{source_base}/v1/channel/backups/restore-sets"))
        .bearer_auth(owner_token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(restore_set["disaster_recovery_complete"], true);
    let set_id = restore_set["set_id"].as_str().unwrap();
    let offsite = temp.0.join("offsite-bundle");
    copy_dir(
        Path::new(restore_set["bundle_dir"].as_str().unwrap()),
        &offsite,
    );
    drop(source_server);
    fs::remove_dir_all(&source_data).unwrap();

    let restored_data = temp.0.join("restored-data");
    let restored = Command::new(&binary)
        .arg("--restore-restore-set")
        .arg(&offsite)
        .arg("--restore-target")
        .arg(&restored_data)
        .arg("--instance-id")
        .arg(instance_id)
        .arg("--organization-id")
        .arg(organization_id)
        .arg("--expected-set-id")
        .arg(set_id)
        .output()
        .unwrap();
    assert!(
        restored.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let report: Value = serde_json::from_slice(&restored.stdout).unwrap();
    assert_eq!(report["ok"], true);

    let (_restored_server, restored_base) =
        spawn_channel(&binary, &restored_data, instance_id, &cloud_pubkey, None);
    wait_ready(&restored_base).await;

    let profile = ProfileConfig::resolve_with_home(&temp.0, Some("restored-client"));
    let bus = CommandBus::new(profile);
    let password = "ClientMasterPassword#2026";
    let unlocked = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: password.into(),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(unlocked.ok, "{:?}", unlocked.error);
    let connected = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: restored_base.clone(),
                login_handle: developer_login.into(),
                password: developer_password.into(),
                device_label: Some("Restored test client".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(connected.ok, "{:?}", connected.error);

    let workspace_id = FadeWorkspace::canonical_org_workspace_id(instance_id, organization_id);
    let working_copy = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelWorkingCopyCreate {
                channel_workspace_id: workspace_id.clone(),
                project_id: project_id.into(),
                revision: Some(1),
                local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                local_project_id: Some("wc_recovered_source".into()),
                display_name: Some("Recovered Working Copy".into()),
            },
        )
        .await;
    assert!(working_copy.ok, "{:?}", working_copy.error);
    let data = working_copy.data.unwrap();
    assert_eq!(data["revision"], 1);
    assert_eq!(data["project"]["channel_origin"]["base_revision"], 1);
    let directory = PathBuf::from(data["project"]["project_dir"].as_str().unwrap());
    assert_eq!(
        fs::read_to_string(directory.join("src/app.txt")).unwrap(),
        "working copy from recovered bytes"
    );
    let manifest: Value =
        serde_json::from_slice(&fs::read(directory.join("wpmmcc.json")).unwrap()).unwrap();
    assert_eq!(manifest["project_id"], "wc_recovered_source");
    let switched = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceSwitch {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
            },
        )
        .await;
    assert!(switched.ok, "{:?}", switched.error);
    let projects = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
        .await;
    assert!(projects.ok, "{:?}", projects.error);
    assert!(
        projects.data.unwrap()["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|project| project["project_id"] == "wc_recovered_source")
    );

    let preview = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublishPreview {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: "wc_recovered_source".into(),
                display_name: Some("Recovered Source".into()),
            },
        )
        .await;
    assert!(preview.ok, "{:?}", preview.error);
    let preview = preview.data.unwrap();
    let snapshot_id = preview["snapshot_id"].as_str().unwrap().to_string();
    let preview_sha = preview["archive_sha256"].as_str().unwrap().to_string();
    assert!(snapshot_id.starts_with("snap_"));
    assert_eq!(preview_sha.len(), 64);
    let preview_files = preview["files"].as_array().unwrap();
    assert!(
        preview_files
            .iter()
            .any(|file| file["path"] == "src/app.txt")
    );
    assert!(
        preview_files
            .iter()
            .all(|file| file["path"] != "post_preview_only.txt")
    );
    assert_eq!(
        preview["working_copy_origin"]["channel_project_id"],
        project_id
    );
    assert_eq!(
        preview["working_copy_origin"]["channel_workspace_id"],
        workspace_id
    );

    // Editing after preview must not change the frozen bytes submitted for review.
    fs::write(
        directory.join("src/app.txt"),
        b"edited after preview",
    )
    .unwrap();
    fs::write(directory.join("post_preview_only.txt"), b"must not ship").unwrap();

    let published = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: workspace_id.clone(),
                project_id: "wc_recovered_source".into(),
                target_project_id: Some(project_id.into()),
                base_revision: Some(1),
                source_kind: ProjectPublicationSourceKind::WorkingCopyRevision,
                display_name: Some("Recovered Source".into()),
                remote_only: false,
                export_allowed: false,
                note: Some("desktop submission note".into()),
                snapshot_id: Some(snapshot_id.clone()),
                expected_archive_sha256: Some(preview_sha.clone()),
            },
        )
        .await;
    assert!(published.ok, "{:?}", published.error);
    let published = published.data.unwrap();
    assert_eq!(published["snapshot_id"], snapshot_id);
    assert_eq!(published["archive_sha256"], preview_sha);
    assert_eq!(
        published["publication"]["submission_note"],
        "desktop submission note"
    );
    let server_manifest = &published["publication"]["manifest_json"];
    assert_eq!(server_manifest["verified_by_server"], true);
    let server_paths: Vec<&str> = server_manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["path"].as_str().unwrap())
        .collect();
    assert!(server_paths.contains(&"src/app.txt"), "{server_paths:?}");
    assert!(server_paths.contains(&"wpmmcc.json"), "{server_paths:?}");
    assert!(!server_paths.contains(&"post_preview_only.txt"), "{server_paths:?}");
    assert_eq!(server_manifest["archive_sha256"], preview_sha);
    assert_eq!(server_manifest["diff"]["base_revision"], 1);
    assert_eq!(server_manifest["diff"]["previous_manifest_available"], true);
    assert_eq!(server_manifest["diff"]["added_count"], 1);
    let server_app = server_manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["path"] == "src/app.txt")
        .unwrap();
    let preview_app = preview_files
        .iter()
        .find(|file| file["path"] == "src/app.txt")
        .unwrap();
    assert_eq!(server_app["sha256"], preview_app["sha256"]);
    let publication_id = published["publication"]["publication_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let owner_profile = ProfileConfig::resolve_with_home(&temp.0, Some("restored-owner"));
    let owner_bus = CommandBus::new(owner_profile);
    let unlocked = owner_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: "OwnerClientMasterPassword#2026".into(),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(unlocked.ok, "{:?}", unlocked.error);
    let connected = owner_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: restored_base,
                login_handle: "owner@restore.invalid".into(),
                password: owner_password.into(),
                device_label: Some("Restored owner client".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(connected.ok, "{:?}", connected.error);
    let reviewed = owner_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublicationReview {
                workspace_id: workspace_id.clone(),
                publication_id: publication_id.clone(),
                action: "approve".into(),
                note: Some("desktop review note".into()),
                remote_only: None,
                export_allowed: None,
            },
        )
        .await;
    assert!(reviewed.ok, "{:?}", reviewed.error);
    let reviewed = reviewed.data.unwrap();
    assert_eq!(
        reviewed["publication"]["submission_note"],
        "desktop submission note"
    );
    assert_eq!(
        reviewed["publication"]["review_note"],
        "desktop review note"
    );

    let publications = owner_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublicationsList {
                workspace_id: workspace_id.clone(),
                status: None,
                target_project_id: Some(project_id.into()),
            },
        )
        .await;
    assert!(publications.ok, "{:?}", publications.error);
    let publication_rows = publications.data.unwrap();
    let publication_rows = publication_rows["publications"].as_array().unwrap();
    let current = publication_rows
        .iter()
        .find(|row| row["publication_id"] == publication_id)
        .unwrap();
    assert_eq!(current["submission_note"], "desktop submission note");
    assert_eq!(current["review_note"], "desktop review note");
    let recovered = publication_rows
        .iter()
        .find(|row| {
            row["publication_id"] == "pub_1" || row["submission_note"] == "source submission note"
        })
        .unwrap();
    assert_eq!(recovered["review_note"], "source review note");

    let rolled_back = owner_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectRollback {
                workspace_id: workspace_id.clone(),
                project_id: project_id.into(),
                revision: 1,
                note: Some("desktop rollback note".into()),
            },
        )
        .await;
    assert!(rolled_back.ok, "{:?}", rolled_back.error);
    let rolled_back = rolled_back.data.unwrap();
    assert_eq!(rolled_back["revision"]["revision"], 3);
    assert_eq!(
        rolled_back["revision"]["rollback_note"],
        "desktop rollback note"
    );
    let revisions = owner_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectRevisions {
                workspace_id,
                project_id: project_id.into(),
            },
        )
        .await;
    assert!(revisions.ok, "{:?}", revisions.error);
    let revision_rows = revisions.data.unwrap();
    let revision_rows = revision_rows["revisions"].as_array().unwrap();
    assert_eq!(
        revision_rows
            .iter()
            .find(|row| row["revision"] == 1)
            .unwrap()["rollback_note"],
        Value::Null
    );
    assert_eq!(
        revision_rows
            .iter()
            .find(|row| row["revision"] == 2)
            .unwrap()["rollback_note"],
        Value::Null
    );
    assert_eq!(
        revision_rows
            .iter()
            .find(|row| row["revision"] == 3)
            .unwrap()["rollback_note"],
        "desktop rollback note"
    );
}
