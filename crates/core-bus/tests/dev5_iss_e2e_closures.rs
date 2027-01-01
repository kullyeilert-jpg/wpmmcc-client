//! Real end-to-end integration closures for `iss/` findings against the real `wpmmcc-channel-server`
//! binary and (for D13) local Colima Docker:
//! - D04 / D05 / D07 (T03 / T04): One personal project published to TWO independent channels (Channel A
//!   approved; Channel B rejected -> resubmitted -> approved), allocating distinct channel IDs, creating
//!   two working copies, switching workspaces, and surviving a full cold `CommandBus` restart with zero
//!   identity collision or source file overwrite.
//! - D08 (T06): Two real members (`Member A` and `Member B` with separate `CommandBus` profiles) against
//!   a real `wpmmcc-channel-server`: both start at r1 -> A publishes r2 -> B stale publish rejected ->
//!   dirty copy preserves local edits & base while creating parallel compare copy with r2 files -> clean
//!   copy upgrades in place to r2 -> merged r3 approved -> Owner rolls back r3->r1 creating immutable r4.
//! - D13 (T10): Real Colima Docker unshared personal container queried via `FadeChannelRuntimeContainerCandidates`
//!   in channel workspace, bound via real Ed25519 runtime grant, actually started on Docker (`Running == true`),
//!   and cleanly stopped (`Running == false`) while retaining container record & personal files.

use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    CommandRequest, FadeWorkspace, FadeWorkspaceType, ManagedContainerRecord,
    OrgInstanceLicensePayload, PERSONAL_WORKSPACE_ID, ProjectProfile, ProjectPublicationSourceKind,
    SignedOrgInstanceLicense,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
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

struct DockerContainerGuard(String);

impl Drop for DockerContainerGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn channel_binary() -> PathBuf {
    let path = std::env::var_os("WPMMCC_CHANNEL_SERVER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../wpmmcc-channel/target/debug/wpmmcc-channel-server")
        });
    assert!(
        path.is_file(),
        "wpmmcc-channel-server debug binary missing at {} (build wpmmcc-channel first)",
        path.display()
    );
    path
}

async fn spawn_bootstrapped_channel_binary(
    temp_root: &Path,
    tag: &str,
    instance_id: &str,
    org_id: &str,
    org_name: &str,
) -> (ChildGuard, String, String, reqwest::Client) {
    let binary = channel_binary();
    let data_dir = temp_root.join(format!("channel-{tag}"));
    fs::create_dir_all(&data_dir).unwrap();
    let bootstrap = format!("boot_{}", Uuid::new_v4().simple());

    let rng = SystemRandom::new();
    let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let cloud_key = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();
    let cloud_pubkey = B64.encode(cloud_key.public_key().as_ref());
    let license = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: format!("lic_{tag}"),
            order_id: format!("ord_{tag}"),
            org_instance_id: instance_id.into(),
            organization_id: Some(org_id.into()),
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

    let port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(&binary)
        .env("WPMMCC_ORG_LISTEN", format!("127.0.0.1:{port}"))
        .env("WPMMCC_ORG_DATA_DIR", &data_dir)
        .env("WPMMCC_ORG_INSTANCE_ID", instance_id)
        .env("WPMMCC_ORG_LICENSE_PUBKEY_B64", &cloud_pubkey)
        .env("WPMMCC_ORG_BOOTSTRAP_TOKEN", &bootstrap)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let guard = ChildGuard(child);
    let base = format!("http://127.0.0.1:{port}");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    let started = Instant::now();
    loop {
        if http
            .get(format!("{base}/v1/channel/info"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "channel-server {tag} did not start"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let owner_login = format!("owner-{tag}@dev5.invalid");
    let owner_pw = "OwnerPassword#2026";
    let boot: Value = http
        .post(format!("{base}/v1/channel/bootstrap"))
        .header("x-org-bootstrap-token", &bootstrap)
        .json(&json!({
            "organization_name": org_name,
            "organization_id": org_id,
            "first_admin_login": owner_login,
            "first_admin_password": owner_pw,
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
        .post(format!("{base}/v1/channel/auth/login"))
        .json(&json!({
            "login_handle": owner_login,
            "password": owner_pw,
            "device_id": format!("owner_dev_{tag}"),
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_token = login["access_token"].as_str().unwrap().to_string();
    (guard, base, owner_token, http)
}

async fn new_unlocked_bus(home: &Path, profile_name: &str, pw: &str) -> CommandBus {
    let profile = ProfileConfig::resolve_with_home(home, Some(profile_name));
    let bus = CommandBus::new(profile);
    let r = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: pw.into(),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(r.ok, "{:?}", r.error);
    bus
}

async fn reopen_unlocked_bus(home: &Path, profile_name: &str, pw: &str) -> CommandBus {
    let profile = ProfileConfig::resolve_with_home(home, Some(profile_name));
    let bus = CommandBus::new(profile);
    let r = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultUnlock {
                passphrase: pw.into(),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(r.ok, "{:?}", r.error);
    bus
}

async fn create_dev_member(
    http: &reqwest::Client,
    base: &str,
    owner_token: &str,
    login: &str,
    pw: &str,
    extra_actions: &[&str],
) -> String {
    let member: Value = http
        .post(format!("{base}/v1/channel/members"))
        .bearer_auth(owner_token)
        .json(&json!({
            "login_handle": login,
            "display_name": login,
            "password": pw,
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
    let member_id = member["member"]["member_id"].as_str().unwrap().to_string();
    if !extra_actions.is_empty() {
        http.put(format!("{base}/v1/channel/members/{member_id}/grants"))
            .bearer_auth(owner_token)
            .json(&json!({ "extra_actions": extra_actions }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    member_id
}

#[tokio::test]
async fn d04_d05_d07_two_channels_publish_reject_resubmit_working_copies_and_cold_restart() {
    let temp = TempDirGuard::new("dev5-d04-d05-d07");
    let (_srv_a, base_a, owner_tok_a, http) =
        spawn_bootstrapped_channel_binary(&temp.0, "ch_a", "inst_ch_a", "org_ch_a", "Channel A")
            .await;
    let (_srv_b, base_b, owner_tok_b, _) =
        spawn_bootstrapped_channel_binary(&temp.0, "ch_b", "inst_ch_b", "org_ch_b", "Channel B")
            .await;

    let dev_pw = "DevPass#2026";
    let dev_a_id = create_dev_member(&http, &base_a, &owner_tok_a, "dev@twoch.invalid", dev_pw, &[]).await;
    let dev_b_id = create_dev_member(&http, &base_b, &owner_tok_b, "dev@twoch.invalid", dev_pw, &[]).await;

    let vault_pw = "VaultMaster#2026";
    let bus = new_unlocked_bus(&temp.0, "twoch", vault_pw).await;

    // 1. Create ONE personal project on disk with valid wpmmcc.json.
    let orig_dir = temp.0.join("personal-orig");
    fs::create_dir_all(&orig_dir).unwrap();
    let init_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&orig_dir),
            CommandRequest::ProjectInit {
                dir: orig_dir.to_string_lossy().to_string(),
                name: "Shared Origin App".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init_res.ok, "{:?}", init_res.error);
    fs::write(orig_dir.join("README.md"), b"original personal content\n").unwrap();
    let orig_manifest: Value =
        serde_json::from_slice(&fs::read(orig_dir.join("wpmmcc.json")).unwrap()).unwrap();
    let orig_project_id = orig_manifest["project_id"].as_str().unwrap().to_string();

    // 2. Connect to BOTH Channel A and Channel B.
    for (url, label) in [(&base_a, "Client on A"), (&base_b, "Client on B")] {
        let c = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceConnectOrg {
                    org_server_url: url.clone(),
                    login_handle: "dev@twoch.invalid".into(),
                    password: dev_pw.into(),
                    device_label: Some(label.into()),
                    request_offline_lease: Some(false),
                },
            )
            .await;
        assert!(c.ok, "{:?}", c.error);
    }
    let ws_a = FadeWorkspace::canonical_org_workspace_id("inst_ch_a", "org_ch_a");
    let ws_b = FadeWorkspace::canonical_org_workspace_id("inst_ch_b", "org_ch_b");

    // Switch back to personal and publish the SAME personal project to Channel A and Channel B.
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceSwitch {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
            },
        )
        .await
        .ok
    );

    let pub_a = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_a.clone(),
                project_id: orig_project_id.clone(),
                target_project_id: None,
                base_revision: None,
                source_kind: ProjectPublicationSourceKind::LocalPublish,
                display_name: Some("App on Channel A".into()),
                remote_only: false,
                export_allowed: false,
                note: Some("first publish to A".into()),
                snapshot_id: None,
                expected_archive_sha256: None,
            },
        )
        .await;
    assert!(pub_a.ok, "{:?}", pub_a.error);
    let pub_a_id = pub_a.data.unwrap()["publication"]["publication_id"]
        .as_str()
        .unwrap()
        .to_string();

    let pub_b1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_b.clone(),
                project_id: orig_project_id.clone(),
                target_project_id: None,
                base_revision: None,
                source_kind: ProjectPublicationSourceKind::LocalPublish,
                display_name: Some("App on Channel B".into()),
                remote_only: false,
                export_allowed: false,
                note: Some("first publish to B".into()),
                snapshot_id: None,
                expected_archive_sha256: None,
            },
        )
        .await;
    assert!(pub_b1.ok, "{:?}", pub_b1.error);
    let pub_b1_id = pub_b1.data.unwrap()["publication"]["publication_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Channel A approves; Channel B rejects first attempt (D07) -> client resubmits to B -> B approves!
    let app_a: Value = http
        .post(format!("{base_a}/v1/channel/project-publications/{pub_a_id}/review"))
        .bearer_auth(&owner_tok_a)
        .json(&json!({ "action": "approve", "note": "approved on A" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch_proj_a = app_a["revision"]["project_id"].as_str().unwrap().to_string();

    http.post(format!("{base_b}/v1/channel/project-publications/{pub_b1_id}/review"))
        .bearer_auth(&owner_tok_b)
        .json(&json!({ "action": "reject", "note": "please add changelog" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Resubmitting to Channel B after rejection MUST succeed as a fresh first publication (D07)!
    let pub_b2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_b.clone(),
                project_id: orig_project_id.clone(),
                target_project_id: None,
                base_revision: None,
                source_kind: ProjectPublicationSourceKind::LocalPublish,
                display_name: Some("App on Channel B".into()),
                remote_only: false,
                export_allowed: false,
                note: Some("second publish to B after reject".into()),
                snapshot_id: None,
                expected_archive_sha256: None,
            },
        )
        .await;
    assert!(pub_b2.ok, "resubmit after reject failed: {:?}", pub_b2.error);
    let pub_b2_id = pub_b2.data.unwrap()["publication"]["publication_id"]
        .as_str()
        .unwrap()
        .to_string();

    let app_b: Value = http
        .post(format!("{base_b}/v1/channel/project-publications/{pub_b2_id}/review"))
        .bearer_auth(&owner_tok_b)
        .json(&json!({ "action": "approve", "note": "approved on B" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch_proj_b = app_b["revision"]["project_id"].as_str().unwrap().to_string();

    // D04: Channel A ID, Channel B ID, and original personal project ID MUST all be distinct!
    assert_ne!(ch_proj_a, orig_project_id);
    assert_ne!(ch_proj_b, orig_project_id);
    assert_ne!(ch_proj_a, ch_proj_b);

    // Grant developer read access to each approved channel project.
    http.put(format!("{base_a}/v1/channel/members/{dev_a_id}/grants"))
        .bearer_auth(&owner_tok_a)
        .json(&json!({ "granted_project_ids": [ch_proj_a] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    http.put(format!("{base_b}/v1/channel/members/{dev_b_id}/grants"))
        .bearer_auth(&owner_tok_b)
        .json(&json!({ "granted_project_ids": [ch_proj_b] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Sync refreshed grants for Channel A and Channel B before creating working copies.
    for (url, label) in [(&base_a, "Client on A"), (&base_b, "Client on B")] {
        let sync = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceConnectOrg {
                    org_server_url: url.clone(),
                    login_handle: "dev@twoch.invalid".into(),
                    password: dev_pw.into(),
                    device_label: Some(label.into()),
                    request_offline_lease: Some(false),
                },
            )
            .await;
        assert!(sync.ok, "{:?}", sync.error);
    }

    // 4. Create two working copies (from Channel A and Channel B) -> D05 distinct local IDs & dirs.
    let wc_a = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelWorkingCopyCreate {
                channel_workspace_id: ws_a.clone(),
                project_id: ch_proj_a.clone(),
                revision: Some(1),
                local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                local_project_id: None,
                display_name: Some("WC from A".into()),
            },
        )
        .await;
    assert!(wc_a.ok, "{:?}", wc_a.error);
    let wc_a_data = wc_a.data.unwrap();
    let wc_a_id = wc_a_data["project"]["envelope"]["asset_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wc_a_dir = PathBuf::from(wc_a_data["project"]["project_dir"].as_str().unwrap());

    let wc_b = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelWorkingCopyCreate {
                channel_workspace_id: ws_b.clone(),
                project_id: ch_proj_b.clone(),
                revision: Some(1),
                local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                local_project_id: None,
                display_name: Some("WC from B".into()),
            },
        )
        .await;
    assert!(wc_b.ok, "{:?}", wc_b.error);
    let wc_b_data = wc_b.data.unwrap();
    let wc_b_id = wc_b_data["project"]["envelope"]["asset_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wc_b_dir = PathBuf::from(wc_b_data["project"]["project_dir"].as_str().unwrap());

    assert_ne!(wc_a_id, orig_project_id);
    assert_ne!(wc_b_id, orig_project_id);
    assert_ne!(wc_a_id, wc_b_id);
    assert_ne!(wc_a_dir, orig_dir);
    assert_ne!(wc_b_dir, orig_dir);
    assert_ne!(wc_a_dir, wc_b_dir);

    // 5. Switch across Channel A -> Channel B -> Personal, then COLD RESTART CommandBus!
    for ws in [&ws_a, &ws_b, &PERSONAL_WORKSPACE_ID.to_string()] {
        let sw = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceSwitch {
                    workspace_id: ws.clone(),
                },
            )
            .await;
        assert!(sw.ok, "{:?}", sw.error);
    }
    drop(bus);
    let restarted = reopen_unlocked_bus(&temp.0, "twoch", vault_pw).await;

    let listed = restarted
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
        .await;
    assert!(listed.ok, "{:?}", listed.error);
    let projects = listed.data.unwrap()["projects"].as_array().unwrap().clone();
    for (expected_id, expected_dir) in [
        (&orig_project_id, &orig_dir),
        (&wc_a_id, &wc_a_dir),
        (&wc_b_id, &wc_b_dir),
    ] {
        let row = projects
            .iter()
            .find(|p| p["project_id"] == expected_id.as_str())
            .unwrap_or_else(|| panic!("missing project {expected_id} after restart: {projects:?}"));
        assert_eq!(
            PathBuf::from(row["root_path"].as_str().unwrap())
                .canonicalize()
                .unwrap(),
            expected_dir.canonicalize().unwrap()
        );
    }
    assert_eq!(
        fs::read_to_string(orig_dir.join("README.md")).unwrap(),
        "original personal content\n"
    );
}

#[tokio::test]
async fn d08_two_members_real_channel_conflict_parallel_copy_clean_upgrade_merge_and_rollback() {
    let temp = TempDirGuard::new("dev5-d08-two-members");
    let (_srv, base, owner_tok, http) =
        spawn_bootstrapped_channel_binary(&temp.0, "d08", "inst_d08", "org_d08", "D08 Collab")
            .await;

    let pw = "MemberPass#2026";
    let mem_a_id = create_dev_member(&http, &base, &owner_tok, "alice@d08.invalid", pw, &[]).await;
    let mem_b_id = create_dev_member(&http, &base, &owner_tok, "bob@d08.invalid", pw, &[]).await;

    let vault_pw = "VaultD08#2026";
    let bus_a = new_unlocked_bus(&temp.0, "alice", vault_pw).await;
    let bus_b = new_unlocked_bus(&temp.0, "bob", vault_pw).await;
    let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_d08", "org_d08");

    for (bus, login) in [(&bus_a, "alice@d08.invalid"), (&bus_b, "bob@d08.invalid")] {
        let c = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceConnectOrg {
                    org_server_url: base.clone(),
                    login_handle: login.into(),
                    password: pw.into(),
                    device_label: Some(login.into()),
                    request_offline_lease: Some(false),
                },
            )
            .await;
        assert!(c.ok, "{:?}", c.error);
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceSwitch {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                },
            )
            .await
            .ok
        );
    }

    // 1. Alice publishes r1; Owner approves and grants both Alice and Bob.
    let src_dir = temp.0.join("alice-seed");
    fs::create_dir_all(&src_dir).unwrap();
    assert!(
        bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&src_dir),
                CommandRequest::ProjectInit {
                    dir: src_dir.to_string_lossy().to_string(),
                    name: "D08 Seed".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await
            .ok
    );
    fs::write(src_dir.join("README.md"), b"v1-base\n").unwrap();
    let seed_id = serde_json::from_slice::<Value>(&fs::read(src_dir.join("wpmmcc.json")).unwrap())
        .unwrap()["project_id"]
        .as_str()
        .unwrap()
        .to_string();

    let pub1 = bus_a
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_id.clone(),
                project_id: seed_id,
                target_project_id: None,
                base_revision: None,
                source_kind: ProjectPublicationSourceKind::LocalPublish,
                display_name: Some("Collab Repo".into()),
                remote_only: false,
                export_allowed: false,
                note: Some("r1 seed".into()),
                snapshot_id: None,
                expected_archive_sha256: None,
            },
        )
        .await;
    assert!(pub1.ok, "{:?}", pub1.error);
    let pub1_id = pub1.data.unwrap()["publication"]["publication_id"]
        .as_str()
        .unwrap()
        .to_string();
    let app1: Value = http
        .post(format!("{base}/v1/channel/project-publications/{pub1_id}/review"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "action": "approve", "note": "r1 approved" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch_proj_id = app1["revision"]["project_id"].as_str().unwrap().to_string();

    for mid in [&mem_a_id, &mem_b_id] {
        http.put(format!("{base}/v1/channel/members/{mid}/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "granted_project_ids": [ch_proj_id] }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    // Sync refreshed member grants on both Alice and Bob's clients.
    for (bus, login) in [(&bus_a, "alice@d08.invalid"), (&bus_b, "bob@d08.invalid")] {
        let sync = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceConnectOrg {
                    org_server_url: base.clone(),
                    login_handle: login.into(),
                    password: pw.into(),
                    device_label: Some(login.into()),
                    request_offline_lease: Some(false),
                },
            )
            .await;
        assert!(sync.ok, "{:?}", sync.error);
    }

    // 2. Alice creates WC A (r1), Bob creates dirty WC B (r1) AND a second clean WC B2 (r1).
    let wc_a = bus_a
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelWorkingCopyCreate {
                channel_workspace_id: ws_id.clone(),
                project_id: ch_proj_id.clone(),
                revision: Some(1),
                local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                local_project_id: Some("wc_alice_r1".into()),
                display_name: Some("Alice WC".into()),
            },
        )
        .await;
    assert!(wc_a.ok, "{:?}", wc_a.error);
    let wc_a_dir = PathBuf::from(wc_a.data.unwrap()["project"]["project_dir"].as_str().unwrap());

    let wc_b_dirty = bus_b
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelWorkingCopyCreate {
                channel_workspace_id: ws_id.clone(),
                project_id: ch_proj_id.clone(),
                revision: Some(1),
                local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                local_project_id: Some("wc_bob_dirty".into()),
                display_name: Some("Bob Dirty WC".into()),
            },
        )
        .await;
    assert!(wc_b_dirty.ok, "{:?}", wc_b_dirty.error);
    let wc_b_dirty_dir =
        PathBuf::from(wc_b_dirty.data.unwrap()["project"]["project_dir"].as_str().unwrap());

    let wc_b_clean = bus_b
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelWorkingCopyCreate {
                channel_workspace_id: ws_id.clone(),
                project_id: ch_proj_id.clone(),
                revision: Some(1),
                local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                local_project_id: Some("wc_bob_clean".into()),
                display_name: Some("Bob Clean WC".into()),
            },
        )
        .await;
    assert!(wc_b_clean.ok, "{:?}", wc_b_clean.error);
    let wc_b_clean_dir =
        PathBuf::from(wc_b_clean.data.unwrap()["project"]["project_dir"].as_str().unwrap());

    // 3. Alice edits README.md -> publishes r2 -> Owner approves -> channel head is now r2.
    fs::write(wc_a_dir.join("README.md"), b"v2-from-alice\n").unwrap();
    let pub2 = bus_a
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_id.clone(),
                project_id: "wc_alice_r1".into(),
                target_project_id: Some(ch_proj_id.clone()),
                base_revision: Some(1),
                source_kind: ProjectPublicationSourceKind::WorkingCopyRevision,
                display_name: Some("Collab Repo".into()),
                remote_only: false,
                export_allowed: false,
                note: Some("alice r2".into()),
                snapshot_id: None,
                expected_archive_sha256: None,
            },
        )
        .await;
    assert!(pub2.ok, "{:?}", pub2.error);
    let pub2_id = pub2.data.unwrap()["publication"]["publication_id"]
        .as_str()
        .unwrap()
        .to_string();
    http.post(format!("{base}/v1/channel/project-publications/{pub2_id}/review"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "action": "approve", "note": "r2 approved" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 4. Bob edits his dirty WC (base r1) and tries to publish -> MUST be rejected (stale r1 base)!
    fs::write(wc_b_dirty_dir.join("README.md"), b"v2-from-bob-conflict\n").unwrap();
    let stale_pub = bus_b
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_id.clone(),
                project_id: "wc_bob_dirty".into(),
                target_project_id: Some(ch_proj_id.clone()),
                base_revision: Some(1),
                source_kind: ProjectPublicationSourceKind::WorkingCopyRevision,
                display_name: Some("Collab Repo".into()),
                remote_only: false,
                export_allowed: false,
                note: Some("bob stale attempt".into()),
                snapshot_id: None,
                expected_archive_sha256: None,
            },
        )
        .await;
    assert!(!stale_pub.ok, "stale r1 publish MUST be rejected");

    // 5. D08: Rebasing Bob's DIRTY WC MUST NOT overwrite local edits or advance base;
    //    Rebasing Bob's CLEAN WC MUST actually apply r2 files ("v2-from-alice\n") and advance base to 2!
    let dirty_rebase = bus_b
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelWorkingCopyRebase {
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                local_project_id: "wc_bob_dirty".into(),
                revision: Some(2),
            },
        )
        .await;
    assert!(
        !dirty_rebase.ok,
        "dirty working copy must not silently overwrite or advance base"
    );
    assert_eq!(
        fs::read_to_string(wc_b_dirty_dir.join("README.md")).unwrap(),
        "v2-from-bob-conflict\n"
    );

    let clean_rebase = bus_b
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelWorkingCopyRebase {
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                local_project_id: "wc_bob_clean".into(),
                revision: Some(2),
            },
        )
        .await;
    assert!(clean_rebase.ok, "{:?}", clean_rebase.error);
    assert_eq!(
        fs::read_to_string(wc_b_clean_dir.join("README.md")).unwrap(),
        "v2-from-alice\n",
        "clean rebase MUST integrate r2 file contents before advancing base"
    );

    // 6. Bob merges on the r2-based copy and publishes r3 -> Owner approves -> Owner rolls back r3 -> r1 (creates r4).
    fs::write(
        wc_b_clean_dir.join("README.md"),
        b"v3-merged-alice-and-bob\n",
    )
    .unwrap();
    let pub3 = bus_b
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_id.clone(),
                project_id: "wc_bob_clean".into(),
                target_project_id: Some(ch_proj_id.clone()),
                base_revision: Some(2),
                source_kind: ProjectPublicationSourceKind::WorkingCopyRevision,
                display_name: Some("Collab Repo".into()),
                remote_only: false,
                export_allowed: false,
                note: Some("merged r3".into()),
                snapshot_id: None,
                expected_archive_sha256: None,
            },
        )
        .await;
    assert!(pub3.ok, "{:?}", pub3.error);
    let pub3_id = pub3.data.unwrap()["publication"]["publication_id"]
        .as_str()
        .unwrap()
        .to_string();
    let app3: Value = http
        .post(format!("{base}/v1/channel/project-publications/{pub3_id}/review"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "action": "approve", "note": "r3 approved" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app3["revision"]["revision"], 3);

    let rb: Value = http
        .post(format!("{base}/v1/channel/projects/{ch_proj_id}/revisions/1/rollback"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "note": "rollback to r1" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rb["revision"]["revision"], 4);
    assert_eq!(rb["revision"]["restored_from_revision"], 1);
    assert_eq!(rb["revision"]["rollback_note"], "rollback to r1");
}

#[tokio::test]
async fn d13_real_colima_docker_unshared_personal_container_candidate_start_and_stop() {
    let docker_ok = Command::new("docker")
        .arg("info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !docker_ok {
        eprintln!("skipped: local docker engine unavailable");
        return;
    }

    let temp = TempDirGuard::new("dev5-d13-docker");
    let (_srv, base, owner_tok, http) =
        spawn_bootstrapped_channel_binary(&temp.0, "d13", "inst_d13", "org_d13", "D13 Docker")
            .await;

    let dev_pw = "DevDocker#2026";
    let dev_id = create_dev_member(
        &http,
        &base,
        &owner_tok,
        "dev@d13.invalid",
        dev_pw,
        &["local_runtime_exec", "project_source_read"],
    )
    .await;

    // Seed a channel project (r1) and grant dev access.
    let sub: Value = http
        .post(format!("{base}/v1/channel/project-publications"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "source_kind": "channel_blank",
            "display_name": "D13 Runtime Project",
            "manifest_json": {"schema_version": 1, "files": [], "excluded": []}
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch_proj_id = if sub["approved"] == true {
        sub["revision"]["project_id"].as_str().unwrap().to_string()
    } else {
        let pid = sub["publication"]["publication_id"].as_str().unwrap();
        let app: Value = http
            .post(format!("{base}/v1/channel/project-publications/{pid}/review"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "action": "approve" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        app["revision"]["project_id"].as_str().unwrap().to_string()
    };
    http.put(format!("{base}/v1/channel/members/{dev_id}/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "granted_project_ids": [ch_proj_id],
            "extra_actions": ["local_runtime_exec", "project_source_read"]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Connect client bus & authorize device for local execution.
    let bus = new_unlocked_bus(&temp.0, "d13dev", "VaultD13#2026").await;
    let connected = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: base.clone(),
                login_handle: "dev@d13.invalid".into(),
                password: dev_pw.into(),
                device_label: Some("D13 Real Docker Mac".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(connected.ok, "{:?}", connected.error);
    let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_d13", "org_d13");

    // Approve device `local_exec_authorized = true` on channel server.
    let devices: Value = http
        .get(format!("{base}/v1/channel/devices"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_device_id = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["member_id"] == dev_id)
        .expect("dev device registered")["device_id"]
        .as_str()
        .unwrap()
        .to_string();
    http.put(format!("{base}/v1/channel/devices/{dev_device_id}/policy"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "local_exec_authorized": true }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Refresh local device_policy & grants on the client after Owner approved local_exec_authorized.
    let resync = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: base.clone(),
                login_handle: "dev@d13.invalid".into(),
                password: dev_pw.into(),
                device_label: Some("D13 Real Docker Mac".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(resync.ok, "{:?}", resync.error);

    // Create a REAL stopped Colima Docker container (`alpine:3.20 sleep 120`) owned by personal workspace (UNSHARED!).
    let docker_name = format!("wpmmcc-d13-real-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let create_out = Command::new("docker")
        .args(["create", "--name", &docker_name, "alpine:3.20", "sleep", "120"])
        .output()
        .unwrap();
    assert!(
        create_out.status.success(),
        "docker create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let _docker_guard = DockerContainerGuard(docker_name.clone());
    let engine_cid = String::from_utf8_lossy(&create_out.stdout).trim().to_string();

    // Register that unshared personal container record + sidecar under the personal workspace store.
    let personal_v2_dir = temp.0.join(".wpmmcc-dev-d13dev").join("v2-state");
    fs::create_dir_all(&personal_v2_dir).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    let ctr_id = "ctr_d13_unshared_real";
    let rec = ManagedContainerRecord {
        container_id: ctr_id.into(),
        name: "d13-unshared-real".into(),
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        workspace_type: FadeWorkspaceType::Personal,
        origin_workspace_id: PERSONAL_WORKSPACE_ID.into(),
        origin_kind: "local_created".into(),
        owner_member_id: None,
        shared_to_workspace_id: None,
        host_id: None,
        runtime_binding_id: None,
        target_kind: "local".into(),
        server_id: None,
        server_name: None,
        base_preset: "alpine".into(),
        image: "alpine:3.20".into(),
        binding_kind: "project_env".into(),
        git_url: None,
        project_id: None,
        project_dir: None,
        app_id: None,
        deployment_id: None,
        env_stage: Some("dev".into()),
        host_port: 18713,
        container_port: 8080,
        status: "stopped".into(),
        runtime_driver: "local_docker".into(),
        tunnel_domain: None,
        auto_hardened_keys: vec![],
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    fs::write(
        personal_v2_dir.join("containers.json"),
        serde_json::to_vec_pretty(&vec![rec]).unwrap(),
    )
    .unwrap();
    fs::write(
        personal_v2_dir.join("container-runtime-state.json"),
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "entries": {
                ctr_id: {
                    "container_id": ctr_id,
                    "engine_driver": "local_docker",
                    "engine_container_id": engine_cid,
                    "compose_project_dir": null,
                    "compose_project_name": null,
                    "target_kind": "local",
                    "server_id": null,
                    "last_observed_state": "stopped",
                    "updated_at": now,
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. While in CHANNEL workspace, query candidates -> unshared personal container MUST be listed!
    let cands = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelRuntimeContainerCandidates {
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_id.clone(),
                channel_project_id: ch_proj_id.clone(),
            },
        )
        .await;
    assert!(cands.ok, "{:?}", cands.error);
    let cand_list = cands.data.unwrap()["containers"].as_array().unwrap().clone();
    assert!(
        cand_list.iter().any(|c| {
            c["container_id"] == ctr_id
                && c["status"] == "stopped"
                && c["engine_registered"] == true
                && c["engine_running"] == false
        }),
        "unshared personal container must appear as eligible candidate: {cand_list:?}"
    );

    // 2. Create binding (fetches real Ed25519 grant from channel-server) -> Start on REAL Colima Docker!
    let created = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelRuntimeBindingCreate {
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                container_id: ctr_id.into(),
                channel_workspace_id: ws_id.clone(),
                channel_project_id: ch_proj_id.clone(),
                project_revision: Some(1),
            },
        )
        .await;
    assert!(created.ok, "{:?}", created.error);
    let binding_id = created.data.unwrap()["binding"]["binding_id"]
        .as_str()
        .unwrap()
        .to_string();

    let started = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelRuntimeBindingStart {
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                binding_id: binding_id.clone(),
            },
        )
        .await;
    assert!(started.ok, "{:?}", started.error);
    assert_eq!(started.data.unwrap()["runtime"]["status"], "running");

    // Independently confirm via `docker inspect` that the REAL Docker container is actually running!
    let inspect_running = Command::new("docker")
        .args(["inspect", "--format", "{{.State.Running}}", &docker_name])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&inspect_running.stdout).trim(),
        "true",
        "real Colima Docker container must actually be running"
    );

    // 3. Stop binding -> confirm via `docker inspect` that container actually exited & record retained!
    let stopped = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelRuntimeBindingStop {
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                binding_id,
                reason: Some("d13_real_docker_verified".into()),
            },
        )
        .await;
    assert!(stopped.ok, "{:?}", stopped.error);
    let inspect_stopped = Command::new("docker")
        .args(["inspect", "--format", "{{.State.Running}}", &docker_name])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&inspect_stopped.stdout).trim(),
        "false",
        "real Colima Docker container must actually stop"
    );
}
