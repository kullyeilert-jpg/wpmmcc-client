use serde_json::{Value, json};
use std::path::Path;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::CommandRequest::*;

fn fixture(key: &str) -> String {
    std::env::var(format!("WPMMCC_SMOKE_{key}")).expect("run scripts/channel_smoke.py")
}

async fn dispatch(bus: &CommandBus, request: wpmmcc_protocol::CommandRequest) -> Value {
    let response = bus.dispatch(&CallerContext::HumanUi, None, request).await;
    assert!(response.ok, "{:?}", response.error);
    response.data.unwrap()
}

#[tokio::test]
#[ignore = "requires isolated services created by scripts/channel_smoke.py"]
async fn channel_membership_lifecycle() {
    let addr = |key| format!("http://127.0.0.1:{}", fixture(key).parse::<u16>().unwrap());
    let portal = addr("PORTAL");
    let homepage_url = addr("CHANNEL");
    let channel_id = fixture("ID");
    let root = fixture("ROOT");
    let bus = |profile| {
        CommandBus::new(ProfileConfig::resolve_with_home(
            Path::new(&root),
            Some(profile),
        ))
    };
    let member = bus("member");
    let buyer = bus("buyer");
    for (client, name, key) in [(&member, "member", "MEMBER"), (&buyer, "buyer", "BUYER")] {
        dispatch(
            client,
            CloudLogin {
                api_base_url: portal.clone(),
                email: format!("{name}@example.com"),
                access_token: fixture(key),
            },
        )
        .await;
    }
    let directory = dispatch(
        &member,
        ChannelDirectory {
            query: Some("开源".into()),
            offset: None,
        },
    )
    .await;
    assert_eq!(directory["channels"][0]["channel_id"], channel_id);
    let enter = || ChannelEnter {
        channel_id: channel_id.clone(),
        homepage_url: homepage_url.clone(),
    };
    let denied = async |client: &CommandBus| {
        let result = client
            .dispatch(&CallerContext::HumanUi, None, enter())
            .await;
        assert!(!result.ok);
        assert_eq!(result.error.unwrap().hint, "HTTP 403");
    };
    denied(&buyer).await;
    let application = dispatch(
        &member,
        ChannelApply {
            channel_id: channel_id.clone(),
            login_handle: "tester".into(),
            note: None,
        },
    )
    .await;
    denied(&member).await;
    let id = application["application"]["application_id"]
        .as_str()
        .unwrap()
        .to_string();
    let url = format!("{portal}/v1/channels/{channel_id}");
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // T1-4: Direct portal review without channel delegation MUST be rejected (403 CHANNEL_APPROVAL_REQUIRED).
    let undelegated = http
        .post(format!("{url}/applications/{id}/review"))
        .bearer_auth(fixture("BUYER"))
        .json(&json!({"action":"approve","role":"tester"}))
        .send()
        .await
        .unwrap();
    assert_eq!(undelegated.status(), 403);
    assert_eq!(
        undelegated.json::<Value>().await.unwrap()["code"],
        "CHANNEL_APPROVAL_REQUIRED"
    );

    // Connect buyer as channel owner, trigger sync, inspect & approve via client admin proxy (`T1-5`).
    dispatch(
        &buyer,
        FadeWorkspaceConnectOrg {
            org_server_url: homepage_url.clone(),
            login_handle: "admin".into(),
            password: fixture("PASSWORD"),
            device_label: None,
            request_offline_lease: Some(false),
        },
    )
    .await;
    let admin_req = |method: &str, path: &str, body: Option<Value>| FadeChannelAdminRequest {
        workspace_id: None,
        base_url: Some(homepage_url.clone()),
        method: method.to_string(),
        path: path.to_string(),
        body,
    };
    dispatch(&buyer, admin_req("POST", "/v1/channel/sync/trigger", None)).await;
    let pending_jrs = dispatch(
        &buyer,
        admin_req("GET", "/v1/channel/join-requests?status=pending", None),
    )
    .await;
    assert_eq!(pending_jrs["pending_count"], 1, "{pending_jrs}");
    assert_eq!(pending_jrs["requests"][0]["application_id"], id);

    let approved_jr = dispatch(
        &buyer,
        admin_req(
            "POST",
            &format!("/v1/channel/join-requests/{id}/decision"),
            Some(json!({
                "action": "approve",
                "role_id": "tester",
                "expected_version": 1
            })),
        ),
    )
    .await;
    let member_id = approved_jr["member"]["member_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Push approval event back to portal.
    dispatch(&buyer, admin_req("POST", "/v1/channel/sync/trigger", None)).await;

    assert_eq!(
        dispatch(&member, ChannelJoined).await["channels"][0]["can_enter"],
        true
    );
    let entered = dispatch(&member, enter()).await;
    assert_eq!(entered["workspace"]["active_role_id"], "tester");
    let spaces = dispatch(&member, FadeWorkspaceList).await;
    assert_eq!(
        spaces["active_workspace_id"],
        entered["workspace"]["workspace_id"]
    );
    assert_eq!(spaces["workspaces"].as_array().unwrap().len(), 2);

    let ticket: Value = http
        .post(format!("{url}/sso-grant"))
        .bearer_auth(fixture("MEMBER"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    for status in [200, 409] {
        let resp = http
            .post(format!("{homepage_url}/v1/channel/auth/sso-exchange"))
            .json(&json!({"sso_grant":ticket["sso_grant"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), status);
    }

    // T1-6: Revoke member directly in channel -> sync back to portal -> applicant can no longer enter!
    let admin_login: Value = http
        .post(format!("{homepage_url}/v1/channel/auth/login"))
        .json(&json!({ "login_handle": "admin", "password": fixture("PASSWORD") }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_tok = admin_login["access_token"].as_str().unwrap();
    let rev_resp = http
        .post(format!("{homepage_url}/v1/channel/revocations"))
        .bearer_auth(admin_tok)
        .json(&json!({
            "member_id": member_id,
            "trigger": "admin_remove_member",
            "reason": "smoke revocation"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 200);
    dispatch(&buyer, admin_req("POST", "/v1/channel/sync/trigger", None)).await;
    denied(&member).await;

    // T1-7: Revoked user can re-apply -> channel sees `was_previously_revoked`, approves & restores SAME member_id!
    let rejoin_app = dispatch(
        &member,
        ChannelApply {
            channel_id: channel_id.clone(),
            login_handle: "tester".into(),
            note: Some("rejoin".into()),
        },
    )
    .await;
    assert_eq!(rejoin_app["application"]["version"], 2);
    dispatch(&buyer, admin_req("POST", "/v1/channel/sync/trigger", None)).await;
    let rejoin_jrs = dispatch(
        &buyer,
        admin_req("GET", "/v1/channel/join-requests?status=pending", None),
    )
    .await;
    assert_eq!(rejoin_jrs["requests"][0]["was_previously_revoked"], true);
    let rejoined = dispatch(
        &buyer,
        admin_req(
            "POST",
            &format!("/v1/channel/join-requests/{id}/decision"),
            Some(json!({
                "action": "approve",
                "role_id": "developer",
                "expected_version": 2
            })),
        ),
    )
    .await;
    assert_eq!(rejoined["rejoined"], true);
    assert_eq!(rejoined["member"]["member_id"], member_id);
    dispatch(&buyer, admin_req("POST", "/v1/channel/sync/trigger", None)).await;
    assert_eq!(
        dispatch(&member, ChannelJoined).await["channels"][0]["can_enter"],
        true
    );

    // Existing bind/unbind flow for buyer remains intact.
    dispatch(
        &buyer,
        ChannelBind {
            channel_id: channel_id.clone(),
            homepage_url: homepage_url.clone(),
            password: fixture("PASSWORD"),
        },
    )
    .await;
    assert_eq!(
        dispatch(&buyer, enter()).await["workspace"]["active_member_login"],
        "admin"
    );
    dispatch(
        &buyer,
        ChannelUnbind {
            channel_id: channel_id.clone(),
        },
    )
    .await;
    denied(&buyer).await;
}
