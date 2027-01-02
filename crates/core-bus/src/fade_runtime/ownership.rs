use super::*;
use crate::pm_err_to_cmd_err;
use wpmmcc_protocol::IndexedProject;

fn scope_error() -> CommandError {
    fade_err(
        ErrorCode::AuthScopeViolation,
        "项目归属未确认、冲突或当前空间无权访问",
        "请核对项目登记和频道授权。",
    )
}

pub(super) fn root_key(path: &str) -> Option<PathBuf> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return None;
    }
    match path.canonicalize() {
        Ok(root) => Some(root),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(path.to_owned()),
        Err(_) => None,
    }
}

impl CommandBus {
    fn quarantined_ids(&self) -> Result<BTreeSet<String>, CommandError> {
        let marker = self.fade_root_dir().join("legacy_migrations/latest_migration.json");
        match fs::read(marker) {
            Ok(bytes) => {
                let report: FadeLegacyMigrationReport = serde_json::from_slice(&bytes)
                    .map_err(|_| fade_err(ErrorCode::CorruptTrustStore, "旧迁移记录损坏", ""))?;
                Ok(report.quarantined_ambiguous_ids.into_iter().collect())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
            Err(_) => Err(scope_error()),
        }
    }

    pub(super) fn require_project_claim(
        &self, reg: &PersistedFadeRegistry, workspace_id: &str, project_id: &str,
    ) -> Result<(), CommandError> {
        self.unique_project_claims(reg)?.get(project_id)
            .filter(|(env, _)| env.workspace_id == workspace_id)
            .map(|_| ()).ok_or_else(scope_error)
    }

    // Locked partitions still participate in conflict detection.
    pub(super) fn project_claims(&self, reg: &PersistedFadeRegistry) -> Result<Vec<FadeProjectRecord>, CommandError> {
        let mut claims = Vec::new();
        for ws in &reg.workspaces {
            let part = self.load_workspace_partition(&ws.workspace_id)?;
            for p in part.projects {
                let env = &p.envelope;
                if env.workspace_id != ws.workspace_id || env.workspace_type != ws.workspace_type
                    || env.organization_id != ws.organization_id || env.asset_type != FadeAssetType::Project
                    || env.asset_id.trim().is_empty()
                {
                    return Err(scope_error());
                }
                claims.push(p);
            }
        }
        Ok(claims)
    }

    pub(super) fn unique_project_claims(
        &self, reg: &PersistedFadeRegistry,
    ) -> Result<BTreeMap<String, (FadeAssetEnvelope, PathBuf)>, CommandError> {
        let mut by_id = BTreeMap::new();
        let mut roots = BTreeSet::new();
        let mut conflicts = BTreeSet::new();
        for p in self.project_claims(reg)? {
            let id = p.envelope.asset_id.clone();
            let root = root_key(&p.project_dir);
            if let Some(ref path) = root
                && !roots.insert(path.clone())
            {
                conflicts.insert(path.clone());
            }
            by_id.entry(id).and_modify(|entry| *entry = None).or_insert(Some((p.envelope, root)));
        }
        let quarantined = self.quarantined_ids()?;
        let mut unique = BTreeMap::new();
        for (id, entry) in by_id {
            if let Some((env, Some(root))) = entry
                && !quarantined.contains(&id) && !conflicts.contains(&root)
            {
                unique.insert(id, (env, root));
            }
        }
        for p in self.index.list_projects().map_err(pm_err_to_cmd_err)? {
            if let Some((_, root)) = unique.get(&p.project_id)
                && root_key(&p.root_path).as_ref() != Some(root)
            {
                unique.remove(&p.project_id);
            }
        }
        Ok(unique)
    }

    pub(crate) fn visible_projects(&self, caller: &CallerContext) -> Result<Vec<IndexedProject>, CommandError> {
        let reg = self.load_fade_registry()?;
        let by_id = self.unique_project_claims(&reg)?;
        let mut projects = self.index.list_projects().map_err(pm_err_to_cmd_err)?;
        projects.retain(|p| {
            let Some((env, root)) = by_id.get(&p.project_id) else {
                return false;
            };
            if env.remote_only || root_key(&p.root_path).as_ref() != Some(root) {
                return false;
            }
            // MCP follows its bound project, not the foreground desktop workspace.
            match caller {
                CallerContext::AgentMcp { session_project_id, .. } => {
                    if session_project_id.as_ref() != Some(&p.project_id) {
                        return false;
                    }
                }
                _ if reg.active_workspace_id != env.workspace_id => return false,
                _ => {}
            }
            if env.workspace_type == FadeWorkspaceType::Organization
                && !reg.member_grants.get(&env.workspace_id)
                    .is_some_and(|grant| wpmmcc_protocol::member_can_view_org_project(grant, &env.asset_id))
            {
                return false;
            }
            self.check_workspace_auth(&reg, &env.workspace_id, Some(env.clone()),
                FadeAction::ProjectReadMeta, caller, false).is_ok()
        });
        Ok(projects)
    }

    pub(crate) fn require_agent_project(
        &self, caller: &CallerContext, project_dir: Option<&Path>,
    ) -> Result<(), CommandError> {
        let root = project_dir.and_then(crate::sandbox::find_project_root)
            .and_then(|dir| dir.canonicalize().ok()).ok_or_else(scope_error)?;
        let project = crate::load_project(&root).map_err(|_| scope_error())?;
        if self.visible_projects(caller)?.iter().any(|p| {
            p.project_id == project.project_id && root_key(&p.root_path).as_ref() == Some(&root)
        }) {
            Ok(())
        } else {
            Err(scope_error())
        }
    }

    /// Fail-closed FADE access gate for `HumanUi` / `LocalCli` project-scoped commands when
    /// `project_dir` resolves to a project claimed by (or located inside) an organization workspace.
    /// Ensures `OfflineLeaseExpired`, `DisconnectedLocked`, `RevokedLocked`, or revoked member
    /// grants cannot be bypassed by passing an explicit `--project-dir` to `brief.get`, etc.
    pub(crate) fn require_org_project_access(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
    ) -> Result<(), CommandError> {
        let Some(dir) = project_dir else {
            return Ok(());
        };
        let Some(found_root) = crate::sandbox::find_project_root(dir) else {
            return Ok(());
        };
        let root = found_root.canonicalize().unwrap_or(found_root);
        let Ok(project) = crate::load_project(&root) else {
            return Ok(());
        };
        let reg = self.load_fade_registry()?;
        let claims = self.project_claims(&reg)?;
        let org_ws_dir_root = self.fade_root_dir().join("workspaces");
        let org_ws_dir_root = org_ws_dir_root.canonicalize().unwrap_or(org_ws_dir_root);
        let personal_ws_dir = org_ws_dir_root.join(PERSONAL_WORKSPACE_ID);
        let inside_org_workspace_dir =
            root.starts_with(&org_ws_dir_root) && !root.starts_with(&personal_ws_dir);
        let claimed_as_org = claims.iter().any(|p| {
            p.envelope.workspace_type == FadeWorkspaceType::Organization
                && (p.envelope.asset_id == project.project_id
                    || root_key(&p.project_dir).as_ref() == Some(&root))
        });
        if !claimed_as_org && !inside_org_workspace_dir {
            return Ok(());
        }
        let unique = self.unique_project_claims(&reg)?;
        let Some((env, claimed_root)) = unique.get(&project.project_id) else {
            return Err(scope_error());
        };
        if env.workspace_type != FadeWorkspaceType::Organization || claimed_root != &root {
            return Err(scope_error());
        }
        if !reg
            .member_grants
            .get(&env.workspace_id)
            .is_some_and(|grant| wpmmcc_protocol::member_can_view_org_project(grant, &env.asset_id))
        {
            return Err(scope_error());
        }
        self.check_workspace_auth(
            &reg,
            &env.workspace_id,
            Some(env.clone()),
            FadeAction::ProjectReadMeta,
            caller,
            false,
        )
        .map(|_| ())
    }

    pub(crate) fn search_visible_projects(
        &self, caller: &CallerContext, project_dir: Option<&Path>, query: &str,
    ) -> Result<(Option<String>, Vec<wpmmcc_protocol::SearchHit>), CommandError> {
        let projects = self.visible_projects(caller)?;
        let scoped_id = if let Some(dir) = project_dir {
            let root = crate::sandbox::find_project_root(dir)
                .and_then(|path| path.canonicalize().ok()).ok_or_else(scope_error)?;
            let id = crate::load_project(&root)?.project_id;
            if !projects.iter().any(|p| p.project_id == id && root_key(&p.root_path).as_ref() == Some(&root)) {
                return Err(scope_error());
            }
            Some(id)
        } else {
            None
        };
        let mut hits = Vec::new();
        for p in projects {
            if scoped_id.as_ref().is_some_and(|id| id != &p.project_id) {
                continue;
            }
            hits.extend(self.index.search(Some(&p.project_id), query, 25 - hits.len()).map_err(pm_err_to_cmd_err)?);
            if hits.len() >= 25 {
                break;
            }
        }
        Ok((scoped_id, hits))
    }

    pub(crate) fn check_personal_destination(&self, dir: &Path) -> Result<(), CommandError> {
        let reg = self.load_fade_registry()?;
        if reg.active_workspace_id != PERSONAL_WORKSPACE_ID {
            return Err(scope_error());
        }
        if dir.to_string_lossy().trim().is_empty() {
            return Ok(());
        }
        let absolute = std::path::absolute(dir).map_err(|_| scope_error())?;
        let parent = absolute.ancestors().find(|p| p.exists()).ok_or_else(scope_error)?;
        let target = parent.canonicalize().map_err(|_| scope_error())?
            .join(absolute.strip_prefix(parent).map_err(|_| scope_error())?);
        let managed = self.fade_root_dir().join("workspaces");
        if target.components().any(|c| c == std::path::Component::ParentDir)
            || target.starts_with(managed.canonicalize().unwrap_or(managed))
            || self.project_claims(&reg)?.iter().any(|p| {
                p.envelope.workspace_type == FadeWorkspaceType::Organization
                    && root_key(&p.project_dir).is_some_and(|root| target.starts_with(&root) || root.starts_with(&target))
            })
        {
            return Err(scope_error());
        }
        Ok(())
    }

    // Only explicit creation/import or personal publish of an unclaimed local project may establish a new personal claim.
    pub(crate) fn claim_unclaimed_local_project_in_personal(
        &self,
        reg: &PersistedFadeRegistry,
        id: &str,
    ) -> Result<(), CommandError> {
        let project = self.index.get_project(id).map_err(pm_err_to_cmd_err)?.ok_or_else(scope_error)?;
        let root = root_key(&project.root_path).ok_or_else(scope_error)?;
        let managed = self.fade_root_dir().join("workspaces");
        if root.starts_with(managed.canonicalize().unwrap_or(managed))
            || self.quarantined_ids()?.contains(id)
        {
            return Err(scope_error());
        }
        let mut existing = false;
        for p in self.project_claims(reg)? {
            let same_root = root_key(&p.project_dir).as_ref() == Some(&root);
            if p.envelope.asset_id == id || same_root {
                if existing || !same_root || p.envelope.asset_id != id
                    || p.envelope.workspace_id != PERSONAL_WORKSPACE_ID || p.envelope.remote_only
                {
                    return Err(scope_error());
                }
                existing = true;
            }
        }
        if existing {
            return Ok(());
        }
        let mut part = self.load_workspace_partition(PERSONAL_WORKSPACE_ID)?;
        let now = Utc::now().to_rfc3339();
        part.projects.push(FadeProjectRecord {
            envelope: FadeAssetEnvelope {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Project,
                asset_id: id.into(),
                display_name: project.name,
                owner_id: "local_personal".into(),
                created_by: "local_personal".into(),
                policy_version: 1,
                host_id: None,
                remote_only: false,
                export_allowed: true,
                created_at: now.clone(),
                updated_at: now,
            },
            project_dir: project.root_path,
            source_app_id: None,
            source_version: None,
            channel_origin: None,
            channel_links: Vec::new(),
            channel_current_revision: None,
            channel_creation_source: None,
            channel_sync_error: None,
            status_override: None,
            status_override_by: None,
            status_override_at: None,
            status_override_reason: None,
        });
        self.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part)
    }

    pub(crate) fn register_personal_project(&self, id: &str) -> Result<(), CommandError> {
        let reg = self.load_fade_registry()?;
        if reg.active_workspace_id != PERSONAL_WORKSPACE_ID {
            return Err(scope_error());
        }
        self.claim_unclaimed_local_project_in_personal(&reg, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProfileConfig;

    #[tokio::test]
    async fn ownership_index_alone_cannot_expose_a_project_or_start_an_agent() {
        let home = std::env::temp_dir().join(format!("fade-scope-{}", Uuid::new_v4()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("ownership")));
        let root = home.join("order-hub");
        let ui = CallerContext::HumanUi;
        let created = bus.dispatch(&ui, None, CommandRequest::ProjectInit {
            dir: root.to_string_lossy().into_owned(),
            name: "order-hub".into(),
            profile: ProjectProfile::Web,
            overwrite: false,
        }).await;
        assert!(created.ok, "{:?}", created.error);
        let id = created.project_id.unwrap();
        let agent = CallerContext::AgentMcp {
            session_project_id: Some(id.clone()),
            session_id: "scope-test".into(),
        };
        let brief = || CommandRequest::BriefGet {
            include_standards: false,
            include_open_issues: false,
            include_associated_resources: false,
        };
        assert_eq!(bus.visible_projects(&ui).unwrap().len(), 1);
        assert!(bus.require_agent_project(&agent, Some(&root)).is_ok());
        let mut part = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        let original = part.projects[0].clone();
        part.projects.push(original.clone());
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part).unwrap();
        assert!(bus.visible_projects(&ui).unwrap().is_empty());
        part.projects.clear();
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part).unwrap();
        assert!(bus.index.get_project(&id).unwrap().is_some());
        let listed = bus.dispatch(&ui, None, CommandRequest::ProjectList).await;
        assert_eq!(listed.data.unwrap()["projects"], json!([]));
        let search = bus.dispatch(&ui, None, CommandRequest::ProjectSearch { query: "order".into() }).await;
        assert_eq!(search.data.unwrap()["hits"], json!([]));
        assert!(bus.search_visible_projects(&ui, Some(&root), "order").is_err());
        let denied = bus.dispatch(&agent, Some(&root), brief()).await;
        assert_eq!(denied.error.unwrap().code, ErrorCode::AuthScopeViolation);
        let migrate = || CommandRequest::FadeLegacyMigrate {
            action: "migrate".into(), migration_id: None,
        };
        let report = bus.dispatch(&ui, None, migrate()).await.data.unwrap();
        assert_eq!(report["report"]["quarantined_ambiguous_ids"], json!([id]));
        let again = bus.dispatch(&ui, None, migrate()).await.data.unwrap();
        assert_eq!(again["report"]["idempotent_rerun"], true);
        part.projects.push(original);
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part).unwrap();
        assert!(bus.visible_projects(&ui).unwrap().is_empty());
        assert!(root.join("wpmmcc.json").is_file());
        drop(bus);
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn check_personal_destination_handles_blank_paths_by_workspace_scope() {
        let home = std::env::temp_dir().join(format!("fade-dest-{}", Uuid::new_v4()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("dest")));

        assert!(bus.check_personal_destination(Path::new("")).is_ok());
        assert!(bus.check_personal_destination(Path::new("   ")).is_ok());

        let mut reg = bus.load_fade_registry().unwrap();
        reg.active_workspace_id = "org_ws_test".into();
        bus.save_fade_registry(&reg).unwrap();

        let err_empty = bus.check_personal_destination(Path::new("")).unwrap_err();
        assert_eq!(err_empty.code, ErrorCode::AuthScopeViolation);
        let err_blank = bus.check_personal_destination(Path::new("   ")).unwrap_err();
        assert_eq!(err_blank.code, ErrorCode::AuthScopeViolation);

        drop(bus);
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn b11_reg_02_personal_claims_init_smart_init_and_unclaimed_publish() {
        let home = std::env::temp_dir().join(format!("fade-b11-reg-02-{}", Uuid::new_v4()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new_test_unlocked(ProfileConfig::resolve_with_home(&home, Some("reg02")));
        let ui = CallerContext::HumanUi;

        // 1. ProjectInit in personal claims into fade/workspaces/personal/workspace.json
        let p1 = home.join("init-proj");
        let r1 = bus
            .dispatch(
                &ui,
                None,
                CommandRequest::ProjectInit {
                    dir: p1.to_string_lossy().into_owned(),
                    name: "InitProj".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(r1.ok, "{:?}", r1.error);
        let pid1 = r1.project_id.unwrap();
        assert!(
            bus.load_workspace_partition(PERSONAL_WORKSPACE_ID)
                .unwrap()
                .projects
                .iter()
                .any(|p| p.envelope.asset_id == pid1)
        );

        // 2. ProjectSmartInit in personal claims into fade/workspaces/personal/workspace.json
        let p2 = home.join("smart-proj");
        let r2 = bus
            .dispatch(
                &ui,
                None,
                CommandRequest::ProjectSmartInit {
                    dir: p2.to_string_lossy().into_owned(),
                    input: wpmmcc_protocol::ContainerSynthesisInput {
                        project_name: "SmartProj".into(),
                        profile: ProjectProfile::Web,
                        archetype: None,
                        capabilities: vec![],
                        scan_dir: None,
                        runtime_preference: None,
                        include_compose: Some(false),
                    },
                    overwrite: false,
                },
            )
            .await;
        assert!(r2.ok, "{:?}", r2.error);
        let pid2 = r2.project_id.unwrap();
        assert!(
            bus.load_workspace_partition(PERSONAL_WORKSPACE_ID)
                .unwrap()
                .projects
                .iter()
                .any(|p| p.envelope.asset_id == pid2)
        );

        // 3. Unclaimed local project in index.sqlite -> FadeProjectPublishRelease(personal) auto-claims & succeeds
        let mut part = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        part.projects.retain(|p| p.envelope.asset_id != pid1);
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part).unwrap();
        let pub_ok = bus
            .dispatch(
                &ui,
                None,
                CommandRequest::FadeProjectPublishRelease {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    project_id: pid1.clone(),
                    app_id: None,
                    app_name: "Init App".into(),
                    version: "1.0.0".into(),
                    default_port: 18080,
                    license_spdx: Some("MIT".into()),
                    license: Some("MIT".into()),
                    build_target: None,
                    notes: None,
                },
            )
            .await;
        assert!(pub_ok.ok, "unclaimed personal publish failed: {:?}", pub_ok.error);
        assert!(
            bus.load_workspace_partition(PERSONAL_WORKSPACE_ID)
                .unwrap()
                .projects
                .iter()
                .any(|p| p.envelope.asset_id == pid1)
        );

        // 4. Org-claimed project still fails personal publish with AuthScopeViolation
        let org_ws = "org_demo_inst_demo";
        let mut reg = bus.load_fade_registry().unwrap();
        reg.workspaces.push(FadeWorkspace {
            workspace_id: org_ws.into(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org Demo".into(),
            organization_id: Some("org_demo".into()),
            org_instance_id: Some("inst_demo".into()),
            org_server_url: Some("http://127.0.0.1:9".into()),
            department_id: None,
            active_member_id: Some("mem_1".into()),
            active_member_login: Some("owner@demo.test".into()),
            active_role_id: Some("owner".into()),
            active_role_name: Some("Owner".into()),
            device_id: reg.device_id.clone(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::Active,
            offline_allowed: false,
            offline_lease_expires_at: None,
            policy_version: 1,
            updated_at: Utc::now().to_rfc3339(),
        });
        bus.save_fade_registry(&reg).unwrap();
        let mut org_part = bus.load_workspace_partition(org_ws).unwrap();
        let mut claimed = bus
            .load_workspace_partition(PERSONAL_WORKSPACE_ID)
            .unwrap()
            .projects
            .into_iter()
            .find(|p| p.envelope.asset_id == pid2)
            .unwrap();
        claimed.envelope.workspace_id = org_ws.into();
        claimed.envelope.workspace_type = FadeWorkspaceType::Organization;
        claimed.envelope.organization_id = Some("org_demo".into());
        org_part.projects.push(claimed);
        bus.save_workspace_partition(org_ws, &org_part).unwrap();
        let mut p_part = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        p_part.projects.retain(|p| p.envelope.asset_id != pid2);
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &p_part).unwrap();

        let pub_denied = bus
            .dispatch(
                &ui,
                None,
                CommandRequest::FadeProjectPublishRelease {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    project_id: pid2,
                    app_id: None,
                    app_name: "Org App".into(),
                    version: "1.0.0".into(),
                    default_port: 18081,
                    license_spdx: Some("MIT".into()),
                    license: Some("MIT".into()),
                    build_target: None,
                    notes: None,
                },
            )
            .await;
        assert!(!pub_denied.ok);
        assert_eq!(pub_denied.error.unwrap().code, ErrorCode::AuthScopeViolation);

        drop(bus);
        let _ = fs::remove_dir_all(home);
    }
}
