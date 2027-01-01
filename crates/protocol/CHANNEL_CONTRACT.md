# 频道协议（官网、频道服务、客户端）

三个仓库只通过本文件和 `src/channel.rs` 约定频道相关的行为。文件随 `protocol` crate 同步到
`wpmmcc-portal/vendor` 和 `wpmmcc-channel/vendor`，只能在 `wpmmcc-client` 修改。

## 角色

| 名称 | 含义 |
|---|---|
| 频道实例 | 一台自建的频道服务，编号为 `org_instance_id`。一台只服务一个频道 |
| 授权持有人 | 当前管理该实例授权的官网账号。负责授权续费、节点管理和公开资料；不会因此成为频道内的成员或管理员 |
| 频道成员 | 频道服务里的账号，有自己的用户名和密码。权限只由频道服务决定 |
| 官网账号 | 官网上的账号。可以申请加入频道，也可以绑定已有的频道成员账号 |

## 信任关系

- 频道服务只信任运维配置的签发公钥（`WPMMCC_CHANNEL_LICENSE_PUBKEY_B64`），也就是官网签发授权的公钥。
- 官网只信任该实例激活授权时登记的公钥。没有登记就拒绝，不接受消息自带的公钥。
- 每种消息的签名内容是 `DOMAIN + "\n" + payload`。`payload` 原样传输，验签后再解析。
- 双方不交换密码，也不接受对方的会话令牌。官网从不主动访问频道地址。

| 消息 | 方向 | 签名方 | 有效期 | 使用次数 |
|---|---|---|---|---|
| `ChannelSsoGrant` | 官网 → 频道 | 官网 | 5 分钟 | 一次，由频道记录 |
| `ChannelBindChallenge` | 官网 → 频道 | 官网 | 10 分钟 | 一次，由官网核销 |
| `ChannelBindProof` | 频道 → 官网 | 频道实例 | 10 分钟 | 随对应的绑定请求核销 |
| `ChannelProfileSnapshot` | 官网 → 频道 | 官网 | 5 分钟 | 回显请求随机数 |
| `ChannelSyncRequest` | 频道 → 官网 | 频道实例（已登记节点时另附节点签名） | 5 分钟 | 随机数防重放（10 分钟） |
| `ChannelSyncResponse` | 官网 → 频道 | 官网 | 5 分钟 | 回显请求随机数 |

### 跨端关联号

跨端 HTTP 请求携带 `X-Wpmmcc-Trace: tr_<32 位十六进制>`，同步请求与响应亦可携带可选 `trace_id`。关联号仅用于诊断与审计检索，不用于鉴权。

## 流程

### 开通频道

1. 负责人在官网购买实例授权，再填写频道资料。没有有效授权时返回 402。
2. 频道服务启动后激活授权，官网登记实例公钥。
3. 资料已公开、授权有效、频道服务至少向官网拉取过一次资料，三项都满足时频道才出现在官网频道列表。

### 同步资料

频道服务用自己的授权调用 `POST /v1/channels/profile-snapshot` 拉取资料，约每分钟一次，管理员也可以手动刷新。
频道服务拒绝比本地版本号更旧的资料。断网时继续显示上一次的资料。

### 同步控制面（`POST /v1/channels/sync`）

官网从不主动连接频道，双方不交换密码或会话。频道服务每 60 秒（以及审批、撤销、委托变更后）向官网 `POST /v1/channels/sync` 发送 `ChannelSyncHttpReq`（包含实例密钥签名的 `ChannelSyncRequest`；登记节点后同时携带节点密钥签名 `node_signature_b64`）。

- 单批最多携带 20 条事件与 20 条命令；官网响应正文控制在 24 KiB 内（硬上限 32 KiB），超限时置 `has_more = true`，频道立即拉取下一批。
- 官网命令（`ChannelSyncCommandKind`）：`application_submitted`、`application_withdrawn`、`delegated_decision`、`revoke_membership`、`holder_changed`、`license_updated`、`feedback_updated`。
- 频道事件（`ChannelSyncEventKind`）：`application_decided`、`binding_reported`、`binding_removed`、`membership_revoked`、`membership_suspended`、`membership_restored`、`delegation_changed`。
- 频道对每条命令按顺序在同一数据库事务内“执行 + 记入收件箱去重”；官网对每条事件按 `(org_instance_id, event_id)` 去重。频道仍不上报完整成员名单、项目、审计和角色权限。

### 申请加入与撤销

1. 用户用官网账号提交申请，附希望使用的用户名与说明；官网落库并下发 `application_submitted` 命令。
2. 频道内有 `MemberAndDeviceManage` 权限的成员在频道控制台或客户端频道菜单审批，并指定角色、部门与可选项目范围（不能经此路径授予 Owner 或 Admin，且非 Owner 不能授出自身没有的动作）。
3. 频道在批准事务中立即创建成员（或恢复曾被撤销的原成员并清空旧范围）并建立来源为 `application` 的官网绑定，再通过 `application_decided` 事件回报官网。
4. 申请人取得官网签发的 `BoundAccount` SSO 凭证，交给频道 `POST /v1/channel/auth/sso-exchange` 进入频道。频道收到旧版 `ApprovedApplication` 凭证且本地无绑定时返回 `CHANNEL_APPROVAL_REQUIRED`，不再在首次登录时自动创建成员。
5. 授权持有人仅在频道 Owner 显式开启代审委托（`delegation_changed`）时可在官网提交 `delegated_decision` / `revoke_membership` 命令，并由频道重新核对委托后执行；授权转让触发 `holder_changed` 并自动关闭代审委托。
6. 频道撤销成员时在单事务内停用成员、清会话、撤运行绑定与授权、下发设备撤权单、移除官网绑定并写入 `membership_revoked` 待上报事件；停用与启用成员同步上报 `membership_suspended` / `membership_restored`。

申请状态：`pending` → `approved` / `rejected` / `withdrawn`；`approved` → `revoking` → `revoked`（或直接 `approved` → `revoked`）；`rejected` / `withdrawn` / `revoked` 可重新申请（`version` 递增）。`revoking` 或 `revoked` 后官网立即停止签发登录凭证，但仅在收到频道确认事件后才标记为 `revoked`。

### 绑定已有频道账号

1. 用户在官网发起绑定，得到 `ChannelBindChallenge`。
2. 用户登录频道，核对页面显示的官网邮箱，再次输入频道密码，提交 `POST /v1/channel/auth/official-binding`。
3. 频道服务把 `ChannelBindProof` 交给官网 `POST /v1/channels/bindings/complete`，成功后保存本地绑定。
4. 任一方已有其他绑定时返回 409，不覆盖。同一对账号重复绑定视为成功。

绑定后，登录凭证带 `member_id`。频道服务要求本地绑定与它一致，否则返回 `CHANNEL_BINDING_MISMATCH`。
两边都可以单独解绑，解绑任一边后都不能再用绑定方式登录。

## 客户端命令

`channel.directory` 是公开分页查询，`channel.joined` 读取本人的申请和绑定。`channel.apply`、`channel.enter`、`channel.bind` 和 `channel.unbind` 仅供桌面和 CLI 主动操作，均不向 MCP 开放。进入前核对用户看到的频道地址与官网签发结果，绑定操作仅向当前已连接的同一频道提交密码。`channel.unbind` 解除官网侧绑定，频道侧可在控制台单独解除。官网会话、签名票据和频道令牌不作为命令结果返回。

## 客户端频道工作区命令（dev5）

以下命令仅向桌面端/CLI 开放，不向 MCP 开放：

- 发布与修订：`fade_channel_project_publish`、`fade_channel_project_publications_list`、`fade_channel_project_publication_review`、`fade_channel_project_publication_withdraw`、`fade_channel_project_revisions`、`fade_channel_project_rollback`。频道项目只持有不可变已批准修订；提交产生 `pending_review` 发布单，需要 `project_publish_approve` 审核。基线过期返回 `REVISION_STALE` / `REVISION_CONFLICT`，旧修订可回滚为复用归档的新修订（`restored_from_revision`）。
- 工作副本与运行缓存：`fade_channel_working_copy_create`、`fade_channel_working_copy_rebase`、`fade_channel_project_runtime_sync`、`fade_channel_project_export`。工作副本仅存个人空间并带 `channel_origin` 元数据（含基线修订与 sha256）；`remote_only` 项目禁止工作副本、运行时缓存与导出。运行时缓存写入频道工作空间受管只读目录，不是导出；对外导出另行要求 `project_export` 动作、`export_allowed=true` 与成员 `export_authorized_project_ids` 白名单。
- 本地运行绑定：`fade_channel_runtime_binding_create`、`fade_channel_runtime_binding_verify`、`fade_channel_runtime_binding_stop`、`fade_channel_runtime_bindings_list`、`fade_channel_runtime_bindings_sweep`。只有当前已批准修订且未标记 `remote_only` 的频道项目可绑定个人空间本地容器；运行授权为签名租约（`SignedOrgRuntimeGrant`，有效期取实例许可证与 60 分钟较小值）。撤权、设备撤销、策略变更、租约到期或许可证受限时客户端必须自动停止容器并释放运行资源（不删除容器定义、镜像、卷和个人文件），并上报 `POST /v1/channel/runtime-bindings/{id}/release`。
- 频道管理代理：`fade_channel_admin_request` 仅在 core-bus 内注入频道 Bearer 令牌并严格校验 `/v1/channel/` 白名单路径（角色、策略、成员授权、资产、审计、发布审核、修订/回滚、运行绑定），不接受任意 URL 或令牌透传。

协议字段变化：

- `FadeWorkspace` 使用 `active_role_id` / `active_role_name`（兼容读取旧 `active_role`）；`FadeOrgMemberGrant` 使用 `role_id` / `role_name` / `effective_actions`（服务端计算，兼容旧 `role` 输入）。
- 自定义角色：`GET/POST /v1/channel/roles`、`PUT/DELETE /v1/channel/roles/{role_id}`；内置 6 角色不可修改/删除，删除使用中角色返回 `ROLE_IN_USE`。非 Owner 只能授予自身 `effective_actions` 子集，不能分配或修改 Owner；必须保留最后一个活跃 Owner。
- 频道策略新增 `project_create_requires_review`（默认 `true`）：开启时在频道内直接创建项目/模板实例化/应用转项目/导入需提交 `project-publications` 并审核；关闭时直接生效。本地发布始终审核。
- 应用类型新增 `workflow_app`（`FadeApplication.workflow_app_spec`），用于承载工作流触发的“工作流应用”。
- 项目状态命令 `project_status_set` / `project_status_clear` 与列表字段 `status`、`status_derived`、`status_override*`、`derived_reason`、`has_active_tasks`、`deployment_count`；有效状态优先采用手动覆盖，否则按活动/部署自动推导。

## 不在范围内

- 官网不代收频道的加入费用。“收费”和价格说明只用于展示。
- 频道服务不向官网上报成员名单、成员角色和频道内的数据。绑定时只上报成员编号和用户名。

## 修改规则

改消息字段时，新增字段须能被旧版本忽略，否则换新的 `DOMAIN` 版本号。
三个仓库的发布顺序是：先官网和频道服务，后客户端。
