export interface OssDelegatedTaskReceiptDto {
  task_id?: string | null;
  assigned_agent_id?: string | null;
  status?: string | null;
}

export interface OssInstallReceiptDto {
  installed?: boolean | null;
  repo_name?: string | null;
  git_url?: string | null;
  container_id?: string | null;
  deployed_image?: string | null;
  host_port?: number | null;
  health_path?: string | null;
  access_url?: string | null;
  application_id?: string | null;
  deployment_id?: string | null;
  delegated_task?: OssDelegatedTaskReceiptDto | null;
  receipt_kind?: string | null;
  project_created?: boolean | null;
}

export interface NormalizedOssInstallReceipt {
  installed: boolean;
  repoName: string;
  gitUrl: string;
  containerId: string | null;
  deployedImage: string | null;
  hostPort: number | null;
  accessUrl: string | null;
  delegatedTask: {
    taskId: string | null;
    assignedAgentId: string | null;
    status: string | null;
  } | null;
  receiptKind: "environment_installed" | "agent_delegation" | "container_bound_only";
}

function optionalString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

function optionalNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** Normalize the oss_repo_install response without treating it as project creation. */
export function normalizeOssInstallReceipt(raw: unknown): NormalizedOssInstallReceipt {
  const data = raw && typeof raw === "object" ? (raw as OssInstallReceiptDto) : {};
  const taskRaw =
    data.delegated_task && typeof data.delegated_task === "object"
      ? data.delegated_task
      : null;
  const delegatedTask = taskRaw
    ? {
        taskId: optionalString(taskRaw.task_id),
        assignedAgentId: optionalString(taskRaw.assigned_agent_id),
        status: optionalString(taskRaw.status),
      }
    : null;
  const installed = data.installed === true;
  const receiptKind: NormalizedOssInstallReceipt["receiptKind"] = installed
    ? "environment_installed"
    : delegatedTask
      ? "agent_delegation"
      : "container_bound_only";
  return {
    installed,
    repoName: optionalString(data.repo_name) ?? "",
    gitUrl: optionalString(data.git_url) ?? "",
    containerId: optionalString(data.container_id),
    deployedImage: optionalString(data.deployed_image),
    hostPort: optionalNumber(data.host_port),
    accessUrl: optionalString(data.access_url),
    delegatedTask,
    receiptKind,
  };
}
