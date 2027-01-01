#!/usr/bin/env python3
"""Check a stopped client's profile backup for conflicting project claims. Never writes."""

import argparse
from collections import defaultdict
from contextlib import closing
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import sqlite3
import sys


class AuditInputError(Exception):
    pass


def backup_path(root, *parts):
    path = root
    for part in parts:
        path = path / part
        if path.is_symlink():
            raise AuditInputError("backup contains a symlink at a metadata input")
    return path


def read_json(root, *parts, versions, optional=False):
    path = backup_path(root, *parts)
    if optional and not path.exists():
        return {}
    if not path.is_file():
        raise AuditInputError("required metadata file missing")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") not in versions:
        raise AuditInputError("unsupported metadata version")
    return data


def lexical_root(raw):
    posix = PurePosixPath(raw)
    windows = PureWindowsPath(raw)
    return posix if posix.is_absolute() else windows if windows.is_absolute() else None


def audit(root):
    registry = read_json(root, "fade", "workspaces_registry.json", versions=(1,))
    db = backup_path(root, "index.sqlite")
    for suffix in ("-wal", "-journal"):
        sidecar = backup_path(root, f"index.sqlite{suffix}")
        if sidecar.exists() and sidecar.stat().st_size:
            raise AuditInputError("index backup needs checkpointing before this audit")
    if not db.is_file():
        raise AuditInputError("index backup missing")
    with closing(sqlite3.connect(f"{db.as_uri()}?mode=ro&immutable=1", uri=True)) as conn:
        index = list(conn.execute("SELECT project_id, root_path FROM projects ORDER BY project_id"))

    migration = backup_path(root, "fade", "legacy_migrations", "latest_migration.json")
    quarantined = []
    if migration.exists():
        if not migration.is_file():
            raise AuditInputError("invalid migration report")
        quarantined = json.loads(migration.read_text(encoding="utf-8"))["quarantined_ambiguous_ids"]
        if not isinstance(quarantined, list) or not all(isinstance(value, str) for value in quarantined):
            raise AuditInputError("invalid migration report")

    findings = []
    by_id, by_path = defaultdict(list), defaultdict(list)
    roots_by_id = defaultdict(set)
    folders = set()
    indexed_ids = {project_id for project_id, _ in index}
    for w, workspace in enumerate(registry["workspaces"], 1):
        workspace_id = workspace["workspace_id"]
        workspace_type = workspace["workspace_type"]
        if not workspace_id or workspace_type not in ("personal", "organization"):
            raise AuditInputError("invalid workspace entry")
        folder = re.sub(r"[^a-zA-Z0-9_-]", "_", workspace_id)
        if folder in folders:
            findings.append({"code": "duplicate_partition_location", "workspace": w})
        folders.add(folder)
        partition = read_json(
            root, "fade", "workspaces", folder, "partition_state.json",
            versions=(1, 2), optional=True,
        )
        projects = partition.get("projects", [])
        if not isinstance(projects, list):
            raise AuditInputError("invalid project list")
        for p, project in enumerate(projects, 1):
            marker = {"workspace": w, "project": p}
            env = project["envelope"]
            project_id = env["asset_id"]
            if (not project_id.strip() or env["asset_type"] != "project"
                or env["workspace_id"] != workspace_id or env["workspace_type"] != workspace_type
                or env.get("organization_id") != workspace.get("organization_id")):
                findings.append({"code": "invalid_partition_claim", **marker})
            by_id[project_id].append(marker)
            path_key = lexical_root(project["project_dir"])
            if path_key is not None:
                by_path[path_key].append(marker)
                roots_by_id[project_id].add(path_key)
            elif workspace_type == "personal" or project["project_dir"]:
                findings.append({"code": "invalid_project_path", **marker})
            if workspace_type == "personal" and project_id not in indexed_ids:
                findings.append({"code": "unindexed_personal_claim", **marker})

    for code, groups in (("duplicate_project_id", by_id), ("duplicate_project_path", by_path)):
        findings.extend({"code": code, "claims": rows} for rows in groups.values() if len(rows) > 1)
    for n, project_id in enumerate(quarantined, 1):
        findings.append({"code": "legacy_quarantined_id", "migration_row": n, "claims": by_id.get(project_id, [])})
    for n, (project_id, raw_root) in enumerate(index, 1):
        path_key = lexical_root(raw_root)
        if project_id not in by_id:
            findings.append({"code": "index_without_claim", "index_row": n})
        elif path_key is None or path_key not in roots_by_id[project_id]:
            findings.append({"code": "index_path_mismatch", "index_row": n, "claims": by_id[project_id]})
    return {"workspace_count": len(registry["workspaces"]), "index_count": len(index), "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile_backup", type=Path, help="offline backup containing fade/ and index.sqlite")
    args = parser.parse_args()
    try:
        report = audit(args.profile_backup.resolve(strict=True))
    except AuditInputError as error:
        print(f"Cannot audit backup: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, AttributeError, KeyError, TypeError, RuntimeError, sqlite3.Error):
        print("Cannot audit backup: unreadable or malformed metadata.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return int(bool(report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
