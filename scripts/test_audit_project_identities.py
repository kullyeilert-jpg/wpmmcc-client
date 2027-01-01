from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("audit-project-identities.py")


class IdentityAuditTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "index.sqlite"
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("CREATE TABLE projects (project_id TEXT PRIMARY KEY, root_path TEXT UNIQUE)")

    def write_json(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    def write_workspace(self, workspaces):
        rows = []
        for n, (workspace, projects) in enumerate(workspaces.items()):
            kind = "personal" if workspace == "personal" else "organization"
            org = None if workspace == "personal" else f"org_{workspace}"
            envelope = {"workspace_id": workspace, "workspace_type": kind, "organization_id": org}
            rows.append(envelope)
            records = [
                {"envelope": {**envelope, "asset_type": "project", "asset_id": i}, "project_dir": p}
                for i, p in projects
            ]
            self.write_json(
                f"fade/workspaces/{workspace}/partition_state.json",
                {"schema_version": n % 2 + 1, "projects": records},
            )
        self.write_json(
            "fade/workspaces_registry.json",
            {"schema_version": 1, "workspaces": rows, "org_tokens": {"old": "synthetic-token"}},
        )

    def index(self, *rows):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executemany("INSERT INTO projects VALUES (?, ?)", rows)

    def audit(self):
        before = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), str(self.root)],
            capture_output=True, text=True, check=False,
        )
        after = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertNotIn("synthetic-token", result.stdout + result.stderr)
        self.assertNotIn("/fixture/", result.stdout + result.stderr)
        return result

    def test_local_index_and_channel_metadata_need_no_migration(self):
        self.write_workspace({
            "personal": [("local_a", "/fixture/personal"), ("local_copy", "/fixture/copy")],
            "channel": [("remote_a", "/fixture/cache")],
        })
        self.index(("local_a", "/fixture/personal"), ("local_copy", "/fixture/copy"))
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"workspace_count": 2, "index_count": 2, "findings": []})

    def test_collision_and_unmatched_index_are_reported_without_paths_or_ids(self):
        self.write_workspace({
            "personal": [("same_id", "/fixture/personal"), ("unindexed", "/fixture/copy")],
            "channel": [("same_id", "/fixture/a")],
            "other": [("other_id", "/fixture/a/.")],
        })
        self.write_json(
            "fade/legacy_migrations/latest_migration.json",
            {"quarantined_ambiguous_ids": ["same_id"]},
        )
        self.index(("same_id", "/fixture/wrong"), ("orphan", "/fixture/orphan"))
        result = self.audit()
        self.assertEqual(result.returncode, 1, result.stderr)
        findings = {finding["code"]: finding for finding in json.loads(result.stdout)["findings"]}
        self.assertEqual(set(findings), {
            "duplicate_project_id", "duplicate_project_path", "index_path_mismatch",
            "index_without_claim", "legacy_quarantined_id", "unindexed_personal_claim",
        })
        self.assertEqual(findings["duplicate_project_id"]["claims"], [
            {"workspace": 1, "project": 1}, {"workspace": 2, "project": 1},
        ])
        self.assertNotIn("same_id", result.stdout)

    def test_uncheckpointed_backup_is_not_silently_read(self):
        self.write_workspace({"personal": []})
        (self.root / "index.sqlite-wal").write_bytes(b"fixture WAL")
        result = self.audit()
        self.assertEqual(result.returncode, 2)
        self.assertIn("checkpointing", result.stderr)

    def test_symlink_metadata_is_rejected(self):
        self.write_workspace({"personal": []})
        (self.root / "index.sqlite-journal").symlink_to(self.db)
        result = self.audit()
        self.assertEqual(result.returncode, 2)
        self.assertIn("symlink", result.stderr)


if __name__ == "__main__":
    unittest.main()
