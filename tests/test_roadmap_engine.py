"""Safety and idempotence tests for the documentation organizer."""
import json
import tempfile
import unittest
from pathlib import Path

from roadmap_engine import RoadmapError, context, organize, validate


ROADMAP = """# Sample roadmap

Keep this user text unchanged.

| Очередь | Этап | Приоритет | Состояние | Результат |
|---:|---|---|---|---|
| 0 | **M1: Setup** | P0 | complete | Installer |
| 1 | **M17: Context** | P0 | planned | Minimal routing |

Do not rewrite this paragraph.
"""


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        docs = self.root / "docs"
        (docs / "roadmap").mkdir(parents=True)
        (docs / "ROADMAP.md").write_text(ROADMAP)
        (docs / "SPEC.md").write_text("Relevant dependency details.\n")
        (docs / "UNRELATED.md").write_text("NEVER-LOAD-THIS-DOCUMENT\n")
        (self.root / "AGENTS.md").write_text("Rules: do not touch production.\n")
        self.catalog = {
            "version": 1,
            "stage_docs": {"M17": ["docs/SPEC.md"]},
            "tasks": [
                {"id": "M17.1", "stage": "M17", "title": "Build engine",
                 "status": "in_progress", "docs": ["docs/SPEC.md"],
                 "depends_on": [], "acceptance": ["Dry-run before writing"]},
                {"id": "M17.2", "stage": "M17", "title": "Route context",
                 "status": "planned", "docs": [],
                 "depends_on": ["M17.1"], "acceptance": ["Only linked files"]},
            ],
        }
        self.save_catalog()

    def tearDown(self):
        self.temp.cleanup()

    def save_catalog(self):
        (self.root / "docs/roadmap/catalog.json").write_text(json.dumps(self.catalog))

    def test_preview_does_not_write(self):
        preview = organize(self.root)
        self.assertEqual(preview["mode"], "dry-run")
        self.assertEqual(preview["stages"], 2)
        self.assertEqual(preview["tasks"], 2)
        self.assertFalse((self.root / "docs/stages").exists())
        self.assertEqual((self.root / "docs/ROADMAP.md").read_text(), ROADMAP)

    def test_apply_and_idempotency(self):
        first = organize(self.root, apply=True)
        self.assertGreater(len(first["changes"]), 0)
        self.assertTrue(validate(self.root)["valid"], validate(self.root))
        second = organize(self.root, apply=True)
        self.assertEqual(second["changes"], [])
        master = (self.root / "docs/ROADMAP.md").read_text()
        self.assertIn("Keep this user text unchanged.", master)
        self.assertIn("Do not rewrite this paragraph.", master)
        self.assertIn("stages/M17/INDEX.md", master)

    def test_task_specific_context(self):
        organize(self.root, apply=True)
        result = context(self.root, "M17.2", budget=1500)
        paths = [record["path"] for record in result["documents"]]
        self.assertEqual(paths[:4], [
            "AGENTS.md", "docs/stages/M17/tasks/M17.2.md",
            "docs/stages/M17/INDEX.md", "docs/stages/M17/tasks/M17.1.md",
        ])
        self.assertIn("docs/SPEC.md", paths)
        self.assertNotIn("docs/UNRELATED.md", paths)
        self.assertLessEqual(result["used_chars"], 1500)
        self.assertFalse("NEVER-LOAD" in json.dumps(result))
        pointers = context(self.root, "M17.2", content=False)
        self.assertTrue(all("text" not in entry for entry in pointers["documents"]))

    def test_modified_managed_file_refused(self):
        organize(self.root, apply=True)
        index = self.root / "docs/stages/M17/INDEX.md"
        index.write_text(index.read_text() + "untracked change\n")
        with self.assertRaises(RoadmapError):
            organize(self.root, apply=True)

    def test_modified_navigator_refused(self):
        organize(self.root, apply=True)
        master = self.root / "docs/ROADMAP.md"
        master.write_text(master.read_text().replace("Читайте только", "Изменено вручную: читайте только"))
        with self.assertRaises(RoadmapError):
            organize(self.root, apply=True)

    def test_unmanaged_collision_refused(self):
        path = self.root / "docs/stages/M17"
        path.mkdir(parents=True)
        (path / "INDEX.md").write_text("User-authored text")
        with self.assertRaises(RoadmapError):
            organize(self.root, apply=True)
        self.assertEqual((path / "INDEX.md").read_text(), "User-authored text")

    def test_path_escape_refused(self):
        self.catalog["tasks"][0]["docs"] = ["../outside.md"]
        self.save_catalog()
        with self.assertRaises(RoadmapError):
            organize(self.root)

    def test_symlink_refused(self):
        (self.root / "docs/SPEC.md").unlink()
        (self.root / "docs/SPEC.md").symlink_to(self.root / "AGENTS.md")
        with self.assertRaises(RoadmapError):
            organize(self.root)

    def test_cycle_refused(self):
        self.catalog["tasks"][0]["depends_on"] = ["M17.2"]
        self.save_catalog()
        with self.assertRaises(RoadmapError):
            organize(self.root)

    def test_duplicate_task_refused(self):
        self.catalog["tasks"].append(dict(self.catalog["tasks"][0]))
        self.save_catalog()
        with self.assertRaises(RoadmapError):
            organize(self.root)

    def test_missing_reference_reported(self):
        self.catalog["tasks"][0]["docs"] = ["docs/ABSENT.md"]
        self.save_catalog()
        report = organize(self.root)
        self.assertTrue(any("ABSENT" in warning for warning in report["warnings"]))

    def test_changed_source_updates_only_generated(self):
        organize(self.root, apply=True)
        path = self.root / "docs/ROADMAP.md"
        path.write_text(path.read_text().replace("Installer |", "Installer and tests |"))
        self.assertTrue(organize(self.root)["changes"])
        organize(self.root, apply=True)
        self.assertTrue(validate(self.root)["valid"])

    def test_unknown_task_and_budget(self):
        organize(self.root, apply=True)
        with self.assertRaises(RoadmapError):
            context(self.root, "M17.999")
        with self.assertRaises(RoadmapError):
            context(self.root, "M17.1", budget=999999)

    def test_root_roadmap_and_legacy_stage_id(self):
        (self.root / "docs/ROADMAP.md").unlink()
        (self.root / "ROADMAP.md").write_text(
            "# Root roadmap\n\n"
            "| Очередь | Этап | Приоритет | Состояние | Результат |\n"
            "|---|---|---|---|---|\n"
            "| 0 | **WP-25: Legacy project** | P0 | planned | Existing project docs |\n"
        )
        self.catalog = {"version": 1, "stage_docs": {}, "tasks": [
            {"id": "WP-25.1", "stage": "WP-25", "title": "Port the old task",
             "status": "planned", "docs": [], "depends_on": [], "acceptance": []}
        ]}
        self.save_catalog()
        report = organize(self.root, apply=True)
        self.assertEqual(report["tasks"], 1)
        self.assertTrue(validate(self.root)["valid"])
        self.assertIn("docs/stages/WP-25/INDEX.md", (self.root / "ROADMAP.md").read_text())

    def test_broken_relative_markdown_link(self):
        self.catalog["tasks"][0]["docs"] = ["docs/SPEC.md"]
        self.save_catalog()
        path = self.root / "docs/SPEC.md"
        path.write_text("Read [missing](not-there.md)\n")
        preview = organize(self.root)
        self.assertTrue(any("Broken link" in x for x in preview["warnings"]))

    def test_summary_link_rebased(self):
        path = self.root / "docs/ROADMAP.md"
        path.write_text(path.read_text().replace("| Installer |", "| [Spec](SPEC.md) |"))
        organize(self.root, apply=True)
        stage = (self.root / "docs/stages/M1/INDEX.md").read_text()
        self.assertIn("../../SPEC.md", stage)
        self.assertTrue(validate(self.root)["valid"])

    def test_auto_import_tasks_json(self):
        (self.root / "docs/roadmap/catalog.json").unlink()
        (self.root / "tasks.json").write_text(json.dumps({"tasks": [
            {"id": "M17.4", "name": "Imported from task file", "status": "planned"},
            {"id": "OTHER-1", "name": "Different numbering, ignored without stage adapter"},
        ]}))
        result = organize(self.root, apply=True)
        self.assertEqual(result["tasks"], 1)
        self.assertTrue((self.root / "docs/stages/M17/tasks/M17.4.md").exists())


if __name__ == "__main__":
    unittest.main()
