"""Persistence, input safety, project isolation and retrieval tests."""
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from memory_store import MemoryErrorSafe, MemoryStore


class MemoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "nested" / "memory.sqlite3"
        self.store = MemoryStore(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def test_create_get_persistent_across_restart(self):
        saved = self.store.remember("lunex-remote", "M18", "A project decision", tags=["accepted"],
                                    source="docs/INTELLIGENCE_ENGINE.md")
        reopened = MemoryStore(self.path)
        self.assertEqual(reopened.get("lunex-remote", saved["id"])["body"], "A project decision")
        self.assertEqual(reopened.stats("lunex-remote")["active"], 1)

    def test_repeated_record_deduplicates(self):
        first = self.store.remember("lunex-remote", "Title", "Content")
        second = self.store.remember("lunex-remote", "Title", "Content")
        self.assertTrue(second["deduplicated"])
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(self.store.stats("lunex-remote")["active"], 1)

    def test_projects_isolate_all_read_paths(self):
        secret = self.store.remember("project-one", "Decision", "Private project note", tags=["private"])
        self.store.remember("project-two", "Other", "Public note")
        self.assertIsNone(self.store.get("project-two", secret["id"]))
        self.assertEqual(len(self.store.list("project-two")), 1)
        self.assertFalse(self.store.search("project-two", "Private"))
        self.assertEqual(self.store.stats("project-two")["active"], 1)
        self.assertFalse(self.store.archive("project-two", secret["id"]))
        self.assertIsNotNone(self.store.get("project-one", secret["id"]))

    def test_substring_search_escaped(self):
        self.store.remember("proj", "A_100%", "contains special wildcard")
        self.store.remember("proj", "Other", "No marker")
        self.assertEqual(len(self.store.search("proj", "A_100%")), 1)
        self.assertEqual(len(self.store.search("proj", "%")), 1)
        self.assertEqual(len(self.store.search("proj", "_")), 1)

    def test_archive_soft_delete_and_recreate(self):
        first = self.store.remember("proj", "Design", "one")
        self.assertTrue(self.store.archive("proj", first["id"]))
        self.assertFalse(self.store.archive("proj", first["id"]))
        self.assertIsNone(self.store.get("proj", first["id"]))
        second = self.store.remember("proj", "Design", "one")
        self.assertNotEqual(first["id"], second["id"])

    def test_strict_inputs(self):
        invalid = ["", "A", "not/valid", "../etc", "a" * 80, "UPPER", "a\\windows"]
        for project in invalid:
            with self.subTest(project=project), self.assertRaises(MemoryErrorSafe):
                self.store.list(project)
        with self.assertRaises(MemoryErrorSafe):
            self.store.remember("proj", "title", "x" * 24_001)
        with self.assertRaises(MemoryErrorSafe):
            self.store.remember("proj", "title", "body", tags=["invalid TAG"])
        with self.assertRaises(MemoryErrorSafe):
            self.store.remember("proj", "title", "body", tags=["same", "same"])
        with self.assertRaises(MemoryErrorSafe):
            self.store.search("proj", "x" * 151)
        with self.assertRaises(MemoryErrorSafe):
            self.store.list("proj", limit=10_000)

    def test_pagination(self):
        for number in range(5):
            self.store.remember("proj", "title " + str(number), "body " + str(number))
        first = self.store.list("proj", limit=2)
        second = self.store.list("proj", limit=2, cursor=(first[-1]["updated_at"], first[-1]["id"]))
        self.assertEqual(len(second), 2)
        self.assertFalse(set(x["id"] for x in first) & set(x["id"] for x in second))

    def test_concurrent_idempotency(self):
        def remember(_):
            return self.store.remember("proj", "Identical", "Decision")
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(remember, range(16)))
        self.assertEqual(len({x["id"] for x in result}), 1)
        self.assertEqual(self.store.stats("proj")["active"], 1)

    def test_storage_schema_version_refusal(self):
        with sqlite3.connect(str(self.path)) as db:
            db.execute("UPDATE meta SET value='999' WHERE key='schema_version'")
        with self.assertRaises(MemoryErrorSafe):
            MemoryStore(self.path)


if __name__ == "__main__":
    unittest.main()
