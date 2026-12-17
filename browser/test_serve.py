import json
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing

from serve import build, page


class CatalogTest(unittest.TestCase):
    def test_pagination_and_versions(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            db = root / "view.sqlite"
            entries = [{"composed_path": f"/电影/{i}"} for i in range(101)]
            (root / "entries.jsonl").write_text("".join(json.dumps(e)+"\n" for e in entries))
            (root / "versions.jsonl").write_text(json.dumps({"path": "/电影/0", "versions": [1, 2]}))
            build(root, db)
            with closing(sqlite3.connect(db.as_uri()+"?mode=ro", uri=True)) as conn:
                self.assertEqual(page(conn, "/", 0, False, ""), [("/电影", 1)])
                self.assertEqual(len(page(conn, "/电影", 100, False, "")), 1)
                self.assertEqual(len(page(conn, "/电影/0", 0, True, "")), 2)
                self.assertEqual(len(page(conn, "/", 0, False, "/电影/100")), 1)
            with self.assertRaises(FileExistsError):
                build(root, db)
