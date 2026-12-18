"""Unit tests for the TOCTOU-resistant WorkspaceSandbox."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from taintgate import SecurityRefusal, WorkspaceSandbox


class SandboxTests(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.sandbox = WorkspaceSandbox(Path(area.name) / "ws")
        self.sandbox.prepare()

    def test_path_and_sensitive_filename_denials(self):
        bad_cases = [
            ("read_text", {"path": "../outside.txt"}),
            ("read_text", {"path": "input/.hidden.txt"}),
            ("read_text", {"path": "input/my_api_key.txt"}),
            ("read_text", {"path": "input/password.json"}),
            ("read_text", {"path": "input/CON.txt"}),
            ("read_text", {"path": "input/binary.exe"}),
            ("create_text", {"path": "input/write-denied.txt", "text": "no"}),
            ("delete_text", {"path": "input/nope.txt"}),
        ]
        for tool, args in bad_cases:
            with self.subTest(tool=tool, args=args):
                with self.assertRaises(SecurityRefusal):
                    self.sandbox.validate(tool, args)

    def test_exclusive_create_move_read_and_trash_recycle(self):
        fp = self.sandbox.fingerprint("create_text", {"path": "artifacts/note.md", "text": "v1"})
        created = self.sandbox.execute("create_text", {"path": "artifacts/note.md", "text": "v1"}, fp, "op1")
        self.assertEqual(created["artifact"]["name"], "artifacts/note.md")
        self.assertEqual(created["artifact"]["bytes"], 2)

        # Overwrite is forbidden by design.
        with self.assertRaises(SecurityRefusal):
            self.sandbox.fingerprint("create_text", {"path": "artifacts/note.md", "text": "v2"})

        move_fp = self.sandbox.fingerprint("move_text", {"path": "artifacts/note.md", "destination": "artifacts/final.md"})
        moved = self.sandbox.execute(
            "move_text",
            {"path": "artifacts/note.md", "destination": "artifacts/final.md"},
            move_fp,
            "op2",
        )
        self.assertEqual(moved["artifact"]["name"], "artifacts/final.md")
        self.assertFalse((self.sandbox.root / "artifacts" / "note.md").exists())

        del_fp = self.sandbox.fingerprint("delete_text", {"path": "artifacts/final.md"})
        recycled = self.sandbox.execute("delete_text", {"path": "artifacts/final.md"}, del_fp, "op3")
        self.assertEqual(recycled["recycled"], "op3.md")
        self.assertTrue((self.sandbox.root / ".trash" / "op3.md").is_file())

    def test_toctou_modification_between_fingerprint_and_execute_is_refused(self):
        target = self.sandbox.root / "input" / "doc.txt"
        target.write_text("original content", encoding="utf-8")
        fp = self.sandbox.fingerprint("read_text", {"path": "input/doc.txt"})
        # Mutate the file after approval fingerprint capture.
        target.write_text("tampered content with extra bytes", encoding="utf-8")
        with self.assertRaises(SecurityRefusal) as ctx:
            self.sandbox.execute("read_text", {"path": "input/doc.txt"}, fp, "op-toctou")
        self.assertEqual(ctx.exception.code, "workspace_target_changed")


if __name__ == "__main__":
    unittest.main()
