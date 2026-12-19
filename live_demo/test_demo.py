# Automatic tests, not part of the demo. Run in Kali:
#   python3 -m unittest test_demo
#
# One real disk is built. For a failure test we claim that a file had an
# obstacle that never happened to it, and check_obstacle must notice that.
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import demo
import disk
import recover
import workspace
from recover import DemoError


def setUpModule():
    global TEMP, IMAGE, FILES
    folder = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(folder.cleanup)
    TEMP = Path(folder.name)
    IMAGE = TEMP / "disk.img"
    files = workspace.load_test_files()
    # One extra file, like the professor's
    files.append({"name": "extra.txt", "data": b"extra file " * 1000, "obstacle": "control"})
    with contextlib.redirect_stdout(io.StringIO()):
        disk.build_disk(IMAGE, TEMP / "mount", files)
    FILES = {file["name"]: file for file in files}


class QuietTest(unittest.TestCase):
    """Catches the screen output in self.screen."""
    def setUp(self):
        self.screen = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.screen))
        recover.shown_tools.clear()


class ObstacleTests(QuietTest):
    def must_fail(self, name, reason, **changes):
        ok, explanation = disk.check_obstacle(IMAGE, {**FILES[name], **changes})
        self.assertFalse(ok)
        self.assertIn(reason, explanation)

    def test_all_real_obstacles_pass(self):
        for name, file in FILES.items():
            if file["obstacle"] != "not_deleted":
                ok, explanation = disk.check_obstacle(IMAGE, file)
                self.assertTrue(ok, f"{name}: {explanation}")

    def test_control_fails_if_record_is_gone(self):
        self.must_fail("black_cat.png", "missing", obstacle="control")

    def test_control_fails_if_content_changed(self):
        self.must_fail("hill_cipher_worksheet.pdf", "changed", obstacle="control")

    def test_reused_fails_if_record_is_only_deleted(self):
        self.must_fail("feistel_network.pdf", "not reused", obstacle="mft_reused")

    def test_reused_fails_if_file_still_exists(self):
        self.must_fail("encryption_diagram.png", "still belongs", obstacle="mft_reused")

    def test_reused_fails_if_old_data_is_damaged(self):
        self.must_fail("black_cat.png", "damaged", data=b"not on this disk")

    def test_fragmented_fails_for_one_piece(self):
        self.must_fail("feistel_network.pdf", "pieces of data: 1", obstacle="fragmented")

    def test_no_signature_fails_for_a_pdf(self):
        self.must_fail("feistel_network.pdf", "has a signature", obstacle="no_signature")

    def test_wiped_fails_if_content_still_exists(self):
        self.must_fail("feistel_network.pdf", "still exists", obstacle="wiped")

    def test_wiped_fails_if_nothing_can_be_read(self):
        with mock.patch("disk.read_file", return_value=b""):
            self.must_fail("hill_cipher_worksheet.pdf", "read 0 bytes")


class RecoveryTests(QuietTest):
    def test_tool_error_stops_the_demo(self):
        bad = TEMP / "not_a_disk.img"
        bad.write_bytes(bytes(100_000))
        with self.assertRaises(DemoError):
            recover.list_deleted(bad)

    def test_hybrid_uses_carved_copy_if_metadata_copy_is_broken(self):
        original = FILES["feistel_network.pdf"]["data"]
        real_read = recover.read_file

        def broken_read(image, address):
            data = real_read(image, address)
            return b"damaged" if data == original else data

        with tempfile.TemporaryDirectory() as folder:
            with mock.patch("recover.read_file", broken_read):
                recover.hybrid_recovery(IMAGE, Path(folder))
            self.assertEqual((Path(folder) / "feistel_network.pdf").read_bytes(), original)
        self.assertIn("name from metadata", self.screen.getvalue())
        for tool in ("$ fls", "$ istat", "$ icat", "$ photorec"):
            self.assertIn(tool, self.screen.getvalue())


class OwnFileTests(QuietTest):
    def load(self, name, data, obstacle="control"):
        (TEMP / name).write_bytes(data)
        return workspace.load_own_file(f"'{TEMP / name}'", obstacle, list(FILES.values()))

    def test_good_file(self):
        self.assertEqual(self.load("a b.txt", b"hello " * 1000)["name"], "my_a_b.txt")

    def test_bad_files(self):
        pdf = FILES["feistel_network.pdf"]["data"]
        for name, data, obstacle, message in [
                ("a.docx", b"x" * 9000, "control", "Unsupported"),
                ("a.txt", b"tiny", "control", "too small"),
                ("a.txt", b"x" * 9000, "fragmented", "too small to fragment"),
                ("a.txt", bytes(21 * 1024 * 1024), "control", "too large"),
                ("a.png", b"x" * 9000, "control", "not a real"),
                ("a.pdf", b"%PDF" * 2000, "no_signature", "needs a txt"),
                ("a.pdf", pdf, "control", "already on the demo disk")]:
            with self.assertRaisesRegex(DemoError, message):
                self.load(name, data, obstacle)

    def test_windows_path(self):
        with self.assertRaisesRegex(DemoError, "/mnt/c/no such/a.jpg"):
            workspace.load_own_file(r"C:\no such\a.jpg", "control", [])


class DemoTests(QuietTest):
    def setUp(self):
        super().setUp()
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work = folder / "work"
        self.output = folder / "output"
        self.enterContext(mock.patch.object(workspace, "WORK", self.work))
        self.enterContext(mock.patch.object(workspace, "OUTPUT", self.output))

    def command(self, *words):
        with mock.patch("sys.argv", ["demo.py", *words]):
            return demo.main()

    def test_run_then_reset_keeps_other_files(self):
        self.assertEqual(self.command("run"), 0)
        mine = [self.work / "mine.txt", self.output / "hybrid" / "mine.txt"]
        for file in mine:
            file.write_text("keep me")
        self.assertEqual(self.command("reset"), 0)
        left = [file for folder in (self.work, self.output)
                for file in folder.rglob("*") if file.is_file()]
        self.assertEqual(sorted(left), sorted(mine))

    def test_menu_with_own_file(self):
        own = self.work.parent / "my photo.txt"
        own.write_bytes(b"my own text " * 1000)
        answers = ["2", f"'{own}'", "1", "", "", "", "", "", "3", "4"]
        with mock.patch("builtins.input", side_effect=answers):
            self.assertEqual(self.command(), 0)
        self.assertIn("my_my_photo.txt", self.screen.getvalue())
        for line in self.screen.getvalue().splitlines():
            if line.startswith(("  2  mft_reused", "  5  wiped")):
                self.assertIn("no method can recover this", line)
            if line.startswith("  1  control"):
                self.assertNotIn("no method", line)
        self.assertIn("8/9", self.screen.getvalue())
        self.assertFalse(self.work.exists() or self.output.exists())

    def test_reset_refuses_a_foreign_folder(self):
        self.work.mkdir()
        (self.work / "disk.img").write_text("not ours")
        self.assertEqual(self.command("reset"), 1)
        self.assertTrue((self.work / "disk.img").exists())

    def test_failed_obstacle_gives_exit_code_1(self):
        self.assertEqual(self.command("build"), 0)
        with mock.patch("demo.check_obstacle", return_value=(False, "test")):
            self.assertEqual(self.command("verify"), 1)
        self.assertEqual(self.command("results"), 1)

    def test_changed_disk_gives_exit_code_1(self):
        self.assertEqual(self.command("build"), 0)
        image = self.work / "disk.img"
        image.chmod(0o644)
        image.write_bytes(b"X" + image.read_bytes()[1:])
        self.assertEqual(self.command("verify"), 1)

    def test_step_without_disk_gives_exit_code_1(self):
        self.assertEqual(self.command("carving"), 1)


if __name__ == "__main__":
    unittest.main()
