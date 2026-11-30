# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

import tempfile
import unittest
from pathlib import Path

from PIL import Image

from screenshot_diff import compare


class ScreenshotDiffTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base, self.head, self.output = (self.root / name for name in ("base", "head", "output"))
        self.base.mkdir()
        self.head.mkdir()

    def image(self, directory, name="page.png", color="white", size=(10, 10)):
        Image.new("RGB", size, color).save(directory / name)

    def compare(self):
        return compare(self.base, self.head, self.output, "a" * 40, "b" * 40)

    def test_equal_images_have_no_delta(self):
        self.image(self.base)
        self.image(self.head)
        self.assertEqual(self.compare()["changes"], [])
        self.assertEqual(list(self.output.glob("*.png")), [])

    def test_changed_pixel_is_counted_and_visible_in_preview(self):
        self.image(self.base)
        image = Image.new("RGB", (10, 10), "white")
        image.putpixel((1, 1), (0, 0, 0))
        image.save(self.head / "page.png")
        change = self.compare()["changes"][0]
        self.assertEqual(change["kind"], "changed")
        self.assertEqual(change["changedPixels"], 1)
        with Image.open(self.output / change["preview"]) as preview:
            self.assertEqual(preview.getpixel((1041, 33)), (224, 0, 64))

    def test_added_removed_and_resized_images_are_reported(self):
        self.image(self.base, "removed.png")
        self.image(self.base, "resized.png")
        self.image(self.head, "added.png")
        self.image(self.head, "resized.png", size=(11, 10))
        changes = {item["name"]: item["kind"] for item in self.compare()["changes"]}
        self.assertEqual(changes, {"removed.png": "removed", "added.png": "added", "resized.png": "changed"})

    def test_preview_count_is_bounded_and_existing_changes_come_first(self):
        self.image(self.base, "z-changed.png")
        self.image(self.head, "z-changed.png", color="black")
        for index in range(10):
            self.image(self.head, f"a-new-{index}.png")
        changes = self.compare()["changes"]
        self.assertEqual(changes[0]["name"], "z-changed.png")
        self.assertEqual(len(changes), 11)
        self.assertEqual(len(list(self.output.glob("*.png"))), 8)

    def test_substantial_deltas_are_prioritized_over_alphabetical_pixel_noise(self):
        self.image(self.base, "a-small.png")
        self.image(self.base, "z-large.png")
        small = Image.new("RGB", (10, 10), "white")
        small.putpixel((0, 0), (0, 0, 0))
        small.save(self.head / "a-small.png")
        self.image(self.head, "z-large.png", color="black")
        self.assertEqual(self.compare()["changes"][0]["name"], "z-large.png")

    def test_unsafe_inputs_are_rejected(self):
        self.image(self.base)
        self.image(self.head)
        target = self.head / "page.png"
        target.unlink()
        target.symlink_to(self.base / "page.png")
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            self.compare()

    def test_invalid_images_and_missing_captures_fail(self):
        self.image(self.base)
        with self.assertRaisesRegex(ValueError, "between"):
            self.compare()
        (self.head / "page.png").write_text("not an image")
        with self.assertRaises(OSError):
            self.compare()


if __name__ == "__main__":
    unittest.main()
