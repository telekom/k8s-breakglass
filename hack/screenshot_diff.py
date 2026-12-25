# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

"""Compare screenshots captured from the exact PR base and head commits."""

import argparse
import json
import re
import warnings
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

Image.MAX_IMAGE_PIXELS = 20_000_000
warnings.simplefilter("error", Image.DecompressionBombWarning)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,179}\.png")
MAX_PREVIEWS = 8


def screenshots(directory):
    images = {}
    for path in sorted(directory.iterdir()):
        if path.suffix != ".png":
            continue
        if not NAME.fullmatch(path.name) or path.is_symlink() or not path.is_file():
            raise ValueError(f"Unsafe screenshot path: {path.name}")
        if path.stat().st_size > 8 * 1024 * 1024:
            raise ValueError(f"Oversized screenshot: {path.name}")
        with Image.open(path) as image:
            if image.format != "PNG" or image.width * image.height > Image.MAX_IMAGE_PIXELS:
                raise ValueError(f"Invalid screenshot: {path.name}")
            image.verify()
        images[path.name] = path
    if not images or len(images) > 200:
        raise ValueError("Expected between 1 and 200 screenshots")
    return images


def load(path, size):
    canvas = Image.new("RGB", size, "white")
    if path:
        with Image.open(path) as image:
            rgba = image.convert("RGBA")
            canvas.paste(rgba, (0, 0), rgba)
    return canvas


def compare(base, head, output, base_sha, head_sha):
    if not all(re.fullmatch(r"[a-f0-9]{40}", sha) for sha in (base_sha, head_sha)):
        raise ValueError("Expected immutable base and head commit SHAs")
    before_paths, after_paths = screenshots(base), screenshots(head)
    changes = []
    for name in sorted(before_paths.keys() | after_paths.keys()):
        paths = (before_paths.get(name), after_paths.get(name))
        sizes = []
        for path in paths:
            if path:
                with Image.open(path) as image:
                    sizes.append(image.size)
        size = (max(width for width, _ in sizes), max(height for _, height in sizes))
        if size[0] * size[1] > Image.MAX_IMAGE_PIXELS:
            raise ValueError(f"Combined screenshot dimensions too large: {name}")
        before, after = (load(path, size) for path in paths)
        channels = ImageChops.difference(before, after).split()
        mask = ImageChops.lighter(ImageChops.lighter(channels[0], channels[1]), channels[2])
        changed_pixels = mask.point(lambda value: 255 if value else 0).histogram()[255]
        if paths[0] and paths[1] and not changed_pixels and len(set(sizes)) == 1:
            continue
        kind = "added" if not paths[0] else "removed" if not paths[1] else "changed"
        changes.append({"name": name, "kind": kind, "changedPixels": changed_pixels})

    changes.sort(key=lambda item: (item["kind"] != "changed", -item["changedPixels"], item["name"]))
    output.mkdir(parents=True, exist_ok=True)
    for index, change in enumerate(changes[:MAX_PREVIEWS]):
        name = change["name"]
        paths = (before_paths.get(name), after_paths.get(name))
        sizes = []
        for path in paths:
            if path:
                with Image.open(path) as image:
                    sizes.append(image.size)
        size = (max(width for width, _ in sizes), max(height for _, height in sizes))
        before, after = (load(path, size) for path in paths)
        difference = ImageChops.difference(before, after)
        channels = difference.split()
        mask = ImageChops.lighter(ImageChops.lighter(channels[0], channels[1]), channels[2])
        mask = mask.point(lambda value: 255 if value else 0)
        delta = Image.composite(Image.new("RGB", size, "#e00040"), Image.blend(after, Image.new("RGB", size, "white"), 0.8), mask)
        panel_size = (520, 1600)
        panels = [image.copy() for image in (before, after, delta)]
        for image in panels:
            image.thumbnail(panel_size)
        preview = Image.new("RGB", (1560, max(image.height for image in panels) + 32), "white")
        draw = ImageDraw.Draw(preview)
        for column, (label, image) in enumerate(zip(("Base", "Head", "Pixel delta"), panels)):
            draw.text((column * 520 + 8, 8), label, fill="black")
            preview.paste(image, (column * 520, 32))
        filename = f"preview-{index:03d}.png"
        preview.save(output / filename)
        change["preview"] = filename
    report = {"baseSha": base_sha, "headSha": head_sha, "changes": changes}
    (output / "comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("head", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    args = parser.parse_args()
    result = compare(args.base, args.head, args.output, args.base_sha, args.head_sha)
    print(f"{len(result['changes'])} screenshots changed; up to {MAX_PREVIEWS} inline previews generated")
