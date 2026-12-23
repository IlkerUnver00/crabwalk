"""Protect the contrast requirement documented beside the shared severity palette."""

import re
import runpy
from pathlib import Path
from unittest import TestCase

STYLE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "src" / "crabwalk" / "style.py"))


def luminance(color):
    # WCAG 2.2, relative luminance of opaque sRGB colors.
    if not re.fullmatch(r"#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?", color):
        raise ValueError(color)
    digits = color[1:]
    if len(digits) == 3:
        digits = "".join(c * 2 for c in digits)

    def linear(pair):
        channel = int(pair, 16) / 255
        if channel <= 0.04045:
            return channel / 12.92
        return ((channel + 0.055) / 1.055) ** 2.4

    red, green, blue = (linear(digits[i : i + 2]) for i in (0, 2, 4))
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def contrast(a, b):
    dark, light = sorted((luminance(a), luminance(b)))
    return (light + 0.05) / (dark + 0.05)


class SeverityPaletteTest(TestCase):
    def test_palette_coverage(self):
        levels = STYLE["SEVERITY_ORDER"]
        self.assertEqual(levels, ("critical", "high", "medium", "low"))
        self.assertCountEqual(levels, STYLE["SEVERITY_COLOR"].keys())
        self.assertCountEqual(levels, STYLE["SEVERITY_TEXT"].keys())

    def test_reference_values(self):
        self.assertAlmostEqual(contrast("#000", "#ffffff"), 21)
        self.assertAlmostEqual(contrast("#abc", "#aabbcc"), 1)
        self.assertAlmostEqual(luminance("#f00"), 0.2126)

    def test_threshold_and_dark_values(self):
        self.assertLess(contrast("#777", "#FFF"), 4.5)
        self.assertGreaterEqual(contrast("#fff", "#767676"), 4.5)
        self.assertAlmostEqual(luminance("#0a0a0a"), 10 / (255 * 12.92))

    def test_invalid_colors(self):
        for color in ("fff", "#1234", "#zzzzzz", "#00112233", "#+0ff00", "# 0ff00"):
            with self.subTest(color=color), self.assertRaises(ValueError):
                luminance(color)

    def test_badge_text_contrast(self):
        for level in STYLE["SEVERITY_ORDER"]:
            bg = STYLE["SEVERITY_COLOR"][level]
            fg = STYLE["SEVERITY_TEXT"][level]
            self.assertGreaterEqual(contrast(bg, fg), 4.5, level)
