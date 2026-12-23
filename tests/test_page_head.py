"""Check the common page header without loading report data."""

import runpy
from pathlib import Path
from unittest import TestCase

STYLE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "src" / "crabwalk" / "style.py"))
page_head = STYLE["page_head"]


class TestPageHead(TestCase):
    def test_one_device_width_viewport_before_the_stylesheet(self):
        head = page_head("Report")
        viewport = '<meta name="viewport" content="width=device-width, initial-scale=1">'
        self.assertEqual(head.count('name="viewport"'), 1)
        self.assertIn(viewport, head.split("<style>", 1)[0])

    def test_pre_escaped_title_is_preserved_per_page(self):
        first = page_head("One &amp; Two")
        second = page_head("Three")
        self.assertIn("<title>One &amp; Two</title>", first)
        self.assertIn("<title>Three</title>", second)
        self.assertNotIn("One &amp; Two", second)

    def test_shared_stylesheet_is_included_once(self):
        head = page_head("Graph")
        self.assertEqual(head.count("<style>"), 1)
        self.assertIn("<style>" + STYLE["PAGE_CSS"] + "</style>", head)
