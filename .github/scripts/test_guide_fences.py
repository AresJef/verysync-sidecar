"""Isolation of historical migration material."""
from pathlib import Path
import unittest

from guide_fences import CURRENT_MIGRATION, MIGRATION, current_text, discover_all


class MigrationFences(unittest.TestCase):
    def test_explicit_before_only(self):
        guide = Path(CURRENT_MIGRATION + ".md")
        text = ("## Before (0.2)\n`old`\n```rust\nold()\n```\n## After\n`current`\n"
                "```text,0.2.0\nold()\n```\n```rust\ncurrent()\n```")
        current = current_text(guide, text)
        self.assertNotIn("old", current)
        self.assertIn("`current`", current)
        self.assertEqual(list(discover_all(guide, current)), [("other", "rust", 11, "current()")])
        self.assertEqual(current_text(Path(MIGRATION + ".md"), text), "")
        with self.assertRaises(ValueError):
            list(discover_all(Path("events.md"), text))

    def test_before_you_start_is_current(self):
        guide = Path(CURRENT_MIGRATION + ".md")
        text = "## Before you start\nCurrent guidance\n```rust\ncurrent()\n```"
        self.assertEqual(current_text(guide, text), text)

    def test_migration_table_preserves_replacement_only(self):
        row = "| minimal,default,all | removed | `Old` | `New` |"
        self.assertEqual(current_text(Path(CURRENT_MIGRATION + ".md"), row), "`New`")
        self.assertEqual(current_text(Path("events.md"), row), row)
