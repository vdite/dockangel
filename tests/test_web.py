import os
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="dgtest"))

from dockangel.models import Finding  # noqa: E402
from dockangel.web import fix_cell, group_label, is_os_target  # noqa: E402
from dockangel import i18n  # noqa: E402


def setUpModule():
    # Diese Tests prüfen die deutschen Texte; Englisch wird in test_i18n getestet
    i18n.set_language("de")


class GroupLabelTests(unittest.TestCase):
    def test_zimaos_projects_get_app_name(self):
        self.assertEqual(group_label("custom__ifmdmg2m",
                                     ["doory-web", "doory-api", "doory-db", "doory-doorway", "doory-realtime"]), "doory")
        self.assertEqual(group_label("custom__141u5ydc", ["feiertag-melder"]), "feiertag-melder")
        self.assertEqual(group_label("custom__abc", ["twenty-worker", "twenty", "twenty-redis"]), "twenty")
        # kein gemeinsamer Präfix -> erster Name
        self.assertEqual(group_label("custom__abc", ["web", "db"]), "db")

    def test_normal_projects_unchanged(self):
        self.assertEqual(group_label("creator-crm", ["creator-crm"]), "creator-crm")
        self.assertEqual(group_label("", ["x"]), "ohne Compose-Projekt")


class FixCellTests(unittest.TestCase):
    OS = "debian 13.8"

    def f(self, **kw):
        base = dict(vuln_id="CVE-1", pkg="libxml2", target="326bb01a632f (debian 13.8)")
        base.update(kw)
        return Finding(**base)

    def test_os_target(self):
        self.assertTrue(is_os_target("326bb01a632f (debian 13.8)", self.OS))
        self.assertFalse(is_os_target("Python", self.OS))
        self.assertFalse(is_os_target("x (debian 13.8)", ""))

    def test_fix_cell(self):
        self.assertEqual(fix_cell(self.f(fixed="1.2"), self.OS), "1.2")
        self.assertIn("Debian: kein Fix geplant", fix_cell(self.f(status="will_not_fix"), self.OS))
        self.assertIn("Debian: Fix ausstehend", fix_cell(self.f(status="affected"), self.OS))
        self.assertIn(">Fix ausstehend<", fix_cell(self.f(status="affected", target="Python"), self.OS))
        self.assertIn("–", fix_cell(self.f(status=""), self.OS))


if __name__ == "__main__":
    unittest.main()
