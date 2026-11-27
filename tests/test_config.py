import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="dgtest"))

from dockangel.config import Config, ConfigError  # noqa: E402


class PlaceholderPasswordTests(unittest.TestCase):
    def test_placeholder_from_templates_is_rejected(self):
        for value in ("BITTE-AENDERN", "change-me", "CHANGEME", "[HIER-DASHBOARD-PASSWORT-EINTRAGEN]"):
            with mock.patch.dict(os.environ, {"DASHBOARD_PASSWORD": value}):
                with self.assertRaisesRegex(ConfigError, "placeholder"):
                    Config.from_env()

    def test_real_password_and_empty_are_accepted(self):
        for value in ("ein-echtes-passwort", ""):
            with mock.patch.dict(os.environ, {"DASHBOARD_PASSWORD": value}):
                self.assertEqual(Config.from_env().dashboard_password, value)

    def test_generator_placeholder_token_is_rejected(self):
        with mock.patch.dict(os.environ, {"MCP_TOKEN": "[HIER-MCP-TOKEN-EINTRAGEN]"}):
            with self.assertRaisesRegex(ConfigError, "placeholder"):
                Config.from_env()


if __name__ == "__main__":
    unittest.main()
