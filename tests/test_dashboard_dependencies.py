"""Dashboard musi działać bez bibliotek parsera i inferencji z kontenera API."""

import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_dashboard_and_sigma_catalog_work_without_backend_packages():
    script = r'''
import importlib.abc
import sys
from pathlib import Path

blocked = {"drain3", "sklearn", "joblib", "ollama", "fastapi", "uvicorn"}

class DashboardPackagesOnly(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in blocked:
            raise ModuleNotFoundError("Backend package unavailable: " + fullname)

sys.meta_path.insert(0, DashboardPackagesOnly())
from log_analyzer.dashboard import app
from log_analyzer.detection import catalog, model_selection, text_rules
from streamlit.testing.v1 import AppTest

page = AppTest.from_file(str(Path(app.__file__)), default_timeout=15).run()
assert not page.exception, [item.message for item in page.exception]
assert page.title[0].value == "Analizator logów"
page.button(key="open_rule_catalog").click().run()
page.text_input(key="rule_catalog_search").set_value("SIGMA-SSH-001").run()
assert not page.exception, [item.message for item in page.exception]
assert any(item.value == "SIGMA-SSH-001" for item in page.text)
assert not blocked.intersection(name.split(".")[0] for name in sys.modules)
print("Dashboard and Sigma catalog work without backend packages")
'''
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
