import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class StaticPathTests(unittest.TestCase):
    def test_app_imports_outside_project_directory(self):
        project_root = Path(__file__).resolve().parents[1]

        env = os.environ.copy()
        env["PYTHONPATH"] = str(project_root)

        with tempfile.TemporaryDirectory() as outside_dir:
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import app.main; print('IMPORT_OK')",
                ],
                cwd=outside_dir,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )

        self.assertEqual(
            result.returncode,
            0,
            msg=f"App import failed:\n{result.stderr}",
        )
        self.assertIn("IMPORT_OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
