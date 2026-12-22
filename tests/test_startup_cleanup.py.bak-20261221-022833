import unittest
from unittest.mock import patch

from app.main import startup_database


class StartupCleanupTests(unittest.TestCase):

    @patch("app.main.cleanup_expired_sessions", return_value=3)
    @patch("app.main.initialize_database")
    def test_startup_initializes_database_and_runs_cleanup(
        self, mock_initialize, mock_cleanup
    ):
        startup_database()

        mock_initialize.assert_called_once_with()
        mock_cleanup.assert_called_once_with()

    @patch(
        "app.main.cleanup_expired_sessions",
        side_effect=RuntimeError("simulated cleanup failure"),
    )
    @patch("app.main.initialize_database")
    def test_cleanup_failure_does_not_block_startup(
        self, mock_initialize, mock_cleanup
    ):
        with self.assertLogs(level="ERROR") as captured:
            startup_database()

        mock_initialize.assert_called_once_with()
        mock_cleanup.assert_called_once_with()
        self.assertTrue(
            any("Session cleanup failed during startup" in line
                for line in captured.output)
        )


if __name__ == "__main__":
    unittest.main()
