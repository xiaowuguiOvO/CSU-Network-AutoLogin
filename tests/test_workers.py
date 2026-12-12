import unittest
from unittest.mock import Mock, patch

from csu_auto_connect.portal import internet_is_confirmed


class ConfirmedInternetTests(unittest.TestCase):
    @patch("csu_auto_connect.portal.time.sleep")
    @patch("csu_auto_connect.portal.test_internet", side_effect=[False, True])
    def test_retries_after_initial_failed_probe(self, probe, sleep):
        self.assertTrue(internet_is_confirmed(Mock()))
        self.assertEqual(probe.call_count, 2)
        sleep.assert_called_once_with(0.5)

    @patch("csu_auto_connect.portal.time.sleep")
    @patch("csu_auto_connect.portal.test_internet", return_value=True)
    def test_does_not_retry_when_first_probe_succeeds(self, probe, sleep):
        self.assertTrue(internet_is_confirmed(Mock()))
        probe.assert_called_once()
        sleep.assert_not_called()

    @patch("csu_auto_connect.portal.time.sleep")
    @patch("csu_auto_connect.portal.test_internet", return_value=False)
    def test_reports_offline_only_after_both_probes_fail(self, probe, sleep):
        self.assertFalse(internet_is_confirmed(Mock()))
        self.assertEqual(probe.call_count, 2)
        sleep.assert_called_once_with(0.5)


if __name__ == "__main__":
    unittest.main()
