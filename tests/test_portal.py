import unittest
from unittest.mock import Mock

import requests

from csu_auto_connect.portal import create_direct_session, login_once, test_internet


class InternetProbeTests(unittest.TestCase):
    def test_direct_session_ignores_environment_proxies(self):
        session = create_direct_session()
        try:
            self.assertFalse(session.trust_env)
        finally:
            session.close()

    def test_accepts_expected_no_content_response(self):
        response = Mock(
            status_code=204,
            url="https://connectivitycheck.gstatic.com/generate_204",
            headers={},
            content=b"",
        )
        session = Mock()
        session.get.return_value = response

        self.assertTrue(test_internet(session))

    def test_login_request_error_does_not_expose_password(self):
        secret = "hidden-password"
        url = (
            "https://portal.csu.edu.cn:802/eportal/portal/login"
            f"?user_account=test&user_password={secret}"
        )
        session = Mock()
        session.get.side_effect = requests.ConnectionError(f"failed request to {url}")

        result = login_once(session, url)

        self.assertFalse(result.ok)
        self.assertIn("ConnectionError", result.raw)
        self.assertIn("portal.csu.edu.cn:802", result.raw)
        self.assertNotIn(secret, result.raw)
        self.assertNotIn("user_password", result.raw)

    def test_rejects_portal_redirect_with_http_200(self):
        response = Mock(
            status_code=200,
            url="https://login.example.edu/auth",
            headers={"Content-Type": "text/html"},
            content=b"<html>Please continue</html>",
        )
        session = Mock()
        session.get.return_value = response

        self.assertFalse(test_internet(session))

    def test_rejects_portal_page_on_probe_url(self):
        response = Mock(
            status_code=200,
            url="https://www.baidu.com/",
            headers={"Content-Type": "text/html"},
            content=b"<html>Network authentication required</html>",
        )
        session = Mock()
        session.get.return_value = response

        self.assertFalse(test_internet(session))

    def test_rejects_generic_200_from_search_site(self):
        response = Mock(
            status_code=200,
            url="https://www.baidu.com/",
            headers={"Content-Type": "text/html"},
            content=b"<html>Welcome to the search page</html>",
        )
        session = Mock()
        session.get.return_value = response

        self.assertFalse(test_internet(session))

    def test_accepts_expected_connectivity_check_body(self):
        response = Mock(
            status_code=200,
            url="https://www.msftconnecttest.com/connecttest.txt",
            headers={"Content-Type": "text/plain"},
            content=b"Microsoft Connect Test",
        )
        session = Mock()
        session.get.side_effect = [requests.Timeout(), response]

        self.assertTrue(test_internet(session))

    def test_continues_after_request_error(self):
        response = Mock(
            status_code=200,
            url="https://www.msftconnecttest.com/connecttest.txt",
            headers={"Content-Type": "text/plain"},
            content=b"Microsoft Connect Test",
        )
        session = Mock()
        session.get.side_effect = [
            requests.Timeout(),
            response,
        ]

        self.assertTrue(test_internet(session))


if __name__ == "__main__":
    unittest.main()
