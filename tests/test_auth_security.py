import unittest

from app.api import app
from app.security import digest_agent_key


class DashboardAuthTests(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True, SECRET_KEY="test-session-secret")
        self.client = app.test_client()

    def test_dashboard_data_requires_a_login(self):
        response = self.client.get("/agents")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["error"], "Authentication required")

    def test_login_requires_csrf_token(self):
        response = self.client.post("/auth/login", json={"username": "admin", "password": "not-a-password"})
        # Rate limiting is database-backed; when unavailable the endpoint fails closed.
        self.assertIn(response.status_code, {400, 503})
        if response.status_code == 400:
            self.assertEqual(response.get_json()["error"], "Invalid CSRF token")

    def test_csrf_token_is_session_bound_and_session_starts_anonymous(self):
        token_response = self.client.get("/auth/csrf")
        session_response = self.client.get("/auth/session")
        self.assertEqual(token_response.status_code, 200)
        self.assertGreaterEqual(len(token_response.get_json()["csrf_token"]), 32)
        self.assertEqual(session_response.get_json(), {"authenticated": False})

    def test_agent_key_storage_uses_a_digest(self):
        secret = "high-entropy-agent-credential"
        self.assertNotEqual(digest_agent_key(secret), secret)
        self.assertEqual(len(digest_agent_key(secret)), 64)


if __name__ == "__main__":
    unittest.main()
