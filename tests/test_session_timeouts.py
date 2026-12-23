import time

from auth_service.jwt_utils import load_secret, verify_token
from auth_service.main import _issue_tokens


class FakeConn:
    def run(self, *args, **kwargs):
        return []


def _lifetime(token):
    claims = verify_token(token, load_secret())
    return claims["exp"] - claims["iat"]


def test_refresh_token_lasts_for_the_idle_timeout():
    tokens = _issue_tokens(FakeConn(), 1, "a@b.co")
    assert _lifetime(tokens["refresh_token"]) == 30 * 60
    assert _lifetime(tokens["access_token"]) == 15 * 60


def test_tokens_cannot_outlive_the_maximum_session():
    nearly_over = int(time.time()) - 7 * 86400 + 60
    tokens = _issue_tokens(FakeConn(), 1, "a@b.co", "sid", nearly_over)
    assert 0 < _lifetime(tokens["refresh_token"]) <= 60
    assert 0 < _lifetime(tokens["access_token"]) <= 60
