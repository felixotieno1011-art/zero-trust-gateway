RIGHT = "testpassword123"


def _login(client, email, password):
    return client.post("/login", json={"email": email, "password": password})


def test_account_blocked_after_five_failures(auth_client):
    auth_client.post("/register", json={"email": "lock@example.com", "password": RIGHT})
    for _ in range(5):
        assert _login(auth_client, "lock@example.com", "wrongpassword1").status_code == 401

    blocked = _login(auth_client, "lock@example.com", RIGHT)
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0


def test_unknown_email_is_treated_the_same(auth_client):
    codes = [_login(auth_client, "nobody@example.com", "wrongpassword1").status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_success_resets_the_count(auth_client):
    auth_client.post("/register", json={"email": "ok@example.com", "password": RIGHT})
    for _ in range(2):
        for _ in range(4):
            _login(auth_client, "ok@example.com", "wrongpassword1")
        assert _login(auth_client, "ok@example.com", RIGHT).status_code == 200
