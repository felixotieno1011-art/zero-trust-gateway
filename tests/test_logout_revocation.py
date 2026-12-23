CREDS = {"email": "out@example.com", "password": "testpassword123"}


def _login(client):
    return client.post("/auth/login", json=CREDS).json()


def _get(client, path, tokens):
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    return client.get(path, headers=headers).status_code


def test_logout_kills_only_that_access_token(gateway_client):
    gateway_client.post("/auth/register", json=CREDS)
    first, second = _login(gateway_client), _login(gateway_client)
    assert _get(gateway_client, "/api/a/hello", first) == 200

    body = {"refresh_token": first["refresh_token"]}
    assert gateway_client.post("/auth/logout", json=body).status_code == 200

    assert _get(gateway_client, "/api/a/hello", first) == 401
    assert _get(gateway_client, "/me", first) == 401
    assert _get(gateway_client, "/api/a/hello", second) == 200


def test_refresh_reuse_kills_access_tokens(gateway_client):
    gateway_client.post("/auth/register", json=CREDS)
    old = _login(gateway_client)
    body = {"refresh_token": old["refresh_token"]}
    new = gateway_client.post("/auth/refresh", json=body).json()
    assert _get(gateway_client, "/api/a/hello", new) == 200

    assert gateway_client.post("/auth/refresh", json=body).status_code == 401
    assert _get(gateway_client, "/api/a/hello", new) == 401
