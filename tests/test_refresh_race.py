from concurrent.futures import ThreadPoolExecutor

import httpx


def test_concurrent_reuse_leaves_no_session(auth_client, services):
    creds = {"email": "race@example.com", "password": "testpassword123"}
    assert auth_client.post("/register", json=creds).status_code == 201
    token = auth_client.post("/login", json=creds).json()["refresh_token"]
    url = f"{services['auth']}/refresh"

    def refresh(_):
        return httpx.post(url, json={"refresh_token": token}, timeout=10)

    with ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(refresh, range(8)))

    assert sorted(r.status_code for r in responses) == [200] + [401] * 7
    winner = next(r for r in responses if r.status_code == 200).json()
    again = auth_client.post("/refresh", json={"refresh_token": winner["refresh_token"]})
    assert again.status_code == 401
