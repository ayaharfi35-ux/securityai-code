from app.tests.conftest import register_and_login


def test_register_and_login_flow(client):
    res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Alice Security",
            "email": "alice@example.com",
            "password": "StrongPassword123!",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["token_type"] == "bearer"
    assert data["user"]["email"] == "alice@example.com"
    assert "hashed_password" not in data["user"]

    # Duplicate email fails with 409
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Alice Clone",
            "email": "alice@example.com",
            "password": "StrongPassword123!",
        },
    )
    assert dup.status_code == 409

    # Valid login
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    # /auth/me succeeds with valid JWT
    me_res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    assert me_res.json()["full_name"] == "Alice Security"


def test_invalid_credentials_and_unauthenticated_access(client):
    client.post(
        "/api/v1/auth/register",
        json={"full_name": "Bob", "email": "bob@example.com", "password": "ValidPassword123!"},
    )

    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "bob@example.com", "password": "WrongPassword"},
    )
    assert bad_login.status_code == 401

    no_auth = client.get("/api/v1/auth/me")
    assert no_auth.status_code == 401

    bad_token = client.get("/api/v1/projects", headers={"Authorization": "Bearer invalid.jwt.token"})
    assert bad_token.status_code == 401


def test_profile_update_and_password_change(client):
    headers = register_and_login(client, "carol@example.com", "OldPassword123!")

    upd = client.put("/api/v1/users/me", json={"full_name": "Carol Updated"}, headers=headers)
    assert upd.status_code == 200
    assert upd.json()["full_name"] == "Carol Updated"

    pwd_res = client.post(
        "/api/v1/users/me/change-password",
        json={"current_password": "OldPassword123!", "new_password": "NewStrongPassword456!"},
        headers=headers,
    )
    assert pwd_res.status_code == 200

    old_login = client.post(
        "/api/v1/auth/login",
        json={"email": "carol@example.com", "password": "OldPassword123!"},
    )
    assert old_login.status_code == 401

    new_login = client.post(
        "/api/v1/auth/login",
        json={"email": "carol@example.com", "password": "NewStrongPassword456!"},
    )
    assert new_login.status_code == 200
