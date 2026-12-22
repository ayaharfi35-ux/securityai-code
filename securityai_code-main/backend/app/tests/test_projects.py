from app.tests.conftest import register_and_login


def test_project_crud_and_search(client):
    headers = register_and_login(client, "dev1@example.com")

    create_res = client.post(
        "/api/v1/projects",
        json={
            "name": "Payment Gateway API",
            "description": "Core billing microservice",
            "programming_language": "Python",
        },
        headers=headers,
    )
    assert create_res.status_code == 201
    project = create_res.json()
    project_id = project["id"]
    assert project["name"] == "Payment Gateway API"

    # List & search
    list_res = client.get("/api/v1/projects?q=Payment", headers=headers)
    assert list_res.status_code == 200
    assert list_res.json()["total"] == 1

    # Update
    upd_res = client.put(
        f"/api/v1/projects/{project_id}",
        json={"name": "Payment Gateway v2", "programming_language": "TypeScript"},
        headers=headers,
    )
    assert upd_res.status_code == 200
    assert upd_res.json()["name"] == "Payment Gateway v2"

    # Delete
    del_res = client.delete(f"/api/v1/projects/{project_id}", headers=headers)
    assert del_res.status_code == 204

    get_after = client.get(f"/api/v1/projects/{project_id}", headers=headers)
    assert get_after.status_code == 404


def test_project_authorization_idor_protection(client):
    owner_headers = register_and_login(client, "owner@example.com")
    attacker_headers = register_and_login(client, "other@example.com")

    create_res = client.post(
        "/api/v1/projects",
        json={"name": "Private Repo", "description": "Internal", "programming_language": "Python"},
        headers=owner_headers,
    )
    project_id = create_res.json()["id"]

    assert client.get(f"/api/v1/projects/{project_id}", headers=attacker_headers).status_code == 403
    assert client.put(f"/api/v1/projects/{project_id}", json={"name": "Hijacked"}, headers=attacker_headers).status_code == 403
    assert client.delete(f"/api/v1/projects/{project_id}", headers=attacker_headers).status_code == 403
