from conftest import LocalTestClient as TestClient

from wirequarry.main import create_app
from test_import_service import upload, wait


def test_capture_metadata_visibility_and_reversible_packet_visibility(tmp_path, capture):
    app = create_app(tmp_path, lan_host="192.168.0.2")
    with TestClient(app, base_url="https://192.168.0.2", client=("192.0.2.42", 3211)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        manage = f"/captures/{sid}"
        item, = client.get("/captures").json()
        assert item["filename"] == capture[0] and item["uploader_ip"] == "192.0.2.42" and item["imported_at"]
        assert not item["hidden_at"] and item["hidden_packets"] == 0
        reply = client.patch(manage + "/visibility", json={"hidden": True})
        assert reply.status_code == 200 and reply.json()["hidden_at"]
        assert client.get("/workspace").json()["sessions"] == []
        assert client.get("/captures").json()[0]["hidden_at"] == reply.json()["hidden_at"]
        assert client.patch(manage + "/visibility", json={"hidden": False}).json()["hidden_at"] is None
        assert client.get("/workspace").json()["sessions"][0]["id"] == sid

        traffic = client.get(root + "/packets").json()
        packet_id = traffic["items"][0]["id"]
        packet_url = f"{root}/packets/{packet_id}"
        assert client.patch(packet_url + "/visibility", json={"hidden": True}).json() == {"hidden": True}
        assert client.get(root + "/packets").json()["total"] == traffic["total"] - 1
        assert client.get(root + "/packets", params={"count_only": True}).json()["total"] == traffic["total"] - 1
        assert client.get(packet_url, params={"include_hidden": True}).status_code == 404
        assert client.get(manage + "/hidden-packets").json()["items"][0]["id"] == packet_id
        assert client.get("/captures").json()[0]["hidden_packets"] == 1
        exported = client.post(root + "/export", json={"format": "json", "include_hidden": True}).json()
        assert packet_id not in {p["id"] for p in exported}
        assert client.patch(packet_url + "/visibility", json={"hidden": False}).status_code == 200
        assert client.get(root + "/packets").json()["total"] == traffic["total"]
        assert client.get(manage + "/hidden-packets").json()["total"] == 0
