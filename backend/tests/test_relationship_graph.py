from wirequarry.relationship_graph import graph_payload


def test_filter_and_aggregate():
    devices = [dict(id=idx, byte_count=1000 * idx, device_type="pc",
                    hostnames=[], ip_addresses=[], mac=f"node-{idx}") for idx in (1, 2, 3)]
    links = [
        dict(device_a=1, device_b=2, packet_count=5, byte_count=100, protocols=["HTTP"], last_seen=10, risk_level="medium"),
        dict(device_a=2, device_b=1, packet_count=7, byte_count=200, protocols=["DNS"], last_seen=12, risk_level="high"),
    ]
    result = graph_payload(devices, links, min_packets=10, show_isolated=False)
    assert [node["data"]["id"] for node in result["nodes"]] == ["1", "2"]
    edge = result["edges"][0]["data"]
    assert edge["packet_count"] == 12 and edge["protocols"] == ["DNS", "HTTP"]
    assert edge["risk"] == "high" and edge["last_seen"] == 12
    assert not graph_payload(devices, links, min_packets=20, show_isolated=False)["edges"]
    limited = graph_payload(devices, [*links, {**links[0], "device_b": 3}],
                            show_isolated=False, node_limit=2, edge_limit=1)
    assert limited["truncated"]
    assert [node["data"]["id"] for node in limited["nodes"]] == ["1", "2"]
    assert limited["edges"][0]["data"]["packet_count"] == 12
