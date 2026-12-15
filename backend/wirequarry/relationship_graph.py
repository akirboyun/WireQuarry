from collections import defaultdict
from math import log2

from .traffic_risk_engine import SEVERITY

DEVICE_COLORS = {"router": "#a58bff", "phone": "#45d5c8", "iot": "#f1b370", "server": "#6fa8fd", "pc": "#8294ee"}
RISK_COLORS = {"low": "#52637e", "medium": "#e7ad60", "high": "#fb7289", "critical": "#e05bd2"}


def graph_payload(devices, relations, min_packets=1, show_isolated=True, node_limit=None, edge_limit=None):
    by_id = {item["id"]: item for item in devices}
    edges = defaultdict(lambda: {"packet_count": 0, "byte_count": 0, "protocols": set(), "risk": "low", "last_seen": None})
    for link in relations:
        a, b = link["device_a"], link["device_b"]
        if a == b or a not in by_id or b not in by_id:
            continue
        edge = edges[min(a, b), max(a, b)]
        edge["packet_count"] += link["packet_count"]
        edge["byte_count"] += link["byte_count"]
        edge["protocols"].update(link["protocols"])
        risk = link["risk_level"]
        if SEVERITY[risk] > SEVERITY[edge["risk"]]:
            edge["risk"] = risk
        edge["last_seen"] = link["last_seen"] if edge["last_seen"] is None else max(edge["last_seen"], link["last_seen"])
    nodes_used, elements = set(), []
    ranked = sorted(((pair, edge) for pair, edge in edges.items() if edge["packet_count"] >= min_packets),
                    key=lambda link: (-link[1]["packet_count"], link[0]))
    for (a, b), edge in ranked:
        if edge_limit is not None and len(elements) == edge_limit:
            break
        if node_limit is not None and len(nodes_used) + (a not in nodes_used) + (b not in nodes_used) > node_limit:
            continue
        nodes_used.update((a, b))
        elements.append({"data": {
            **edge, "id": f"link-{a}-{b}", "source": str(a), "target": str(b),
            "protocols": sorted(edge["protocols"]), "color": RISK_COLORS[edge["risk"]],
            "width": min(12, 1 + log2(1 + edge["packet_count"])),
        }})
    nodes = [{"data": {
        "id": str(item["id"]),
        "label": item.get("custom_name") or next(iter(item["hostnames"] or item["ip_addresses"]), item["mac"]),
        "device_type": item["device_type"], "color": DEVICE_COLORS.get(item["device_type"], "#788395"),
        "size": min(68, 22 + 2 * log2(1 + item["byte_count"])),
    }} for item in by_id.values() if show_isolated or item["id"] in nodes_used]
    return {"nodes": nodes, "edges": elements, "truncated": len(elements) < len(ranked)}
