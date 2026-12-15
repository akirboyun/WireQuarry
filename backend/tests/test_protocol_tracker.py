from wirequarry.capture import Frame, decode
from wirequarry.protocol_tracker import Mode, ProtocolTracker, classify


def test_tracking_defaults_and_override():
    tracker = ProtocolTracker({"WireGuard": Mode.IGNORE})
    assert tracker.mode("WireGuard") == Mode.IGNORE
    assert tracker.mode("QUIC") == Mode.RECORD_ONLY
    assert tracker.mode("HTTP") == Mode.FULL


def test_protocol_signatures(sample_frames):
    assert [decode(Frame(2, len(raw), 1, raw)).app_protocol for raw in sample_frames] == ["HTTP", "HTTP", "WireGuard", "QUIC"]
    assert classify("UDP", 51820, 9999, b"arbitrary udp") == "UDP"
    assert classify("TCP", 51820, 9999, b"\x16\x03\x03") == "HTTPS"
