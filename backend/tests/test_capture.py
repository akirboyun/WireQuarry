import io
import struct

from conftest import LocalTestClient as TestClient

from wirequarry.capture import capture_frames
from wirequarry.exports import ng_block
from wirequarry.main import create_app
from test_import_service import upload, wait


def test_multilink_capture_and_export(tmp_path, sample_frames):
    ethernet = sample_frames[0]
    ip = ethernet[14:]
    output = [
        ng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
        ng_block(1, struct.pack("<HHI", 1, 0, 65535)),
        ng_block(1, struct.pack("<HHI", 101, 0, 65535)),
    ]
    for index, payload in enumerate((ethernet, ip)):
        timestamp = (1_796_362_200 + index) * 1_000_000
        output.append(ng_block(6, struct.pack("<IIIII", index, timestamp >> 32, timestamp & 0xffffffff,
                                              len(payload), len(payload)) + payload))
    original = b"".join(output)
    frames = list(capture_frames(io.BytesIO(original)))
    assert [frame.linktype for frame in frames] == [1, 101]
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("mixed.pcapng", original))
        assert wait(client, sid)["status"] == "ready"
        target = f"/sessions/{sid}/export"
        assert client.post(target, json={"format": "pcap"}).status_code == 422
        result = client.post(target, json={"format": "pcapng"})
        assert result.status_code == 200
        exported = list(capture_frames(io.BytesIO(result.content)))
        assert [(frame.ts, frame.linktype, frame.raw) for frame in frames] == [
            (frame.ts, frame.linktype, frame.raw) for frame in exported
        ]
