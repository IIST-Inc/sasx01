import pytest
from ankhor_secure.serial_device import encode_frame, decode_frame, AnkhorDevice, parse_info, Transport, ACK

def test_info_request_matches_published_wire_vector():
    assert encode_frame(b"\x00").hex() == "0000ff02fed4002c00"

@pytest.mark.parametrize("key", [None, b"K" * 32])
def test_frame_roundtrip_and_corruption(key):
    response = b"\x38\x00" + bytes(range(32))
    frame = encode_frame(response, key, tfi=0xD5)
    assert decode_frame(frame, key) == response
    for index in (3, 4, 8, len(frame) - 1):
        damaged = bytearray(frame); damaged[index] ^= 1
        with pytest.raises(ValueError): decode_frame(bytes(damaged), key)

def test_ctr_checksum_is_not_authentication():
    frame = bytearray(encode_frame(b"\x38\x00" + b"A" * 32, b"K" * 32, tfi=0xD5))
    frame[8] ^= 1
    end = 5 + frame[3]; frame[end] = -sum(frame[5:end]) & 255
    assert decode_frame(bytes(frame), b"K" * 32)[2] != ord("A")

def test_edge_always_resets_iv():
    class Fake:
        def __init__(self): self.calls = []
        def rpc(self, command, data=b"", *, length=None):
            self.calls.append((command, data)); return b"X" * length
    t = Fake(); d = AnkhorDevice(t, 0)
    assert len(d.wrap(b"K" * 32, b"I" * 16)) == 32
    assert len(d.unwrap(b"C" * 32, b"J" * 16)) == 32
    assert [cmd for cmd, data in t.calls] == [0x33, 0x37, 0x33, 0x38]

def test_parse_inspected_info_layout():
    packet = b"Ankhor Key\x00" + b"Demo".ljust(32, b"\x00") + bytes(range(32)) + bytes([1, 2, 3]) + b"SASE01EPZS V2.5\x00"
    result = parse_info(packet)
    assert result["name"] == "Demo" and result["firmware"] == "1.2.3"
    with pytest.raises(ValueError): parse_info(b"unknown")

def test_transport_checks_command_and_closes_on_error(monkeypatch):
    class FakeSerial:
        def __init__(self, *a, **kw):
            self.buffer = bytearray(ACK + encode_frame(b"\x37\x00" + b"x" * 32, tfi=0xD5)); self.closed = False
        def reset_input_buffer(self): pass
        def write(self, data): return len(data)
        def read(self, count):
            count = min(count, 3)
            out = bytes(self.buffer[:count]); del self.buffer[:count]; return out
        def close(self): self.closed = True
    monkeypatch.setattr("ankhor_secure.serial_device.serial.Serial", FakeSerial)
    transport = Transport("fake")
    with pytest.raises(PermissionError): transport.rpc(0x38, b"X" * 32, length=32)
    assert transport.io.closed
