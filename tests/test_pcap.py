from scapy.all import Ether, IP, UDP, wrpcap

from packetviz.pcap import packet_to_record, read_records


def make_packet():
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="192.0.2.20")
        / UDP(sport=12345, dport=9000)
        / b"hello"
    )
    # Rebuild from bytes so it looks like a packet received from the network.
    return Ether(bytes(packet))


def test_record_lists_each_layer():
    record = packet_to_record(make_packet())

    assert [layer["name"] for layer in record["layers"]] == ["Ether", "IP", "UDP", "Raw"]


def test_wire_length_falls_back_to_captured_length():
    packet = make_packet()
    assert packet.wirelen is None

    record = packet_to_record(packet)

    assert record["wire_length_bytes"] == len(packet.original)


def test_wire_length_from_pcap_is_kept(tmp_path):
    packet = make_packet()
    packet.wirelen = 1500
    path = tmp_path / "truncated.pcap"
    wrpcap(str(path), [packet])

    record = read_records(str(path))[0]

    assert record["wire_length_bytes"] == 1500
    assert record["captured_length_bytes"] == len(packet.original)
