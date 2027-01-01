from scapy.all import Ether, IP, UDP, TCP

from packetviz.parser import summarize_packet  

def test_tcp_packet():
    packet = Ether(bytes(Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(sport=12346, dport=443)))

    summary = summarize_packet(packet)

    assert summary["source_ip"] == "192.0.2.10"
    assert summary["protocol"] == "TCP"

    assert summary["source_port"] == 12346
    assert summary["destination_port"] == 443


def test_udp_packet():
    packet = Ether(bytes(Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / UDP(sport=12345, dport=9000)))

    summary = summarize_packet(packet)

    assert summary["source_ip"] == "192.0.2.10"
    assert summary["protocol"] == "UDP"

    assert summary["source_port"] == 12345
    assert summary["destination_port"] ==9000
    