from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap, DNS, DNSQR

packet = (
    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    / IP(src="192.0.2.10", dst="192.0.2.20")
    / UDP(sport=12345, dport=9000)
    / Raw(load=b"hello packet")
)

wrpcap("sample.pcap", [packet])

tcp_packet=(
    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    / IP(src="192.0.2.10", dst="192.0.2.20")
    / TCP(sport=12346, dport=443, flags="S")
)

wrpcap("mixed_sample.pcap", [packet, tcp_packet])

dns_packet=(
    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    / IP(src="192.0.2.10", dst="192.0.2.20")
    / UDP(sport=12347, dport=53)
    / DNS(qd=[DNSQR(qname="example.com.")])
)

wrpcap("dns_sample.pcap", [dns_packet])