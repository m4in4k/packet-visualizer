from scapy.all import ICMP, IP, TCP, UDP


def summarize_packet(packet):
    summary = {
        "source_ip": None,
        "destination_ip": None,
        "protocol": "Other",
        "length": len(packet.original),
    }

    if IP in packet:
        summary["source_ip"] = packet[IP].src
        summary["destination_ip"] = packet[IP].dst

    if TCP in packet:
        summary["protocol"] = "TCP"
    elif UDP in packet:
        summary["protocol"] = "UDP"
    elif ICMP in packet:
        summary["protocol"] = "ICMP"

    return summary