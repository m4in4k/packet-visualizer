from scapy.all import ICMP, IP, TCP, UDP


def summarize_packet(packet):
    summary = {
        "source_ip": None,
        "destination_ip": None,
        "protocol": "Other",
        "length": len(packet.original),
        "source_port": None,
        "destination_port": None,
    }

    if IP in packet:
        summary["source_ip"] = packet[IP].src
        summary["destination_ip"] = packet[IP].dst

    if TCP in packet:
        summary["protocol"] = "TCP"
        summary["source_port"]= packet[TCP].sport
        summary["destination_port"]=packet[TCP].dport
    elif UDP in packet:
        summary["protocol"] = "UDP"
        summary["source_port"] = packet[UDP].sport 
        summary["destination_port"]=packet[UDP].dport
    elif ICMP in packet:
        summary["protocol"] = "ICMP"

    return summary