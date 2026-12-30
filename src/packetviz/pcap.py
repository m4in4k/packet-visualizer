import base64

from scapy.all import PcapReader
from scapy.fields import FlagValue
from scapy.packet import Packet


def encode_field(value):
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii")}

    if isinstance(value, FlagValue):
        return int(value)

    if isinstance(value, Packet):
        return {
            "name": type(value).__name__,
            "fields": value.fields,
        }

    raise TypeError(f"Cannot encode {type(value).__name__} as JSON")


def packet_to_record(packet):
    layers = []

    for layer in packet.iterpayloads():
        layers.append({
            "name": type(layer).__name__,
            "fields": layer.fields,
        })

    captured_bytes = packet.original

    # Scapy only sets wirelen when reading a PCAP, not on live packets.
    wire_length = packet.wirelen
    if wire_length is None:
        wire_length = len(captured_bytes)

    return {
        "timestamp_unix_seconds": str(packet.time),
        "captured_length_bytes": len(captured_bytes),
        "wire_length_bytes": wire_length,
        "packet_bytes_base64": base64.b64encode(captured_bytes).decode("ascii"),
        "layers": layers,
    }


def read_records(pcap_path):
    with PcapReader(pcap_path) as capture:
        return [packet_to_record(packet) for packet in capture]
