import argparse
import base64
import json

from scapy.all import PcapReader
from scapy.fields import FlagValue
from scapy.packet import Packet

def encode_field(value):
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii")}

    if isinstance(value, FlagValue):
        return int(value)

    if isinstance(value, Packet):
        return{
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

    return {
        "timestamp_unix_seconds": str(packet.time),
        "captured_length_bytes": len(captured_bytes),
        "wire_length_bytes": packet.wirelen,
        "packet_bytes_base64": base64.b64encode(captured_bytes).decode("ascii"),
        "layers": layers,
    }

def main():
    parser = argparse.ArgumentParser(description="Read a PCAP file and output JSON")
    parser.add_argument("pcap_path", help="Path to the PCAP file to read")
    parser.add_argument("--output", help="Save JSON to this file")
    args = parser.parse_args()

    records = []

    with PcapReader(args.pcap_path) as capture:
        for packet in capture:
            records.append(packet_to_record(packet))

    output= json.dumps(records, indent=2, default= encode_field)

    if args.output is None:
        print(output)
    else:
        with open(args.output, "w", encoding="utf-8") as output_file:
            output_file.write(output + "\n")
        

if __name__ == "__main__":
    main()