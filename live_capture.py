import argparse
import json
import sys

from scapy.all import conf, sniff

from read_capture import encode_field, packet_to_record

def show_packet(packet):
    record= packet_to_record(packet)
    print(json.dumps(record, default=encode_field), flush=True)

def capture_packets(interface_index, on_packet, *, capture_filter=None):
    interface = conf.ifaces.dev_from_index(interface_index)

    sniff(
        iface=interface,
        filter=capture_filter,
        prn=on_packet,
        count=4,
        timeout=30,
        store=False,
    )


def main():
    parser = argparse.ArgumentParser(description="Capture live packets as JSON")
    parser.add_argument(
        "interface_index",
        type=int,
        help="Interface index from the Scapy interface table",
    )
    parser.add_argument("--filter", help="Capture filter, for example: icmp")
    args = parser.parse_args()

    print("Listening for packets for up to 30 seconds...", file=sys.stderr)
    capture_packets(
        args.interface_index,
        show_packet,
        capture_filter=args.filter,
    )


if __name__ == "__main__":
    main()
    