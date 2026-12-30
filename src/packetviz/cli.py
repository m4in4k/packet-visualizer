import argparse
import json
import sys

from scapy.error import Scapy_Exception

from packetviz.capture import PacketCapture
from packetviz.pcap import encode_field, packet_to_record, read_records


def show_packet(packet):
    record = packet_to_record(packet)
    print(json.dumps(record, default=encode_field), flush=True)


def run_capture(args):
    print(f"Listening for packets for up to {args.duration} seconds...", file=sys.stderr)

    try:
        capture = PacketCapture(
            args.interface_index,
            show_packet,
            capture_filter=args.filter,
            count=args.count,
        )
    except ValueError as error:
        sys.exit(f"Error: {error}")

    capture.start()
    try:
        capture.wait(timeout=args.duration)
    except KeyboardInterrupt:
        print("Stopping...", file=sys.stderr)
    except Scapy_Exception as error:
        sys.exit(f"Error: {error}")
    finally:
        capture.stop()
        print(f"Packets captured: {capture.packet_count}", file=sys.stderr)


def run_analyze(args):
    try:
        records = read_records(args.pcap_path)
    except (OSError, Scapy_Exception) as error:
        sys.exit(f"Error: cannot read {args.pcap_path}: {error}")

    output = json.dumps(records, indent=2, default=encode_field)

    if args.output is None:
        print(output)
    else:
        with open(args.output, "w", encoding="utf-8") as output_file:
            output_file.write(output + "\n")


def build_parser():
    parser = argparse.ArgumentParser(prog="packetviz", description="CLI network packet visualizer")
    commands = parser.add_subparsers(dest="command", required=True)

    capture = commands.add_parser("capture", help="Capture live packets as JSON")
    capture.add_argument(
        "interface_index",
        type=int,
        help="Interface index from the Scapy interface table",
    )
    capture.add_argument("--filter", help="Capture filter, for example: icmp")
    capture.add_argument("--count", type=int, default=0, help="Stop after this many packets (0 = no limit)")
    capture.add_argument("--duration", type=int, default=30, help="Stop after this many seconds")
    capture.set_defaults(run=run_capture)

    analyze = commands.add_parser("analyze", help="Read a PCAP file and output JSON")
    analyze.add_argument("pcap_path", help="Path to the PCAP file to read")
    analyze.add_argument("--output", help="Save JSON to this file")
    analyze.set_defaults(run=run_analyze)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.run(args)
