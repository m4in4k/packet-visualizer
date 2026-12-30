import argparse
import json
import sys
import time

from scapy.all import conf, AsyncSniffer
from scapy.error import Scapy_Exception

from read_capture import encode_field, packet_to_record

def show_packet(packet):
    record= packet_to_record(packet)
    print(json.dumps(record, default=encode_field), flush=True)


def main():
    parser = argparse.ArgumentParser(description="Capture live packets as JSON")
    parser.add_argument(
        "interface_index",
        type=int,
        help="Interface index from the Scapy interface table",
    )
    parser.add_argument("--filter", help="Capture filter, for example: icmp")
    parser.add_argument("--count", type=int, default=0, help="Stop after this many packets(0=no limit)")
    parser.add_argument("--duration", type=int, default=30, help="Stop after this many seconds")
    args = parser.parse_args()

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

        
class PacketCapture:
    def __init__(self, interface_index, on_packet, *, capture_filter=None, count=0):
        self.packet_count = 0
        self._on_packet = on_packet
        self._sniffer = AsyncSniffer(
            iface=conf.ifaces.dev_from_index(interface_index),
            filter=capture_filter,
            prn=self._handle_packet,
            count=count,
            store=False,
        )

    def _handle_packet(self, packet):
        self.packet_count += 1
        self._on_packet(packet)

    def start(self):
        self._sniffer.start()

    def is_running(self):
        thread = self._sniffer.thread
        return thread is not None and thread.is_alive()

    def wait(self, timeout=None):
        started = time.monotonic()
        while self.is_running():
            if timeout is not None and time.monotonic() - started >= timeout:
                break
            self._sniffer.join(timeout=0.2)
        self._sniffer.join(timeout=0)

    def stop(self):
        if self.is_running():
            self._sniffer.stop()


if __name__ == "__main__":
    main()
    