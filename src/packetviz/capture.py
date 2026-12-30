import time

from scapy.all import conf, AsyncSniffer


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
