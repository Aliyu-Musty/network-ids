"""
Network Sniffer Service: Uses Scapy to capture live packets in a background thread.
"""
import threading
import logging
import time
from typing import Optional
from app.services.detector import detection_engine

logger = logging.getLogger(__name__)

class NetworkSniffer:
    def __init__(self, interface: Optional[str] = None):
        self.interface = interface
        self.is_running = False
        self.thread = None
        self.flush_thread = None
        self.callbacks = []
        self.packet_callbacks = []

    def register_callback(self, callback):
        """Register a callback function to receive alerts."""
        self.callbacks.append(callback)

    def register_packet_callback(self, callback):
        """Register a callback function to receive raw packet metadata."""
        self.packet_callbacks.append(callback)

    def _packet_handler(self, packet):
        try:
            if packet.haslayer("IP"):
                ip_layer = packet["IP"]
                proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
                pkt_meta = {
                    "src_ip": ip_layer.src,
                    "dst_ip": ip_layer.dst,
                    "protocol": proto_map.get(ip_layer.proto, str(ip_layer.proto)),
                    "packet_length": len(packet),
                }
                for pcb in self.packet_callbacks:
                    pcb(pkt_meta)

            alert = detection_engine.process_packet(packet)
            if alert:
                for cb in self.callbacks:
                    cb(alert)
        except Exception as e:
            logger.error(f"Error processing packet: {e}")

    def _run_sniff(self):
        try:
            from scapy.all import sniff
            print(f"Starting Scapy packet capture on interface: {self.interface or 'default'}...")
            while self.is_running:
                sniff(
                    iface=self.interface,
                    prn=self._packet_handler,
                    store=False,
                    timeout=2,
                    stop_filter=lambda x: not self.is_running
                )
        except Exception as e:
            logger.error(f"Failed to start sniffer: {e}")
            self.is_running = False

    def _run_flush_loop(self):
        while self.is_running:
            time.sleep(5.0)
            try:
                for alert in detection_engine.process_expired_flows():
                    for cb in self.callbacks:
                        cb(alert)
            except Exception as e:
                logger.error(f"Error flushing expired flows: {e}")

    def start(self):
        if not self.is_running:
            self.is_running = True
            self.thread = threading.Thread(target=self._run_sniff, daemon=True)
            self.thread.start()
            self.flush_thread = threading.Thread(target=self._run_flush_loop, daemon=True)
            self.flush_thread.start()

    def stop(self):
        self.is_running = False
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2.0)
        print("Packet sniffer stopped.")

sniffer_service = NetworkSniffer()
