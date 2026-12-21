"""
Feature Extraction Service: Aggregates captured network packets into flow-level statistics
compatible with the XGBoost Intrusion Detection Model (CIC-IDS2017 aligned).
"""
import time
from collections import defaultdict
import numpy as np


class FlowFeatureExtractor:
    def __init__(self, flow_timeout: float = 120.0):
        self.flow_timeout = flow_timeout
        self.flows = {}

    @staticmethod
    def _get_payload_length(packet, ip_layer) -> int:
        """Returns transport payload length without IP/TCP/UDP headers or padding."""
        from scapy.layers.inet import TCP, UDP

        if packet.haslayer(TCP):
            return len(bytes(packet.getlayer(TCP).payload))
        if packet.haslayer(UDP):
            return len(bytes(packet.getlayer(UDP).payload))
        return len(bytes(ip_layer.payload))

    def process_packet(self, packet) -> tuple:
        """
        Processes a raw Scapy packet, groups into a bi-directional flow,
        and returns (metadata, feature_vector) when the flow ends (FIN/RST or timeout).
        """
        try:
            from scapy.layers.inet import IP, TCP, UDP
        except ImportError:
            return None, None

        if not packet.haslayer(IP):
            return None, None

        ip_layer = packet.getlayer(IP)
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = "TCP" if packet.haslayer(TCP) else ("UDP" if packet.haslayer(UDP) else "OTHER")

        src_port = 0
        dst_port = 0
        flags_str = ""

        if packet.haslayer(TCP):
            tcp = packet.getlayer(TCP)
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            flags_str = str(tcp.flags)
        elif packet.haslayer(UDP):
            udp = packet.getlayer(UDP)
            src_port = int(udp.sport)
            dst_port = int(udp.dport)

        ep_src = (src_ip, src_port)
        ep_dst = (dst_ip, dst_port)
        flow_key = (min(ep_src, ep_dst), max(ep_src, ep_dst), proto)

        pkt_time = float(getattr(packet, "time", time.time()))
        wall_now = time.time()
        pkt_len = self._get_payload_length(packet, ip_layer)

        if flow_key not in self.flows:
            self.flows[flow_key] = {
                "fwd_ep": ep_src,
                "bwd_ep": ep_dst,
                "proto": proto,
                "start_time": pkt_time,
                "last_time": pkt_time,
                "last_wall_time": wall_now,
                "fwd_packets": [],
                "bwd_packets": [],
                "flags": defaultdict(int),
            }

        flow = self.flows[flow_key]
        flow["last_time"] = max(flow["last_time"], pkt_time)
        flow["last_wall_time"] = wall_now

        if ep_src == flow["fwd_ep"]:
            flow["fwd_packets"].append((pkt_time, pkt_len))
        else:
            flow["bwd_packets"].append((pkt_time, pkt_len))

        for f in flags_str:
            flow["flags"][f] += 1

        is_fin_or_rst = ("F" in flags_str) or ("R" in flags_str)
        is_timed_out = (flow["last_time"] - flow["start_time"]) >= self.flow_timeout

        if is_fin_or_rst or is_timed_out:
            return self._finalize_flow(flow_key)

        return None, None

    def flush_expired_flows(self, current_wall_time: float = None) -> list:
        """Flushes idle flows that exceeded flow_timeout even if no new packets arrived."""
        now = current_wall_time if current_wall_time is not None else time.time()
        expired_keys = [
            key
            for key, flow in self.flows.items()
            if (now - flow["last_wall_time"]) >= self.flow_timeout
        ]
        results = []
        for key in expired_keys:
            results.append(self._finalize_flow(key))
        return results

    def _finalize_flow(self, flow_key) -> tuple:
        flow = self.flows.pop(flow_key)
        features = self._calculate_features(flow)
        total_pkts = len(flow["fwd_packets"]) + len(flow["bwd_packets"])
        metadata = {
            "src_ip": flow["fwd_ep"][0],
            "dst_ip": flow["bwd_ep"][0],
            "src_port": flow["fwd_ep"][1],
            "dst_port": flow["bwd_ep"][1],
            "protocol": flow["proto"],
            "packet_count": total_pkts,
        }
        return metadata, features

    def _calculate_features(self, flow: dict) -> list:
        duration_s = max(flow["last_time"] - flow["start_time"], 1e-6)
        duration_us = duration_s * 1_000_000.0

        fwd_lens = [p[1] for p in flow["fwd_packets"]] or [0]
        bwd_lens = [p[1] for p in flow["bwd_packets"]] or [0]
        all_lens = fwd_lens + bwd_lens

        total_fwd = len(flow["fwd_packets"])
        total_bwd = len(flow["bwd_packets"])
        sum_fwd = sum(fwd_lens)
        sum_bwd = sum(bwd_lens)
        total_bytes = sum_fwd + sum_bwd

        return [
            duration_us,
            total_fwd,
            total_bwd,
            sum_fwd,
            sum_bwd,
            max(fwd_lens),
            min(fwd_lens),
            float(np.mean(fwd_lens)),
            total_bytes / duration_s,
            (total_fwd + total_bwd) / duration_s,
            float(np.mean(all_lens)),
            float(np.std(all_lens)),
            flow["flags"]["F"],
            flow["flags"]["S"],
            flow["flags"]["R"],
            flow["flags"]["P"],
            flow["flags"]["A"],
            flow["flags"]["U"],
            (total_bwd / total_fwd) if total_fwd > 0 else 0,
            float(total_bytes / max(total_fwd + total_bwd, 1)),
        ]
