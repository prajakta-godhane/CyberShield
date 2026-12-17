
from scapy.all import sniff, IP, IPv6, TCP, UDP
from collections import defaultdict
from datetime import datetime

flows = defaultdict(lambda: {
    "packet_count": 0,
    "total_bytes": 0,
    "start_time": None,
    "end_time": None
})


def process_packet(packet):

    if IP in packet:
        ip = packet[IP]
        src_ip = ip.src
        dst_ip = ip.dst

    elif IPv6 in packet:
        ip = packet[IPv6]
        src_ip = ip.src
        dst_ip = ip.dst

    else:
        return

    if TCP in packet:
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    else:
        protocol = str(ip.proto) if IP in packet else str(ip.nh)
        src_port = 0
        dst_port = 0

    flow_key = (
        src_ip, src_port,
        dst_ip, dst_port,
        protocol
    )

    current_time = float(packet.time)
    packet_size = len(packet)

    flow = flows[flow_key]

    flow["packet_count"] += 1
    flow["total_bytes"] += packet_size

    if flow["start_time"] is None:
        flow["start_time"] = current_time

    flow["end_time"] = current_time


print("====== CYBERSHIELD FLOW COLLECTOR ======")
print("Capturing packets for 30 seconds...")

sniff(
    timeout=30,
    prn=process_packet,
    store=False
)

print("\n====== NETWORK FLOW SUMMARY ======")

for key, flow in flows.items():

    src_ip, src_port, dst_ip, dst_port, protocol = key

    duration = flow["end_time"] - flow["start_time"]

    print("\nSource:", src_ip, ":", src_port)
    print("Destination:", dst_ip, ":", dst_port)
    print("Protocol:", protocol)
    print("Packets:", flow["packet_count"])
    print("Total Bytes:", flow["total_bytes"])
    print("Duration:", round(duration, 6), "seconds")

print("\nTotal flows detected:", len(flows))
