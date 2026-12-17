
from scapy.all import sniff, IP, IPv6, TCP, UDP
from collections import defaultdict
from statistics import mean, pstdev

flows = {}


def process_packet(packet):

    # Extract IP addresses
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

    else:
        return

    # Extract protocol and ports
    if TCP in packet:
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    else:
        return

    src = (src_ip, src_port)
    dst = (dst_ip, dst_port)

    # Create a direction-independent flow key
    endpoints = tuple(sorted([src, dst]))
    flow_key = (endpoints, protocol)

    timestamp = float(packet.time)
    packet_size = len(packet)

    # Create a new flow if it does not exist
    if flow_key not in flows:
        flows[flow_key] = {
            "first_source": src,
            "fwd_packets": 0,
            "bwd_packets": 0,
            "fwd_bytes": 0,
            "bwd_bytes": 0,
            "fwd_lengths": [],
            "bwd_lengths": [],
            "fwd_iat": [],
            "bwd_iat": [],
            "last_fwd_time": None,
            "last_bwd_time": None,
            "start_time": timestamp,
            "end_time": timestamp,
            "tcp_flags": defaultdict(int)
        }

    flow = flows[flow_key]

    # Identify packet direction
    if src == flow["first_source"]:
        direction = "fwd"
    else:
        direction = "bwd"

    # Update packet and byte statistics
    flow[f"{direction}_packets"] += 1
    flow[f"{direction}_bytes"] += packet_size
    flow[f"{direction}_lengths"].append(packet_size)

    # Calculate inter-arrival time
    last_time = flow[f"last_{direction}_time"]

    if last_time is not None:
        flow[f"{direction}_iat"].append(timestamp - last_time)

    flow[f"last_{direction}_time"] = timestamp

    # Count TCP flags
    if TCP in packet:
        flags = int(packet[TCP].flags)

        for name, mask in {
            "SYN": 0x02,
            "ACK": 0x10,
            "FIN": 0x01,
            "RST": 0x04,
            "PSH": 0x08
        }.items():

            if flags & mask:
                flow["tcp_flags"][name] += 1

    flow["end_time"] = max(flow["end_time"], timestamp)


def print_statistics(flow):

    duration = flow["end_time"] - flow["start_time"]

    total_packets = (
        flow["fwd_packets"] + flow["bwd_packets"]
    )

    total_bytes = (
        flow["fwd_bytes"] + flow["bwd_bytes"]
    )

    all_lengths = (
        flow["fwd_lengths"] + flow["bwd_lengths"]
    )

    print("\nForward packets:", flow["fwd_packets"])
    print("Backward packets:", flow["bwd_packets"])
    print("Total packets:", total_packets)

    print("Forward bytes:", flow["fwd_bytes"])
    print("Backward bytes:", flow["bwd_bytes"])
    print("Total bytes:", total_bytes)

    print("Duration:", round(duration, 6), "seconds")

    print("Packet length mean:", round(mean(all_lengths), 2))
    print("Packet length standard deviation:",
          round(pstdev(all_lengths), 2))

    if duration > 0:
        print("Packets per second:", round(total_packets / duration, 2))
        print("Bytes per second:", round(total_bytes / duration, 2))
    else:
        print("Packets per second: Not available")
        print("Bytes per second: Not available")

    print("TCP flags:", dict(flow["tcp_flags"]))


print("====== CYBERSHIELD FLOW COLLECTOR V2 ======")
print("Capturing packets for 30 seconds...")

sniff(
    timeout=30,
    prn=process_packet,
    store=False
)

print("\n====== BIDIRECTIONAL FLOW SUMMARY ======")

for (endpoints, protocol), flow in flows.items():

    print("\n--------------------------------")
    print("Protocol:", protocol)
    print("Endpoint 1:", endpoints[0])
    print("Endpoint 2:", endpoints[1])

    print_statistics(flow)

print("\nTotal bidirectional flows:", len(flows))
