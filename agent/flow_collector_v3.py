
from scapy.all import sniff, IP, IPv6, TCP, UDP
from pathlib import Path
from collections import defaultdict
from statistics import mean, pstdev
import csv

# Configuration
CAPTURE_SECONDS = 30
IDLE_TIMEOUT = 60

flows = {}
completed_flows = []
session_counter = defaultdict(int)


def get_packet_details(packet):

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

    else:
        return None

    if TCP in packet:
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        flags = int(packet[TCP].flags)

    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        flags = 0

    else:
        return None

    return (
        src_ip, src_port,
        dst_ip, dst_port,
        protocol, flags
    )


def create_flow(src, dst, protocol, timestamp):

    return {
        "first_source": src,
        "destination": dst,
        "protocol": protocol,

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
        "last_seen": timestamp,

        "tcp_flags": defaultdict(int),
        "tcp_closed": False
    }


def finish_flow(flow):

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

    all_iat = flow["fwd_iat"] + flow["bwd_iat"]

    def safe_mean(values):
        return mean(values) if values else 0

    def safe_std(values):
        return pstdev(values) if len(values) > 1 else 0

    result = {
        "protocol": flow["protocol"],
        "source_ip": flow["first_source"][0],
        "source_port": flow["first_source"][1],
        "destination_ip": flow["destination"][0],
        "destination_port": flow["destination"][1],

        "fwd_packets": flow["fwd_packets"],
        "bwd_packets": flow["bwd_packets"],
        "total_packets": total_packets,

        "fwd_bytes": flow["fwd_bytes"],
        "bwd_bytes": flow["bwd_bytes"],
        "total_bytes": total_bytes,

        "duration": duration,

        "packet_length_mean": safe_mean(all_lengths),
        "packet_length_std": safe_std(all_lengths),

        "fwd_iat_mean": safe_mean(flow["fwd_iat"]),
        "bwd_iat_mean": safe_mean(flow["bwd_iat"]),
        "flow_iat_mean": safe_mean(all_iat),

        "packets_per_second": (
            total_packets / duration if duration > 0 else 0
        ),

        "bytes_per_second": (
            total_bytes / duration if duration > 0 else 0
        ),

        "tcp_syn": flow["tcp_flags"]["SYN"],
        "tcp_ack": flow["tcp_flags"]["ACK"],
        "tcp_fin": flow["tcp_flags"]["FIN"],
        "tcp_rst": flow["tcp_flags"]["RST"],
        "tcp_psh": flow["tcp_flags"]["PSH"]
    }

    completed_flows.append(result)


def process_packet(packet):

    details = get_packet_details(packet)

    if details is None:
        return

    src_ip, src_port, dst_ip, dst_port, protocol, flags = details

    src = (src_ip, src_port)
    dst = (dst_ip, dst_port)

    # Direction-independent connection key
    endpoints = tuple(sorted([src, dst]))
    base_key = (endpoints, protocol)

    timestamp = float(packet.time)
    packet_size = len(packet)

    flow = flows.get(base_key)

    # Close a flow after a long idle period
    if flow and timestamp - flow["last_seen"] > IDLE_TIMEOUT:
        finish_flow(flow)
        del flows[base_key]
        flow = None

    # A new TCP SYN after a closed session starts a new session
    if flow and protocol == "TCP":
        is_new_connection = (
            bool(flags & 0x02) and not bool(flags & 0x10)
        )

        if flow["tcp_closed"] and is_new_connection:
            finish_flow(flow)
            del flows[base_key]
            flow = None

    # Start a new flow
    if flow is None:
        session_counter[base_key] += 1

        flow = create_flow(
            src, dst, protocol, timestamp
        )

        flows[base_key] = flow

    # Identify direction
    if src == flow["first_source"]:
        direction = "fwd"
    else:
        direction = "bwd"

    flow[f"{direction}_packets"] += 1
    flow[f"{direction}_bytes"] += packet_size
    flow[f"{direction}_lengths"].append(packet_size)

    # Calculate inter-arrival time
    last_time = flow[f"last_{direction}_time"]

    if last_time is not None:
        flow[f"{direction}_iat"].append(
            timestamp - last_time
        )

    flow[f"last_{direction}_time"] = timestamp

    # Count TCP flags
    if protocol == "TCP":

        for name, mask in {
            "SYN": 0x02,
            "ACK": 0x10,
            "FIN": 0x01,
            "RST": 0x04,
            "PSH": 0x08
        }.items():

            if flags & mask:
                flow["tcp_flags"][name] += 1

        if flags & 0x01 or flags & 0x04:
            flow["tcp_closed"] = True

    flow["end_time"] = max(flow["end_time"], timestamp)
    flow["last_seen"] = timestamp


print("====== CYBERSHIELD FLOW COLLECTOR V3 ======")
print(f"Capturing packets for {CAPTURE_SECONDS} seconds...")

sniff(
    timeout=CAPTURE_SECONDS,
    prn=process_packet,
    store=False
)

# Finish all remaining active flows
for flow in flows.values():
    finish_flow(flow)

print("\n====== FLOW SUMMARY ======")

for index, flow in enumerate(completed_flows, start=1):

    print(f"\nFlow {index}")
    print("Protocol:", flow["protocol"])
    print(
        "Source:",
        flow["source_ip"],
        ":",
        flow["source_port"]
    )
    print(
        "Destination:",
        flow["destination_ip"],
        ":",
        flow["destination_port"]
    )
    print("Total packets:", flow["total_packets"])
    print("Total bytes:", flow["total_bytes"])
    print("Duration:", round(flow["duration"], 6))
    print("Packet length mean:", round(flow["packet_length_mean"], 2))
    print("Packets/sec:", round(flow["packets_per_second"], 2))

# Export results to CSV
BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = BASE_DIR / "data"
OUTPUT_DIR.mkdir(exist_ok=True)

output_file = OUTPUT_DIR / "live_flows.csv"

if completed_flows:

    with open(output_file, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=completed_flows[0].keys()
        )

        writer.writeheader()
        writer.writerows(completed_flows)

    print("\nCSV saved at:", output_file)

else:
    print("\nNo TCP/UDP flows detected.")

print("Total completed flows:", len(completed_flows))
