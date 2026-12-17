
from scapy.all import sniff, IP, IPv6, TCP, UDP
from statistics import mean, pstdev
from pathlib import Path
import csv

CAPTURE_TIME = 30
IDLE_TIMEOUT = 60

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_FILE = BASE_DIR / "data" / "live_flows_v6_1.csv"

flows = {}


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
    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    else:
        return None

    return src_ip, src_port, dst_ip, dst_port, protocol


def create_flow(details, timestamp):
    src_ip, src_port, dst_ip, dst_port, protocol = details

    return {
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,

        "src_endpoint": (src_ip, src_port),
        "direction_confirmed": False,

        "start": timestamp,
        "last_seen": timestamp,

        "times": [],
        "fwd_times": [],
        "bwd_times": [],

        "fwd_packets": 0,
        "bwd_packets": 0,
        "fwd_bytes": 0,
        "bwd_bytes": 0,

        "packet_lengths": [],

        "tcp_syn": 0,
        "tcp_ack": 0,
        "tcp_fin": 0,
        "tcp_rst": 0,
        "tcp_psh": 0,

        "syn_time": None,
        "syn_sequence": None,
        "synack_time": None,
        "server_sequence": None,
        "ack_time": None
    }


def process_packet(packet):

    details = get_packet_details(packet)

    if details is None:
        return

    src_ip, src_port, dst_ip, dst_port, protocol = details

    timestamp = float(packet.time)
    packet_size = len(packet)

    endpoints = sorted([
        (src_ip, src_port),
        (dst_ip, dst_port)
    ])

    key = (protocol, tuple(endpoints))

    tcp_flags = int(packet[TCP].flags) if TCP in packet else 0

    syn = bool(tcp_flags & 0x02) if protocol == "TCP" else False
    ack = bool(tcp_flags & 0x10) if protocol == "TCP" else False

    existing = flows.get(key)

    # Handle idle flows and a new connection using the same endpoints.
    if existing is not None:

        idle = timestamp - existing["last_seen"]

        new_connection = (
            protocol == "TCP"
            and syn
            and not ack
            and existing["syn_time"] is not None
            and existing["ack_time"] is not None
        )

        if idle > IDLE_TIMEOUT or new_connection:
            existing = None

    if existing is None:
        flows[key] = create_flow(details, timestamp)
        existing = flows[key]

    flow = existing

    # Initial SYN establishes the actual client direction.
    if protocol == "TCP" and syn and not ack:

        if flow["syn_time"] is None:

            new_client = (src_ip, src_port)

            # Correct earlier packet directions if necessary.
            if new_client != flow["src_endpoint"]:

                flow["fwd_packets"], flow["bwd_packets"] = (
                    flow["bwd_packets"], flow["fwd_packets"]
                )

                flow["fwd_bytes"], flow["bwd_bytes"] = (
                    flow["bwd_bytes"], flow["fwd_bytes"]
                )

                flow["fwd_times"], flow["bwd_times"] = (
                    flow["bwd_times"], flow["fwd_times"]
                )

                flow["src_ip"] = src_ip
                flow["src_port"] = src_port
                flow["dst_ip"] = dst_ip
                flow["dst_port"] = dst_port

            flow["src_endpoint"] = new_client
            flow["direction_confirmed"] = True
            flow["syn_time"] = timestamp
            flow["syn_sequence"] = packet[TCP].seq

    is_forward = (src_ip, src_port) == flow["src_endpoint"]

    flow["last_seen"] = timestamp
    flow["times"].append(timestamp)
    flow["packet_lengths"].append(packet_size)

    if is_forward:
        flow["fwd_packets"] += 1
        flow["fwd_bytes"] += packet_size
        flow["fwd_times"].append(timestamp)
    else:
        flow["bwd_packets"] += 1
        flow["bwd_bytes"] += packet_size
        flow["bwd_times"].append(timestamp)

    if protocol == "TCP":

        flow["tcp_syn"] += int(syn)
        flow["tcp_ack"] += int(ack)
        flow["tcp_fin"] += int(bool(tcp_flags & 0x01))
        flow["tcp_rst"] += int(bool(tcp_flags & 0x04))
        flow["tcp_psh"] += int(bool(tcp_flags & 0x08))

        # Server SYN-ACK
        if syn and ack and not is_forward:

            if (
                flow["syn_time"] is not None
                and flow["synack_time"] is None
                and packet[TCP].ack == (
                    flow["syn_sequence"] + 1
                ) % (2 ** 32)
            ):
                flow["synack_time"] = timestamp
                flow["server_sequence"] = packet[TCP].seq

        # Client's final ACK
        elif ack and not syn and is_forward:

            if (
                flow["synack_time"] is not None
                and flow["ack_time"] is None
                and packet[TCP].ack == (
                    flow["server_sequence"] + 1
                ) % (2 ** 32)
            ):
                flow["ack_time"] = timestamp


def average_interval(timestamps):

    if len(timestamps) < 2:
        return 0.0

    intervals = [
        timestamps[i] - timestamps[i - 1]
        for i in range(1, len(timestamps))
    ]

    return mean(intervals)


def build_results():

    results = []

    for flow in flows.values():

        duration = flow["last_seen"] - flow["start"]
        lengths = flow["packet_lengths"]

        handshake_complete = (
            flow["syn_time"] is not None
            and flow["synack_time"] is not None
            and flow["ack_time"] is not None
        )

        synack_delay = (
            flow["synack_time"] - flow["syn_time"]
            if flow["synack_time"] is not None else 0.0
        )

        ack_delay = (
            flow["ack_time"] - flow["synack_time"]
            if flow["ack_time"] is not None else 0.0
        )

        total_packets = flow["fwd_packets"] + flow["bwd_packets"]
        total_bytes = flow["fwd_bytes"] + flow["bwd_bytes"]

        results.append({

            "protocol": flow["protocol"],

            "source_ip": flow["src_ip"],
            "source_port": flow["src_port"],
            "destination_ip": flow["dst_ip"],
            "destination_port": flow["dst_port"],

            "direction_confirmed": flow["direction_confirmed"],

            "fwd_packets": flow["fwd_packets"],
            "bwd_packets": flow["bwd_packets"],
            "total_packets": total_packets,

            "fwd_bytes": flow["fwd_bytes"],
            "bwd_bytes": flow["bwd_bytes"],
            "total_bytes": total_bytes,

            "duration": duration,

            "packet_length_mean": mean(lengths) if lengths else 0.0,
            "packet_length_std": pstdev(lengths) if len(lengths) > 1 else 0.0,

            "fwd_iat_mean": average_interval(flow["fwd_times"]),
            "bwd_iat_mean": average_interval(flow["bwd_times"]),
            "flow_iat_mean": average_interval(flow["times"]),

            "packets_per_second": (
                total_packets / duration if duration > 0 else 0.0
            ),

            "bytes_per_second": (
                total_bytes / duration if duration > 0 else 0.0
            ),

            "tcp_syn": flow["tcp_syn"],
            "tcp_ack": flow["tcp_ack"],
            "tcp_fin": flow["tcp_fin"],
            "tcp_rst": flow["tcp_rst"],
            "tcp_psh": flow["tcp_psh"],

            "synack_delay": synack_delay,
            "ack_delay": ack_delay,

            "handshake_complete": handshake_complete
        })

    return results


print("====== CYBERSHIELD V6.1 FLOW COLLECTOR ======")
print(f"Capturing network traffic for {CAPTURE_TIME} seconds...")

sniff(
    timeout=CAPTURE_TIME,
    prn=process_packet,
    store=False
)

results = build_results()

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

if results:

    with open(OUTPUT_FILE, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=results[0].keys()
        )

        writer.writeheader()
        writer.writerows(results)

completed = sum(
    row["handshake_complete"] for row in results
)

confirmed = sum(
    row["direction_confirmed"] for row in results
)

print("\n====== CAPTURE SUMMARY ======")
print(f"Total flows: {len(results)}")
print(f"Direction confirmed: {confirmed}")
print(f"Completed TCP handshakes: {completed}")
print(f"CSV saved to: {OUTPUT_FILE}")

for row in results[:5]:

    print(
        f"\n{row['protocol']} | "
        f"{row['source_ip']}:{row['source_port']} -> "
        f"{row['destination_ip']}:{row['destination_port']}"
    )

    print(
        f"Packets: {row['total_packets']} | "
        f"Bytes: {row['total_bytes']}"
    )

    print(f"Duration: {row['duration']:.4f} sec")
    print(f"Direction confirmed: {row['direction_confirmed']}")
    print(f"SYN-ACK delay: {row['synack_delay']:.6f} sec")
    print(f"ACK delay: {row['ack_delay']:.6f} sec")
    print(f"Handshake complete: {row['handshake_complete']}")

print("\nCapture finished.")
