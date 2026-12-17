
from scapy.all import sniff, IP, IPv6, TCP, UDP
from statistics import mean, pstdev
from pathlib import Path
from datetime import datetime
import csv

CAPTURE_TIME = 60
CAPTURE_INTERFACE = "en0"
IDLE_TIMEOUT = 60

BASE_DIR = Path(__file__).resolve().parent.parent

OUTPUT_FILE = BASE_DIR / "data" / "live_flows_v7_3.csv"

sessions = {}
completed_sessions = []
session_counter = 0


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


def create_session(details, timestamp):

    global session_counter
    session_counter += 1

    src_ip, src_port, dst_ip, dst_port, protocol = details

    return {
        "session_id": session_counter,
        "protocol": protocol,

        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,

        "src_endpoint": (src_ip, src_port),
        "direction_confirmed": False,

        "start": timestamp,
        "last_seen": timestamp,

        "fwd_packets": 0,
        "bwd_packets": 0,
        "fwd_bytes": 0,
        "bwd_bytes": 0,

        "fwd_times": [],
        "bwd_times": [],
        "all_times": [],
        "packet_lengths": [],

        "tcp_syn": 0,
        "tcp_ack": 0,
        "tcp_fin": 0,
        "tcp_rst": 0,
        "tcp_psh": 0,

        "syn_retransmissions": 0,

        "syn_time": None,
        "syn_sequence": None,
        "synack_time": None,
        "server_sequence": None,
        "ack_time": None,

        "fin_forward": False,
        "fin_backward": False,
        "rst_seen": False,

        "connection_status": (
            "NOT_APPLICABLE" if protocol == "UDP"
            else "HANDSHAKE_NOT_OBSERVED"
        )
    }


def get_key(details):

    src_ip, src_port, dst_ip, dst_port, protocol = details

    endpoints = sorted([
        (src_ip, src_port),
        (dst_ip, dst_port)
    ])

    return protocol, tuple(endpoints)


def process_packet(packet):

    details = get_packet_details(packet)

    if details is None:
        return

    src_ip, src_port, dst_ip, dst_port, protocol = details

    timestamp = float(packet.time)
    packet_size = len(packet)

    key = get_key(details)

    flags = int(packet[TCP].flags) if protocol == "TCP" else 0

    syn = bool(flags & 0x02)
    ack = bool(flags & 0x10)
    fin = bool(flags & 0x01)
    rst = bool(flags & 0x04)
    psh = bool(flags & 0x08)

    session = sessions.get(key)

    # Check whether an existing session has expired.
    if session is not None:

        idle_time = timestamp - session["last_seen"]

        if idle_time > IDLE_TIMEOUT:
            session["connection_status"] = "TIMEOUT"
            completed_sessions.append(session)
            session = None

        # A new SYN after the previous session has closed
        # represents a new connection.
        elif (
            protocol == "TCP"
            and syn and not ack
            and (
                session["rst_seen"]
                or (
                    session["fin_forward"]
                    and session["fin_backward"]
                )
            )
        ):
            session["connection_status"] = "CLOSED"
            completed_sessions.append(session)
            session = None

        # A different initial sequence number indicates
        # a new connection rather than a SYN retransmission.
        elif (
            protocol == "TCP"
            and syn and not ack
            and session["syn_sequence"] is not None
            and packet[TCP].seq != session["syn_sequence"]
        ):
            session["connection_status"] = "REPLACED"
            completed_sessions.append(session)
            session = None

    # Create a new session when required.
    if session is None:
        sessions[key] = create_session(details, timestamp)
        session = sessions[key]

    # Detect client direction using the initial SYN.
    if protocol == "TCP" and syn and not ack:

        if session["syn_time"] is None:

            new_client = (src_ip, src_port)

            if new_client != session["src_endpoint"]:

                session["fwd_packets"], session["bwd_packets"] = (
                    session["bwd_packets"],
                    session["fwd_packets"]
                )

                session["fwd_bytes"], session["bwd_bytes"] = (
                    session["bwd_bytes"],
                    session["fwd_bytes"]
                )

                session["fwd_times"], session["bwd_times"] = (
                    session["bwd_times"],
                    session["fwd_times"]
                )

                session["src_ip"] = src_ip
                session["src_port"] = src_port
                session["dst_ip"] = dst_ip
                session["dst_port"] = dst_port

            session["src_endpoint"] = new_client
            session["direction_confirmed"] = True
            session["syn_time"] = timestamp
            session["syn_sequence"] = packet[TCP].seq

        elif packet[TCP].seq == session["syn_sequence"]:
            session["syn_retransmissions"] += 1

    is_forward = (
        (src_ip, src_port) == session["src_endpoint"]
    )

    session["last_seen"] = timestamp
    session["all_times"].append(timestamp)
    session["packet_lengths"].append(packet_size)

    if is_forward:
        session["fwd_packets"] += 1
        session["fwd_bytes"] += packet_size
        session["fwd_times"].append(timestamp)
    else:
        session["bwd_packets"] += 1
        session["bwd_bytes"] += packet_size
        session["bwd_times"].append(timestamp)

    if protocol != "TCP":
        return

    # Count TCP flags.
    session["tcp_syn"] += int(syn)
    session["tcp_ack"] += int(ack)
    session["tcp_fin"] += int(fin)
    session["tcp_rst"] += int(rst)
    session["tcp_psh"] += int(psh)

    # Detect SYN-ACK.
    if syn and ack and not is_forward:

        if (
            session["syn_time"] is not None
            and session["synack_time"] is None
            and packet[TCP].ack ==
            (session["syn_sequence"] + 1) % (2 ** 32)
        ):
            session["synack_time"] = timestamp
            session["server_sequence"] = packet[TCP].seq

    # Detect final handshake ACK.
    elif ack and not syn and is_forward:

        if (
            session["synack_time"] is not None
            and session["ack_time"] is None
            and packet[TCP].ack ==
            (session["server_sequence"] + 1) % (2 ** 32)
        ):
            session["ack_time"] = timestamp
            session["connection_status"] = "ESTABLISHED"

    # Detect connection termination.
    if fin:
        if is_forward:
            session["fin_forward"] = True
        else:
            session["fin_backward"] = True

        if session["fin_forward"] and session["fin_backward"]:
            session["connection_status"] = "CLOSED"

    if rst:
        session["rst_seen"] = True
        session["connection_status"] = "RESET"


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

    for session in completed_sessions + list(sessions.values()):

        total_packets = (
            session["fwd_packets"] + session["bwd_packets"]
        )

        total_bytes = (
            session["fwd_bytes"] + session["bwd_bytes"]
        )

        duration = session["last_seen"] - session["start"]

        lengths = session["packet_lengths"]

        handshake_complete = (
            session["syn_time"] is not None
            and session["synack_time"] is not None
            and session["ack_time"] is not None
        )

        synack_delay = (
            session["synack_time"] - session["syn_time"]
            if session["synack_time"] is not None else 0.0
        )

        ack_delay = (
            session["ack_time"] - session["synack_time"]
            if session["ack_time"] is not None else 0.0
        )

        results.append({

            "session_id": session["session_id"],
            "protocol": session["protocol"],

            "source_ip": session["src_ip"],
            "source_port": session["src_port"],
            "destination_ip": session["dst_ip"],
            "destination_port": session["dst_port"],

            "direction_confirmed": session["direction_confirmed"],

            "fwd_packets": session["fwd_packets"],
            "bwd_packets": session["bwd_packets"],
            "total_packets": total_packets,

            "fwd_bytes": session["fwd_bytes"],
            "bwd_bytes": session["bwd_bytes"],
            "total_bytes": total_bytes,

            "duration": duration,

            "packet_length_mean": mean(lengths) if lengths else 0.0,

            "packet_length_std": (
                pstdev(lengths) if len(lengths) > 1 else 0.0
            ),

            "fwd_iat_mean": average_interval(session["fwd_times"]),
            "bwd_iat_mean": average_interval(session["bwd_times"]),
            "flow_iat_mean": average_interval(session["all_times"]),

            "packets_per_second": (
                total_packets / duration if duration > 0 else 0.0
            ),

            "bytes_per_second": (
                total_bytes / duration if duration > 0 else 0.0
            ),

            "tcp_syn": session["tcp_syn"],
            "tcp_ack": session["tcp_ack"],
            "tcp_fin": session["tcp_fin"],
            "tcp_rst": session["tcp_rst"],
            "tcp_psh": session["tcp_psh"],

            "syn_retransmissions": session["syn_retransmissions"],

            "synack_delay": synack_delay,
            "ack_delay": ack_delay,

            "handshake_complete": handshake_complete,
            "connection_status": session["connection_status"],
            "capture_status": "CAPTURE_ENDED"
        })

    return results


print("====== CYBERSHIELD V7.3 SESSION TRACKER ======")
print(f"Capturing for {CAPTURE_TIME} seconds...")

sniff(
    iface=CAPTURE_INTERFACE,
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

print("\n====== V7_3 CAPTURE SUMMARY ======")

print(f"Total sessions: {len(results)}")

print(
    "Completed handshakes:",
    sum(row["handshake_complete"] for row in results)
)

print(
    "Confirmed directions:",
    sum(row["direction_confirmed"] for row in results)
)

print(f"CSV saved to: {OUTPUT_FILE}")

for row in results[:5]:

    print(
        f"\nSession ID: {row['session_id']}"
    )

    print(
        f"{row['protocol']} | "
        f"{row['source_ip']}:{row['source_port']} -> "
        f"{row['destination_ip']}:{row['destination_port']}"
    )

    print(f"Packets: {row['total_packets']}")
    print(f"Bytes: {row['total_bytes']}")
    print(f"Duration: {row['duration']:.4f} sec")
    print(f"Direction confirmed: {row['direction_confirmed']}")
    print(f"Handshake complete: {row['handshake_complete']}")
    print(f"SYN retransmissions: {row['syn_retransmissions']}")
    print(f"Connection status: {row['connection_status']}")

print("\nCapture finished.")
