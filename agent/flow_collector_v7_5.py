
from scapy.all import sniff, IP, IPv6, TCP, UDP
from statistics import mean, pstdev
from pathlib import Path
import csv

# ---------------- CONFIGURATION ----------------

CAPTURE_TIME = 60
CAPTURE_INTERFACE = "en0"
IDLE_TIMEOUT = 60

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_FILE = BASE_DIR / "data" / "live_flows_v7_5.csv"

# One active connection per bidirectional endpoint pair.
# All historical sessions remain stored in all_sessions.
active_sessions = {}
all_sessions = {}

session_counter = 0
unmatched_tcp_packets = 0


# ---------------- PACKET DETAILS ----------------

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


def get_key(details):

    src_ip, src_port, dst_ip, dst_port, protocol = details

    endpoints = tuple(sorted([
        (src_ip, src_port),
        (dst_ip, dst_port)
    ]))

    return protocol, endpoints


# ---------------- SESSION MANAGEMENT ----------------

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

        # First observed direction. Confirmed only after initial SYN.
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
            "NOT_APPLICABLE"
            if protocol == "UDP"
            else "HANDSHAKE_NOT_OBSERVED"
        ),

        "session_end_reason": "CAPTURE_ENDED"
    }


def start_session(key, details, timestamp):

    session = create_session(details, timestamp)

    session_id = session["session_id"]

    all_sessions[session_id] = session
    active_sessions[key] = session_id

    return session


def retire_session(key, session, reason):

    session["session_end_reason"] = reason

    if session["protocol"] == "TCP":
        session["connection_status"] = reason

    session_id = session["session_id"]

    if active_sessions.get(key) == session_id:
        del active_sessions[key]


def get_active_session(key, timestamp):

    session_id = active_sessions.get(key)

    if session_id is None:
        return None

    session = all_sessions[session_id]

    idle_time = timestamp - session["last_seen"]

    if idle_time > IDLE_TIMEOUT:

        retire_session(key, session, "TIMEOUT")
        return None

    return session


# ---------------- TCP SESSION MATCHING ----------------

def match_initial_syn(key, details, packet, timestamp):

    src_ip, src_port, dst_ip, dst_port, protocol = details

    new_client = (src_ip, src_port)
    sequence = packet[TCP].seq

    current = get_active_session(key, timestamp)

    # Same initial sequence number and source:
    # this is treated as a SYN retransmission.
    if (
        current is not None
        and current["syn_sequence"] == sequence
        and current["src_endpoint"] == new_client
    ):
        current["syn_retransmissions"] += 1
        return current

    # A different initial sequence number indicates
    # a new connection using the same endpoint pair.
    if current is not None:

        retire_session(key, current, "REPLACED")

    session = start_session(key, details, timestamp)

    session["src_endpoint"] = new_client
    session["direction_confirmed"] = True

    session["syn_time"] = timestamp
    session["syn_sequence"] = sequence

    return session


def match_syn_ack(key, details, packet, timestamp):

    global unmatched_tcp_packets

    src_ip, src_port, dst_ip, dst_port, protocol = details

    current = get_active_session(key, timestamp)

    if current is None:
        # Capture may have started after the initial SYN.
        return start_session(key, details, timestamp)

    # If the initial SYN was not observed, preserve the
    # flow as an unconfirmed midstream session.
    if current["syn_sequence"] is None:
        return current

    expected_ack = (
        current["syn_sequence"] + 1
    ) % (2 ** 32)

    reverse_direction = (
        (src_ip, src_port) != current["src_endpoint"]
    )

    if (
        reverse_direction
        and packet[TCP].ack == expected_ack
    ):
        return current

    # Do not assign a SYN-ACK to an unrelated session.
    unmatched_tcp_packets += 1
    return None


def get_tcp_session(key, details, packet, timestamp, syn, ack):

    global unmatched_tcp_packets

    if syn and not ack:
        return match_initial_syn(
            key, details, packet, timestamp
        )

    if syn and ack:
        return match_syn_ack(
            key, details, packet, timestamp
        )

    # For other packets, use the sole active session
    # associated with this TCP endpoint pair.
    current = get_active_session(key, timestamp)

    if current is not None:
        return current

    # The capture may have started in the middle of a connection.
    return start_session(key, details, timestamp)


# ---------------- PACKET PROCESSING ----------------

def process_packet(packet):

    global unmatched_tcp_packets

    details = get_packet_details(packet)

    if details is None:
        return

    src_ip, src_port, dst_ip, dst_port, protocol = details

    timestamp = float(packet.time)
    packet_size = len(packet)

    key = get_key(details)

    if protocol == "TCP":

        flags = int(packet[TCP].flags)

        syn = bool(flags & 0x02)
        ack = bool(flags & 0x10)
        fin = bool(flags & 0x01)
        rst = bool(flags & 0x04)
        psh = bool(flags & 0x08)

        session = get_tcp_session(
            key, details, packet, timestamp, syn, ack
        )

        if session is None:
            return

    else:

        syn = ack = fin = rst = psh = False

        session = get_active_session(key, timestamp)

        if session is None:
            session = start_session(key, details, timestamp)

    # Determine packet direction.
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

    # Verify and record SYN-ACK timing.
    if syn and ack and not is_forward:

        if (
            session["syn_sequence"] is not None
            and session["synack_time"] is None
            and packet[TCP].ack ==
            (session["syn_sequence"] + 1) % (2 ** 32)
        ):

            session["synack_time"] = timestamp
            session["server_sequence"] = packet[TCP].seq

    # Verify the final handshake ACK.
    elif ack and not syn and is_forward:

        if (
            session["synack_time"] is not None
            and session["ack_time"] is None
            and packet[TCP].ack ==
            (session["server_sequence"] + 1) % (2 ** 32)
        ):

            session["ack_time"] = timestamp
            session["connection_status"] = "ESTABLISHED"

    # Track FIN packets.
    if fin:

        if is_forward:
            session["fin_forward"] = True
        else:
            session["fin_backward"] = True

        if (
            session["fin_forward"]
            and session["fin_backward"]
        ):

            session["connection_status"] = "CLOSED"
            retire_session(key, session, "CLOSED")

    # Track RST packets.
    if rst:

        session["rst_seen"] = True
        session["connection_status"] = "RESET"

        retire_session(key, session, "RESET")


# ---------------- FLOW STATISTICS ----------------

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

    for session in all_sessions.values():

        total_packets = (
            session["fwd_packets"] + session["bwd_packets"]
        )

        total_bytes = (
            session["fwd_bytes"] + session["bwd_bytes"]
        )

        duration = (
            session["last_seen"] - session["start"]
        )

        lengths = session["packet_lengths"]

        handshake_complete = (
            session["syn_time"] is not None
            and session["synack_time"] is not None
            and session["ack_time"] is not None
        )

        # Missing handshake observations are represented
        # as None, not as measured zero-second delays.
        synack_delay = (
            session["synack_time"] - session["syn_time"]
            if (
                session["syn_time"] is not None
                and session["synack_time"] is not None
            )
            else None
        )

        ack_delay = (
            session["ack_time"] - session["synack_time"]
            if (
                session["ack_time"] is not None
                and session["synack_time"] is not None
            )
            else None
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

            "packet_length_mean": (
                mean(lengths) if lengths else 0.0
            ),

            "packet_length_std": (
                pstdev(lengths) if len(lengths) > 1 else 0.0
            ),

            "fwd_iat_mean": average_interval(
                session["fwd_times"]
            ),

            "bwd_iat_mean": average_interval(
                session["bwd_times"]
            ),

            "flow_iat_mean": average_interval(
                session["all_times"]
            ),

            "packets_per_second": (
                total_packets / duration
                if duration > 0 else 0.0
            ),

            "bytes_per_second": (
                total_bytes / duration
                if duration > 0 else 0.0
            ),

            "tcp_syn": session["tcp_syn"],
            "tcp_ack": session["tcp_ack"],
            "tcp_fin": session["tcp_fin"],
            "tcp_rst": session["tcp_rst"],
            "tcp_psh": session["tcp_psh"],

            "syn_retransmissions": (
                session["syn_retransmissions"]
            ),

            "synack_delay": synack_delay,
            "ack_delay": ack_delay,

            "handshake_complete": handshake_complete,
            "connection_status": session["connection_status"],
            "session_end_reason": session["session_end_reason"],
            "capture_status": "CAPTURE_ENDED"
        })

    return results


# ---------------- MAIN CAPTURE ----------------

print("\n====== CYBERSHIELD V7.5 SESSION TRACKER ======\n")
print(f"Interface: {CAPTURE_INTERFACE}")
print(f"Capture duration: {CAPTURE_TIME} seconds\n")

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

print("\n====== V7_5 CAPTURE SUMMARY ======\n")

print(f"Total sessions: {len(results)}")

print(
    "TCP sessions:",
    sum(row["protocol"] == "TCP" for row in results)
)

print(
    "UDP sessions:",
    sum(row["protocol"] == "UDP" for row in results)
)

print(
    "Completed handshakes:",
    sum(row["handshake_complete"] for row in results)
)

print(
    "Confirmed directions:",
    sum(row["direction_confirmed"] for row in results)
)

print(
    "Unmatched TCP packets:",
    unmatched_tcp_packets
)

print(f"\nCSV saved to: {OUTPUT_FILE}")

for row in results[:5]:

    print(f"\nSession ID: {row['session_id']}")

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
