
from scapy.all import sniff, IP, IPv6, TCP, UDP
from pathlib import Path
from statistics import mean, pstdev
import csv
import json

# ============================================================
# CYBERSHIELD V7.10
# TCP PAYLOAD OVERLAP EVIDENCE TRACKER
# ============================================================

CAPTURE_TIME = 60
CAPTURE_INTERFACE = "en0"
IDLE_TIMEOUT = 60
CLOSE_GRACE_SECONDS = 2

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_FILE = BASE_DIR / "data" / "live_flows_v7_10.csv"

active_sessions = {}
all_sessions = {}

session_counter = 0
late_tcp_packets = 0
unmatched_synack_packets = 0


# ============================================================
# PACKET DETAILS
# ============================================================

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


# ============================================================
# SESSION CREATION
# ============================================================

def create_session(details, timestamp, start_reason):

    global session_counter
    session_counter += 1

    src_ip, src_port, dst_ip, dst_port, protocol = details

    return {
        "session_id": session_counter,
        "protocol": protocol,

        "source_ip": src_ip,
        "source_port": src_port,
        "destination_ip": dst_ip,
        "destination_port": dst_port,

        "src_endpoint": (src_ip, src_port),
        "direction_confirmed": False,

        "session_start_reason": start_reason,
        "session_end_reason": "CAPTURE_ENDED",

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

        # Directional TTL observations
        "fwd_ipv4_ttl_values": [],
        "bwd_ipv4_ttl_values": [],
        "fwd_ipv6_hlim_values": [],
        "bwd_ipv6_hlim_values": [],

        # TCP flags
        "tcp_syn": 0,
        "tcp_ack": 0,
        "tcp_fin": 0,
        "tcp_rst": 0,
        "tcp_psh": 0,

        "syn_retransmissions": 0,

        # TCP handshake
        "syn_time": None,
        "syn_sequence": None,
        "synack_time": None,
        "server_sequence": None,
        "ack_time": None,

        # TCP connection state
        "fin_forward": False,
        "fin_backward": False,
        "rst_seen": False,

        "terminal": False,
        "terminal_time": None,

        "connection_status": (
            "NOT_APPLICABLE"
            if protocol == "UDP"
            else "HANDSHAKE_NOT_OBSERVED"
        ),

        # V7.10 sequence tracking
        "fwd_tcp_seq_anchor": None,
        "bwd_tcp_seq_anchor": None,

        # Store individual packet observations.
        # Each observation retains its original sequence
        # number, relative range, timestamp and payload length.
        "fwd_tcp_observations": [],
        "bwd_tcp_observations": [],

        "fwd_tcp_retransmissions": 0,
        "bwd_tcp_retransmissions": 0,

        "tcp_retransmission_events": []
    }


def start_session(key, details, timestamp, start_reason):

    session = create_session(details, timestamp, start_reason)

    all_sessions[session["session_id"]] = session
    active_sessions[key] = session["session_id"]

    return session


# ============================================================
# SESSION MANAGEMENT
# ============================================================

def retire_session(session, reason, timestamp):

    session["session_end_reason"] = reason
    session["terminal"] = True
    session["terminal_time"] = timestamp

    if session["protocol"] == "TCP":
        session["connection_status"] = reason


def get_active_session(key, timestamp):

    session_id = active_sessions.get(key)

    if session_id is None:
        return None

    session = all_sessions[session_id]

    if timestamp - session["last_seen"] > IDLE_TIMEOUT:

        retire_session(session, "TIMEOUT", timestamp)

        if active_sessions.get(key) == session_id:
            del active_sessions[key]

        return None

    return session


# ============================================================
# DIRECTION REVERSAL
# ============================================================

def reverse_direction(session):

    pairs = [
        ("fwd_packets", "bwd_packets"),
        ("fwd_bytes", "bwd_bytes"),
        ("fwd_times", "bwd_times"),
        ("fwd_ipv4_ttl_values", "bwd_ipv4_ttl_values"),
        ("fwd_ipv6_hlim_values", "bwd_ipv6_hlim_values"),
        ("fwd_tcp_seq_anchor", "bwd_tcp_seq_anchor"),
        ("fwd_tcp_observations", "bwd_tcp_observations"),
        ("fwd_tcp_retransmissions", "bwd_tcp_retransmissions")
    ]

    for first, second in pairs:
        session[first], session[second] = (
            session[second],
            session[first]
        )

    for event in session["tcp_retransmission_events"]:

        if event["direction"] == "forward":
            event["direction"] = "backward"

        elif event["direction"] == "backward":
            event["direction"] = "forward"


# ============================================================
# V7.10 TCP OVERLAP EVIDENCE TRACKING
# ============================================================

def track_tcp_payload_retransmission(session, packet, is_forward):
    """
    Detect sequence-range overlaps with previously observed
    payload packets in the same direction.

    This is an overlap heuristic, not proof of retransmission.
    """

    payload_length = len(bytes(packet[TCP].payload))

    # Ignore packets without TCP payload.
    if payload_length <= 0:
        return False

    direction = "forward" if is_forward else "backward"
    prefix = "fwd" if is_forward else "bwd"

    anchor_key = f"{prefix}_tcp_seq_anchor"
    observations_key = f"{prefix}_tcp_observations"
    count_key = f"{prefix}_tcp_retransmissions"

    sequence = int(packet[TCP].seq) % (2 ** 32)
    timestamp = float(packet.time)

    # First observed payload sequence is the anchor.
    if session[anchor_key] is None:
        session[anchor_key] = sequence

    anchor = session[anchor_key]

    # Convert TCP's 32-bit sequence into a relative value.
    relative_start = (
        (sequence - anchor + (2 ** 31)) % (2 ** 32)
    ) - (2 ** 31)

    relative_end = relative_start + payload_length

    observations = session[observations_key]

    overlapping_observations = []

    for previous in observations:

        previous_start = previous["relative_start"]
        previous_end = previous["relative_end"]

        overlap_start = max(relative_start, previous_start)
        overlap_end = min(relative_end, previous_end)

        # No overlap.
        if overlap_start >= overlap_end:
            continue

        # Determine overlap classification.
        if (
            relative_start == previous_start
            and relative_end == previous_end
        ):
            overlap_type = "EXACT"

        else:
            overlap_type = "PARTIAL"

        overlapping_observations.append({
            "previous_timestamp": previous["timestamp"],
            "previous_sequence": previous["sequence"],
            "previous_payload_length": previous["payload_length"],
            "previous_relative_start": previous_start,
            "previous_relative_end": previous_end,

            "overlap_start": overlap_start,
            "overlap_end": overlap_end,
            "overlap_bytes": overlap_end - overlap_start,

            "overlap_type": overlap_type,

            "time_difference_seconds": (
                timestamp - previous["timestamp"]
            )
        })

    is_candidate = bool(overlapping_observations)

    if is_candidate:

        session[count_key] += 1

        exact_count = sum(
            item["overlap_type"] == "EXACT"
            for item in overlapping_observations
        )

        partial_count = sum(
            item["overlap_type"] == "PARTIAL"
            for item in overlapping_observations
        )

        # One event per current packet, even if it overlaps
        # more than one earlier observation.
        event = {
            "direction": direction,

            "current_timestamp": timestamp,
            "current_sequence": sequence,
            "current_payload_length": payload_length,

            "current_relative_start": relative_start,
            "current_relative_end": relative_end,

            "overlap_type": (
                "EXACT"
                if exact_count > 0 and partial_count == 0
                else "PARTIAL"
                if partial_count > 0 and exact_count == 0
                else "MIXED"
            ),

            "exact_overlap_count": exact_count,
            "partial_overlap_count": partial_count,

            "previous_observations": overlapping_observations
        }

        session["tcp_retransmission_events"].append(event)

    # Save the current packet as an observation for future
    # comparisons. Do this even if it was not a candidate.
    observations.append({
        "timestamp": timestamp,
        "sequence": sequence,
        "payload_length": payload_length,
        "relative_start": relative_start,
        "relative_end": relative_end
    })

    return is_candidate


# ============================================================
# TCP SESSION MATCHING
# ============================================================

def match_initial_syn(key, details, packet, timestamp):

    current = get_active_session(key, timestamp)

    src_ip, src_port, dst_ip, dst_port, protocol = details

    new_client = (src_ip, src_port)
    sequence = packet[TCP].seq

    if (
        current is not None
        and current["syn_sequence"] == sequence
        and current["src_endpoint"] == new_client
    ):

        current["syn_retransmissions"] += 1
        return current

    if current is not None and not current["terminal"]:
        retire_session(current, "REPLACED", timestamp)

    session = start_session(
        key, details, timestamp, "INITIAL_SYN"
    )

    session["src_endpoint"] = new_client
    session["source_ip"] = src_ip
    session["source_port"] = src_port
    session["destination_ip"] = dst_ip
    session["destination_port"] = dst_port

    session["direction_confirmed"] = True
    session["syn_time"] = timestamp
    session["syn_sequence"] = sequence

    return session


def match_syn_ack(key, details, packet, timestamp):

    global unmatched_synack_packets

    current = get_active_session(key, timestamp)

    if current is None:

        return start_session(
            key, details, timestamp, "MIDSTREAM_SYN_ACK"
        )

    if current["terminal"]:
        return None

    if current["syn_sequence"] is None:
        return current

    expected_ack = (
        current["syn_sequence"] + 1
    ) % (2 ** 32)

    src_ip, src_port, dst_ip, dst_port, protocol = details

    is_reverse = (
        (src_ip, src_port) != current["src_endpoint"]
    )

    if is_reverse and packet[TCP].ack == expected_ack:
        return current

    unmatched_synack_packets += 1
    return None


def match_regular_tcp(key, details, packet, timestamp, flags):

    global late_tcp_packets

    current = get_active_session(key, timestamp)

    if current is None:

        return start_session(
            key, details, timestamp, "MIDSTREAM"
        )

    if current["terminal"]:

        pure_ack = (
            bool(flags & 0x10)
            and not bool(flags & 0x02)
            and not bool(flags & 0x01)
            and not bool(flags & 0x04)
            and len(bytes(packet[TCP].payload)) == 0
        )

        grace_period = timestamp - current["terminal_time"]

        if (
            current["connection_status"] == "CLOSED"
            and pure_ack
            and 0 <= grace_period <= CLOSE_GRACE_SECONDS
        ):
            return current

        late_tcp_packets += 1
        return None

    return current


def get_tcp_session(key, details, packet, timestamp, flags):

    syn = bool(flags & 0x02)
    ack = bool(flags & 0x10)

    if syn and not ack:
        return match_initial_syn(key, details, packet, timestamp)

    if syn and ack:
        return match_syn_ack(key, details, packet, timestamp)

    return match_regular_tcp(
        key, details, packet, timestamp, flags
    )


# ============================================================
# PACKET PROCESSING
# ============================================================

def process_packet(packet):

    details = get_packet_details(packet)

    if details is None:
        return

    src_ip, src_port, dst_ip, dst_port, protocol = details

    timestamp = float(packet.time)

    if IP in packet:
        packet_size = len(packet[IP])

    elif IPv6 in packet:
        packet_size = len(packet[IPv6])

    else:
        return

    key = get_key(details)

    if protocol == "TCP":

        flags = int(packet[TCP].flags)

        syn = bool(flags & 0x02)
        ack = bool(flags & 0x10)
        fin = bool(flags & 0x01)
        rst = bool(flags & 0x04)
        psh = bool(flags & 0x08)

        session = get_tcp_session(
            key, details, packet, timestamp, flags
        )

        if session is None:
            return

    else:

        flags = 0
        syn = ack = fin = rst = psh = False

        session = get_active_session(key, timestamp)

        if session is None:

            session = start_session(
                key, details, timestamp, "UDP"
            )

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

    # Directional TTL collection.
    if IP in packet:

        ttl = int(packet[IP].ttl)

        if is_forward:
            session["fwd_ipv4_ttl_values"].append(ttl)
        else:
            session["bwd_ipv4_ttl_values"].append(ttl)

    elif IPv6 in packet:

        hlim = int(packet[IPv6].hlim)

        if is_forward:
            session["fwd_ipv6_hlim_values"].append(hlim)
        else:
            session["bwd_ipv6_hlim_values"].append(hlim)

    if protocol != "TCP":
        return

    # V7.10 detailed overlap evidence.
    track_tcp_payload_retransmission(
        session, packet, is_forward
    )

    session["tcp_syn"] += int(syn)
    session["tcp_ack"] += int(ack)
    session["tcp_fin"] += int(fin)
    session["tcp_rst"] += int(rst)
    session["tcp_psh"] += int(psh)

    # SYN-ACK validation.
    if syn and ack and not is_forward:

        if (
            session["syn_time"] is not None
            and session["synack_time"] is None
            and packet[TCP].ack ==
            (session["syn_sequence"] + 1) % (2 ** 32)
        ):

            session["synack_time"] = timestamp
            session["server_sequence"] = packet[TCP].seq

    # Final ACK validation.
    elif ack and not syn and is_forward:

        if (
            session["synack_time"] is not None
            and session["ack_time"] is None
            and packet[TCP].ack ==
            (session["server_sequence"] + 1) % (2 ** 32)
        ):

            session["ack_time"] = timestamp
            session["connection_status"] = "ESTABLISHED"

    if fin:

        if is_forward:
            session["fin_forward"] = True
        else:
            session["fin_backward"] = True

        if (
            session["fin_forward"]
            and session["fin_backward"]
        ):
            retire_session(session, "CLOSED", timestamp)

    if rst:

        session["rst_seen"] = True
        retire_session(session, "RESET", timestamp)


# ============================================================
# FLOW STATISTICS
# ============================================================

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

        duration = session["last_seen"] - session["start"]

        lengths = session["packet_lengths"]

        handshake_complete = (
            session["syn_time"] is not None
            and session["synack_time"] is not None
            and session["ack_time"] is not None
        )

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

            "source_ip": session["source_ip"],
            "source_port": session["source_port"],
            "destination_ip": session["destination_ip"],
            "destination_port": session["destination_port"],

            "session_start_reason": session["session_start_reason"],
            "session_end_reason": session["session_end_reason"],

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

            # TTL observations
            "fwd_ipv4_ttl_values": json.dumps(
                session["fwd_ipv4_ttl_values"]
            ),

            "bwd_ipv4_ttl_values": json.dumps(
                session["bwd_ipv4_ttl_values"]
            ),

            "fwd_ipv6_hlim_values": json.dumps(
                session["fwd_ipv6_hlim_values"]
            ),

            "bwd_ipv6_hlim_values": json.dumps(
                session["bwd_ipv6_hlim_values"]
            ),

            # TCP flags
            "tcp_syn": session["tcp_syn"],
            "tcp_ack": session["tcp_ack"],
            "tcp_fin": session["tcp_fin"],
            "tcp_rst": session["tcp_rst"],
            "tcp_psh": session["tcp_psh"],

            "syn_retransmissions": session["syn_retransmissions"],

            # V7.10 overlap counts and full evidence
            "fwd_tcp_retransmissions": (
                session["fwd_tcp_retransmissions"]
            ),

            "bwd_tcp_retransmissions": (
                session["bwd_tcp_retransmissions"]
            ),

            "tcp_retransmission_events": json.dumps(
                session["tcp_retransmission_events"]
            ),

            # Keep raw packet observations for audit.
            "fwd_tcp_observations": json.dumps(
                session["fwd_tcp_observations"]
            ),

            "bwd_tcp_observations": json.dumps(
                session["bwd_tcp_observations"]
            ),

            "synack_delay": synack_delay,
            "ack_delay": ack_delay,

            "handshake_complete": handshake_complete,
            "connection_status": session["connection_status"],

            "capture_status": "CAPTURE_ENDED"
        })

    return results


# ============================================================
# MAIN CAPTURE
# ============================================================

print("\n====== CYBERSHIELD V7.10 SESSION TRACKER ======\n")

print("Interface:", CAPTURE_INTERFACE)
print("Capture duration:", CAPTURE_TIME, "seconds\n")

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


# ============================================================
# CAPTURE SUMMARY
# ============================================================

print("\n====== V7.10 CAPTURE SUMMARY ======\n")

print("Total sessions:", len(results))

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

print("Late TCP packets ignored:", late_tcp_packets)
print("Unmatched SYN-ACK packets:", unmatched_synack_packets)

# TTL summary
print("\nTTL OBSERVATIONS")

print(
    "Forward IPv4 TTL:",
    sum(len(s["fwd_ipv4_ttl_values"]) for s in all_sessions.values())
)

print(
    "Backward IPv4 TTL:",
    sum(len(s["bwd_ipv4_ttl_values"]) for s in all_sessions.values())
)

print(
    "Forward IPv6 Hop Limit:",
    sum(len(s["fwd_ipv6_hlim_values"]) for s in all_sessions.values())
)

print(
    "Backward IPv6 Hop Limit:",
    sum(len(s["bwd_ipv6_hlim_values"]) for s in all_sessions.values())
)

# V7.10 candidate summary
forward_candidates = sum(
    row["fwd_tcp_retransmissions"] for row in results
)

backward_candidates = sum(
    row["bwd_tcp_retransmissions"] for row in results
)

all_events = [
    event
    for session in all_sessions.values()
    for event in session["tcp_retransmission_events"]
]

print("\nTCP PAYLOAD OVERLAP CANDIDATES")

print("Forward:", forward_candidates)
print("Backward:", backward_candidates)
print("Total:", len(all_events))

print(
    "Exact overlap events:",
    sum(event["overlap_type"] == "EXACT" for event in all_events)
)

print(
    "Partial overlap events:",
    sum(event["overlap_type"] == "PARTIAL" for event in all_events)
)

print(
    "Mixed overlap events:",
    sum(event["overlap_type"] == "MIXED" for event in all_events)
)

print("\nCSV saved to:", OUTPUT_FILE)

# Print first five sessions.
for row in results[:5]:

    print("\n----------------------------------------")
    print("Session:", row["session_id"])

    print(
        row["protocol"], "|",
        f"{row['source_ip']}:{row['source_port']} -> "
        f"{row['destination_ip']}:{row['destination_port']}"
    )

    print("Packets:", row["total_packets"])
    print("Duration:", round(row["duration"], 4), "seconds")

    print("Direction confirmed:", row["direction_confirmed"])
    print("Handshake complete:", row["handshake_complete"])

    print(
        "Forward overlap candidates:",
        row["fwd_tcp_retransmissions"]
    )

    print(
        "Backward overlap candidates:",
        row["bwd_tcp_retransmissions"]
    )

    print("Connection status:", row["connection_status"])
    print("End reason:", row["session_end_reason"])

print("\nCapture finished.")
