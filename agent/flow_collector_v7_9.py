from scapy.all import sniff, IP, IPv6, TCP, UDP
from statistics import mean, pstdev
from pathlib import Path
import csv
import json

# ---------------- CONFIGURATION ----------------

CAPTURE_TIME = 60
CAPTURE_INTERFACE = "en0"
IDLE_TIMEOUT = 60
CLOSE_GRACE_SECONDS = 2

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_FILE = BASE_DIR / "data" / "live_flows_v7_9.csv"

active_sessions = {}
all_sessions = {}

session_counter = 0
late_tcp_packets = 0
unmatched_synack_packets = 0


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


# ---------------- SESSION CREATION ----------------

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

        # V7.8: Directional TTL observations
        "fwd_ipv4_ttl_values": [],
        "bwd_ipv4_ttl_values": [],
        "fwd_ipv6_hlim_values": [],
        "bwd_ipv6_hlim_values": [],

        "tcp_syn": 0,
        "tcp_ack": 0,
        "tcp_fin": 0,
        "tcp_rst": 0,
        "tcp_psh": 0,

        "syn_retransmissions": 0,

        # V7.9: TCP payload sequence tracking
        "fwd_tcp_seq_anchor": None,
        "bwd_tcp_seq_anchor": None,

        "fwd_tcp_seq_ranges": [],
        "bwd_tcp_seq_ranges": [],

        "fwd_tcp_retransmissions": 0,
        "bwd_tcp_retransmissions": 0,
        "tcp_retransmission_events": [],

        "syn_time": None,
        "syn_sequence": None,
        "synack_time": None,
        "server_sequence": None,
        "ack_time": None,

        "fin_forward": False,
        "fin_backward": False,
        "rst_seen": False,

        "terminal": False,
        "terminal_time": None,

        "connection_status": (
            "NOT_APPLICABLE"
            if protocol == "UDP"
            else "HANDSHAKE_NOT_OBSERVED"
        )
    }


def start_session(key, details, timestamp, start_reason):

    session = create_session(details, timestamp, start_reason)

    session_id = session["session_id"]

    all_sessions[session_id] = session
    active_sessions[key] = session_id

    return session


# ---------------- SESSION RETIREMENT ----------------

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

    idle_time = timestamp - session["last_seen"]

    if idle_time > IDLE_TIMEOUT:

        retire_session(session, "TIMEOUT", timestamp)

        if active_sessions.get(key) == session_id:
            del active_sessions[key]

        return None

    return session


# ---------------- DIRECTION ----------------

def reverse_direction(session):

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

    # Reverse directional TTL observations.
    session["fwd_ipv4_ttl_values"], session["bwd_ipv4_ttl_values"] = (
        session["bwd_ipv4_ttl_values"],
        session["fwd_ipv4_ttl_values"]
    )

    session["fwd_ipv6_hlim_values"], session["bwd_ipv6_hlim_values"] = (
        session["bwd_ipv6_hlim_values"],
        session["fwd_ipv6_hlim_values"]
    )

    # V7.9: Reverse directional TCP tracking.
    session["fwd_tcp_seq_anchor"], session["bwd_tcp_seq_anchor"] = (
        session["bwd_tcp_seq_anchor"],
        session["fwd_tcp_seq_anchor"]
    )

    session["fwd_tcp_seq_ranges"], session["bwd_tcp_seq_ranges"] = (
        session["bwd_tcp_seq_ranges"],
        session["fwd_tcp_seq_ranges"]
    )

    session["fwd_tcp_retransmissions"], session["bwd_tcp_retransmissions"] = (
        session["bwd_tcp_retransmissions"],
        session["fwd_tcp_retransmissions"]
    )

    # Event directions must follow the reversed session orientation.
    for event in session["tcp_retransmission_events"]:
        if event["direction"] == "forward":
            event["direction"] = "backward"
        elif event["direction"] == "backward":
            event["direction"] = "forward"


# ---------------- TCP SEQUENCE TRACKING ----------------

def track_tcp_payload_retransmission(session, packet, is_forward):
    """Record evidence when a TCP payload range overlaps prior data.

    This is an overlap heuristic from the packets visible to this capture.
    It does not prove network packet loss and is not equivalent to UNSW-NB15
    sloss/dloss.
    """

    payload_length = len(bytes(packet[TCP].payload))

    # ACK-only, SYN-only, FIN-only and other empty-payload packets
    # do not contribute TCP data sequence ranges.
    if payload_length <= 0:
        return False

    direction = "forward" if is_forward else "backward"
    prefix = "fwd" if is_forward else "bwd"

    anchor_key = f"{prefix}_tcp_seq_anchor"
    ranges_key = f"{prefix}_tcp_seq_ranges"
    count_key = f"{prefix}_tcp_retransmissions"

    sequence = int(packet[TCP].seq) % (2 ** 32)
    timestamp = float(packet.time)

    # Use the first observed payload sequence as this direction's anchor.
    if session[anchor_key] is None:
        session[anchor_key] = sequence

    anchor = session[anchor_key]

    # Unwrap the 32-bit TCP sequence number relative to the anchor.
    relative_start = (
        (sequence - anchor + (2 ** 31)) % (2 ** 32)
    ) - (2 ** 31)
    relative_end = relative_start + payload_length

    observed_ranges = session[ranges_key]

    overlapping_ranges = [
        (start, end)
        for start, end in observed_ranges
        if relative_start < end and relative_end > start
    ]

    is_candidate = bool(overlapping_ranges)

    if is_candidate:
        session[count_key] += 1
        session["tcp_retransmission_events"].append({
            "direction": direction,
            "timestamp": timestamp,
            "sequence": sequence,
            "payload_length": payload_length,
            "relative_start": relative_start,
            "relative_end": relative_end,
            "overlapping_ranges": [
                {"start": start, "end": end}
                for start, end in overlapping_ranges
            ]
        })

    # Merge overlapping and adjacent intervals to keep the range list compact.
    merged_ranges = []

    for start, end in sorted(
        observed_ranges + [(relative_start, relative_end)]
    ):
        if not merged_ranges or start > merged_ranges[-1][1]:
            merged_ranges.append([start, end])
        else:
            merged_ranges[-1][1] = max(merged_ranges[-1][1], end)

    session[ranges_key] = [
        (start, end)
        for start, end in merged_ranges
    ]

    return is_candidate


# ---------------- TCP MATCHING ----------------

def match_initial_syn(key, details, packet, timestamp):

    current = get_active_session(key, timestamp)

    src_ip, src_port, dst_ip, dst_port, protocol = details

    new_client = (src_ip, src_port)
    sequence = packet[TCP].seq

    # Same initial SYN sequence and same client:
    # treat it as a retransmission.
    if (
        current is not None
        and current["syn_sequence"] == sequence
        and current["src_endpoint"] == new_client
    ):
        current["syn_retransmissions"] += 1
        return current

    # Different SYN sequence:
    # start a separate connection record.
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
    global late_tcp_packets

    current = get_active_session(key, timestamp)

    # Capture began after the initial SYN.
    if current is None:

        return start_session(
            key, details, timestamp, "MIDSTREAM_SYN_ACK"
        )

    # Do not attach new handshake packets to an
    # already closed or reset connection.
    if current["terminal"]:

        late_tcp_packets += 1
        return None

    # Initial SYN was not observed.
    if current["syn_sequence"] is None:
        return current

    expected_ack = (
        current["syn_sequence"] + 1
    ) % (2 ** 32)

    src_ip, src_port, dst_ip, dst_port, protocol = details

    is_reverse = (
        (src_ip, src_port) != current["src_endpoint"]
    )

    if (
        is_reverse
        and packet[TCP].ack == expected_ack
    ):
        return current

    unmatched_synack_packets += 1
    return None


def match_regular_tcp(key, details, packet, timestamp, flags):

    global late_tcp_packets

    current = get_active_session(key, timestamp)

    # No existing session: this may be a midstream capture.
    if current is None:

        return start_session(
            key, details, timestamp, "MIDSTREAM"
        )

    # Handle packets arriving after connection termination.
    if current["terminal"]:

        # A final pure ACK may follow the two FIN packets.
        pure_ack = (
            bool(flags & 0x10)
            and not bool(flags & 0x02)
            and not bool(flags & 0x01)
            and not bool(flags & 0x04)
            and len(bytes(packet[TCP].payload)) == 0
        )

        grace_period = (
            timestamp - current["terminal_time"]
        )

        if (
            current["connection_status"] == "CLOSED"
            and pure_ack
            and 0 <= grace_period <= CLOSE_GRACE_SECONDS
        ):
            return current

        # Ignore rather than manufacture a new session.
        late_tcp_packets += 1
        return None

    return current


def get_tcp_session(key, details, packet, timestamp, flags):

    syn = bool(flags & 0x02)
    ack = bool(flags & 0x10)

    if syn and not ack:

        return match_initial_syn(
            key, details, packet, timestamp
        )

    if syn and ack:

        return match_syn_ack(
            key, details, packet, timestamp
        )

    return match_regular_tcp(
        key, details, packet, timestamp, flags
    )


# ---------------- PACKET PROCESSING ----------------

def process_packet(packet):

    details = get_packet_details(packet)

    if details is None:
        return

    src_ip, src_port, dst_ip, dst_port, protocol = details

    timestamp = float(packet.time)

    # Count the IP packet only; exclude the Ethernet header.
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

    # -------- V7.8: COLLECT DIRECTIONAL TTL --------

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

    # -----------------------------------------------

    if protocol != "TCP":
        return

    # V7.9: Track repeated/overlapping TCP payload ranges.
    track_tcp_payload_retransmission(
        session, packet, is_forward
    )

    # Count TCP flags.
    session["tcp_syn"] += int(syn)
    session["tcp_ack"] += int(ack)
    session["tcp_fin"] += int(fin)
    session["tcp_rst"] += int(rst)
    session["tcp_psh"] += int(psh)

    # Verify SYN-ACK.
    if syn and ack and not is_forward:

        if (
            session["syn_time"] is not None
            and session["synack_time"] is None
            and packet[TCP].ack ==
            (session["syn_sequence"] + 1) % (2 ** 32)
        ):

            session["synack_time"] = timestamp
            session["server_sequence"] = packet[TCP].seq

    # Verify final handshake ACK.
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

            retire_session(session, "CLOSED", timestamp)

    # Track RST packets.
    if rst:

        session["rst_seen"] = True
        retire_session(session, "RESET", timestamp)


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

            # V7.8: Store observations as JSON arrays in CSV.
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

            "tcp_syn": session["tcp_syn"],
            "tcp_ack": session["tcp_ack"],
            "tcp_fin": session["tcp_fin"],
            "tcp_rst": session["tcp_rst"],
            "tcp_psh": session["tcp_psh"],

            "syn_retransmissions": session["syn_retransmissions"],

            # V7.9: Observed TCP payload retransmission candidates.
            "fwd_tcp_retransmissions": session["fwd_tcp_retransmissions"],
            "bwd_tcp_retransmissions": session["bwd_tcp_retransmissions"],
            "tcp_retransmission_events": json.dumps(
                session["tcp_retransmission_events"]
            ),

            "synack_delay": synack_delay,
            "ack_delay": ack_delay,

            "handshake_complete": handshake_complete,
            "connection_status": session["connection_status"],
            "capture_status": "CAPTURE_ENDED"
        })

    return results


# ---------------- MAIN CAPTURE ----------------

print("\n====== CYBERSHIELD V7.9 SESSION TRACKER ======\n")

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


# ---------------- CAPTURE SUMMARY ----------------

print("\n====== V7.9 CAPTURE SUMMARY ======\n")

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

print("Late TCP packets ignored:", late_tcp_packets)
print("Unmatched SYN-ACK packets:", unmatched_synack_packets)

# Count collected TTL observations.
fwd_ipv4_count = sum(
    len(all_sessions[i]["fwd_ipv4_ttl_values"])
    for i in all_sessions
)

bwd_ipv4_count = sum(
    len(all_sessions[i]["bwd_ipv4_ttl_values"])
    for i in all_sessions
)

fwd_ipv6_count = sum(
    len(all_sessions[i]["fwd_ipv6_hlim_values"])
    for i in all_sessions
)

bwd_ipv6_count = sum(
    len(all_sessions[i]["bwd_ipv6_hlim_values"])
    for i in all_sessions
)

print("\nTTL OBSERVATIONS")

print("Forward IPv4 TTL:", fwd_ipv4_count)
print("Backward IPv4 TTL:", bwd_ipv4_count)
print("Forward IPv6 Hop Limit:", fwd_ipv6_count)
print("Backward IPv6 Hop Limit:", bwd_ipv6_count)

# V7.9: Retransmission summary.
print("\nTCP PAYLOAD RETRANSMISSION CANDIDATES")

print(
    "Forward:",
    sum(row["fwd_tcp_retransmissions"] for row in results)
)

print(
    "Backward:",
    sum(row["bwd_tcp_retransmissions"] for row in results)
)

print(
    "Evidence events:",
    sum(len(session["tcp_retransmission_events"]) for session in all_sessions.values())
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

    print(
        "Forward TCP retransmission candidates:",
        row["fwd_tcp_retransmissions"]
    )

    print(
        "Backward TCP retransmission candidates:",
        row["bwd_tcp_retransmissions"]
    )

    print(f"Connection status: {row['connection_status']}")
    print(f"End reason: {row['session_end_reason']}")

    print(
        "Forward IPv4 TTL observations:",
        row["fwd_ipv4_ttl_values"]
    )

    print(
        "Backward IPv4 TTL observations:",
        row["bwd_ipv4_ttl_values"]
    )

print("\nCapture finished.")