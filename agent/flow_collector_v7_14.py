
from scapy.all import (
    sniff, IP, IPv6, TCP, UDP, wrpcap
)
from pathlib import Path
from statistics import mean, pstdev
import csv
import json
import hashlib
import os

# ============================================================
# CYBERSHIELD V7.14 - PARTIAL OVERLAP BYTE HASH VERIFICATION
# ============================================================

CAPTURE_TIME = int(os.getenv("CYBERSHIELD_CAPTURE_TIME", "15"))
CAPTURE_INTERFACE = os.getenv("CYBERSHIELD_CAPTURE_INTERFACE", "en0")
IDLE_TIMEOUT = 60
CLOSE_GRACE_SECONDS = 2

BASE_DIR = Path(__file__).resolve().parent.parent

CSV_FILE = Path(os.getenv(
    "CYBERSHIELD_CAPTURE_CSV", str(BASE_DIR / "data" / "live_flows_v7_14.csv")
))
PCAP_FILE = Path(os.getenv(
    "CYBERSHIELD_CAPTURE_PCAP", str(BASE_DIR / "data" / "live_capture_v7_14.pcap")
))

active_sessions = {}
all_sessions = {}

captured_packets = []
packet_counter = 0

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
# TCP PACKET METADATA
# ============================================================

def get_tcp_metadata(packet):

    if TCP not in packet:
        return {}

    tcp = packet[TCP]

    return {
        "sequence": int(tcp.seq),
        "acknowledgment": int(tcp.ack),
        "flags": str(tcp.flags),
        "flags_value": int(tcp.flags),
        "window": int(tcp.window),
        "payload_length": len(bytes(tcp.payload))
    }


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
        ),

        # V7.11 directional TCP tracking
        "fwd_tcp_seq_anchor": None,
        "bwd_tcp_seq_anchor": None,

        "fwd_tcp_observations": [],
        "bwd_tcp_observations": [],

        "fwd_tcp_retransmissions": 0,
        "bwd_tcp_retransmissions": 0,

        "tcp_retransmission_events": [],
        "tcp_ack_observations": []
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
# TCP OVERLAP EVIDENCE TRACKING
# ============================================================

def track_tcp_payload_retransmission(
    session, packet, is_forward, current_packet_index
):

    """
    Detect TCP payload sequence overlaps.

    This is a candidate detector, not proof of retransmission.

    Each event records:
    - Current packet metadata
    - Previous overlapping packet metadata
    - Sequence ranges
    - Overlap bytes
    - Time difference
    - Packet indexes for PCAP investigation
    """

    tcp = packet[TCP]

    payload_bytes = bytes(tcp.payload)
    payload_length = len(payload_bytes)

    if payload_length <= 0:
        return False

    payload_hash = hashlib.sha256(payload_bytes).hexdigest()

    direction = "forward" if is_forward else "backward"
    prefix = "fwd" if is_forward else "bwd"

    anchor_key = f"{prefix}_tcp_seq_anchor"
    observations_key = f"{prefix}_tcp_observations"
    count_key = f"{prefix}_tcp_retransmissions"

    sequence = int(tcp.seq) % (2 ** 32)
    timestamp = float(packet.time)

    acknowledgment = int(tcp.ack)
    flags = str(tcp.flags)
    flags_value = int(tcp.flags)
    window = int(tcp.window)

    if session[anchor_key] is None:
        session[anchor_key] = sequence

    anchor = session[anchor_key]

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

        if overlap_start >= overlap_end:
            continue

        if (
            relative_start == previous_start
            and relative_end == previous_end
        ):
            overlap_type = "EXACT"
        else:
            overlap_type = "PARTIAL"

        # V7.14: Compare only the bytes shared by both sequence ranges.
        current_slice = payload_bytes[
            overlap_start - relative_start:
            overlap_end - relative_start
        ]

        previous_payload = previous["payload_bytes"]

        previous_slice = previous_payload[
            overlap_start - previous_start:
            overlap_end - previous_start
        ]

        current_overlap_hash = hashlib.sha256(
            current_slice
        ).hexdigest()

        previous_overlap_hash = hashlib.sha256(
            previous_slice
        ).hexdigest()

        same_overlap_hash = (
            current_overlap_hash == previous_overlap_hash
        )

        overlapping_observations.append({

            "previous_packet_index": previous["packet_index"],

            "previous_timestamp": previous["timestamp"],
            "previous_sequence": previous["sequence"],
            "previous_acknowledgment": previous["acknowledgment"],

            "previous_flags": previous["flags"],
            "previous_flags_value": previous["flags_value"],
            "previous_window": previous["window"],

            "previous_payload_length": previous["payload_length"],

            "previous_relative_start": previous_start,
            "previous_relative_end": previous_end,

            "overlap_start": overlap_start,
            "overlap_end": overlap_end,
            "overlap_bytes": overlap_end - overlap_start,

            "overlap_type": overlap_type,

            "current_overlap_sha256": current_overlap_hash,
            "previous_overlap_sha256": previous_overlap_hash,
            "same_overlap_payload_hash": same_overlap_hash,

            "time_difference_seconds": (
                timestamp - previous["timestamp"]
            ),

            "same_payload_length": (
                payload_length == previous["payload_length"]
            ),

            "previous_payload_sha256": previous["payload_sha256"],

            "same_payload_hash": (
                payload_hash == previous["payload_sha256"]
                if (
                    overlap_type == "EXACT"
                    and payload_length == previous["payload_length"]
                )
                else None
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

        # Find ACKs observed in the opposite direction before this packet.
        data_prefix = "fwd" if is_forward else "bwd"
        data_anchor = session[f"{data_prefix}_tcp_seq_anchor"]

        prior_ack_evidence = []

        if data_anchor is not None:
            for ack_item in session["tcp_ack_observations"]:
                if ack_item["direction"] == (
                    "backward" if is_forward else "forward"
                ) and ack_item["timestamp"] <= timestamp:

                    ack_relative = (
                        (ack_item["acknowledgment"] - data_anchor
                         + (2 ** 31)) % (2 ** 32)
                    ) - (2 ** 31)

                    if ack_relative >= relative_end:
                        prior_ack_evidence.append({
                            **ack_item,
                            "ack_relative_to_data": ack_relative,
                            "data_relative_end": relative_end,
                            "acknowledged_data_end": True
                        })

        comparable_hashes = [
            item["same_payload_hash"]
            for item in overlapping_observations
            if item["same_payload_hash"] is not None
        ]

        identical_hash_count = sum(
            value is True for value in comparable_hashes
        )

        different_hash_count = sum(
            value is False for value in comparable_hashes
        )

        if not comparable_hashes:
            hash_comparison = "NOT_COMPARABLE"
        elif identical_hash_count and different_hash_count:
            hash_comparison = "MIXED"
        elif identical_hash_count:
            hash_comparison = "IDENTICAL"
        else:
            hash_comparison = "DIFFERENT"

        overlap_hash_values = [
            item["same_overlap_payload_hash"]
            for item in overlapping_observations
        ]

        identical_overlap_count = sum(
            value is True for value in overlap_hash_values
        )

        different_overlap_count = sum(
            value is False for value in overlap_hash_values
        )

        if identical_overlap_count and different_overlap_count:
            overlap_hash_comparison = "MIXED"
        elif identical_overlap_count:
            overlap_hash_comparison = "IDENTICAL"
        else:
            overlap_hash_comparison = "DIFFERENT"

        event = {

            "direction": direction,

            "current_payload_sha256": payload_hash,

            "payload_hash_comparison": hash_comparison,
            "identical_payload_hash_count": identical_hash_count,
            "different_payload_hash_count": different_hash_count,

            "overlap_payload_hash_comparison": overlap_hash_comparison,
            "identical_overlap_hash_count": identical_overlap_count,
            "different_overlap_hash_count": different_overlap_count,

            "prior_ack_evidence": prior_ack_evidence,
            "prior_ack_observed": bool(prior_ack_evidence),

            "current_packet_index": current_packet_index,
            "current_timestamp": timestamp,

            "current_sequence": sequence,
            "current_acknowledgment": acknowledgment,

            "current_flags": flags,
            "current_flags_value": flags_value,
            "current_window": window,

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

    # Store this packet for future comparisons.
    observations.append({

        "packet_index": current_packet_index,

        "timestamp": timestamp,
        "sequence": sequence,
        "acknowledgment": acknowledgment,

        "flags": flags,
        "flags_value": flags_value,
        "window": window,

        "payload_length": payload_length,
        "payload_sha256": payload_hash,

        # Internal use only; removed before writing observations to CSV.
        "payload_bytes": payload_bytes,

        "relative_start": relative_start,
        "relative_end": relative_end
    })

    return is_candidate


# ============================================================
# V7.12 TCP ACK EVIDENCE TRACKING
# ============================================================

def track_tcp_ack(session, packet, is_forward, current_packet_index):
    """
    Record TCP ACK observations, including ACK-only packets.

    ACK values are interpreted relative to the opposite direction's
    sequence anchor when that anchor is available.
    """

    tcp = packet[TCP]
    flags = int(tcp.flags)

    # Only packets with the ACK flag carry a valid acknowledgment field.
    if not (flags & 0x10):
        return

    direction = "forward" if is_forward else "backward"
    opposite_prefix = "bwd" if is_forward else "fwd"
    opposite_anchor = session[f"{opposite_prefix}_tcp_seq_anchor"]

    acknowledgment = int(tcp.ack) % (2 ** 32)
    ack_relative = None

    if opposite_anchor is not None:
        ack_relative = (
            (acknowledgment - opposite_anchor + (2 ** 31))
            % (2 ** 32)
        ) - (2 ** 31)

    session["tcp_ack_observations"].append({
        "packet_index": current_packet_index,
        "timestamp": float(packet.time),
        "direction": direction,
        "acknowledgment": acknowledgment,
        "ack_relative_to_peer": ack_relative,
        "flags": str(tcp.flags),
        "flags_value": flags,
        "payload_length": len(bytes(tcp.payload)),
        "ack_only": len(bytes(tcp.payload)) == 0
    })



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

def process_packet(packet, current_packet_index):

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

    # TTL collection.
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

    # V7.11: detailed TCP overlap tracking.
    track_tcp_payload_retransmission(
        session,
        packet,
        is_forward,
        current_packet_index
    )

    # V7.12: record ACK-bearing packets, including zero-payload ACKs.
    track_tcp_ack(
        session,
        packet,
        is_forward,
        current_packet_index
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

    # Final handshake ACK validation.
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
# CAPTURE WRAPPER
# ============================================================

def capture_packet(packet):

    global packet_counter

    packet_counter += 1

    # Keep the original packet for PCAP writing.
    captured_packets.append(packet.copy())

    # Process the same packet for flow statistics.
    process_packet(packet, packet_counter)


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

            "fwd_tcp_retransmissions": (
                session["fwd_tcp_retransmissions"]
            ),

            "bwd_tcp_retransmissions": (
                session["bwd_tcp_retransmissions"]
            ),

            "tcp_retransmission_events": json.dumps(
                session["tcp_retransmission_events"]
            ),

            "fwd_tcp_observations": json.dumps([
                {
                    key: value
                    for key, value in item.items()
                    if key != "payload_bytes"
                }
                for item in session["fwd_tcp_observations"]
            ]),

            "bwd_tcp_observations": json.dumps([
                {
                    key: value
                    for key, value in item.items()
                    if key != "payload_bytes"
                }
                for item in session["bwd_tcp_observations"]
            ]),

            "tcp_ack_observations": json.dumps(
                session["tcp_ack_observations"]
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

print("\n====== CYBERSHIELD V7.14 ======\n")

print("Interface:", CAPTURE_INTERFACE)
print("Duration:", CAPTURE_TIME, "seconds")
print("CSV:", CSV_FILE)
print("PCAP:", PCAP_FILE)

CSV_FILE.parent.mkdir(parents=True, exist_ok=True)

try:

    sniff(
        iface=CAPTURE_INTERFACE,
        timeout=CAPTURE_TIME,
        prn=capture_packet,
        store=False
    )

except KeyboardInterrupt:

    print("\nCapture stopped by user.")

except Exception as error:

    print("\nCapture error:", error)
    raise

# ============================================================
# SAVE PCAP
# ============================================================

if captured_packets:

    wrpcap(
        str(PCAP_FILE),
        captured_packets
    )

    print("\nPCAP saved successfully.")

else:

    print("\nNo packets captured; PCAP not created.")


# ============================================================
# SAVE CSV
# ============================================================

results = build_results()

if results:

    with open(CSV_FILE, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=results[0].keys()
        )

        writer.writeheader()
        writer.writerows(results)

    print("CSV saved successfully.")

else:

    print("No flow records to save.")


# ============================================================
# CAPTURE SUMMARY
# ============================================================

print("\n====== V7.14 CAPTURE SUMMARY ======\n")

print("Captured packets:", len(captured_packets))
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

all_events = [
    event
    for session in all_sessions.values()
    for event in session["tcp_retransmission_events"]
]

print("\nTCP OVERLAP CANDIDATES")

print(
    "Forward:",
    sum(row["fwd_tcp_retransmissions"] for row in results)
)

print(
    "Backward:",
    sum(row["bwd_tcp_retransmissions"] for row in results)
)

print("Total:", len(all_events))

print(
    "Exact:",
    sum(event["overlap_type"] == "EXACT" for event in all_events)
)

print(
    "Partial:",
    sum(event["overlap_type"] == "PARTIAL" for event in all_events)
)

print(
    "Mixed:",
    sum(event["overlap_type"] == "MIXED" for event in all_events)
)

print("\nOutput files:")
print(CSV_FILE)
print(PCAP_FILE)

print("\nCapture finished.")
