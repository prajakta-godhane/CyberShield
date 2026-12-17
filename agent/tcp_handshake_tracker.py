
from scapy.all import sniff, IP, IPv6, TCP
from datetime import datetime

handshakes = {}


def get_connection_key(src_ip, src_port, dst_ip, dst_port):
    endpoints = sorted([
        (src_ip, src_port),
        (dst_ip, dst_port)
    ])
    return tuple(endpoints)


def analyze_packet(packet):

    if TCP not in packet:
        return

    tcp = packet[TCP]

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

    else:
        return

    src_port = tcp.sport
    dst_port = tcp.dport

    flags = int(tcp.flags)
    timestamp = float(packet.time)

    is_syn = bool(flags & 0x02)
    is_ack = bool(flags & 0x10)

    key = get_connection_key(
        src_ip, src_port, dst_ip, dst_port
    )

    # 1. Client sends SYN
    if is_syn and not is_ack:

        handshakes[key] = {
            "client": (src_ip, src_port),
            "server": (dst_ip, dst_port),
            "syn_time": timestamp,
            "syn_sequence": tcp.seq,
            "synack_time": None,
            "ack_time": None,
            "server_sequence": None
        }

        print(
            f"SYN detected: {src_ip}:{src_port} "
            f"-> {dst_ip}:{dst_port}"
        )

    # 2. Server sends SYN-ACK
    elif is_syn and is_ack:

        flow = handshakes.get(key)

        if flow is None:
            return

        if (src_ip, src_port) != flow["server"]:
            return

        if flow["synack_time"] is None:
            flow["synack_time"] = timestamp
            flow["server_sequence"] = tcp.seq

            delay = timestamp - flow["syn_time"]

            print(f"SYN-ACK detected | Delay: {delay:.6f} sec")

    # 3. Client sends final ACK
    elif is_ack and not is_syn:

        flow = handshakes.get(key)

        if flow is None:
            return

        if (src_ip, src_port) != flow["client"]:
            return

        if flow["synack_time"] is None:
            return

        if flow["ack_time"] is None:
            flow["ack_time"] = timestamp

            delay = timestamp - flow["synack_time"]

            print(f"Final ACK detected | Delay: {delay:.6f} sec")


print("====== CYBERSHIELD V5 HANDSHAKE TRACKER ======")
print("Capturing for 30 seconds...")

sniff(
    timeout=30,
    prn=analyze_packet,
    store=False
)

print("\n====== HANDSHAKE SUMMARY ======")

completed = 0

for key, flow in handshakes.items():

    if flow["ack_time"] is None:
        continue

    completed += 1

    synack_delay = flow["synack_time"] - flow["syn_time"]
    ack_delay = flow["ack_time"] - flow["synack_time"]

    print("\nConnection:")
    print(f"Client: {flow['client']}")
    print(f"Server: {flow['server']}")
    print(f"SYN sequence: {flow['syn_sequence']}")
    print(f"Server sequence: {flow['server_sequence']}")
    print(f"SYN to SYN-ACK: {synack_delay:.6f} sec")
    print(f"SYN-ACK to ACK: {ack_delay:.6f} sec")

print(f"\nCompleted handshakes: {completed}")
print("Capture finished.")
