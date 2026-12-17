
from scapy.all import sniff, IP, IPv6, TCP, UDP
from datetime import datetime

CAPTURE_SECONDS = 30
packet_count = 0


def process_packet(packet):
    global packet_count

    if IP in packet:
        ip = packet[IP]
        src_ip = ip.src
        dst_ip = ip.dst
        ttl = ip.ttl

    elif IPv6 in packet:
        ip = packet[IPv6]
        src_ip = ip.src
        dst_ip = ip.dst
        ttl = ip.hlim

    else:
        return

    protocol = "Other"
    src_port = 0
    dst_port = 0

    window = None
    sequence = None
    acknowledgment = None
    flags = None

    if TCP in packet:
        tcp = packet[TCP]

        protocol = "TCP"
        src_port = tcp.sport
        dst_port = tcp.dport

        window = tcp.window
        sequence = tcp.seq
        acknowledgment = tcp.ack
        flags = str(tcp.flags)

    elif UDP in packet:
        udp = packet[UDP]

        protocol = "UDP"
        src_port = udp.sport
        dst_port = udp.dport

    else:
        return

    packet_count += 1

    print("\nPacket:", packet_count)
    print("Time:", datetime.fromtimestamp(float(packet.time)))
    print("Source:", src_ip, "Port:", src_port)
    print("Destination:", dst_ip, "Port:", dst_port)
    print("Protocol:", protocol)
    print("TTL / Hop Limit:", ttl)
    print("Packet Size:", len(packet))

    if protocol == "TCP":
        print("TCP Window:", window)
        print("TCP Sequence:", sequence)
        print("TCP Acknowledgment:", acknowledgment)
        print("TCP Flags:", flags)


print("====== CYBERSHIELD V4 PACKET INSPECTOR ======")
print(f"Capturing for {CAPTURE_SECONDS} seconds...")

sniff(
    timeout=CAPTURE_SECONDS,
    prn=process_packet,
    store=False
)

print("\nCapture completed.")
print("Total packets inspected:", packet_count)
