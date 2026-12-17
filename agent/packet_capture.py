
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP
from datetime import datetime


def analyze_packet(packet):

    timestamp = datetime.now().strftime("%H:%M:%S")

    source = "Unknown"
    destination = "Unknown"
    protocol = "Other"

    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst

    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst

    elif ARP in packet:
        source = packet[ARP].psrc
        destination = packet[ARP].pdst

    if TCP in packet:
        protocol = "TCP"

    elif UDP in packet:
        protocol = "UDP"

    elif ICMP in packet:
        protocol = "ICMP"

    elif ARP in packet:
        protocol = "ARP"

    packet_size = len(packet)

    print("--------------------------------")
    print("Time:", timestamp)
    print("Source:", source)
    print("Destination:", destination)
    print("Protocol:", protocol)
    print("Packet Size:", packet_size, "bytes")


print("====== CYBERSHIELD PACKET MONITOR ======")
print("Capturing 10 packets...")
print("Generate some network activity if needed.")

sniff(
    count=10,
    timeout=30,
    prn=analyze_packet,
    store=False
)

print("\nPacket capture completed.")
