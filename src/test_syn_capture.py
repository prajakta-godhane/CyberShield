
from scapy.all import sniff, IP, IPv6, TCP

syn_count = 0

def detect_syn(packet):
    global syn_count

    if TCP not in packet:
        return

    flags = int(packet[TCP].flags)

    syn = bool(flags & 0x02)
    ack = bool(flags & 0x10)

    if syn and not ack:
        syn_count += 1

        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst
        elif IPv6 in packet:
            src = packet[IPv6].src
            dst = packet[IPv6].dst
        else:
            return

        print(f"SYN {syn_count}: {src} -> {dst}")

print("Capturing initial TCP SYN packets on en0 for 60 seconds...")

sniff(
    iface="en0",
    filter="tcp",
    timeout=60,
    prn=detect_syn,
    store=False
)

print("\nTotal initial SYN packets detected:", syn_count)
