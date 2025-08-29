# NISD-Network-Intrusion-Detection-1
#!/usr/bin/env python3
# nisd_short.py — tiny network intrusion detection demo (requires root)
from scapy.all import sniff, IP, TCP, ICMP
from collections import defaultdict, deque
import time

# parameters (tune to your network)
WINDOW = 5.0            # seconds sliding window
SYN_THRESHOLD = 20      # > this many SYNs in WINDOW => alert
PORT_THRESHOLD = 15     # > this many distinct dst ports in WINDOW => alert
LARGE_PAYLOAD = 1500    # bytes

syn_history = defaultdict(lambda: deque())
ports_history = defaultdict(lambda: deque())  # stores (timestamp, port)
seen_ports = defaultdict(set)

def cleanup_deque(dq, window):
    now = time.time()
    while dq and dq[0] < now - window:
        dq.popleft()

def process_packet(pkt):
    now = time.time()
    if IP in pkt:
        src = pkt[IP].src
        # TCP-based checks
        if TCP in pkt:
            tcp = pkt[TCP]
            flags = tcp.flags
            # SYN detection (SYN set, ACK not set)
            if flags & 0x02 and not (flags & 0x10):
                syn_history[src].append(now)
                cleanup_deque(syn_history[src], WINDOW)
                if len(syn_history[src]) > SYN_THRESHOLD:
                    print(f"[ALERT] SYN flood/scan suspected from {src} — {len(syn_history[src])} SYNs in last {WINDOW}s")

            # Port-scan detection: track distinct dst ports per src
            ports_history[src].append((now, tcp.dport))
            seen_ports[src].add(tcp.dport)
            # cleanup old port entries and seen_ports set
            while ports_history[src] and ports_history[src][0][0] < now - WINDOW:
                _, oldp = ports_history[src].popleft()
                # only remove from seen_ports if no other recent entry for that port exists
                if all(p != oldp for _, p in ports_history[src]):
                    seen_ports[src].discard(oldp)

            if len(seen_ports[src]) > PORT_THRESHOLD:
                print(f"[ALERT] Port-scan suspected from {src} — {len(seen_ports[src])} unique ports in last {WINDOW}s")

            # Suspicious large payload
            rawlen = len(bytes(tcp.payload)) if tcp.payload else 0
            if rawlen >= LARGE_PAYLOAD:
                print(f"[NOTICE] Large TCP payload from {src} -> {pkt[IP].dst}:{tcp.dport} ({rawlen} bytes)")

        # simple ICMP flood detection (many ICMPs from single src)
        if ICMP in pkt:
            # treat ICMP similar to SYNs
            syn_history[src].append(now)
            cleanup_deque(syn_history[src], WINDOW)
            if len(syn_history[src]) > SYN_THRESHOLD:
                print(f"[ALERT] Possible ICMP flood from {src} — {len(syn_history[src])} ICMP packets in last {WINDOW}s")

def main():
    print("Starting tiny NISD (NIDS-like) — sniffing on all interfaces. Ctrl-C to stop.")
    print("Run as root. pip install scapy (and run with sudo).")
    sniff(prn=process_packet, store=False)

if __name__ == "__main__":
    main()
