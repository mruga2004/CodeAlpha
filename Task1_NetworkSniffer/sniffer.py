#!/usr/bin/env python3
"""Basic Network Sniffer - CodeAlpha Cyber Security Internship.
Captures TCP, UDP and ARP packets and shows IPs, ports, flags, TTL and payloads.
For educational use on networks you own or are authorized to monitor."""
import argparse
from collections import Counter
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ARP, DNS, DNSQR, Raw

TCP_FLAGS = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG"}
ARP_OPS = {1: "Request (who-has)", 2: "Reply (is-at)"}

stats = Counter()
log_file = None


def output(text=""):
    """Print to screen and, if requested, to the log file."""
    print(text)
    if log_file:
        log_file.write(text + "\n")


def preview(data, limit=70):
    """Printable preview of payload bytes (non-printable shown as '.')."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in bytes(data)[:limit])


def handle_arp(pkt, ts):
    a = pkt[ARP]
    stats["ARP"] += 1
    output(f"[{ts}] ARP   {ARP_OPS.get(a.op, 'Other')}")
    if a.op == 1:
        output(f"    who has {a.pdst}? tell {a.psrc}")
    else:
        output(f"    {a.psrc} is at {a.hwsrc}")
    output(f"    sender : {a.psrc} ({a.hwsrc})")
    output(f"    target : {a.pdst} ({a.hwdst})")
    output(f"    layers : Ether / ARP | size: {len(pkt)} bytes")
    output()


def handle_tcp(pkt, ts):
    ip, tcp = pkt[IP], pkt[TCP]
    stats["TCP"] += 1
    flags = "+".join(TCP_FLAGS.get(c, c) for c in str(tcp.flags))
    output(f"[{ts}] TCP   {ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport}")
    output(f"    flags: {flags} | seq={tcp.seq} ack={tcp.ack}")
    output(f"    ttl  : {ip.ttl} | size: {len(pkt)} bytes")
    if Raw in pkt:
        output(f"    data : {preview(pkt[Raw].load)}")
    output()


def handle_udp(pkt, ts):
    ip, udp = pkt[IP], pkt[UDP]
    stats["UDP"] += 1
    output(f"[{ts}] UDP   {ip.src}:{udp.sport} -> {ip.dst}:{udp.dport}")
    output(f"    length: {udp.len} bytes | ttl={ip.ttl} | size: {len(pkt)} bytes")
    if DNS in pkt and DNSQR in pkt:
        name = pkt[DNSQR].qname.decode(errors="replace")
        if pkt[DNS].qr == 0:
            output(f"    DNS   : query for {name}")
        else:
            output(f"    DNS   : response for {name} ({pkt[DNS].ancount} answers)")
    output()


def handle_packet(pkt, verbose=False):
    ts = datetime.now().strftime("%H:%M:%S")

    if ARP in pkt:
        handle_arp(pkt, ts)
    elif IP in pkt and TCP in pkt:
        handle_tcp(pkt, ts)
    elif IP in pkt and UDP in pkt:
        handle_udp(pkt, ts)
    else:
        return  # ignore ICMP, IPv6 and other protocols

    if verbose:
        output(pkt.show(dump=True))
        output()


def main():
    global log_file
    parser = argparse.ArgumentParser(
        description="Basic network sniffer (TCP, UDP, ARP)")
    parser.add_argument("-i", "--iface", help="network interface (default: auto)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="number of packets to capture (0 = unlimited)")
    parser.add_argument("-f", "--filter", default="",
                        help="BPF filter, e.g. 'tcp port 80', 'udp port 53', 'arp'")
    parser.add_argument("-o", "--output", help="also save output to this text file")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show full layer-by-layer packet details")
    args = parser.parse_args()

    if args.output:
        log_file = open(args.output, "a", encoding="utf-8")

    output("=== Network Sniffer === (press Ctrl+C to stop)\n")
    try:
        sniff(iface=args.iface, count=args.count, filter=args.filter, store=False,
              prn=lambda p: handle_packet(p, args.verbose))
    except KeyboardInterrupt:
        pass
    finally:
        output("--- Capture complete ---")
        for name, n in stats.most_common():
            output(f"{name}: {n} packets")
        if log_file:
            log_file.close()


if __name__ == "__main__":
    main()