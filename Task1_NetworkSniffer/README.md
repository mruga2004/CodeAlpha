# Task 1: Basic Network Sniffer

A Python network sniffer built with **Scapy** that captures live traffic and displays source/destination IPs, protocols, ports, packet structure and payloads.

> **CodeAlpha Cyber Security Internship | Completed: December 2026**

## Features

- Captures live packets: TCP, UDP and ARP (IPv4)
- Shows source/destination IPs, ports, TCP flags, TTL and packet size
- Detects DNS queries and responses (UDP port 53)
- Shows a payload preview for TCP (non-printable bytes shown as `.`)
- BPF filters, a packet count limit, an optional log file and a verbose mode
- Prints a protocol summary when it stops

## Requirements

- Python 3.10+
- [Scapy](https://scapy.net): `pip install -r requirements.txt`
- **Windows:** [Npcap](https://npcap.com) (tick "WinPcap API-compatible mode")
- **Linux/Mac:** run with `sudo`

## Usage

Run in an **Administrator** terminal (or with `sudo`):

```bash
python sniffer.py                          # capture until Ctrl+C
python sniffer.py -c 20                    # capture 20 packets
python sniffer.py -c 10 -f arp             # ARP only
python sniffer.py -c 10 -f "tcp port 80"   # TCP / HTTP only
python sniffer.py -c 10 -f "udp port 53"   # UDP / DNS only
python sniffer.py -c 5 -v                  # verbose, all header fields
python sniffer.py -c 30 -o log.txt         # also save output to a file
```

| Option | Meaning |
|---|---|
| `-i` | Network interface (default: auto) |
| `-c` | Number of packets (0 = unlimited) |
| `-f` | BPF filter |
| `-o` | Save output to a file |
| `-v` | Show full packet details |

## Sample Output

A redacted capture log is in [output_log.txt](output_log.txt). MAC addresses, unrelated domain names and one URL are replaced with `xx:xx:xx:xx:xx:xx`, `[redacted-domain]` and `[redacted]`.
It was captured with simplified per-protocol scripts (UDP, TCP, ARP) that print in the same format as `sniffer.py`.

A packet-by-packet breakdown is in [ANALYSIS.md](ANALYSIS.md).

## How It Works

Every packet is wrapped in layers, like envelopes inside envelopes:

```
Ethernet  (MAC addresses)
  └─ IP   (source / destination IP, TTL)
       └─ TCP / UDP   (ports, flags)
            └─ Data   (HTTP, DNS, etc.)
```

| Protocol | Purpose | Example |
|---|---|---|
| **ARP** | Maps an IP address to a MAC address | Router asking "who has 192.168.1.4?" |
| **UDP** | Fast, connectionless | DNS lookups (port 53) |
| **TCP** | Reliable, connection-based | HTTP (port 80), HTTPS (port 443) |

## What I Learned

- How packets are built from nested layers: Ethernet, IP, then TCP/UDP, then data
- How the TCP 3-way handshake works (SYN, SYN+ACK, ACK) and what PSH and FIN do
- The difference between TCP (reliable) and UDP (fast, no handshake)
- How DNS resolves a name over UDP port 53, and why it is visible on the network
- How ARP links IP addresses to MAC addresses, and why it is open to spoofing
- Why plain HTTP is readable on the wire while HTTPS is not
- How to use Scapy and BPF filters for traffic analysis

## Limitations

- IPv4 only: ICMP and IPv6 traffic are ignored
- HTTPS payloads are encrypted, so only connection metadata is visible

## Ethical Use

For **educational purposes only**. Capture traffic only on networks you own or have written permission to monitor. Unauthorized sniffing may be illegal.
