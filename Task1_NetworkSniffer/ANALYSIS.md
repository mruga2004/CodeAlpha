# Packet Analysis

Analysis of traffic captured on my home network (December 2026) with Scapy
(UDP, TCP and ARP). Raw log: [output_log.txt](output_log.txt). MAC addresses,
domain names and one URL are redacted.

## Capture Summary

| Protocol | Packets | What it was |
|---|---|---|
| ARP | 6 | Router asking "who has 192.168.1.4?" (3 request/reply pairs) |
| UDP | 10 | DNS: 6 queries and 4 responses between my PC and the router |
| TCP | 11 | One HTTP connection on port 80, plus the start of a second |

## 1. ARP (Layer 2)

- The router (`192.168.1.1`) asked "who has 192.168.1.4?" and my PC answered `is-at` with its MAC address.
- The layer chain is `Ether / ARP`, 42 bytes. ARP has no IP layer.
- The request's target MAC is `00:00:00:00:00:00`, because the sender doesn't know it yet.
- **Takeaway:** ARP has no authentication, so any device can answer. This is why ARP spoofing is possible.

## 2. UDP / DNS (port 53)

- Query: `192.168.1.4:65520 -> 192.168.1.1:53`, 78 bytes (UDP length 44).
- Response: `192.168.1.1:53 -> 192.168.1.4:65520`, 202 bytes, 2 answers.
- The query and its response use the same port (65520), which is how they are matched.
- Each lookup used a different random source port (65520, 55430, 51526).
- No handshake: one packet out, one back, which is why UDP is fast.
- The domain name travels in plain text.
- **Takeaway:** ordinary DNS is unencrypted, so anyone on the network can see which sites are looked up (DNS over HTTPS fixes this).

## 3. TCP / HTTP (port 80)

| Step | Flags | Meaning |
|---|---|---|
| 1 | SYN | My PC asks to open a connection |
| 2 | SYN+ACK | Server agrees |
| 3 | ACK | Connection established (3-way handshake) |
| 4 | PSH+ACK | HTTP request sent (301 bytes) |
| 5 | PSH+ACK | Server sends `HTTP/1.1 200 OK` (nginx, text/html) |
| 6 | FIN+ACK | Connection closing |

- In the handshake, the server's `ack` (1774857866) equals my `seq` (1774857865) + 1. That is how TCP confirms delivery.
- The HTTP response is readable text, because port 80 is not encrypted.
- Packets are not always logged in strict logical order, because capture order depends on timing.
- **Takeaway:** plain HTTP can be read by anyone on the path. HTTPS encrypts this payload.

## 4. Header Fields Observed

| Field | Value seen | Meaning |
|---|---|---|
| IP ttl (my PC) | 128 | Windows default |
| IP ttl (router) | 64 | Common default on routers/Linux devices |
| IP ttl (web server) | 115 and 242 | Reduced by the routers along the path |
| TCP ports | 54175 -> 80 | Random high port to the HTTP port |
| TCP seq / ack | 1774857865 / 0 (SYN) | Ordering and delivery tracking |
| IP addresses | 192.168.1.4, 192.168.1.1, 158.247.7.204 | PC, router (private), web server (public) |

## 5. Observations

- Different devices start with different TTLs: 128 (my PC) and 64 (router).
- One DNS lookup produced several queries from different ports, because the browser asks for multiple record types.
- A second connection (port 54176) started right after the first one closed.

## 6. Security Takeaways

1. HTTP, DNS and ARP are readable or unauthenticated by default.
2. Sniffing needs elevated privileges and a position on the network path.
3. Encryption (HTTPS, DoH) and network segmentation limit what a sniffer sees.

## Limitations

- IPv4 only: ICMP and IPv6 traffic are ignored.
- HTTPS payloads are encrypted, so only handshake metadata is visible.