# Network Intrusion Detection System Report — Task 4

## 1. Objective
Deploy and configure **Suricata** as a Network Intrusion Detection System (NIDS), author custom detection rules (`local.rules`), generate controlled test traffic, verify alert logging in `fast.log` and `eve.json`, and define incident triage and containment procedures.

## 2. Custom Detection Rules (`rules/local.rules`)
* **SID 1000001:** Detects ICMP echo requests (`itype:8`).
* **SID 1000002:** Detects HTTP requests with suspicious/custom test User-Agent strings (`CodeAlphaIDS-Test`).
* **SID 1000003:** Detects DNS queries targeting `suricata-test.local`.
* **SID 1000004:** Detects repeated TCP connection attempts to port 22 using rule thresholding (`count 5, seconds 30`).

## 3. Validation & Testing
1. Validated syntax and rule loading with `sudo suricata -T -c /etc/suricata/suricata.yaml`.
2. Generated controlled ICMP, HTTP, and DNS test traffic in an isolated loopback lab environment (`lo`).
3. Verified alert generation in `/var/log/suricata/fast.log` and structured JSON event records in `/var/log/suricata/eve.json`.

## 4. Incident Triage & Response Workflow
1. **Triage:** Extract `src_ip`, `dest_ip`, `proto`, `signature_id`, and `timestamp` from `eve.json` to confirm whether traffic is malicious or benign scanning.
2. **Containment:** Apply host-based firewall blocking (`sudo ufw deny from <suspicious_ip>` or `iptables -A INPUT -s <suspicious_ip> -j DROP`) for confirmed malicious sources.
3. **Recovery & Tuning:** Adjust rule thresholds to minimize false positives and document IOCs.
