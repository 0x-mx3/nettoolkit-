# nettoolkit

A small offensive-recon CLI I put together while studying TCP/IP for pentesting / bug bounty work. Instead of juggling ten different one-liners (`nmap`, `arpspoof`, raw `scapy` snippets...), it wraps the classic techniques — SYN/Xmas/UDP scanning, ICMP sweeps, ARP spoofing, DNS zone transfer, packet fragmentation, basic SMB/FTP checks — into one tool.

Defensive/blue-team side (ARP spoof detection, basic scan detection) is planned for a v2 — not in here yet.

## ⚠️ Read before you run anything

Almost every command here talks to a target without its owner's software asking it to — that's the definition of scanning/intrusion, no matter how "light" it feels. **Only point this at:**

- hosts/networks you own, **or**
- a scope you have **written permission** to test (bug bounty program, CTF box, client engagement with signed authorization, etc.)

You are the one responsible for how you use this, not the tool. Every intrusive command requires an explicit `--i-have-authorization` flag — it's not real protection, just a speed bump and a reminder.

## Features

| Command | What it does |
|---|---|
| `subnet` | CIDR breakdown — network/broadcast address, usable hosts, etc. |
| `synscan` | Half-open SYN scan, with a TTL/window-size based OS guess |
| `xmasscan` | Xmas scan (FIN+PSH+URG) for stealthier probing |
| `udpscan` | UDP port scan, reads ICMP unreachables to tell closed vs filtered |
| `pingsweep` | ICMP sweep across a CIDR range to find live hosts |
| `banner` | Grabs a service banner over a plain TCP connection |
| `route` | Prints the current routing table |
| `axfr` | Attempts a DNS zone transfer (AXFR) |
| `fragtest` | Sends a fragmented UDP payload — useful for testing how inspection devices reassemble traffic |
| `smbcheck` | Checks whether SMB allows anonymous/null-session access |
| `ftpcheck` | Checks whether FTP allows anonymous login |
| `arpspoof` | ARP spoofs between a victim and a gateway (local MITM) |

`synscan` and `udpscan` also accept `--targets-file` for scanning a list of hosts instead of one, and `-o report.json` / `-o report.csv` / `-o report.html` to export results.

## Installation

```bash
git clone https://github.com/<your-username>/nettoolkit.git
cd nettoolkit
pip install scapy dnspython --break-system-packages
```

Most commands build raw packets, so they need root:

```bash
sudo python3 nettoolkit.py <command> ...
```

## Usage examples

```bash
# subnet math — no root needed
python3 nettoolkit.py subnet 10.10.50.17/24

# half-open SYN scan with an OS guess, exported to JSON
sudo python3 nettoolkit.py synscan 10.10.10.10 -p 1-1024 --i-have-authorization -o results.json

# scan a list of hosts from a file
sudo python3 nettoolkit.py synscan --targets-file hosts.txt -p 22,80,443 --i-have-authorization

# UDP scan of common services
sudo python3 nettoolkit.py udpscan 10.10.10.10 -p 53,69,123,161 --i-have-authorization

# find live hosts on a /24
sudo python3 nettoolkit.py pingsweep 192.168.1.0/24 --i-have-authorization

# check for SMB null sessions
python3 nettoolkit.py smbcheck 10.10.10.10 --i-have-authorization

# ARP spoof (local LAN MITM)
sudo python3 nettoolkit.py arpspoof --victim 192.168.1.10 --gateway 192.168.1.1 \
    --iface eth0 --i-have-authorization
```

Run `python3 nettoolkit.py <command> -h` for the full option list of any command.

## Roadmap

- [ ] v2: blue-team side — ARP spoof detection, basic SYN-flood/scan detection
- [ ] OS fingerprint database beyond the current TTL/window heuristic
- [ ] Dockerized lab target for safe local testing

## Changelog

- **v1.1** — report export (json/csv/html), OS guess on `synscan`, SMB/FTP anonymous-access checks, multi-target input via file, authorization flag on every intrusive command
- **v1.0** — first working version: subnet calc, SYN/Xmas/UDP scan, ping sweep, banner grab, route table, AXFR attempt, frag test, ARP spoof

## Disclaimer

Built for learning and for authorized security testing only (bug bounty scopes, CTFs, personal lab, or engagements with signed authorization). The author is not responsible for misuse.

## Author

Mohammed — Web Penetration Tester | Bug Bounty Hunter | CTF Player | Aspiring Red Teamer
