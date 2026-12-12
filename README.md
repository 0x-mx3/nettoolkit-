# NetToolKit

A Python toolkit for network testing and basic pentesting tasks.

I started working on NetToolKit while learning more about TCP/IP and network security. I wanted to put some of the things I was learning into practice instead of relying on separate commands and scripts every time I needed to test something.

The project is still evolving, but the current version brings several network testing features together in one CLI tool.

## What it can do

Here are the features currently included:

| Command | Description |
|---|---|
| `subnet` | Calculate network information from a CIDR address. |
| `synscan` | Perform TCP SYN port scans. |
| `xmasscan` | Perform TCP Xmas scans. |
| `udpscan` | Check UDP ports and their responses. |
| `pingsweep` | Discover responsive hosts in a network range. |
| `banner` | Retrieve basic service banners. |
| `route` | Display the system routing table. |
| `axfr` | Test DNS zone transfer configuration. |
| `fragtest` | Test packet fragmentation handling in an authorized lab. |
| `smbcheck` | Check SMB anonymous access. |
| `ftpcheck` | Check FTP anonymous access. |
| `arpspoof` | Demonstrate ARP spoofing in an isolated lab. |

Some commands also support multiple targets and exporting scan results to JSON, CSV, or HTML.

## Installation

Clone the repository:

```bash
git clone https://github.com/mohmad20081429-a11y/nettoolkit-.git
cd nettoolkit-
```

Install the required dependencies:

```bash
pip install scapy dnspython
```

Some operations require elevated privileges because they work with raw network packets.

## Getting started

For basic subnet calculations:

```bash
python3 nettoolkit.py subnet 192.168.1.10/24
```

To see the available options for a command:

```bash
python3 nettoolkit.py synscan -h
```

For network testing, only use systems you own or have explicit permission to assess. Keep intrusive testing inside an authorized scope or an isolated lab.

## Current status

This is my first public release (v1.1).

I'm still working on improving the code, testing edge cases, and making the output more useful.

There are probably things that can be done better, and I'm open to feedback and suggestions.

## What's next?

A few things I'd like to work on in future versions:

- Add basic ARP spoofing detection.
- Add basic network scan detection.
- Improve OS fingerprinting.
- Make the output and reporting more consistent.
- Build a small Docker-based lab for testing.

## Changelog

**v1.1**
- Added JSON, CSV, and HTML report exports.
- Added basic OS guessing to SYN scans.
- Added SMB and FTP anonymous-access checks.
- Added support for reading multiple targets from a file.
- Added authorization checks for intrusive commands.

**v1.0**
- Initial implementation of the network testing commands.

## Disclaimer

NetToolKit is a learning project. It is intended for authorized security testing, personal labs, and educational use.

Do not use it against networks or systems without permission.

## Author

**Mohammed**

Web Penetration Testing | Bug Bounty | CTFs | Network Security

GitHub: [@mohmad20081429-a11y](https://github.com/mohmad20081429-a11y)

