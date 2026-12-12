# NetToolKit

NetToolKit is a Python command-line project I built while learning more about TCP/IP and penetration testing. I wanted one place for some of the network checks I kept practising, rather than having a different small script for every task.

It is still a work in progress. I use it to practise networking concepts, check how services identify themselves, and keep the results from authorised lab work in one place.

## What it does

| Command | What it does |
|---|---|
| `subnet` | Shows network details for an IPv4 or IPv6 CIDR range. |
| `synscan` | Performs a TCP SYN scan and gives a basic OS guess from the response. |
| `serviceaudit` | Checks selected TCP ports, collects service/version hints, and reviews a few HTTP response headers. |
| `xmasscan` | Performs a TCP Xmas scan. |
| `udpscan` | Checks selected UDP ports and reports the responses it receives. |
| `pingsweep` | Checks which addresses in a CIDR range respond to ICMP. |
| `banner` | Connects to a service and displays the response it receives. |
| `route` | Displays the local routing table. |
| `axfr` | Checks whether a DNS server allows a zone transfer. |
| `fragtest` | Sends a fragmented UDP packet for testing in an authorised lab. |
| `smbcheck` | Checks whether SMB allows an anonymous share listing. |
| `ftpcheck` | Checks whether an FTP server accepts anonymous login. |
| `arpspoof` | Demonstrates ARP spoofing on a local lab network. |

The `synscan` and `udpscan` commands can read targets from a text file. Several scan commands can also save their results as JSON, CSV, or HTML reports.

## Service checks

The `serviceaudit` command is useful when I want a quick view of what is listening on a host. It can:

- identify common services by port;
- collect service banners and version strings when they are exposed;
- check a few common HTTP security headers;
- report TLS details for supported TLS ports;
- optionally search the NVD for possible CVE references based on the detected product and version.

The CVE results are only leads for further research. A keyword match does not confirm that a host is vulnerable. Check the product, exact version, configuration, and affected-version range before drawing a conclusion. Missing HTTP headers are also review notes, not proof of an exploitable issue.

## Installation

Clone the repository:

```bash
git clone https://github.com/0x-mx3/nettoolkit-.git
cd nettoolkit-
```

Install the Python dependencies:

```bash
python3 -m pip install scapy dnspython
```

`scapy` is loaded only by commands that need packet handling. The DNS zone-transfer check uses `dnspython`. The SMB check also needs the system `smbclient` utility; on Kali it can be installed with:

```bash
sudo apt install smbclient
```

Some packet-based commands need elevated privileges to use raw sockets. Run the script with `sudo` only when the selected command requires it and you are working in an authorised lab.

## A few examples

Show the available commands:

```bash
python3 nettoolkit.py --help
```

Calculate subnet information:

```bash
python3 nettoolkit.py subnet 192.168.1.10/24
```

See the options for the service inventory command:

```bash
python3 nettoolkit.py serviceaudit --help
```

Review selected services on an authorised lab host and save the results:

```bash
python3 nettoolkit.py serviceaudit <lab-host> -p 21,22,80,443 -o audit.json --i-have-authorization
```

Search the NVD for possible CVE references as part of the service review:

```bash
python3 nettoolkit.py serviceaudit <lab-host> -p 21,22,80,443 --cve-lookup --max-cves 5 -o audit-with-cve.json --i-have-authorization
```

Run a SYN scan against an authorised lab host and save the results:

```bash
sudo python3 nettoolkit.py synscan <lab-host> -p 22,80,443 -o syn-results.csv --i-have-authorization
```

For the full list of options for any command, add `-h` after the command name. For example:

```bash
python3 nettoolkit.py synscan -h
```

## Saving reports

Use `-o` with `serviceaudit`, `synscan`, `xmasscan`, `udpscan`, or `pingsweep` to save the results collected by that command. The file extension selects the format: `.json`, `.csv`, or `.html`.

For example, these commands save the service review as JSON and the SYN scan results as HTML:

```bash
python3 nettoolkit.py serviceaudit <lab-host> -p 22,80,443 -o services.json --i-have-authorization
sudo python3 nettoolkit.py synscan <lab-host> -p 22,80,443 -o syn-scan.html --i-have-authorization
```

The report contains the data collected by the command. It does not turn a service response, version string, or missing header into a confirmed vulnerability finding. `serviceaudit` can include possible NVD CVE references when `--cve-lookup` is selected; those references still need manual verification.

## A note about testing

Only use NetToolKit on systems you own or have clear permission to test. For bug bounty work, stay within the programme's written scope and rules. Keep packet tests and ARP demonstrations inside an isolated lab unless you have explicit authorisation for the environment.

The `--i-have-authorization` option is a reminder in the CLI. It is not a permission check and does not grant authorisation.

## Current work

I'm continuing to improve the service identification, make the output easier to read, and test how the commands behave in my own lab. There are still limitations, especially when a service does not expose a banner or when a network device filters or changes responses.

Feedback and bug reports are welcome. Please include the command you ran, the relevant output, and enough detail to reproduce the issue. Remove private addresses, credentials, tokens, and other sensitive information before sharing logs.

## Author

**0x-mx3**  
Python · Network Security · Web Penetration Testing · Bug Bounty · CTFs

GitHub: [@0x-mx3](https://github.com/0x-mx3)
