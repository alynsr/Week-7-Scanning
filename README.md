# Lab 6: Scanning (Individual)

**Course:** IKB21403 Vulnerability Analysis — Chapter 4 / Week 7
**Name:** `<Your Name>`
**Student ID:** `<Student ID>`
**Class:** `<Class / Section>`
**Submission date:** 4 December 2026

---

## Table of Contents
1. [Objectives](#objectives)
2. [Lab Environment](#lab-environment)
3. [Lab A: Nmap](#lab-a-nmap)
4. [Lab B: Metasploit SYN Port Scan](#lab-b-metasploit-syn-port-scan)
5. [Lab C: File Analysis, Scanning Results](#lab-c-file-analysis-scanning-results-task-w6--w7)
6. [Conclusion](#conclusion)
7. [References](#references)

---

## Objectives
- Explain the role of network/port scanning in the vulnerability assessment phase.
- Use Nmap and Metasploit to find live hosts, open ports and running services.
- Compare scan techniques (`-sT` vs `-sS`, version detection, verbose output).
- Analyse a Nessus scan result and packet captures to identify scanning activity.

## Lab Environment
| Item | Details |
|---|---|
| Attacker OS | Kali Linux (rolling, VM on VirtualBox NAT), package lists updated 1 Dec 2026 |
| Nmap version | 7.99 |
| Metasploit version | v6.5.3-dev |
| Local target | `localhost` (127.0.0.1), Python `http.server` on port 8000 |
| External target | `scanme.nmap.org` (45.33.32.156): the Nmap Project explicitly allows scanning this host for learning |
| Analysis tools | Wireshark, Nessus (or a text editor / XML viewer for the `.nessus` file) |

> **Ethics note:** I only scanned hosts I own (localhost) or hosts that allow scanning (scanme.nmap.org). Scanning other systems without permission can be illegal.

---

## Lab A: Nmap

### Step 1–7: Set up a local web server
```bash
sudo apt update
mkdir lab
cd lab
mkdir http-server
cd http-server
echo "<html><body><h1>Welcome to the Nmap Lab</h1></body></html>" > index.html
python3 -m http.server 8000
```
Expected server output:
```
Serving HTTP on 0.0.0.0 port 8000 (http://0.0.0.0:8000/) ...
```

**Evidence A0: tools updated (`sudo apt update`)**

![apt update](screenshots/A0-apt-update.png)

**Evidence A1: web server running on port 8000**

![http server](screenshots/A1-http-server.png)

---

### Step 8(i): `nmap -p 8000 localhost`
```bash
nmap -p 8000 localhost
```
Output:
```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-01 11:24 -0500
Nmap scan report for localhost (127.0.0.1)
Host is up (0.000049s latency).
Other addresses for localhost (not scanned): ::1

PORT     STATE SERVICE
8000/tcp open  http-alt

Nmap done: 1 IP address (1 host up) scanned in 0.07 seconds
```
**Evidence A2:**

![nmap -p 8000](screenshots/A2-nmap-p8000.png)

**Interpretation:**
- **Host is up:** localhost answered, with very low latency because the traffic never leaves the machine (loopback).
- **8000/tcp open:** a service is listening and accepted the probe. This is our Python web server.
- **SERVICE = `http-alt`:** this is only a **guess from Nmap's port table** (`nmap-services`), where port 8000 is usually listed as an alternate HTTP port. Nmap has not checked what is really running yet.

---

### Step 9: Compare different scan options

#### (ii) Version detection: `-sV`
```bash
nmap -sV -p 8000 localhost
```
Output:
```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-01 11:25 -0500
Nmap scan report for localhost (127.0.0.1)
Host is up (0.000057s latency).
Other addresses for localhost (not scanned): ::1

PORT     STATE SERVICE VERSION
8000/tcp open  http    SimpleHTTPServer 0.6 (Python 3.14.7)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 6.34 seconds
```
In the **http-server terminal** (first tab), the probe requests also arrive, for example:
```
127.0.0.1 - - [01/Dec/2026 21:40:01] "GET / HTTP/1.0" 200 -
127.0.0.1 - - [01/Dec/2026 21:40:01] code 400, message Bad request version (...)
```
**Evidence A3:**

![nmap -sV](screenshots/A3-nmap-sV.png)

**Interpretation:** `-sV` connects to the open port and sends probes. It then matches the replies (banners and HTTP headers such as `Server: SimpleHTTP/0.6 Python/3.x`) against `nmap-service-probes`. The SERVICE column changes from the guessed `http-alt` to the **detected** `http`, and a VERSION column appears. This matters because a product name and version can be checked against CVE databases. The server log shows that version detection is **noisy**: the target sees and logs real requests.

#### (iii) Verbose: `-v`
```bash
nmap -v -p 8000 localhost
```
Output:
```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-01 11:27 -0500
Initiating SYN Stealth Scan at 11:27
Scanning localhost (127.0.0.1) [1 port]
Discovered open port 8000/tcp on 127.0.0.1
Completed SYN Stealth Scan at 11:27, 0.01s elapsed (1 total ports)
Nmap scan report for localhost (127.0.0.1)
Host is up (0.000052s latency).
Other addresses for localhost (not scanned): ::1

PORT     STATE SERVICE
8000/tcp open  http-alt

Read data files from: /usr/share/nmap
Nmap done: 1 IP address (1 host up) scanned in 0.06 seconds
           Raw packets sent: 1 (44B) | Rcvd: 2 (88B)
```
**Evidence A4:**

![nmap -v](screenshots/A4-nmap-v.png)

**Interpretation:** the result (port open) is the **same**. `-v` only makes Nmap print more about what it is doing, and it does not change what is sent to the target. The extra lines show:
- **"Initiating SYN Stealth Scan":** the default scan type on this Kali machine is a SYN (half-open) scan. Kali gives Nmap raw-packet permissions, so it can send SYN scans without `sudo`.
- **"Discovered open port 8000/tcp":** the port is reported live, as soon as it is found.
- **"Raw packets sent: 1 (44B) | Rcvd: 2 (88B)":** only one SYN packet was sent. "Rcvd: 2" is because on the loopback interface Nmap also captures its own outgoing SYN, along with the target's **SYN/ACK** reply, which shows the port is open. Nmap then answers with an RST, so the 3-way handshake is never completed.

#### (iv) TCP Connect scan: `-sT`
```bash
nmap -sT -p 8000 localhost
```
Output:
```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-01 11:25 -0500
Nmap scan report for localhost (127.0.0.1)
Host is up (0.000015s latency).
Other addresses for localhost (not scanned): ::1

PORT     STATE SERVICE
8000/tcp open  http-alt

Nmap done: 1 IP address (1 host up) scanned in 0.03 seconds
```
**Evidence A5:**

![nmap -sT](screenshots/A5-nmap-sT.png)

**Interpretation:** the output looks the same (`8000/tcp open`), but the scan works differently. The default scan in the `-v` run was a **SYN Stealth Scan**. `-sT` forces a full **TCP Connect** scan instead:

| | `-sT` (Connect) | `-sS` (SYN / half-open) |
|---|---|---|
| Handshake | Full 3-way: SYN → SYN/ACK → ACK, then RST | SYN → SYN/ACK → **RST** (never completes) |
| Needs root? | No (uses the OS `connect()` call) | Yes (crafts raw packets) |
| Speed | Slower | Faster |
| Stealth | Noisy: the application sees a full connection and may log it | Stealthier: the connection never reaches the application |

#### Answer: are there differences in the output?
Yes. The **port state stays the same** (8000/tcp open) in every scan, because the same service is running. The differences are:
- **`-sV`** adds real service identification and a version (`SimpleHTTPServer 0.6, Python 3.14.7`) instead of a port-number guess. It also took much longer (**6.34 s** vs 0.07 s), because Nmap had to send probes and wait for the replies.
- **`-v`** adds progress detail and live "Discovered open port" messages.
- **`-sT`** gives the same result with a different technique (full connect). The difference shows on the network and in the target's logs, not in the table.

---

### Step 12: Scan another site (`scanme.nmap.org`)
Target: **scanme.nmap.org (45.33.32.156)**, a host the Nmap Project provides so people can practise scanning it legally.

#### (i-a) First 100 ports: `nmap -p 1-100 scanme.nmap.org`
```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-01 11:31 -0500
Nmap scan report for scanme.nmap.org (45.33.32.156)
Host is up (0.054s latency).
Other addresses for scanme.nmap.org (not scanned): 2600:3c01::f03c:91ff:fe18:bb2f
Not shown: 96 filtered tcp ports (no-response)
PORT   STATE  SERVICE
22/tcp open   ssh
23/tcp closed telnet
40/tcp closed unknown
80/tcp open   http

Nmap done: 1 IP address (1 host up) scanned in 8.37 seconds
```
**Evidence A6:**

![nmap -p 1-100](screenshots/A6-scanme-1-100.png)

#### (i-b) Ports 1–1000: `nmap -p 1-1000 scanme.nmap.org`
```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-01 11:32 -0500
Warning: 45.33.32.156 giving up on port because retransmission cap hit (10).
SYN Stealth Scan Timing: About 31.99% done; ETC: 11:45 (0:08:51 remaining)
...
Nmap scan report for scanme.nmap.org (45.33.32.156)
Host is up (0.00030s latency).
rDNS record for 45.33.32.156: 156.32.33.45.in-addr.arpa
Not shown: 750 filtered tcp ports (no-response), 248 closed tcp ports (reset)
PORT   STATE SERVICE
22/tcp open  ssh
80/tcp open  http

Nmap done: 1 IP address (1 host up) scanned in 9284.94 seconds
```
**Evidence A7:**

![nmap -p 1-1000 progress](screenshots/A7a-scanme-1-1000-progress.png)
![nmap -p 1-1000 result](screenshots/A7b-scanme-1-1000-result.png)

#### Other features tried (from `nmap --help`)

**(a) Fast scan: `nmap -F scanme.nmap.org`** (the 100 most common ports)
```
Not shown: 76 closed tcp ports (reset)
PORT     STATE    SERVICE
21/tcp   filtered ftp
22/tcp   open     ssh
25/tcp   filtered smtp
80/tcp   open     http
111/tcp  filtered rpcbind
135/tcp  filtered msrpc
139/tcp  filtered netbios-ssn
443/tcp  filtered https
445/tcp  filtered microsoft-ds
3306/tcp filtered mysql
3389/tcp filtered ms-wbt-server
5900/tcp filtered vnc
... (22 filtered ports in total)
Nmap done: 1 IP address (1 host up) scanned in 9.61 seconds
```
**Evidence A8:**

![nmap -F](screenshots/A8-scanme-F.png)

**(b) Service/version detection: `nmap -sV -p 22,80 scanme.nmap.org`**
```
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13 (Ubuntu Linux; protocol 2.0)
80/tcp open  http    Apache httpd 2.4.7 ((Ubuntu))
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

Nmap done: 1 IP address (1 host up) scanned in 13.38 seconds
```
**Evidence A9:**

![nmap -sV](screenshots/A9-scanme-sV.png)

**(c) OS detection: `sudo nmap -O scanme.nmap.org`** (needs root)
```
Warning: 45.33.32.156 giving up on port because retransmission cap hit (10).
Host is up (0.00051s latency).
Not shown: 685 filtered tcp ports (no-response), 312 closed tcp ports (reset)
PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
9929/tcp open  nping-echo
Device type: VoIP adapter|bridge|general purpose
Running (JUST GUESSING): AT&T embedded (90%), Oracle Virtualbox (88%), Slirp (88%), QEMU (86%)
Aggressive OS guesses: AT&T BGW210 voice gateway (90%), Oracle Virtualbox Slirp NAT bridge (88%), QEMU user mode network gateway (86%)
No exact OS matches for host (test conditions non-ideal).

Nmap done: 1 IP address (1 host up) scanned in 8363.34 seconds
```
**Evidence A10:**

![nmap -O](screenshots/A10-scanme-O.png)

#### Summary of results on scanme.nmap.org
| Scan | Time | Open | Closed | Filtered | Key finding |
|---|---|---|---|---|---|
| `-p 1-100` | 8.37 s | 22, 80 | 23, 40 | 96 | SSH and web server exposed |
| `-p 1-1000` | 9284.94 s (~2.6 h) | 22, 80 | 248 | 750 | No new open ports above 100 |
| `-F` (top 100) | 9.61 s | 22, 80 | 76 | 22 | Common risky ports (FTP, SMB, RDP, MySQL, VNC) are not reachable |
| `-sV -p 22,80` | 13.38 s | 22, 80 | – | – | OpenSSH 6.6.1p1, Apache 2.4.7, Ubuntu Linux |
| `-O` | 8363.34 s (~2.3 h) | 22, 80, 9929 | 312 | 685 | OS guess unreliable (see below) |

#### Analysis of step 12
1. **Attack surface:** the target exposes only **SSH (22)** and **HTTP (80)** in the first 1000 ports. The `-O` scan also found **9929/tcp (nping-echo)**, a test service that runs above port 1000. This shows that limiting the port range (`-p 1-1000`) can miss services on higher ports.
2. **Port states:**
   - **open:** the host replied SYN/ACK, so a service is listening.
   - **closed:** the host replied RST. The host is reachable, but nothing is listening on that port.
   - **filtered:** no reply at all. A firewall somewhere between my Kali machine and the target dropped the probe, so Nmap cannot tell whether the port is open or closed.
3. **Why the 1–1000 scan took about 2.6 hours:** most ports were **filtered** (750). For a filtered port Nmap waits for a timeout and retransmits several times. The warning *"giving up on port because retransmission cap hit (10)"* shows it retried 10 times before giving up. Dropped packets (from my network, campus/ISP firewall or rate limiting) make scans very slow. In a real test I would add timing options such as `-T4` or `--max-retries 2`.
4. **Version detection (`-sV`) is the most useful result for vulnerability analysis:**
   - **OpenSSH 6.6.1p1** and **Apache httpd 2.4.7** are very old versions, from around 2014 (Ubuntu 14.04).
   - These versions can be checked against CVE databases. For example, OpenSSH up to 7.7 is affected by username enumeration (CVE-2018-15473), and old Apache 2.4.x releases have several published CVEs.
   - Caution: Ubuntu backports security patches without changing the version number, so a banner alone does not prove the host is vulnerable. It shows what to verify next.
5. **OS detection (`-O`) was unreliable:** Nmap reported *"No exact OS matches (test conditions non-ideal)"* and guessed **AT&T voice gateway / Oracle VirtualBox Slirp NAT / QEMU**. But `-sV` clearly showed **Ubuntu Linux** from the service banners. The very low latency (0.0005 s, unrealistic for an internet host) suggests my Kali VM runs behind **VirtualBox NAT**. Nmap therefore fingerprinted the **NAT network device in between** instead of the real target. Lesson: OS fingerprinting needs a direct network path, and banner grabbing (`-sV`) was more accurate here.
6. **`-p 1-100` vs `-F`:** `-p 1-100` scans port numbers 1 to 100, while `-F` scans the **100 most common ports** (it includes 443, 3306, 3389 and 5900). Both found the same open ports, but `-F` covers more of the ports attackers usually check.

---

## Lab B: Metasploit SYN Port Scan

### Commands
```bash
sudo msfconsole            # root is needed for raw SYN packets
```
```text
msf6 > search portscan

Matching Modules
================
   #  Name                                         Description
   -  ----                                         -----------
   0  auxiliary/scanner/portscan/ack               TCP ACK Firewall Scanner
   1  auxiliary/scanner/portscan/ftpbounce         FTP Bounce Port Scanner
   2  auxiliary/scanner/natpmp/natpmp_portscan     NAT-PMP External Port Scanner
   3  auxiliary/scanner/portscan/syn               TCP SYN Port Scanner
   4  auxiliary/scanner/portscan/tcp               TCP Port Scanner
   5  auxiliary/scanner/portscan/xmas              TCP "XMas" Port Scanner
   ...

msf6 > use auxiliary/scanner/portscan/syn
msf6 auxiliary(scanner/portscan/syn) > show options
msf6 auxiliary(scanner/portscan/syn) > set RHOSTS 45.33.32.156
msf6 auxiliary(scanner/portscan/syn) > set PORTS 1-1000
msf6 auxiliary(scanner/portscan/syn) > set THREADS 20
msf6 auxiliary(scanner/portscan/syn) > run
```
> If you get an interface error, run `set INTERFACE eth0` (use `ip a` to check your interface name).

### Result
```
msf auxiliary(scanner/portscan/syn) > run
[+]  TCP OPEN 45.33.32.156:22
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```
**Evidence B0: Metasploit v6.5.3-dev started**

![msfconsole](screenshots/B0-msfconsole.png)

**Evidence B1: `search portscan`.** Module #6 `auxiliary/scanner/portscan/syn` (TCP SYN Port Scanner) was chosen.

![search portscan](screenshots/B1-search-portscan.png)

**Evidence B2: options set (RHOSTS 45.33.32.156, PORTS 1-1000, THREADS 20) and `run`**

![syn options and run](screenshots/B2-syn-options-run.png)

> The line `warning: undefining the allocator of T_DATA class PCAPRUB::Pcap` is a harmless Ruby library warning, not an error.

**Evidence B3: final result**

![syn result](screenshots/B3-syn-result.png)

### Is it the same as the result in Nmap?
**Partly.** Both tools agree that **22/tcp (SSH) is open**, but **Metasploit did not report port 80 (HTTP)**, which Nmap found open in every scan (`-p 1-100`, `-p 1-1000`, `-F`, `-sV`, `-O`).

| Aspect | Nmap (`-p 1-1000`) | Metasploit `portscan/syn` (PORTS 1-1000) |
|---|---|---|
| Open ports found | **22, 80** | **22 only** |
| Closed / filtered ports reported | Yes (248 closed, 750 filtered) | No, only OPEN ports are listed |
| Service name | Yes (ssh, http) | No |
| Version / OS detection | Yes (`-sV`, `-O`) | No |
| Retries for ports with no reply | Yes, up to 10 retransmissions ("retransmission cap hit (10)") | No, one SYN per port and then a short timeout (default `TIMEOUT` 500 ms) |
| Time taken | ~2.6 hours (lots of retries) | A few minutes |

**Why port 80 was missed:**
- Nmap **retransmits** probes when no reply comes back. Metasploit's SYN scanner sends each SYN **once** and waits only a short time (`TIMEOUT` = 500 ms by default).
- My Kali VM runs behind **VirtualBox NAT**, and many probes on this network are dropped (750 ports showed as filtered in Nmap). If the SYN/ACK from port 80 was lost or arrived after the timeout, Metasploit treats the port as not open and does not report it.
- So Metasploit produced a **false negative**: port 80 is really open (also confirmed by `nmap -sV`, which detected Apache httpd 2.4.7).

**How to confirm or improve the Metasploit result:** rerun only that port with a longer timeout:
```
set PORTS 80
set TIMEOUT 2000
run
```

**Conclusion:** Nmap is more **reliable and detailed**. It retries, reports every port state, and identifies services and versions. The Metasploit SYN scanner is **faster** and keeps the results inside the framework (useful before choosing an exploit), but on a lossy or filtered network it can miss open ports. A tester should not trust a single scan; confirm results with a second tool or a rescan, as was done here. In practice, `db_nmap` can be run from inside Metasploit to get both.

---

## Lab C: File Analysis, Scanning Results (TASK W6 & W7)

Files provided on VLE: `packet1.pcap`, `packet2.pcap`, `Network_Scan.nessus`

---

### Question 1: Analyse `packet1.pcap` and find the flag

**Overview (Statistics → Capture File Properties / Conversations):**
| Item | Value |
|---|---|
| Total packets | 41 |
| Protocol | ICMP only |
| Host A | 172.24.20.31 (sends Echo Requests, TTL 63) |
| Host B | 171.64.20.62 (sends Echo Replies, TTL 64) |
| Pattern | A normal `ping`: one Echo Request + one Echo Reply every second (~19 s) |

**Finding:** 40 of the 41 packets are normal ping pairs. Each one has a 98-byte frame and the standard Linux ping payload (`!"#$%&'()*+,-./01234567`).
**Packet #37 is different:**
- It is an **ICMP Echo Reply (type 0)** sent by 172.24.20.31, the host that should only be sending *requests*. There is no matching request, so it is an unsolicited reply.
- Its frame is only **70 bytes**, and its data is not the normal ping pattern. It is a text string:
```
U1VDVEYyMDIze2FpX2lzX2Nvb2x9
```
- The string uses only A–Z, a–z and 0–9, and its length is a multiple of 4, so it is **Base64**. Decoding it (`echo U1VDVEYyMDIze2FpX2lzX2Nvb2x9 | base64 -d`) gives:

> ### 🚩 Flag 1: `SUCTF2023{ai_is_cool}`

**How to find it in Wireshark:**
1. Open `packet1.pcap` and apply the filter `icmp.type == 0 && ip.src == 172.24.20.31` (or `frame.len != 98`). Only packet 37 is shown.
2. Click the packet → expand **Data** → right-click → *Copy → …as Printable Text*.
3. Decode it with `base64 -d` in a Kali terminal (or CyberChef "From Base64").

**Evidence C1: packet #37 (70 bytes, Echo reply from 172.24.20.31, `id=0x0001, seq=0/0`). The Base64 string is visible in the bytes pane.**

![packet1 packet 37](screenshots/C1-packet1-filter.png)

**Evidence C1b: Base64 decoded in the Kali terminal**

![base64 decode](screenshots/C1b-base64-decode.png)

**Analysis:** this is **ICMP tunnelling / covert channel** behaviour. Data is hidden inside ping packets because many firewalls allow ICMP and few people inspect its payload. Signs that give it away: an Echo Reply with no request, a payload size different from all the others, and readable Base64 text. Defenders can detect this by alerting on ICMP payloads that differ from the OS default, or on unusual ICMP sizes and volume.

---

### Question 2: Analyse `packet2.pcap` and find the flag

**Overview:**
| Item | Value |
|---|---|
| Total packets | 794 (668 ICMP + 126 TCP) |
| Hosts | 172.24.20.31 ↔ 171.64.20.62 (same two hosts as packet1) |
| ICMP | A continuous normal ping (334 request/reply pairs). This is "noise"; no hidden data was found in the payload, ID, sequence or TTL. |
| TCP | Short chat sessions on ports **4444, 8888, 9999, 10000, 10001, 10100, 10110, 10111, 10112**, and one **FTP** session on port **21** |

**TCP chat messages (Follow → TCP Stream on each port):**
| Port | Sender | Message |
|---|---|---|
| 4444 | .31 | Hello |
| 4444 | .62 | How are you? |
| 4444 | .31 | Are you a robot? |
| 8888 | .31 | Did you ever play tic-tac-toe? |
| 9999 | .62 | Yeah. Of course. |
| 10000 | .31 | But you don't play anymore? |
| 10001 | .62 | No |
| 10100 | .31 | Why? |
| 10110 | .62 | Because it's a boring game. It's always a tie. |
| 10111 | .31 | Exactly. There's no way to win. |
| 10112 | .62 | The game itself is pointless. |

(This is dialogue from the film *WarGames*. It is a distraction, but it hints at the FTP file name.)

**FTP session (port 21, filter `ftp || ftp-data`):**
```
220 FTP Server Ready
USER anonymous
331 User name okay, need password...
PASS                      <- empty password
230 Login OK
SYST -> 215 UNIX Type: L8
TYPE I
SIZE global_thermonuclear_war.gamerules.txt -> 213 29
PASV -> 227 Entering Passive Mode (171,64,20,62,147,65)   <- data port 147*256+65 = 37697
RETR global_thermonuclear_war.gamerules.txt
150 Opening BINARY mode data connection ...
226 Transfer complete.
QUIT -> 221 Logout
```
**Content of the downloaded file** (ftp-data stream on port 37697, 29 bytes):
```
https://tinyurl.com/yr5zprz4
```
Following the link redirects to a Google Doc titled **"Club Tux"**. On screen, the document only shows a line of **cipher-like symbols** (grid corners, boxes, X shapes, similar to the Pigpen / "tic-tac-toe" cipher, which matches the tic-tac-toe chat). The symbols come from the **font**, which hides the real text.

To see the real characters, I downloaded the document as plain text in the Kali terminal:
```
┌──(kali㉿kali)-[~]
└─$ curl -sL "https://docs.google.com/document/d/1C_Poetm93Mxbb0pZxbBB0z0b1881x_LxRlthacLYbuc/export?format=txt"; echo
char(69)
 char(88)
  char(77)  char(65)  char(67)  char(72)  char(73)  char(78)  char(65)   char(65)  char(86)  char(65)
```
`char(n)` means "the character with ASCII code n". Converting each code:

| Code | 69 | 88 | 77 | 65 | 67 | 72 | 73 | 78 | 65 | 65 | 86 | 65 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Letter | E | X | M | A | C | H | I | N | A | A | V | A |

(Quick check in the terminal: `python3 -c "print(''.join(map(chr,[69,88,77,65,67,72,73,78,65,65,86,65])))"` → `EXMACHINAAVA`)

> ### 🚩 Flag 2: `EXMACHINAAVA`
> (“Ex Machina – Ava”, another AI film, which matches the "ai_is_cool" theme of flag 1. If your lecturer wants the same format as flag 1, submit it as `SUCTF2023{EXMACHINAAVA}`.)

**How to find it in Wireshark:**
1. Filter `ftp` → read the commands (anonymous login, `RETR global_thermonuclear_war.gamerules.txt`).
2. **File → Export Objects → FTP-DATA** → save the `.txt` file (or filter `ftp-data` → Follow TCP Stream).
3. Open the TinyURL → the doc shows cipher symbols. Download it as plain text (`/export?format=txt`) to reveal the `char()` ASCII codes, then convert them (ASCII table or CyberChef "From Decimal").

**Evidence C2a: packet 156, FTP server banner `220 FTP Server Ready` from 171.64.20.62 (port 21)**

![ftp banner](screenshots/C2a-ftp-banner.png)

**Evidence C2: FTP commands (filter `ftp`, 24 packets displayed). `USER anonymous`, empty `PASS`, `230 Login OK`, `RETR global_thermonuclear_war.gamerules.txt`**

![ftp commands](screenshots/C2-packet2-ftp.png)

**Evidence C2b: File → Export Objects → FTP-DATA. One file, `global_thermonuclear_war.gamerules.txt` (29 bytes), from packet 216**

![ftp export objects](screenshots/C2b-ftp-data.png)

**Evidence C2b2: packet 216 (filter `ftp-data`). Data port 37697 (PASV), the content is `https://tinyurl.com/yr5zprz4`**

![ftp data content](screenshots/C2b2-ftp-data-content.png)

**Evidence C2c: the TinyURL opens the Google Doc "Club Tux", displayed as cipher symbols**

![google doc](screenshots/C2c-google-doc.png)

**Evidence C2d: real text of the doc (plain-text export with curl). ASCII codes that decode to `EXMACHINAAVA`**

![doc text](screenshots/C2d-doc-text.png)

**Analysis:**
- **FTP is clear text.** The username, password (empty), commands and file contents are all readable by anyone capturing the traffic. **Anonymous FTP** is also enabled, so anyone can log in and download files. Both are vulnerabilities: use SFTP/FTPS and disable anonymous login.
- The chat uses many different high ports (4444 is a well-known Metasploit default). This looks like **netcat** connections, the kind of traffic a scan or an attacker's tool would create.
- The flag was hidden in layers: noise (ping) → distraction (chat) → FTP file → external link → cipher font → ASCII codes. An analyst needs to follow every stream, not only the obvious ones.

---

### Question 3: Interpret an Nmap output
```
PORT     STATE SERVICE      VERSION
21/tcp   open  ftp          vsftpd 2.3.4
22/tcp   open  ssh          OpenSSH 5.3p1
80/tcp   open  http         Apache 2.2.8
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds Windows 7 Professional 7601 Service Pack 1
```

**1. What can an attacker do with each port?**
| Port | Service | What an attacker can do |
|---|---|---|
| 21 | FTP (vsftpd 2.3.4) | Try anonymous login or brute-force passwords, sniff clear-text credentials, upload/download files, **trigger the 2.3.4 backdoor to get a shell** |
| 22 | SSH (OpenSSH 5.3p1) | Brute-force or password-spray logins, enumerate valid usernames, get remote shell access with stolen credentials |
| 80 | HTTP (Apache 2.2.8) | Browse and enumerate the website (directories, admin pages), test web attacks (SQLi, XSS, file upload, directory traversal), exploit old Apache bugs, DoS |
| 139 | NetBIOS-SSN | Enumerate the computer name, workgroup, users and shares (`enum4linux`, `nbtscan`), null-session access |
| 445 | SMB (Windows 7 SP1) | List/access file shares, brute-force credentials, relay/pass-the-hash attacks, **exploit MS17-010 (EternalBlue) for remote code execution** |

**2. What vulnerabilities are likely present based on the version?**
| Service | Likely vulnerabilities |
|---|---|
| **vsftpd 2.3.4** | **Backdoor (CVE-2011-2523).** The 2.3.4 source download was compromised in 2011. Logging in with a username ending in `:)` opens a root shell on port **6200**. CVSS 9.8. Metasploit: `exploit/unix/ftp/vsftpd_234_backdoor` |
| **OpenSSH 5.3p1** | Released 2009, very outdated. Username enumeration (**CVE-2018-15473**, CVE-2016-6210), weak default ciphers/MACs, brute-force risk. No direct RCE, but it is a useful foothold once credentials are known |
| **Apache 2.2.8** | Released 2008. The 2.2 branch is **end-of-life** (no patches since 2017). Known issues include the **Range header DoS "Apache Killer" (CVE-2011-3192)** and **httpOnly cookie disclosure (CVE-2012-0053)**, plus many other unpatched CVEs |
| **SMB on Windows 7 SP1 (7601)** | Windows 7 is **end-of-life (Jan 2020)**. Very likely vulnerable to **MS17-010 EternalBlue (CVE-2017-0144)**, which gives remote code execution as SYSTEM. Possibly also SMBv1 enabled and null sessions. Check with `nmap --script smb-vuln-ms17-010 -p445 <target>` |

**3. Which one is the highest risk and why?**
**Port 445: SMB on Windows 7 SP1 (MS17-010 / EternalBlue)**, with vsftpd 2.3.4 a close second.
- It is **remote, unauthenticated code execution**: no password or user interaction needed.
- It gives the highest privilege, **NT AUTHORITY\SYSTEM**.
- It is **wormable**, so it can spread to other machines automatically (WannaCry and NotPetya in 2017 used it).
- A public, reliable exploit exists (`exploit/windows/smb/ms17_010_eternalblue`), so even a low-skill attacker can use it.
- The OS is end-of-life, so it will not get new patches.

(vsftpd 2.3.4 is just as easy to exploit and gives root. If the lecturer focuses on CVSS score, vsftpd 9.8 is the higher number. Mention both.)

**4. What attack path can be built from this?**
```
1. Recon: nmap -sV -sC -p- target   → identifies the vulnerable versions above
2. Enumeration: enum4linux / smbclient -L (139/445), browse the website (80), try anonymous FTP (21)
3. Initial access (either):
     a) vsftpd 2.3.4 backdoor → root shell on port 6200
     b) MS17-010 EternalBlue on 445 → SYSTEM shell (Meterpreter)
4. Credential access: dump password hashes (hashdump / /etc/shadow), collect config files from the web root
5. Lateral movement: reuse the cracked passwords/hashes on SSH (22) or other hosts (pass-the-hash over SMB)
6. Persistence & impact: create a backdoor user, deface the website (80), steal data from the shares, deploy ransomware
```

**5. What should be the remediation?**
| Service | Remediation |
|---|---|
| vsftpd 2.3.4 | Upgrade immediately to a current, verified vsftpd (3.x), or remove FTP and use **SFTP**. Disable anonymous login. Block port 6200 |
| OpenSSH 5.3p1 | Upgrade to the latest OpenSSH. Use **key-based authentication**, disable root login and password login, add fail2ban / rate limiting |
| Apache 2.2.8 | Upgrade to a supported **Apache 2.4.x**, hide version banners (`ServerTokens Prod`, `ServerSignature Off`), deploy a WAF |
| SMB / Windows 7 | Apply **MS17-010**, but really **upgrade to a supported Windows version**. Disable **SMBv1**, block 139/445 at the firewall from untrusted networks, disable null sessions |
| General | Close unused ports, segment the network, scan for vulnerabilities and patch regularly, monitor with IDS/IPS |

> Note: Linux services (vsftpd, OpenSSH, Apache) and a Windows 7 SMB banner on the same host is unusual. It could be several hosts behind one IP (NAT), or Samba with a spoofed banner. A tester should confirm with OS detection (`-O`) and TTL.

---

### Question 4: Identify the OS (OS fingerprinting): TTL
Each OS family uses a different default starting **TTL (Time To Live)** in the IP header. Each router hop reduces the TTL by 1, so the value seen is the default minus the number of hops.

| OS family | Default TTL |
|---|---|
| Linux / Unix / macOS / Android | **64** |
| Windows | **128** |
| Cisco routers / network devices (and Solaris) | **255** |

| Image | Observed TTL | Answer |
|---|---|---|
| **Image 1:** `ping -c5 localhost` | **64** | **Linux / Unix-based OS**. The prompt `[sk@ostechnix ~]$` and the `ping` output format also match Linux. TTL is exactly 64 because localhost has 0 hops. |
| **Image 2:** Wireshark ICMP from 10.1.4.100 | **255** | **Cisco router / network device (Cisco IOS)**. The capture title "CLIENT FastEthernet0/0 to SW1 2" (a FastEthernet interface to a switch) confirms network equipment. |
| **Image 3:** ping to 192.168.122.239 | **128** | **Microsoft Windows** (e.g. Windows 7/10/11/Server) |

**Analysis:** TTL fingerprinting is quick and **passive** (one ping or a captured packet is enough), but it is only an estimate. TTL values can be changed by an admin, and several OS share the same default. In Lab A this was confirmed: Nmap `-O` gave a wrong guess because of VirtualBox NAT, so it is best to combine TTL with banners (`-sV`) and `nmap -O`.

---

### Question 5: Analyse the Nessus file (`Network_Scan.nessus`)
**Scan summary:** 1 host, **192.168.232.139**, OS **Linux Kernel 2.6 on Ubuntu 8.04 (hardy)** (this looks like Metasploitable 2).

| Severity | Count |
|---|---|
| Critical | 9 |
| High | 7 |
| Medium | 30 |
| Low | 6 |
| Info | 131 |

**Evidence C5: Ghostcat finding read directly from `Network_Scan.nessus` (the file is XML) in the Kali terminal:**
```
┌──(kali㉿kali)-[~]
└─$ grep -o 'port="8009"[^>]*Ghostcat[^>]*' ~/Downloads/Network_Scan.nessus
port="8009" svc_name="ajp13" protocol="tcp" severity="3" pluginID="134862" pluginName="Apache Tomcat AJP Connector Request Injection (Ghostcat)" pluginFamily="Web Servers"

└─$ grep -o '<cve>CVE-2020-1[0-9]*</cve>' ~/Downloads/Network_Scan.nessus
<cve>CVE-2020-1745</cve>
<cve>CVE-2020-1938</cve>
```
This shows: **port 8009**, **protocol tcp**, service **ajp13**, severity **3 (High)**, plugin **134862**, CVEs **CVE-2020-1745** and **CVE-2020-1938**.

![nessus ghostcat grep](screenshots/C5-nessus-grep.png)

**Evidence C5b: score and exploit fields for plugin 134862 (Ghostcat) only.** `cvss3_base_score` 9.8, `cvss_base_score` 7.5, `exploit_available` true ("Exploits are available"), `risk_factor` High.

![ghostcat cvss](screenshots/C5b-ghostcat-cvss.png)

**Finding: Apache Tomcat AJP Connector Request Injection (Ghostcat)** (Nessus plugin ID 134862, risk **High**)
> *Synopsis:* There is a vulnerable AJP connector listening on the remote host.
> A file read/inclusion flaw in the AJP connector lets a **remote, unauthenticated** attacker read web application files (e.g. `WEB-INF/web.xml`, which may contain credentials). If the server allows file uploads, the attacker can upload JSP code and get **remote code execution**.

| # | Question | Answer |
|---|---|---|
| 1 | **Affected port number** | **8009** |
| 2 | **Affected protocol** | **TCP**. The service is **AJP13** (Apache JServ Protocol v1.3), used by Apache Tomcat |
| 3 | **CVSS score** | **CVSS v3.0 base score: 9.8** (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), temporal 8.8. CVSS v2.0 base: 7.5 (temporal 5.9). VPR: 9.6 |
| 4 | **Exploit available?** | **Yes.** Nessus marks it "Exploits are available", and Nessus itself exploited it during the scan (the plugin output shows the AJP request it sent, using `javax.servlet.include.request_uri`). Public exploits: Metasploit module **`auxiliary/admin/http/tomcat_ghostcat`**, Exploit-DB **48143** ("Apache Tomcat - AJP 'Ghostcat' File Read/Inclusion"), and Python PoCs on GitHub (e.g. `ajpShooter.py`, `CNVD-2020-10487-Tomcat-Ajp-lfi`) |
| 5 | **CVE** | **CVE-2020-1938** (main Ghostcat CVE, Apache Tomcat). Nessus also lists **CVE-2020-1745** (the same flaw in the Undertow AJP connector) |

**Remediation (from Nessus):** upgrade Tomcat to **7.0.100, 8.5.51, 9.0.31 or later**, or update the AJP configuration to require authorisation (`secretRequired="true"` with a `secret`). If AJP is not needed, disable the connector or bind it to `127.0.0.1` and block port 8009 at the firewall.

**Other Critical/High findings on the same host (context):**
| Port | Finding | Severity | CVE |
|---|---|---|---|
| 6667/tcp | UnrealIRCd Backdoor Detection | Critical | CVE-2010-2075 |
| 1524/tcp | Bind Shell Backdoor Detection | Critical | – |
| 5900/tcp | VNC Server 'password' Password | Critical | – |
| 22, 25, 5432/tcp | Debian OpenSSH/OpenSSL weak random number generator | Critical | CVE-2008-0166 |
| 2049/udp | NFS Exported Share Information Disclosure | Critical | CVE-1999-0170 |
| 512/tcp | rexecd Service Detection | Critical | CVE-1999-0618 |
| 0/tcp | Unix OS Unsupported Version (Ubuntu 8.04) | Critical | – |
| 8180/tcp | Unsupported Web Server Detection | High | – |
| 513, 514/tcp | rlogin / rsh Service Detection | High | CVE-1999-0651 |
| 25, 5432/tcp | SSL Version 2 and 3 Protocol Detection | High | – |
| 53/udp | ISC BIND Denial of Service | High | CVE-2020-8617 |

**Analysis:** Ghostcat is rated **High** by Nessus (based on CVSS v2 7.5), but its **CVSS v3 score of 9.8 is in the Critical range**. It needs no login, it is easy to exploit, and public tools exist, so it should be **fixed with top priority**. The host has many other critical issues as well (backdoors, an unsupported OS), so it should be isolated from the network until it is rebuilt on a supported OS.

---

## Conclusion
- Scanning turns reconnaissance information (an IP or hostname) into actionable data: live hosts, open ports, services and versions.
- **Nmap** was the most complete tool. Default scans show port state, `-sV` identifies the real service and version, and `-sT` vs `-sS` gives the same result with different stealth and noise.
- **Metasploit's SYN scanner** confirmed port 22 but **missed port 80** (a false negative caused by no retries and a short timeout over a lossy NAT network). This shows why scan results should be cross-checked with a second tool.
- **Nessus** goes a step further and maps services to known vulnerabilities with severity ratings, so fixes can be prioritised.
- **Wireshark** analysis of the PCAPs found two hidden flags (`SUCTF2023{ai_is_cool}` hidden in an ICMP covert channel, and `EXMACHINAAVA` reached through a clear-text anonymous FTP transfer). It showed how much an attacker or analyst can learn just from captured traffic.
- **TTL** values (64 / 128 / 255) give a quick, passive OS guess (Linux / Windows / Cisco).
- The **Nessus** report showed Ghostcat (CVE-2020-1938) on port 8009/tcp with CVSS v3 9.8, which is remotely exploitable without login and has public exploits.

## References
- Lecture slides: *Chapter 4 / Week 7: Scanning*, IKB21403 Vulnerability Analysis.
- Nmap Reference Guide: https://nmap.org/book/man.html
- Nmap port scanning techniques: https://nmap.org/book/man-port-scanning-techniques.html
- Scanme authorisation: http://scanme.nmap.org/
- Metasploit `auxiliary/scanner/portscan/syn` module documentation (Rapid7).
- Wireshark display filter reference: https://www.wireshark.org/docs/dfref/t/tcp.html
- NVD: CVE-2020-1938 (Ghostcat), CVE-2011-2523 (vsftpd 2.3.4 backdoor), CVE-2017-0144 (MS17-010 EternalBlue), CVE-2018-15473 (OpenSSH user enumeration), CVE-2011-3192 (Apache Range DoS): https://nvd.nist.gov/
- Exploit-DB 48143: Apache Tomcat AJP 'Ghostcat' File Read/Inclusion: https://www.exploit-db.com/exploits/48143

---

### Repository structure
```
Lab6-Scanning/
├── README.md
├── scan.txt
└── screenshots/
    ├── A1-http-server.png
    ├── A2-nmap-p8000.png
    ├── ...
    └── C3-packet2-filter.png
```
