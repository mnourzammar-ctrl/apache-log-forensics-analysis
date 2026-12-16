# Apache Access Log Investigation & Triage Script

Investigating Apache web server logs on a restricted Linux host to identify a visitor and the resource they requested, followed by a Bash script that turns the manual steps into a repeatable triage report.

| | |
|---|---|
| **Lab** | TryHackMe: *Maintaining Your System: Logs* |
| **Role practised** | Junior SOC Analyst |
| **Skills** | Linux log locations, log rotation, file permissions, Apache log format, Bash (`awk`, `sort`, `uniq`, `grep`) |
| **MITRE ATT&CK (detections in the script)** | T1110 Brute Force · T1595.003 Wordlist Scanning · T1190 Exploit Public-Facing Application |

---

## 1. Objective

> Find the IP address of the client that visited the web server and the file it requested.

| Finding | Value |
|---|---|
| Client IP address | `10.9.232.111` (private lab address) |
| Requested file | `/catsanddogs.jpg` |
| Evidence source | `/var/log/apache2/access.log.1` (rotated log) |

---

## 2. Environment

| Component | Detail |
|---|---|
| Analyst machine | TryHackMe AttackBox |
| Target | Ubuntu 20.04 (`linux3`), Apache2 |
| Access | SSH as the low-privilege user `tryhackme` |

---

## 3. Investigation

### Step 1: Locate the logs

Linux keeps most logs under `/var/log`. Apache writes to `/var/log/apache2/`, and `logrotate` regularly archives older entries.

```bash
ls /var/log
ls /var/log/apache2
```

The folder contained the active logs (`access.log`, `error.log`) and rotated copies (`access.log.1`, `access.log.2.gz`, …).

![Contents of /var/log and /var/log/apache2](screenshots/01-log-directory-structure.png)

### Step 2: Try to read the active log

```bash
cat access.log
# cat: access.log: Permission denied
```

The active log is owned by `root:adm`, so the `tryhackme` user cannot read it. Access logs contain IP addresses and request data, so restricting them is good practice.

![Permission denied when reading access.log](screenshots/02-permission-denied.png)

### Step 3: Verify the access level

Before going further, I checked which privileges the account had:

```bash
sudo cat access.log
# tryhackme is not in the sudoers file. This incident will be reported.
su root
# su: Authentication failure
ssh root@<target-ip>
# Permission denied, please try again.
```

The account has no `sudo` rights, and direct `root` login over SSH is disabled (`PermitRootLogin no`). Both are standard hardening controls. The investigation therefore had to work with the files this account is allowed to read.

> **Note:** In a real SOC, an analyst does not try to bypass access controls. If the needed log is not readable, the correct step is to request access or ask the system owner for an export.

![sudo is not permitted for the user](screenshots/03-sudo-not-permitted.png)
![SSH login as root is denied](screenshots/04-ssh-root-denied.png)

### Step 4: Use the rotated log

The rotated file `access.log.1` was readable for this user:

```bash
cat /var/log/apache2/access.log.1
```

![Reading the rotated log access.log.1](screenshots/05-read-archived-log.png)

### Step 5: Extract the evidence

```text
10.9.232.111 - - [04/May/2021:18:18:16 +0000] "GET /catsanddogs.jpg HTTP/1.1" 200 51395 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/90.0.4430.93 Safari/537.36"
```

| Field | Value | Meaning |
|---|---|---|
| Client IP | `10.9.232.111` | Who sent the request |
| Timestamp | `04/May/2021:18:18:16 +0000` | When (UTC) |
| Request | `GET /catsanddogs.jpg` | What was requested |
| Status | `200` | The server delivered the file |
| Size | `51395` | Bytes sent |
| User agent | Chrome 90 on Windows 10 | Client software |

![Log entry with the client IP and requested file](screenshots/05-evidence-found.png)

---

## 4. Automation: `analyze_logs.sh`

To avoid repeating these steps by hand, I wrote a Bash script that produces a short triage report for any Apache access log, including compressed rotated logs (`.gz`).

**The report shows:**

1. Total requests, unique IPs, first and last timestamp
2. Top client IPs and top requested paths
3. HTTP status code distribution
4. **Possible brute force:** IPs with many `401`/`403` responses
5. **Possible enumeration:** IPs with many `404` responses
6. **Suspicious patterns:** SQL injection, path traversal and XSS strings

### Usage

```bash
chmod +x scripts/analyze_logs.sh
./scripts/analyze_logs.sh <access.log | access.log.N.gz> [TOP_N] [THRESHOLD]
```

### Example: lab-style log (`sample-logs/access.log`)

```text
=== Apache Access Log Triage Report ===
Log file:        sample-logs/access.log
Total requests:  7
Unique IPs:      3
...
--- Top 10 client IPs ---
      4 10.9.232.111
      2 192.168.1.20
      1 192.168.1.21
...
--- Possible brute force (IPs with >= 5 responses of 401/403) ---
None found
```

### Example: attack demo log (`sample-logs/access-bruteforce-demo.log`)

```text
$ ./scripts/analyze_logs.sh sample-logs/access-bruteforce-demo.log 5 3
...
--- Possible brute force (IPs with >= 3 responses of 401/403) ---
      5  198.51.100.7

--- Possible enumeration (IPs with >= 3 responses of 404) ---
      5  203.0.113.45

--- Suspicious request patterns (SQLi, path traversal, XSS) ---
198.51.100.23 ... "GET /products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 500 ...
198.51.100.23 ... "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403 ...
```

**How I read this output:**

- `198.51.100.7` failed to log in five times and then received `200` on `/login`. This is the most urgent finding: the account may be compromised.
- `203.0.113.45` requested many non-existent folders with the user agent `gobuster`. This is directory enumeration (reconnaissance).
- `198.51.100.23` sent SQL injection and path traversal attempts. The `500` response to the SQLi request should be checked, because it may mean the input reached the database.

> Both sample logs are synthetic. The demo log uses documentation IP ranges (`198.51.100.0/24`, `203.0.113.0/24`) and contains no real data.

---

## 5. Key Takeaways

- **Know where logs live:** `/var/log` on Linux, `/var/log/apache2` for Apache.
- **Rotated logs matter:** older evidence is often in `.log.1` or `.log.N.gz`, not in the active file.
- **Work within your access:** missing permissions are a control, not an obstacle to bypass.
- **One log line answers who, when, what and with which result:** IP, timestamp, request, status code.
- **Status codes are signals:** many `401`s followed by a `200` points to a possible brute force success, and many `404`s point to enumeration.
- **Automate repeated work:** a short script makes the next investigation faster and consistent.

---

## 6. Repository Structure

```text
apache-log-forensics-analysis/
├── README.md
├── LICENSE
├── scripts/
│   └── analyze_logs.sh
├── sample-logs/
│   ├── access.log                    # synthetic, lab-style traffic
│   └── access-bruteforce-demo.log    # synthetic brute force, enumeration, SQLi, traversal
└── screenshots/
    ├── 01-log-directory-structure.png
    ├── 02-permission-denied.png
    ├── 03-sudo-not-permitted.png
    ├── 04-ssh-root-denied.png
    ├── 05-read-archived-log.png
    └── 05-evidence-found.png
```

---

*Lab from TryHackMe. This repository contains my own investigation notes and code.*
