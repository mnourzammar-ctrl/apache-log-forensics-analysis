# Apache Log Forensics & Privilege-Boundary Investigation

A hands-on Linux system administration and log-forensics exercise: identifying a specific visitor and the resource they accessed from Apache web server logs, while navigating real-world privilege restrictions (no `sudo`, no direct `root` login) on a remote lab host.

> Lab environment: TryHackMe — *Maintaining Your System: Logs*
> Role simulated: Junior SOC Analyst / Linux System Administrator

---

## 📌 Project Overview

Web servers and operating systems generate large volumes of log data that must be reviewed for security monitoring, incident response, and troubleshooting. This project documents a complete, real investigation in which I had to:

1. Locate and interpret Apache web server logs on a remote Ubuntu host.
2. Work around restricted file permissions and a locked-down `sudo`/`root` configuration — a very common real-world constraint.
3. Extract a specific piece of forensic evidence (visitor IP address and requested file) from an **archived, rotated** log file.
4. Build a reusable Bash script to automate this kind of log analysis for future investigations.

This is not a copy-pasted walkthrough — it documents the actual troubleshooting path, including the dead ends, because that reasoning process is what the exercise was designed to test.

---

## 🎯 Objective

> Identify the IP address of the user who visited the target web server, and determine which file they accessed.

**Result:**

| Finding | Value |
|---|---|
| Visitor IP address | `10.9.232.111` |
| File accessed | `catsanddogs.jpg` |

---

## 🧠 Skills Demonstrated

- Linux log file structure and the `/var/log` hierarchy
- Understanding **log rotation** (`.log`, `.log.1`, `.log.N.gz`)
- Apache `access.log` / `error.log` interpretation
- Linux file permissions and ownership (`root:adm`)
- Diagnosing restricted privilege escalation (`sudoers`, disabled `su`, `PermitRootLogin no`)
- Remote system access via SSH
- Log parsing and automation with `awk`, `sort`, `uniq -c`
- Structured technical documentation of an investigation

---

## 🖥️ Environment

| Component | Detail |
|---|---|
| Attacker/Analyst machine | Kali-based AttackBox |
| Target machine | Ubuntu 20.04.6 LTS (`linux3`) |
| Access method | SSH (`tryhackme` low-privilege user) |
| Web server | Apache2 |
| Other services observed | `fail2ban`, `UFW` |

---

## 🔍 Methodology

### Step 1 — Understand the log directory structure

Logs on Linux are centralized under `/var/log` and rotated automatically to avoid unbounded disk growth.

```bash
ls /var/log
ls /var/log/apache2
```

This revealed the active logs (`access.log`, `error.log`) alongside rotated copies (`access.log.1`, `access.log.2.gz` … `access.log.14.gz`).

📸 ![Log Directory Structure](screenshots/01-log-directory-structure.png)

### Step 2 — Attempt to read the active log

```bash
cat access.log
```

**Result:** `cat: access.log: Permission denied`

The active `access.log` is owned by `root:adm`, and the `tryhachme` low-privilege user has no read access — a deliberate hardening measure, since access logs can contain sensitive request data.

📸 ![Log Directory Structure](screenshots/02-permission-denied.png)

### Step 3 — Attempt privilege escalation

```bash
head access.log
tail access.log
sudo cat access.log
```

**Result:** `tryhachme is not in the sudoers file. This incident will be reported.`

The low-privilege account is intentionally excluded from `/etc/sudoers` on this host.

```bash
su root
```

**Result:** `su: Authentication failure`

Direct account switching to `root` was also not viable from this session.

📸 ![Log Directory Structure](screenshots/03-sudo-not-permitted.png)

### Step 4 — Confirm root SSH login is disabled

```bash
ssh root@<target-ip>
```

**Result:** `Permission denied, please try again.`

This confirmed `PermitRootLogin no` is enforced in the target's SSH server configuration — a standard, recommended security control.

📸 ![Log Directory Structure](screenshots/04-ssh-root-denied.png)

### Step 5 — Pivot to an accessible artifact

Since the **active** log was locked down but log rotation had already produced an **archived, unpacked copy** (`access.log.1`) with looser permissions, I read that file instead:

```bash
cat access.log.1
```

This is a realistic technique: when the live log is protected, the previous rotation often still holds the needed evidence and may have different (looser) permissions inherited from an earlier rotation cycle.

### Step 6 — Extract the evidence

Reviewing the Apache Combined Log Format entries in `access.log.1` surfaced the visiting client's IP address and the exact resource requested:

```
10.9.232.111 - - [.. ..] "GET /catsanddogs.jpg HTTP/1.1" 200 ...
```

📸 ![Log Directory Structure](screenshots/05-evidence-found.png)

---

## 🤖 Automation: `analyze_logs.sh`

To turn this one-off investigation into a repeatable tool, I wrote a Bash script that parses any Apache-style `access.log` and reports:

- Top requesting IP addresses (ranked by frequency)
- Top requested files/paths (ranked by frequency)
- Total request count

### Usage

```bash
chmod +x scripts/analyze_logs.sh
./scripts/analyze_logs.sh /path/to/access.log
```

### Example output

```
=== Apache Log Analysis Report ===
Log file: sample-logs/access.log
Total requests: 128

--- Top 10 IP Addresses ---
     14  10.9.232.111
      9  192.168.1.20
      ...

--- Top 10 Requested Files ---
     11  /index.html
      7  /catsanddogs.jpg
      ...
```

See [`scripts/analyze_logs.sh`](scripts/analyze_logs.sh) for the implementation (built with `awk`, `sort`, and `uniq -c`).

---

## 🧩 Key Takeaways

- Restricted `sudo`/`su`/root-SSH access is a **security feature, not an obstacle to bypass** — investigations should work within the access model they're given.
- Log rotation artifacts (`.log.1`, `.log.N.gz`) are valuable and often-overlooked sources of forensic evidence.
- Automating repetitive parsing tasks (`awk`/`sort`/`uniq`) turns a one-time manual investigation into a reusable analyst tool.

---

## 📂 Repository Structure

```
apache-log-forensics-analysis/
├── README.md
├── scripts/
│   └── analyze_logs.sh
├── sample-logs/
│   └── access.log            # sanitized/sample log for demoing the script
└── screenshots/
    ├── 01-log-directory-structure.png
    ├── 02-permission-denied.png
    ├── 03-sudo-not-permitted.png
    ├── 04-ssh-root-denied.png
    └── 05-evidence-found.png
```

> Screenshot files are placeholders — replace them with your own captures from the lab session before publishing.

---

## 👤 Author

Documented and automated as part of hands-on cybersecurity/system-administration training.
Connect with me on [nour zammar](www.linkedin.com/in/muhammad-nour-zammar-294667428) — feel free to update this link before publishing.

