# SSH Network Audit Tool (Educational Project)

## Overview
A Bash-based automation tool built as part of a cybersecurity course (John Bryce, NX201).
The script combines network discovery (Nmap) and credential auditing (Hydra) into a
single guided workflow, with automated SSH login verification via `expect`.

## ⚠️ Authorized Use Only
This tool performs active scanning and credential brute-forcing. It must be used **only**
against systems you own or have **explicit written authorization** to test (e.g., personal
lab environments, CTF ranges, or authorized penetration testing engagements).
Unauthorized use against third-party systems is illegal under the Israeli Computers Law,
5755-1995, and equivalent legislation elsewhere. This project was built strictly for
educational purposes in a controlled lab environment.

## Features
- IP and CIDR input validation using regex
- Host discovery via Nmap (open port scanning)
- Multiple Hydra credential modes: user list + password list, single user + password list,
  combined credentials file, or default wordlist (rockyou)
- Automated SSH login verification with `expect` upon successful credential discovery
- Dependency checks, input-file validation, and an explicit authorization confirmation
  prompt before any scanning begins
- Timestamped log file of each run

## Requirements
- Bash
- `nmap`
- `hydra`
- `expect`

## Usage
```bash
chmod +x ghostlogin.sh
./ghostlogin.sh
```
Follow the interactive prompts to choose a scan method (IP/CIDR) and a credential-testing mode.
You will be asked to confirm you are authorized to test the target before scanning starts.

## Output
- `ipscan.txt` / `cidrscan.txt` — discovered hosts with the target port open
- `hydra_results.txt` — raw Hydra output
- `audit_log_<timestamp>.txt` — log of the run
- `<timestamp>/password.txt` — saved password, created only on a successful login

## What I Learned
- Writing and validating regex patterns for IPv4 addresses and CIDR ranges in Bash
- Scripting multi-branch interactive CLI tools with `case` statements and functions
- Integrating external security tools (Nmap, Hydra) into a single automated pipeline
- Using `expect` to script interactive SSH sessions
- Adding basic defensive coding practices: dependency checks, input validation, and
  an authorization gate
- The importance of scope, authorization, and responsible disclosure in security tooling

## Author
Niv Dvash — Cybersecurity student, John Bryce
