# 🛡️ WannaCry Ransomware — MITRE ATT&CK Case Study

> **Analyst:** Kavya Patel  
> **Date:** May 12, 2017 (Attack Date)   
> **Severity:** Critical  
> **Type:** Cryptoworm Ransomware  
> **Threat Actor:** Lazarus Group (G0032) — North Korea (State Sponsored)

## 📌 Table of Contents

1. [Executive Summary](#executive-summary)
2. [Attack Overview](#attack-overview)
3. [MITRE ATT&CK Tactics Mapping](#mitre-attck-tactics-mapping)
4. [Tactic 1 — Initial Access (TA0001)](#tactic-1--initial-access-ta0001)
5. [Tactic 2 — Execution (TA0002)](#tactic-2--execution-ta0002)
6. [Tactic 3 — Defense Evasion (TA0005)](#tactic-3--defense-evasion-ta0005)
7. [Tactic 4 — Discovery (TA0007)](#tactic-4--discovery-ta0007)
8. [Tactic 5 — Lateral Movement (TA0008)](#tactic-5--lateral-movement-ta0008)
9. [Tactic 6 — Command & Control (TA0011)](#tactic-6--command-control-ta0011)
10. [Tactic 7 — Impact (TA0040)](#tactic-7--impact-ta0040)
11. [Kill Switch Discovery](#kill-switch-discovery)
12. [Detection & Mitigation](#detection--mitigation)
13. [Lessons Learned](#lessons-learned)


## 📋 Executive Summary

On **May 12, 2017**, one of the most devastating ransomware attacks in history was unleashed globally. The **WannaCry cryptoworm** infected over **200,000 systems across 150+ countries** within 24 hours, causing an estimated **$4–8 billion in damages**.

Unlike traditional ransomware, WannaCry was a **self-propagating worm** — it required **zero human interaction** to spread. It leveraged two NSA-developed cyberweapons stolen by the Shadow Brokers hacking group: **EternalBlue** and **DoublePulsar**.


## 🌍 Attack Overview

| Detail              | Information                          |
|---------------------|--------------------------------------|
| Attack Date         | May 12, 2017                         |
| Malware Type        | Cryptoworm Ransomware                |
| Threat Actor        | Lazarus Group (G0032)                |
| Origin              | North Korea (State-Sponsored)        |
| Countries Affected  | 150+                                 |
| Systems Infected    | 200,000+                             |
| Ransom Demanded     | $300–$600 per system (Bitcoin)       |
| Estimated Damage    | $4–8 Billion USD                     |
| Key Exploit         | EternalBlue (MS17-010)               |
| Backdoor Used       | DoublePulsar                         |
| Protocol Targeted   | SMBv1 (Port 445)                     |

### 🎯 Major Victims

| Organization                  | Country        | Impact |
|-------------                  |---------       |--------|
| NHS (National Health Service) | United Kingdom | Hospitals shut down, surgeries cancelled |
| FedEx                         | United States  | Operations severely disrupted |
| Telefonica                    | Spain          | Internal systems encrypted |
| Deutsche Bahn                 | Germany        | Train display systems affected |
| Russian Banks & Ministry      | Russia         | Multiple systems compromised |
| Indian State Governments      | India          | Government systems affected |


## 🗺️ MITRE ATT&CK Tactics Mapping

WannaCry used **7 out of 14** MITRE ATT&CK Tactics:

| #  | Tactic                | ATT&CK ID | Used by WannaCry |
|----|-----------------------|-----------|------------------|
| 1  | Reconnaissance        | TA0043    | No               |
| 2  | Resource Development  | TA0042    | No               |
| 3  | Initial Access        | TA0001    | Yes              |
| 4  | Execution             | TA0002    | Yes              |
| 5  | Persistence           | TA0003    | No               |
| 6  | Privilege Escalation  | TA0004    | No               |
| 7  | Defense Evasion       | TA0005    | Yes              |
| 8  | Credential Access     | TA0006    | No               |
| 9  | Discovery             | TA0007    | Yes              |
| 10 | Lateral Movement      | TA0008    | Yes              |
| 11 | Collection            | TA0009    | No               |
| 12 | Command & Control     | TA0011    | Yes              |
| 13 | Exfiltration          | TA0010    | No               |
| 14 | Impact                | TA0040    | Yes              |

---

## Tactic 1 — Initial Access (TA0001)

### Definition
How the attacker **first gained entry** into the target system or network.

### Weapons Used

#### 🔴 EternalBlue
- NSA-developed exploit **stolen by Shadow Brokers** hacking group
- Exploited critical vulnerability **MS17-010** in Windows SMB v1 protocol
- Allowed attacker to send malicious packets to **Port 445** and gain system access
- Required **zero user interaction** — just an open port was enough
- Think of it as the **door breaker** 🚪

#### 🔴 DoublePulsar
- NSA-developed **backdoor implant** also stolen by Shadow Brokers
- Installed silently **after EternalBlue** gained initial access
- Sat invisibly in the system waiting to **receive and execute malicious payloads**
- Think of it as the **silent doorman** who lets the ransomware inside 🚨

### How They Worked Together

```
Internet Scan          EternalBlue           DoublePulsar
(Port 445 open?) ──► (Exploits MS17-010) ──► (Installs Backdoor) ──► WannaCry Delivered
```

### Technique Mapping

| Technique                          | ATT&CK ID | Description                                         |
|------------------------------------|-----------|-----------------------------------------------------|
| Exploit Public-Facing Application  | T1190     | EternalBlue exploited the SMBv1 MS17-010 vulnerability. |
| External Remote Services           | T1133     | DoublePulsar provided remote access to compromised systems. |

### Technical Details

| Detail               | Information                   |
|----------------------|-------------------------------|
| Vulnerability        | MS17-010                      |
| Protocol Exploited   | SMBv1                         |
| Port                 | 445                           |
| Primary Exploit      | EternalBlue                   |
| Backdoor             | DoublePulsar                  |
| Patch Available      | Yes (Microsoft, March 2017)   |

## Tactic 2 — Execution (TA0002)

### Definition
How the attacker **ran their malicious code** on the victim system after gaining access.

### Techniques Used

#### 🔴 T1059 — Command and Scripting Interpreter
- WannaCry used **Windows Command Line (cmd.exe)** to execute malicious commands
- Commands ran **silently in the background** — user saw nothing
- Used to initiate encryption and spreading routines

#### 🔴 T1106 — Native API
- WannaCry directly called **Windows Native APIs** to execute itself
- Used Windows functions like **CreateProcess** to launch its components
- Made malicious processes appear as **legitimate Windows activity**

#### 🔴 T1569.002 — Service Execution
- WannaCry created a fake **Windows Service** named **"mssecsvc2.0"**
- Disguised itself as **Microsoft Security Service**
- This service was responsible for **scanning and spreading** WannaCry to other machines

### Execution Flow

```
DoublePulsar          T1106 (Native API)       T1569.002
(Backdoor)    ──►  (Runs WannaCry via    ──►  (Creates fake Windows
                    Windows functions)         Service: mssecsvc2.0)
                           │
                           ▼
                        T1059 (CMD)
                   (Executes silent commands
                    for encryption & spreading)
```

### Technique Mapping

| Technique                          | ATT&CK ID | Description                                           |
|------------------------------------|-----------|-------------------------------------------------------|
| Command and Scripting Interpreter  | T1059     | Windows Command Prompt (cmd.exe) executed malicious commands. |
| Native API                         | T1106     | Windows APIs were used to launch and manage processes. |
| Service Execution                  | T1569.002 | Created the fake Windows service mssecsvc2.0 for propagation. |

---


# Tactic 3 — Defense Evasion (TA0005)

### Definition
How WannaCry avoided detection and analysis by security tools.

### Techniques Used

#### 🔴 T1497 — Virtualization/Sandbox Evasion
- WannaCry checked whether a specific domain name existed.
- If the domain resolved successfully, the malware stopped execution.
- This behavior acted as an anti-analysis mechanism.

#### 🔴 T1036 — Masquerading
- Created a service named **mssecsvc2.0**.
- The name resembled a legitimate Microsoft service, helping it avoid suspicion.

### Technique Mapping

| Technique                         | ATT&CK ID | Description                                                   |
|-----------------------------------|-----------|---------------------------------------------------------------|
| Virtualization/Sandbox Evasion    | T1497     | The kill-switch domain check was used to evade analysis environments. |
| Masquerading                      | T1036     | The service name "mssecsvc2.0" was designed to appear legitimat

---

# Tactic 4 — Discovery (TA0007)

### Definition
How WannaCry gathered information about systems and networks before spreading.

### Techniques Used

#### 🔴 T1016 — System Network Configuration Discovery
- Examined network settings and active interfaces.
- Identified reachable systems on the network.

#### 🔴 T1046 — Network Service Discovery
- Scanned hosts for SMB services running on Port 445.
- Located vulnerable Windows machines.

### Technique Mapping

| Technique                               | ATT&CK ID | Description                                                |
|-----------------------------------------|-----------|------------------------------------------------------------|
| System Network Configuration Discovery  | T1016     | Collected network configuration details to identify reachable systems. |
| Network Service Discovery               | T1046     | Scanned for SMB-enabled hosts vulnerable to exploitation. |

---

# Tactic 5 — Lateral Movement (TA0008)

### Definition
How WannaCry spread from one infected system to others.

### Techniques Used

#### 🔴 T1210 — Exploitation of Remote Services
- Used EternalBlue to exploit vulnerable SMB services.
- Allowed worm-like propagation across networks.

#### 🔴 T1021.002 — SMB/Windows Admin Shares
- Leveraged SMB communication to move between hosts.

### Technique Mapping

| Technique                        | ATT&CK ID | Description                                                    |
|----------------------------------|-----------|----------------------------------------------------------------|
| Exploitation of Remote Services  | T1210     | EternalBlue exploited vulnerable SMB services to compromise remote systems. |
| SMB/Windows Admin Shares         | T1021.002 | SMB was used to propagate the worm across networked hosts. |

---

# Tactic 6 — Command & Control (TA0011)

### Definition
How WannaCry communicated externally after execution.

### Techniques Used

#### 🔴 T1071.001 — Application Layer Protocol: Web Protocols
- Contacted the kill-switch domain through HTTP.
- Used internet communication to determine whether execution should continue.

### Technique Mapping

| Technique                                  | ATT&CK ID | Description                                                |
|--------------------------------------------|-----------|------------------------------------------------------------|
| Application Layer Protocol: Web Protocols  | T1071.001 | Used HTTP requests to communicate with the kill-switch domain. |
---

# Tactic 7 — Impact (TA0040)

### Definition
How WannaCry achieved its final objective and affected victims.

### Techniques Used

#### 🔴 T1486 — Data Encrypted for Impact
- Encrypted user files using strong cryptography.
- Prevented victims from accessing their data.

#### 🔴 T1490 — Inhibit System Recovery
- Deleted Windows shadow copies.
- Reduced the ability of victims to restore files.

### Technique Mapping

| Technique                  | ATT&CK ID | Description                                                |
|----------------------------|-----------|------------------------------------------------------------|
| Data Encrypted for Impact  | T1486     | Encrypted user files and demanded payment for decryption. |
| Inhibit System Recovery    | T1490     | Deleted shadow copies to hinder file recovery efforts.    |

---

> ** Note:** This case study is actively being updated.  
> **Tactics covered so far:** Initial Access ✅ | Execution ✅  
> **Coming soon:** Defense Evasion | Discovery | Lateral Movement | Command & Control | Impact

## 🔑 Kill Switch Discovery

On the same day as the attack, **Marcus Hutchins** (a 22-year-old British security researcher) accidentally discovered a **kill switch** embedded in WannaCry's code.

- WannaCry was programmed to check if a specific **unregistered domain** existed
- If the domain **did not exist** → WannaCry continued spreading
- Marcus registered the domain for **$10.69**
- Once the domain was **active** → WannaCry stopped spreading globally
- This single action **saved millions of systems** from infection

> *"The kill switch domain acted as an anti-sandbox check — if the domain resolved, WannaCry assumed it was in a security sandbox and stopped execution."*

---

## 🛡️ Detection & Mitigation

### Detection Methods

| Method               | Description                                                    |
|----------------------|----------------------------------------------------------------|
| Network Monitoring   | Monitor for unusual SMB traffic on Port 445.                  |
| IDS/IPS Rules        | Deploy signatures to detect EternalBlue exploitation attempts. |
| Endpoint Detection   | Monitor for creation of the mssecsvc2.0 service.              |
| File Monitoring      | Detect mass file modifications and .WNCRY extensions.         |
| Behavioral Analysis  | Identify abnormal file encryption activity.                   |

### Mitigation Steps

| Priority | Action |
|----------|--------|
| Critical | Apply the MS17-010 security update. |
| Critical | Disable SMBv1 where it is not required. |
| Critical | Restrict or block inbound access to Port 445. |
| High     | Maintain regular offline backups. |
| High     | Implement network segmentation. |
| Medium   | Deploy endpoint protection and monitoring solutions. |
| Medium   | Establish a routine patch management process. |

---

##  Lessons Learned

1. **Patch Management is Critical** — MS17-010 patch was available 2 months before the attack. Unpatched systems were the primary victims.

2. **Legacy Systems are High Risk** — Many NHS systems ran Windows XP which was no longer supported. End-of-life systems create massive vulnerabilities.

3. **Network Segmentation Saves Lives** — Organizations with proper network segmentation limited the spread significantly.

4. **Nation-State Actors Target Everyone** — WannaCry showed that state-sponsored attackers don't discriminate between government, healthcare, or private sector.

5. **Backups are Non-Negotiable** — Organizations with clean offline backups recovered much faster without paying ransom.

6. **Disable Unnecessary Protocols** — SMB v1 was decades old and should have been disabled. Reducing attack surface is essential.

---

## 📎 References

- [MITRE ATT&CK — WannaCry](https://attack.mitre.org/software/S0366/)
- [MITRE ATT&CK — Lazarus Group (G0032)](https://attack.mitre.org/groups/G0032/)
- [Microsoft Security Bulletin MS17-010](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010)
- [US-CERT Alert — WannaCry](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware)

* This case study was created as part of a MITRE ATT&CK framework learning project.*  
* last Updated: 2026*

