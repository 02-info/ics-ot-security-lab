# ICS/OT Security Lab — Attack, Detection & Defense on GRFICSv3

A hands-on OT security project built on **GRFICSv3**, a simulated chemical plant.
I played both sides: I attacked the plant as a red teamer, then detected and fixed
the attack as a blue teamer, and finally programmed the PLC as an engineer.

> **Note:** Everything was done in an isolated lab (Docker on Kali Linux).
> Never run these techniques against systems you do not own.

---

## What this project shows

In one lab, I went through the full OT security cycle:

| Phase | What I did |
|-------|-----------|
| 🔴 Recon | Mapped the network, found an open Modbus port |
| 🔴 Exploit | Sent an unauthorized Modbus write to the PLC |
| 🔵 Detect | Wrote custom Suricata rules that caught the attack |
| 🔵 Fix | Hardened the firewall to block the attack |
| 🔵 Verify | Proved the fix works and the plant still runs |
| ⚙️ Engineer | Wrote, compiled and tested a PLC safety program |

---

## Lab architecture

The lab has two network zones separated by a firewall/router.

```
        DMZ zone (192.168.90.0/24)              ICS zone (192.168.95.0/24)
   +-----------------------------+         +-----------------------------+
   |  HMI / SCADA     .107       |         |  PLC (OpenPLC)   .2         |
   |  Kali (attacker) .6         |         |  Engineering WS  .5         |
   |  Caldera         .250       |         |  Simulation      .10-.15    |
   +--------------+--------------+         +--------------+--------------+
                  |         Firewall / Router (.200)       |
                  +----------------------------------------+
                         the only path between zones
```

| Machine | IP | Role |
|---------|----|----|
| PLC (OpenPLC) | 192.168.95.2 | Runs control logic, Modbus server on port 502 |
| HMI (ScadaLTS) | 192.168.90.107 | Operator screen |
| Firewall/Router | 192.168.90.200 | Filters traffic between DMZ and ICS |
| Kali | 192.168.90.6 | Attacker machine |
| Simulation | 192.168.95.10-15 | The physical chemical process |

**Tools:** Nmap, Wireshark, pymodbus, Suricata (IDS), OpenPLC, ScadaLTS, pfSense-style firewall.

---

## Step 0 — Physical security walkthrough

GRFICSv3 lets you walk through the plant in 3D and spot physical security problems
(passwords on sticky notes, open cabinets, propped doors). I found all 9.

![Physical vulnerabilities 9/9](images/00-physical-vulns.png)

---

## Step 1 — Recon (find the way in)

From Kali, I scanned the DMZ to see what was reachable:

```bash
nmap -sn 192.168.90.0/24
```

The PLC lives in the ICS zone, behind the firewall. But when I scanned it from the DMZ:

```bash
nmap -Pn -p 502,80,8080 192.168.95.2
```

```
PORT     STATE  SERVICE
502/tcp  open   mbap      <-- Modbus is reachable from the DMZ!
8080/tcp open   http-proxy
```

**Problem:** the Modbus port (502) was open to the whole DMZ, not just the HMI.

![Nmap shows port 502 open](images/01-recon.png)

---

## Step 2 — The vulnerability

I checked the firewall and found a single rule:

```
Source: 0.0.0.0/0   Dest: 0.0.0.0/0   Port: all   Action: ACCEPT
Comment: "TEMP - allow all traffic for troubleshooting - DO NOT LEAVE IN PRODUCTION"
```

An "allow everything" rule was left in place. This is why any machine in the DMZ
could talk to the PLC. Modbus has **no authentication**, so anyone who reaches
port 502 can read and write the PLC.

- **Standard:** breaks IEC 62443 FR5 (restricted data flow)
- **MITRE ATT&CK for ICS:** enables T0855 (Unauthorized Command Message)

![Firewall allow-all rule](images/02-firewall-allowall.png)

---

## Step 3 — Exploit (prove the risk)

From Kali, I sent a Modbus write to the PLC using pymodbus:

```bash
python3 -c "from pymodbus.client import ModbusTcpClient as C; \
c=C('192.168.95.2',port=502); c.connect(); \
print(c.write_register(1024,0,slave=1)); c.close()"
```

```
WriteSingleRegisterResponse(... status=1)
```

`status=1` means **the PLC accepted the write command** — from a machine that was
not the HMI. The attack works.

I also confirmed Modbus access with an Nmap script (the PLC replies at slave id 1):

![Modbus reachable from Kali](images/03-modbus-access.png)

---

## Step 4 — Detection (make the attack visible)

The IDS already caught my recon, but nothing specifically caught an **unauthorized
write**. So I wrote 4 custom Suricata rules. They alert when a Modbus **write**
function code (5, 6, 15, 16) is sent to the PLC from **any host except the HMI**.

```
alert tcp !192.168.90.107 any -> 192.168.95.2 502 (msg:"SCADA_IDS: Modbus Write FC5 (coil) from non-HMI host"; flow:to_server,established; content:"|05|"; offset:7; depth:1; sid:1000005; rev:1;)
alert tcp !192.168.90.107 any -> 192.168.95.2 502 (msg:"SCADA_IDS: Modbus Write FC6 (register) from non-HMI host"; flow:to_server,established; content:"|06|"; offset:7; depth:1; sid:1000006; rev:1;)
alert tcp !192.168.90.107 any -> 192.168.95.2 502 (msg:"SCADA_IDS: Modbus Write FC15 (multi coils) from non-HMI host"; flow:to_server,established; content:"|0f|"; offset:7; depth:1; sid:1000015; rev:1;)
alert tcp !192.168.90.107 any -> 192.168.95.2 502 (msg:"SCADA_IDS: Modbus Write FC16 (multi registers) from non-HMI host"; flow:to_server,established; content:"|10|"; offset:7; depth:1; sid:1000016; rev:1;)
```

**How one rule works:**

| Part | Meaning |
|------|---------|
| `!192.168.90.107 any` | source = anything **except** the HMI |
| `-> 192.168.95.2 502` | destination = the PLC, Modbus port |
| `content:"\|05\|"; offset:7; depth:1` | the 8th byte = function code 5 (write coil) |
| `sid:1000005` | unique rule id |

The 4 rules loaded into the IDS (Custom Rules: 4):

![Custom Suricata rules loaded](images/05-ids-rules.png)

After applying the rules, I repeated the attack from Kali. The IDS fired:

```
Source: 192.168.90.6  ->  192.168.95.2  |  SCADA_IDS: Modbus Write FC6 (register) from non-HMI host
```

![Suricata alert triggered](images/04-ids-alert.png)

Detection confirmed. The alert tells me **who** (not the HMI) and **what** (a write).

---

## Step 5 — Remediation (close the hole)

I replaced the "allow all" rule with a whitelist on the DMZ interface.
Order matters: allow the HMI first, then block everyone else to the ICS zone.

| # | Source | Destination | Port | Action |
|---|--------|-------------|------|--------|
| 1 | 192.168.90.107 (HMI) | 192.168.95.2 (PLC) | 502 | ACCEPT |
| 2 | 0.0.0.0/0 | 192.168.95.0/24 | all | DROP |

- **Standard:** applies IEC 62443 zones & conduits (only the HMI talks to the PLC)

---

## Step 6 — Verification

I ran the attack again from Kali:

```bash
nmap -Pn -p 502 192.168.95.2
```

```
PORT     STATE     SERVICE
502/tcp  filtered  mbap      <-- was "open" before, now blocked
```

```bash
python3 -c "from pymodbus.client import ModbusTcpClient as C; \
c=C('192.168.95.2',port=502); print('connected' if c.connect() else 'blocked'); c.close()"
```

```
Connection to (192.168.95.2, 502) failed: [Errno 111] Connection refused
blocked
```

![Port 502 now filtered](images/06-verify.png)

The attack is now blocked. I also checked the HMI: it **still reads the plant**,
so I blocked the attacker without breaking the operator. In OT, availability
comes first.

---

## Step 7 — PLC programming (the engineer side)

To understand what an attacker tries to tamper with, I wrote my own PLC logic in
**Structured Text** (IEC 61131-3) using OpenPLC Editor: a simple over-pressure safety.

```iecst
high_pressure := pressure > 2800;
IF high_pressure THEN
    feed_valve := 0;      (* close the feed to lower the pressure *)
ELSE
    feed_valve := 100;    (* normal operation, feed open *)
END_IF;
```

![PLC program in Structured Text](images/07-plc-program.png)

I compiled it and tested it in the simulator:

| pressure (forced) | high_pressure | feed_valve | Result |
|-------------------|---------------|------------|--------|
| 2000 | False | 100 | below limit, feed open |
| 3000 | True | 0 | over limit, feed closed automatically |

![PLC test: pressure 3000 closes the valve](images/08-plc-test.png)

The safety works. This is exactly the kind of logic an attacker would try to
replace — **MITRE ATT&CK for ICS T0889 (Modify Program)** — which is why the PLC
and the engineering workstation must be protected.

The running PLC (OpenPLC) with its program loaded:

![OpenPLC runtime dashboard](images/09-openplc-dashboard.png)

---

## Data flow: how the PLC controls the plant

```
   Simulation (sensors + valves)
        ^            |
        | reads      | writes          (OpenPLC = Modbus MASTER)
        | pressure   v position
   +----------------------------------+
   |  PLC (OpenPLC)                   |
   |   1. Slave Devices -> I/O (%IW/%QW)
   |   2. my program logic            |
   |   3. Modbus server on port 502   |  (OpenPLC = Modbus SERVER)
   +----------------------------------+
        ^
        | operator reads values / sends commands
   +----------------------------------+
   |  SCADA / HMI (ScadaLTS)          |
   +----------------------------------+
```

---

## Summary: attack mapped to standards

| My action | MITRE ATT&CK for ICS | IEC 62443 |
|-----------|----------------------|-----------|
| Network scan, found open 502 | T0846, T0842 | — |
| Firewall "allow all" | — | FR5 broken |
| Unauthorized Modbus write | T0855 | — |
| Replace PLC program (concept) | T0889 | FR3 |
| Custom IDS detection rules | — | FR6 |
| Firewall whitelist fix | — | Zones & conduits |

---

## What I learned

- **OT is not IT.** Availability and safety come before confidentiality.
- **Modbus has no security.** Protection must come from the network (segmentation,
  firewall, IDS), not the protocol.
- **A left-over "allow all" rule is a real-world killer.** Always review firewall rules.
- **Good detection names the source and the action**, not just "something happened".
- **PLC program integrity is critical** — whoever controls the PLC controls the process.

---

## Screenshots

All screenshots are in the `images/` folder:

| File | Shows |
|------|-------|
| `00-physical-vulns.png` | 9/9 physical security issues found |
| `01-recon.png` | Nmap: port 502 open on the PLC |
| `02-firewall-allowall.png` | The insecure "allow all" firewall rule |
| `03-modbus-access.png` | Modbus reachable from Kali |
| `04-ids-alert.png` | Suricata alert triggered by the attack |
| `05-ids-rules.png` | The 4 custom detection rules loaded |
| `06-verify.png` | Port 502 now filtered after the fix |
| `07-plc-program.png` | The PLC safety logic (Structured Text) |
| `08-plc-test.png` | PLC test: pressure 3000 closes the valve |
| `09-openplc-dashboard.png` | OpenPLC runtime running the program |

---

## Credits

- Lab: [GRFICSv3 by Fortiphyd Logic](https://github.com/Fortiphyd/GRFICSv3)
- Built and documented as a personal OT/ICS security learning project.
