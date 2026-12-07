# CozyLife Smart Plug (`LN882HKI`) — Local Protocol Reverse Engineering, Cloud Isolation & Linux CLI

Reverse engineering, security auditing, and achieving **100% cloud-free local control** of a **CozyLife Wi-Fi Metered Smart Plug** (AP SSID `Cozy_Life_xxxx`, SoC: **Lightning Semiconductor `LN882HKI`**) — without soldering, without replacing firmware, and with a **zero-dependency Python CLI controller**.

> **Series Context**: Part 2 of hands-on *Smart Home Device Freedom* research inspired by **Matt Brown** ([*Reversing Bluetooth Packets for Smart Home Device Freedom*](https://youtu.be/imjZJNOSXHk)), following our earlier Bluetooth Classic GAIA v4 work on the Moondrop Space Travel.

---

## Table of Contents

- [Overview & Hardware Recon](#overview--hardware-recon)
- [Step-by-Step Reverse Engineering & Verification](#step-by-step-reverse-engineering--verification)
  - [1. Network & Port Discovery](#1-network--port-discovery)
  - [2. Local Protocol Inspection in Wireshark (`TCP:5555`)](#2-local-protocol-inspection-in-wireshark-tcp5555)
  - [3. DPID Mapping & Live Energy Calibration](#3-dpid-mapping--live-energy-calibration)
  - [4. Cloud Isolation (MikroTik) & Cold-Boot Offline Test](#4-cloud-isolation-mikrotik--cold-boot-offline-test)
- [Tagged Protocol & DPID Reference](#tagged-protocol--dpid-reference)
- [Linux CLI Controller Usage](#linux-cli-controller-usage)
- [Security Findings & Hardening](#security-findings--hardening)
- [Optional Hardware Path (`LN882HKI` UART / OpenBeken)](#optional-hardware-path-ln882hki-uart--openbeken)
- [Disclaimer & Ethics](#disclaimer--ethics)

---

## Overview & Hardware Recon

Upon opening the smart plug enclosure (disconnected from AC mains), visual PCB inspection (**`WH_EU_(N) V08 计量`**, date code `2025/10/22`) revealed the full hardware architecture:

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/00a-hardware-ln882hki-zoom.jpg" alt="Close-up of Lightning LN882HKI SoC and test pads" width="100%" /><br/>
      <sub><b>Left:</b> Close-up of <code>LN882HKI</code> SoC, <code>40.000 MHz</code> crystal (<code>X1</code>), and test pads (<code>3V3</code>, <code>GND</code>, <code>EN</code>, <code>A3</code>, <code>A9</code>, <code>B9</code>)</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/00b-hardware-pcb-overview.jpg" alt="Full PCB overview WH_EU_(N) V08" width="100%" /><br/>
      <sub><b>Right:</b> Full PCB overview (<code>WH_EU_(N) V08 计量</code>) showing <code>R001</code> shunt + metering IC (<code>U2</code>) and <code>BP2525</code> non-isolated buck PSU (<code>U1</code>)</sub>
    </td>
  </tr>
</table>

* **Main Wi-Fi/BLE SoC**: **Lightning Semiconductor `LN882HKI`** (`M32BY T16 ANB M 2604`, QFN-32) paired with a `40.000 MHz` crystal (`X1`) — *not* an ESP32/ESP8266.
* **Exposed PCB Test Pads**: No traditional `RX`/`TX` pin header labels, but fine test pads are present around the SoC labeled **`3V3`**, **`GND`**, **`EN`** (`CEN`/Reset), **`A9`** (`PA9`/BOOT1), **`A3`** (`PA3`/`UART0 RX0`), **`B9`** (`PB9`), plus an unlabeled pad directly left of `A3` (likely `PA2`/`UART0 TX0` — verify via continuity to QFN pin #10).
* **Energy Metering Stage**: SOIC-8 metering IC (`U2`, BL0937/HLW8012 class) coupled with a **`R001` (`1 mΩ`) current shunt** — responsible for the live `V / mA / W / kWh` telemetry exposed over `TCP:5555`.
* **Power Supply Stage**: **`BP2525`** (`U1`) **non-isolated** AC-DC buck converter (explaining why probing/soldering while plugged into AC mains is strictly hazardous).
* **Default Provisioning SSID**: `Cozy_Life_<last4mac>` (e.g., `Cozy_Life_e9de`).

Instead of micro-soldering onto test pads immediately, we first investigated the device's **local network attack surface & control protocol**:

```mermaid
flowchart LR
    A["Linux Host\n(cozylife_ctl.py)"] -->|"Plaintext JSON\nTCP Port 5555 (No Auth)"| B["CozyLife Smart Plug\n(LN882HKI, sv 1.0.2)"]
    B -.->|"Blocked by MikroTik\n(out-interface=ether1 DROP)"| C["CozyLife Cloud\n50.116.19.128:8899 (Linode)"]
```

---

## Step-by-Step Reverse Engineering & Verification

### 1. Network & Port Discovery

Once joined to the local Wi-Fi subnet (`192.168.10.0/24`), sweeping `TCP:5555` and scanning common IoT ports with `nmap` immediately identifies the smart plug — its MAC address suffix matches the provisioning SSID (`Cozy_Life_e9de`), and **`5555/tcp`** is the sole open TCP port:

![Network and port discovery output](docs/images/01-nmap-port-discovery.png)

### 2. Local Protocol Inspection in Wireshark (`TCP:5555`)

Filtering traffic with `tcp.port == 5555 && tcp.len > 0` in **Wireshark** confirms that CozyLife's local control service speaks **unauthenticated, unencrypted, newline-delimited (`\r\n`) JSON**:

![Wireshark plaintext JSON capture on TCP 5555](docs/images/02-wireshark-tcp5555-protocol.png)

### 3. DPID Mapping & Live Energy Calibration

Probing the smart plug (`cmd: 2`) while charging a real load (**Redmi 9C phone charger**) verified exact physical scaling across the energy telemetry DPIDs:
* **`[DPID_29_VOLTAGE]`**: `203–209` → **1:1 Volts (`V`)**
* **`[DPID_27_CURRENT]`**: `27–34` → **1:1 Milliamperes (`mA`)**
* **`[DPID_28_POWER]`**: `3` → **1:1 Watts (`W`)** (`205 V × 0.033 A × PF ~0.45 ≈ 3 W`)
* **`[DPID_26_ADD_ELE]` & `[DPID_42_TOTAL_ELE]`**: After ~20 minutes at `3 W` (`~1 Wh`), both counters incremented from `0` → `1`, confirming **raw value ÷ 1000 = `kWh`** (`1` unit = `1 Wh`).

*Protocol quirk discovered:* Sending an unsupported DPID inside an `attr` array (e.g., `20` or `32`) causes the firmware to reject the entire request with `"res": 2`. Splitting queries into small valid batches (`<= 10` attributes) avoids buffer/validation rejections.

### 4. Cloud Isolation (MikroTik) & Cold-Boot Offline Test

Inspecting active connections on our **MikroTik RouterOS** gateway revealed a persistent outbound TCP call-home session to **`50.116.19.128:8899`** (`50-116-19-128.ip.linodeusercontent.com`, Linode/Akamai Cloud):

![MikroTik cloud connection detection and WAN isolation](docs/images/04-mikrotik-cloud-isolation.png)

We isolated the plug completely from the internet via MikroTik (`ether1` = WAN interface, `bridge-local` = LAN):

```routeros
/ip firewall filter add chain=forward src-address=192.168.10.15 out-interface=ether1 action=drop place-before=0 comment="Block CozyLife Cloud"
/ip firewall connection remove [find src-address~"192.168.10.15"]
```

**Verification after both live blocking AND a full cold-boot (unplugging & replugging AC power while WAN remained blocked):**
1. **Zero Cloud Dependency**: The plug rejoined Wi-Fi and opened `5555/tcp` without requiring any cloud handshake at boot.
2. **Power-On State (`DPID 18 = 2`) Verified**: Relay automatically restored its previous `ON` state after power cycle.
3. **Flash Persistence Verified**: `DPID 42` (*Total Energy*) survived power loss and continued accumulating (`0.001` → `0.002 kWh`).

![CLI offline local control and cold-boot test](docs/images/03-cli-control-and-telemetry.png)

---

## Tagged Protocol & DPID Reference

### `[CMD_MAPPING]` JSON RPC Commands (`TCP:5555`)

Every frame uses the envelope `{"cmd":<int>,"pv":0,"sn":"<epoch_ms>","msg":{...}}\r\n`:

| Tag | `cmd` | Request `msg` | Response / Effect |
| :--- | :---: | :--- | :--- |
| `[CMD_00_INFO]` | `0` | `{}` | Returns `did`, `dtp` (`"02"`), `pid` (`"2MWESf"`), `mac`, `ip`, `rssi`, `sv` (`"1.0.2"`), `hv` (`"0.0.1"`) |
| `[CMD_02_QUERY]` | `2` | `{"attr":[...]}` | Reads requested DPIDs (`[0]` returns firmware default set); returns `"res": 2` if any DPID is invalid |
| `[CMD_03_SET]` | `3` | `{"attr":[1],"data":{"1":1}}` | Writes DPID values (`"res": 0` on success) |

### `[DPID_MAPPING]` Metered Smart Plug (`dtp="02"`, `pid="2MWESf"`, `sv="1.0.2"`)

| Tag | DPID | Type | Scale / Values | Description |
| :--- | :---: | :---: | :--- | :--- |
| `[DPID_01_SWITCH]` | `1` | int | `0` = OFF, `1` = ON | Main AC relay control |
| `[DPID_02_COUNTDOWN]` | `2` | int | seconds | Countdown timer |
| `[DPID_03_17_SCHED]` | `3–17` | hex/int | schedule slots | Stored schedule / cycle timer entries |
| `[DPID_18_POWER_ON]` | `18` | enum | `2` = Restore last state | Relay behavior after power outage |
| `[DPID_19_LED]` | `19` | enum | `0` / `1` | Physical indicator LED mode |
| `[DPID_26_ADD_ELE]` | `26` | int | ÷ `1000` (`kWh`) | Recent / session energy delta (`1` = `1 Wh`) |
| `[DPID_27_CURRENT]` | `27` | int | `1:1` (`mA`) | Live AC current draw |
| `[DPID_28_POWER]` | `28` | int | `1:1` (`W`) | Live active power draw |
| `[DPID_29_VOLTAGE]` | `29` | int | `1:1` (`V`) | Live AC line voltage |
| `[DPID_42_TOTAL_ELE]` | `42` | int | ÷ `1000` (`kWh`) | Cumulative energy persisted in flash NVS |
| `[DPID_61_70_PROT]` | `61–70` | int | `255`/`65535` = unset | Over-voltage / over-current / over-power thresholds |
| `[DPID_72_STATUS]` | `72` | int | flag | Internal timer / status indicator |

---

## Linux CLI Controller Usage

`cozylife_ctl.py` uses **Python 3 standard library only** (zero `pip` packages):

```bash
# 1. Discover CozyLife plugs on your local /24 subnet
./cozylife_ctl.py scan 192.168.10

# 2. Target the plug via env var (or pass -i / --ip on each command)
export COZYLIFE_IP="192.168.10.15"

# 3. Read metadata, live power telemetry, and control relay locally
./cozylife_ctl.py info
./cozylife_ctl.py status
./cozylife_ctl.py off
./cozylife_ctl.py on

# 4. Change config DPIDs (e.g. LED indicator DPID 19) or send raw JSON RPC
./cozylife_ctl.py set 19 0
./cozylife_ctl.py raw 2 '{"attr":[0]}'
```

---

## Security Findings & Hardening

| Finding | Severity | Technical Observation | Mitigation |
| :--- | :---: | :--- | :--- |
| **Unauthenticated Plaintext RPC (`5555/tcp`)** | High (LAN) | Any host on the same Wi-Fi/LAN can read power telemetry, dump device metadata, and toggle AC relay without credentials or TLS. | Place IoT plugs on an isolated IoT VLAN and restrict `TCP:5555` to trusted controller IPs only. |
| **Embedded lwIP Socket Exhaustion** | Medium (LAN) | Rapid sequential TCP connections temporarily exhaust `LN882HKI` lwIP PCB/`TIME_WAIT` slots, causing brief `TimeoutError` DoS (~10s recovery). | Rate-limit client polling and firewall `5555/tcp` from untrusted LAN hosts. |
| **Persistent Cloud Call-Home (`50.116.19.128:8899`)** | Info / Privacy | Maintains a permanent outbound TCP link to third-party cloud despite not needing it for local control. | Drop outbound WAN forwarding on router (`out-interface=ether1 action=drop`) + assign static DHCP lease. |

---

## Optional Hardware Path (`LN882HKI` UART / OpenBeken)

> [!CAUTION]
> **AC Mains Hazard:** Never touch, probe, or connect USB-TTL adapters while a smart plug is plugged into AC mains. Always unplug completely and supply external regulated **3.3V DC** only.

If you later choose to dump flash or replace stock firmware with **OpenBeken (OpenLN882H)** or **ESPHome (LibreTiny)** using `ltchiptool`, trace these `LN882HKI` (QFN-32) pins to nearby PCB test pads with a multimeter in continuity mode:

| `LN882HKI` Pin | PCB Pad (`WH_EU_(N) V08`) | Role | Connection |
| :--- | :---: | :--- | :--- |
| **`PA2`** (IC Pin #10) | Pad left of `A3` *(verify continuity)* | `UART0 TX` | Connect to USB-TTL **RX** |
| **`PA3`** | **`A3`** | `UART0 RX` | Connect to USB-TTL **TX** |
| **`PA9`** | **`A9`** | `BOOT1` | Pull to **GND** on boot to enter serial download mode |
| **`CEN`** | **`EN`** | `Reset / Chip Enable` | Momentary pull to **GND** to reset |
| **`3V3` & `GND`** | **`3V3` / `GND`** | Power | Use a stable external 3.3V regulator (common USB-TTL 3.3V rails often brown out during flash) |

---

## Disclaimer & Ethics

All hardware inspection, network probing, and firewall isolation tests were performed solely on **personally owned equipment** in a private lab network for educational purposes, security awareness, and local smart-home interoperability.

## License

[MIT](LICENSE)
