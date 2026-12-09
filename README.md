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
  - [5. Cloud Traffic Security Audit (`HTTP:80` & `TCP:8899`)](#5-cloud-traffic-security-audit-http80--tcp8899)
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
* **Exposed PCB Test Pads**: No traditional `RX`/`TX` pin header labels, but fine test pads are present around the SoC labeled **`3V3`**, **`GND`**, **`EN`** (`CEN`/Reset), **`A9`** (`PA9`/BOOT1), **`A3`** (`PA3`/`UART0 RX0`), **`B9`** (`PB9`), plus an unlabeled pad directly left of `A3` **physically verified via multimeter continuity (`1.8 Ω`) to QFN-32 Pin #10 (`PA2`/`UART0 TX0`)**.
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

### 5. Cloud Traffic Security Audit (`HTTP:80` & `TCP:8899`)

To evaluate what data leaves the local network when cloud access is allowed, we performed a **passive packet capture** on the MikroTik `bridge-local` interface (`/tool sniffer`) while the plug reconnected to vendor servers (all device identifiers and keys redacted below):

![Wireshark cleartext cloud HTTP:80 and TCP:8899 audit](docs/images/05-wireshark-cloud-cleartext-audit.png)

Key passive audit observations (re-validated across two separate captures: initial boot + live reconnect):
* **Zero TLS Frames (`0` TLS packets across entire capture)** — every cloud exchange occurs in cleartext.
* **Hardcoded External DNS (`1.1.1.1:53`)**: Despite DHCP advertising a local DNS resolver (`192.168.10.10`), the firmware queried `api-us.doiting.com` directly via `1.1.1.1:53` — showing that DNS-only blocking (e.g., Pi-hole) can be bypassed without router-level WAN firewall rules.
* **Cleartext HTTP Status & OTA Check (`POST http://api-us.doiting.com/api/v2/device/status`, Port `80`)**:
  * Sent with `User-Agent: DoHome-HTTP-Client/2.1` (confirming the DoHome/Doiting firmware stack), transmitting `device_id`, the 32-character secret **`device_key`**, and `firmware_version` **without TLS (`CWE-319`)**.
  * The server responded over plaintext HTTP with `Access-Control-Allow-Origin: *` (`CWE-942`), `uid`, `tcp_host`, `tcp_port`, and OTA metadata fields (`firmware_version`, `download_url`) — indicating an unencrypted OTA check channel (**`CWE-494`** risk if firmware signatures are not strictly enforced in bootloader).

![Wireshark Follow HTTP Stream blurred](docs/images/06-wireshark-follow-http80-blur.png)

* **Cleartext Cloud Pub/Sub Broker (`50.116.19.128:8899`)**:
  * Uses plaintext URL-encoded framing (`cmd=subscribe`, `cmd=keep`, `cmd=publish`) carrying switch commands and live power telemetry without TLS or payload HMAC (**`CWE-319` / `CWE-345`**).
  * **14/14 (100%)** outbound data packets repeat the same static 32-char **`device_key`** on every single frame (`CWE-522`).

![Wireshark Follow TCP Stream blurred](docs/images/07-wireshark-follow-tcp8899-blur.png)

* **Deterministic Identifiers & Sequential Network Fields (`CWE-200` / `CWE-330`)**:
  * `device_id` embeds the device's physical 12-hex MAC address directly (`did.endswith(mac) == True`), and cloud topics follow fixed patterns (`control_<did>` / `device_<did>`).
  * lwIP IPv4 IDs (`0x0002` → `0x0007`) and ephemeral TCP source ports increment sequentially (re-validated shifting predictably from `49153` on boot to `49803` after ~650 reconnect attempts).
* **Additional DPID Confirmed**: Cloud polling (`Frame #63–#64`) queried `[18, 19, 32]` and received `{"18":2,"19":1,"32":1}`, confirming **`DPID 32`** (*Overcurrent Protection*) is supported locally.

> **Threat Model & Validation Scope:**
> * **LAN-adjacent findings (`TCP:5555`)** were validated directly on the private lab network (not directly exposed to the internet behind NAT).
> * **Cloud findings (`HTTP:80` & `TCP:8899`)** are passive protocol observations requiring an **on-path / MitM** attacker position — no active exploitation or testing was performed against third-party vendor servers, nor was bootloader OTA signature enforcement tested.
>
> **Resulting Best Practice:** Keeping the MikroTik `out-interface=ether1 action=drop` rule permanently active (bound to both IP and MAC + static DHCP lease — blocking >18,200 outbound call-home packets in our lab) eliminates all cleartext cloud credential leakage while retaining 100% local functionality.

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
| `[DPID_32_OCP]` | `32` | int | `1` = enabled | Overcurrent protection flag |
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

# 5. Live telemetry watcher + optional smart charger auto-cutoff (OFF if <= 1.5 W for 5 polls)
./cozylife_ctl.py watch --interval 10 --auto-off-w 1.5 --hold 5
```

---

## Security Findings & Hardening

| Finding | CWE | Severity | Attacker Position | Technical Observation | Mitigation |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **Cleartext Cloud `device_key` & Telemetry (`HTTP:80` & `TCP:8899`)** | `CWE-319` | **High** | On-Path / MitM | `0` TLS frames; `api-us.doiting.com:80` and `50.116.19.128:8899` transmit `device_key`, `uid`, and power telemetry in cleartext. | Block all outbound WAN forwarding on router (`src-mac-address` + `out-interface=ether1 action=drop`) + static DHCP lease. |
| **Unencrypted OTA Metadata Channel (`HTTP:80`)** | `CWE-494` | **High** | On-Path / MitM | Firmware update checks (`firmware_version`, `download_url`, `tcp_host`) run over plaintext HTTP port `80` without TLS. | Isolate plug from WAN permanently; vendor fix requires HTTPS + signed OTA binaries. |
| **Unauthenticated Plaintext Local RPC (`5555/tcp`)** | `CWE-306` | **High** | LAN-Adjacent | Any host on the same Wi-Fi/LAN can read power telemetry, dump metadata, and toggle AC relay without credentials or TLS. | Place IoT plugs on an isolated IoT VLAN and whitelist `TCP:5555` to trusted controller IPs only. |
| **Static `device_key` Repeated on Every Frame (`TCP:8899`)** | `CWE-522` | **Medium–High** | On-Path / MitM | `14/14` (100%) outbound broker frames resend the same static 32-char `device_key` instead of session tokens. | Eliminated once WAN egress is blocked; vendor fix requires TLS + ephemeral session auth. |
| **Unsigned Cloud Control Messages (`TCP:8899`)** | `CWE-345` | **Medium** | On-Path / MitM | `14` inbound `cmd=publish` commands observed without TLS or cryptographic HMAC verification. | Eliminated once WAN egress is blocked and only local control is used. |
| **Embedded lwIP Socket Exhaustion** | `CWE-400` | **Medium** | LAN-Adjacent | Rapid sequential TCP connections temporarily exhaust `LN882HKI` lwIP PCB/`TIME_WAIT` slots (`TimeoutError` ~10s recovery). | Rate-limit client polling and firewall `5555/tcp` from untrusted LAN hosts. |
| **Deterministic `device_id` & Cloud Topics** | `CWE-200` | **Low–Medium** | LAN / On-Path | `device_id` embeds the 12-hex physical MAC address directly; broker topics follow `control_<did>` / `device_<did>`. | Restrict `TCP:5555` access on LAN and isolate WAN egress. |
| **Permissive CORS on Device Status API (`HTTP:80`)** | `CWE-942` | **Low** | Server Config | `Access-Control-Allow-Origin: *` returned on `/api/v2/device/status` responses containing `uid` & OTA metadata. | Vendor-side hardening: restrict CORS policy on device API endpoints. |
| **Sequential IP IDs, Ephemeral Ports & DNS Fallback** | `CWE-330` | **Low / Info** | On-Path / LAN | Sequential lwIP IP IDs (`0x0002..`), predictable source ports (`49153` → `49803`), and direct `1.1.1.1:53` queries bypassing local DNS. | Enforce router-level L3/L4 egress drop rather than relying solely on DNS sinkholes. |

---

## Optional Hardware Path (`LN882HKI` UART / OpenBeken)

> [!CAUTION]
> **AC Mains Hazard:** Never touch, probe, or connect USB-TTL adapters while a smart plug is plugged into AC mains. Always unplug completely and supply external regulated **3.3V DC** only.

If you later choose to dump flash or replace stock firmware with **OpenBeken (OpenLN882H)** or **ESPHome (LibreTiny)** using `ltchiptool`, trace these `LN882HKI` (QFN-32) pins to nearby PCB test pads with a multimeter in continuity mode:

| `LN882HKI` Pin | PCB Pad (`WH_EU_(N) V08`) | Role | Connection |
| :--- | :---: | :--- | :--- |
| **`PA2`** (IC Pin #10) | Pad left of `A3` *(verified: `1.8 Ω`)* | `UART0 TX` | Connect to USB-TTL **RX** |
| **`PA3`** | **`A3`** | `UART0 RX` | Connect to USB-TTL **TX** |
| **`PA9`** | **`A9`** | `BOOT1` | Pull to **GND** on boot to enter serial download mode |
| **`CEN`** | **`EN`** | `Reset / Chip Enable` | Momentary pull to **GND** to reset |
| **`3V3` & `GND`** | **`3V3` / `GND`** | Power | Use a stable external 3.3V regulator (common USB-TTL 3.3V rails often brown out during flash) |

---

## Disclaimer & Ethics

All hardware inspection, network probing, and firewall isolation tests were performed solely on **personally owned equipment** in a private lab network for educational purposes, security awareness, and local smart-home interoperability.

## License

[MIT](LICENSE)
