#!/usr/bin/env python3
"""Zero-dependency local TCP:5555 controller for CozyLife Wi-Fi Smart Plug (LN882HKI)."""
import argparse
import concurrent.futures
import json
import os
import socket
import time

# --- [TRANSPORT] Unauthenticated Plaintext JSON over TCP ---
COZYLIFE_PORT = 5555

# --- [CMD_MAPPING] Verified CozyLife Local Protocol Command IDs ---
CMD_INFO = 0   # [CMD_00_INFO]  Read device metadata (did, pid, mac, sv, hv, rssi)
CMD_QUERY = 2  # [CMD_02_QUERY] Read one or more DPIDs (attr:[0] returns default subset)
CMD_SET = 3    # [CMD_03_SET]   Write DPID values (e.g. relay switch ON/OFF)

# --- [DPID_MAPPING] Verified Data Point IDs for Metered Smart Plug (dtp="02") ---
DPID_SWITCH = 1          # [DPID_01_SWITCH]    Relay state: 1=ON, 0=OFF
DPID_COUNTDOWN = 2       # [DPID_02_COUNTDOWN] Countdown timer (seconds)
DPID_POWER_ON = 18       # [DPID_18_POWER_ON]  Power-loss restore mode (enum, 2=restore)
DPID_LED = 19            # [DPID_19_LED]       Physical LED indicator mode (enum)
DPID_ADDED_ENERGY = 26   # [DPID_26_ADD_ELE]   Session/added energy (raw / 1000 = kWh)
DPID_CURRENT = 27        # [DPID_27_CURRENT]   Real-time current (mA, scale 1:1)
DPID_POWER = 28          # [DPID_28_POWER]     Real-time active power (W, scale 1:1)
DPID_VOLTAGE = 29        # [DPID_29_VOLTAGE]   Real-time line voltage (V, scale 1:1)
DPID_OVERCURRENT = 32    # [DPID_32_OCP]       Overcurrent protection flag (1=enabled)
DPID_TOTAL_ENERGY = 42   # [DPID_42_TOTAL_ELE] Persistent total energy in flash (raw / 1000 = kWh)
DPID_TIMER_STATUS = 72   # [DPID_72_STATUS]    Internal timer / last-off status flag


def rpc(ip: str, cmd: int, msg: dict, timeout: float = 3.0, quiet: bool = False) -> dict:
    payload = {"cmd": cmd, "pv": 0, "sn": str(int(time.time() * 1000)), "msg": msg}
    raw = (json.dumps(payload, separators=(",", ":")) + "\r\n").encode()
    if not quiet:
        print(f"TX: {raw.decode().strip()}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((ip, COZYLIFE_PORT))
        s.sendall(raw)
        rx = s.recv(4096).decode(errors="replace").strip()
    if not quiet:
        print(f"RX: {rx}")
    return json.loads(rx) if rx else {}


def read_status(ip: str, quiet: bool = False) -> dict:
    d = {}
    # Split into 2 small batches to stay within LN882H JSON buffer limits
    for batch in (
        [DPID_SWITCH, DPID_COUNTDOWN, DPID_POWER_ON, DPID_LED, DPID_OVERCURRENT],
        [DPID_ADDED_ENERGY, DPID_CURRENT, DPID_POWER, DPID_VOLTAGE, DPID_TOTAL_ENERGY, DPID_TIMER_STATUS],
    ):
        res = rpc(ip, CMD_QUERY, {"attr": batch}, quiet=quiet)
        d.update(res.get("msg", {}).get("data", {}))
    return d


def format_status(d: dict) -> str:
    state = "ON" if d.get("1") else "OFF"
    total_kwh = (d.get("42", 0) or 0) / 1000
    return (
        f"Switch: {state} | {d.get('29')} V | {d.get('27')} mA | {d.get('28')} W | "
        f"Total: {total_kwh:.3f} kWh | PowerOn(18)={d.get('18')} | LED(19)={d.get('19')} | "
        f"OCP(32)={d.get('32')} | Countdown(2)={d.get('2')}s"
    )


def scan_subnet(prefix: str) -> None:
    """Fast TCP:5555 sweep across a /24 prefix (e.g. 192.168.10)."""
    def probe(ip: str):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.35)
                s.connect((ip, COZYLIFE_PORT))
                req = json.dumps({"cmd": CMD_INFO, "pv": 0, "sn": "1", "msg": {}}, separators=(",", ":")) + "\r\n"
                s.sendall(req.encode())
                rx = s.recv(2048).decode(errors="replace").strip()
                return (ip, json.loads(rx).get("msg", {}) if rx else {})
        except Exception:
            return None

    ips = [f"{prefix}.{i}" for i in range(1, 255)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=80) as ex:
        found = [r for r in ex.map(probe, ips) if r]
    if not found:
        print(f"No CozyLife devices found on {prefix}.0/24:{COZYLIFE_PORT}")
    for ip, info in found:
        print(f"FOUND {ip}:{COZYLIFE_PORT} | dtp={info.get('dtp')} pid={info.get('pid')} sv={info.get('sv')} rssi={info.get('rssi')}")


def main() -> None:
    p = argparse.ArgumentParser(description="CozyLife Wi-Fi Smart Plug (LN882HKI) local TCP:5555 controller")
    p.add_argument("-i", "--ip", default=os.environ.get("COZYLIFE_IP"), help="Plug IP address (or set COZYLIFE_IP)")
    sub = p.add_subparsers(dest="action", required=True)
    s_scan = sub.add_parser("scan", help="Scan /24 subnet for CozyLife devices on TCP:5555")
    s_scan.add_argument("prefix", help="First 3 octets, e.g. 192.168.10")
    sub.add_parser("info", help="Read device metadata (cmd 0)")
    sub.add_parser("status", help="Read switch, config & live energy telemetry (cmd 2)")
    sub.add_parser("on", help="Turn relay ON (cmd 3, dpid 1=1)")
    sub.add_parser("off", help="Turn relay OFF (cmd 3, dpid 1=0)")
    s_watch = sub.add_parser("watch", help="Poll telemetry periodically with optional low-power auto-cutoff")
    s_watch.add_argument("--interval", type=float, default=10.0, help="Seconds between polls (default: 10)")
    s_watch.add_argument("--auto-off-w", type=float, default=None, help="Turn OFF if power <= W for --hold samples")
    s_watch.add_argument("--hold", type=int, default=5, help="Consecutive low-power samples before cutoff (default: 5)")
    s_set = sub.add_parser("set", help="Set any numeric DPID (cmd 3)")
    s_set.add_argument("dpid", type=int)
    s_set.add_argument("value", type=int)
    s_raw = sub.add_parser("raw", help="Send raw JSON msg with cmd")
    s_raw.add_argument("cmd", type=int)
    s_raw.add_argument("msg_json", help='JSON object for "msg", e.g. \'{"attr":[0]}\'')
    args = p.parse_args()

    if args.action == "scan":
        scan_subnet(args.prefix.rstrip("."))
        return

    if not args.ip:
        p.error("IP address required: pass --ip 192.168.10.15 or export COZYLIFE_IP")

    if args.action == "info":
        rpc(args.ip, CMD_INFO, {})
    elif args.action == "status":
        d = read_status(args.ip)
        if d:
            print(format_status(d))
    elif args.action == "on":
        rpc(args.ip, CMD_SET, {"attr": [DPID_SWITCH], "data": {str(DPID_SWITCH): 1}})
    elif args.action == "off":
        rpc(args.ip, CMD_SET, {"attr": [DPID_SWITCH], "data": {str(DPID_SWITCH): 0}})
    elif args.action == "watch":
        low_streak = 0
        try:
            while True:
                d = read_status(args.ip, quiet=True)
                ts = time.strftime("%H:%M:%S")
                print(f"[{ts}] {format_status(d)}", flush=True)
                if args.auto_off_w is not None and d.get("1"):
                    watts = float(d.get("28", 0) or 0)
                    low_streak = low_streak + 1 if watts <= args.auto_off_w else 0
                    if low_streak >= args.hold:
                        print(f"[{ts}] Power <= {args.auto_off_w} W for {args.hold} samples -> cutting OFF relay")
                        rpc(args.ip, CMD_SET, {"attr": [DPID_SWITCH], "data": {str(DPID_SWITCH): 0}})
                        break
                time.sleep(args.interval)
        except KeyboardInterrupt:
            pass
    elif args.action == "set":
        rpc(args.ip, CMD_SET, {"attr": [args.dpid], "data": {str(args.dpid): args.value}})
    else:
        rpc(args.ip, args.cmd, json.loads(args.msg_json))


if __name__ == "__main__":
    main()
