import asyncio
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

try:
    from scapy.all import ARP, Ether, IP, sniff, srp
    from scapy.config import conf as scapy_conf
except Exception:
    ARP = None
    Ether = None
    IP = None
    sniff = None
    srp = None
    scapy_conf = None


BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"
DEVICE_PROFILES_FILE = BASE_DIR / "device_profiles.json"
DAILY_USAGE_FILE = BASE_DIR / "daily_usage.json"
AGENT_SNAPSHOTS_FILE = BASE_DIR / "agent_snapshots.json"
SERVER_HOST = os.getenv("NETWORK_PULSE_HOST", "0.0.0.0")
SERVER_PORT = int(os.getenv("NETWORK_PULSE_PORT", "8000"))
AGENT_SHARED_SECRET = os.getenv("NETWORK_PULSE_AGENT_SECRET", "").strip()

DEFAULT_DEVICE_PROFILES = {
    "00:00:00:00:00:00": {"nickname": "My Laptop", "details": "Personal laptop"},
    "11:11:11:11:11:11": {"nickname": "Dad's Mobile", "details": "Family mobile phone"},
}

DEFAULT_TELEGRAM_TOKEN = "8513780659:AAEfY9E_ystaZlZB4HlD6XagfXTMGrHYR6A"
DEFAULT_TELEGRAM_CHAT_ID = "8166156987"
TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", DEFAULT_TELEGRAM_TOKEN).strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", DEFAULT_TELEGRAM_CHAT_ID).strip()
NETWORK_SCAN_INTERVAL_SECONDS = int(os.getenv("NETWORK_PULSE_SCAN_INTERVAL_SECONDS", "60"))
ARP_ENTRY_PATTERN = re.compile(
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)\s+(?P<mac>(?:[0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2})\s+\w+"
)

reported_aliens = set()
scan_lock = threading.Lock()
usage_lock = threading.Lock()
traffic_stop_event = threading.Event()
traffic_thread = None
monitor_task = None
monitor_bootstrapped = False
last_summary_hour_key = ""
known_devices_state: dict[str, dict[str, object]] = {}
latest_ip_to_mac: dict[str, str] = {}
local_network_cache = None
local_addresses_cache = []
agent_snapshots_lock = threading.Lock()
traffic_status = {
    "supported": bool(sniff and IP),
    "active": False,
    "note": "Observed daily traffic counts depend on packet capture support on this machine.",
}
monitor_status = {
    "active": False,
    "last_scan": "",
    "last_summary": "",
    "note": "Telegram monitoring starts with the server.",
}

app = FastAPI(title="Network Pulse Radar")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class DeviceProfileUpdate(BaseModel):
    nickname: str = ""
    details: str = ""


class AgentRegisterRequest(BaseModel):
    label: str = ""
    network_name: str = ""
    notes: str = ""


class AgentReportRequest(BaseModel):
    agent_id: str
    label: str = ""
    network_name: str = ""
    notes: str = ""
    scanned_at: str = ""
    local_ips: list[str] = []
    access_urls: list[str] = []
    devices: list[dict[str, object]] = []


def normalize_mac(mac: str) -> str:
    return mac.replace("-", ":").lower()


def today_key() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def current_timestamp() -> str:
    return datetime.now().isoformat(timespec="seconds")


def load_daily_usage() -> dict[str, dict[str, dict[str, object]]]:
    if not DAILY_USAGE_FILE.exists():
        return {}

    try:
        data = json.loads(DAILY_USAGE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}

    if not isinstance(data, dict):
        return {}

    return {
        str(day): value
        for day, value in data.items()
        if isinstance(value, dict)
    }


def prune_usage_history(data: dict[str, dict[str, dict[str, object]]]) -> dict[str, dict[str, dict[str, object]]]:
    keep_days = {
        (datetime.now() - timedelta(days=offset)).strftime("%Y-%m-%d")
        for offset in range(14)
    }
    return {day: value for day, value in data.items() if day in keep_days}


def save_daily_usage() -> None:
    with usage_lock:
        serializable = prune_usage_history(daily_usage)

    DAILY_USAGE_FILE.write_text(
        json.dumps(serializable, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


daily_usage = prune_usage_history(load_daily_usage())


def load_agent_snapshots() -> dict[str, dict[str, object]]:
    if not AGENT_SNAPSHOTS_FILE.exists():
        return {}

    try:
        data = json.loads(AGENT_SNAPSHOTS_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}

    if not isinstance(data, dict):
        return {}

    return {
        str(agent_id): snapshot
        for agent_id, snapshot in data.items()
        if isinstance(snapshot, dict)
    }


def save_agent_snapshots() -> None:
    with agent_snapshots_lock:
        serializable = agent_snapshots.copy()

    AGENT_SNAPSHOTS_FILE.write_text(
        json.dumps(serializable, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


agent_snapshots = load_agent_snapshots()


def load_device_profiles() -> dict[str, dict[str, str]]:
    profiles = {mac: value.copy() for mac, value in DEFAULT_DEVICE_PROFILES.items()}

    if not DEVICE_PROFILES_FILE.exists():
        return profiles

    try:
        saved = json.loads(DEVICE_PROFILES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return profiles

    if not isinstance(saved, dict):
        return profiles

    for raw_mac, raw_profile in saved.items():
        if not isinstance(raw_profile, dict):
            continue
        mac = normalize_mac(raw_mac)
        profiles[mac] = {
            "nickname": str(raw_profile.get("nickname", "")).strip(),
            "details": str(raw_profile.get("details", "")).strip(),
        }
    return profiles


def save_device_profiles() -> None:
    serializable = {
        mac: profile
        for mac, profile in device_profiles.items()
        if profile.get("nickname") or profile.get("details")
    }
    DEVICE_PROFILES_FILE.write_text(
        json.dumps(serializable, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


device_profiles = load_device_profiles()


async def send_telegram_alert(message: str) -> None:
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return

    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": message})
    except Exception as exc:
        print(f"Telegram Error: {exc}")


def sanitize_agent_id(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "-", value.strip())
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-_")
    return cleaned[:64]


def verify_agent_secret(secret: str | None) -> bool:
    expected = AGENT_SHARED_SECRET
    if not expected:
        return True
    return (secret or "").strip() == expected


def get_agent_snapshot(agent_id: str) -> dict[str, object] | None:
    with agent_snapshots_lock:
        snapshot = agent_snapshots.get(agent_id)
        return snapshot.copy() if isinstance(snapshot, dict) else None


def list_agent_summaries() -> list[dict[str, object]]:
    with agent_snapshots_lock:
        snapshots = [snapshot.copy() for snapshot in agent_snapshots.values() if isinstance(snapshot, dict)]

    summaries = []
    for snapshot in snapshots:
        devices = snapshot.get("devices", [])
        summaries.append(
            {
                "agent_id": snapshot.get("agent_id", ""),
                "label": snapshot.get("label", ""),
                "network_name": snapshot.get("network_name", ""),
                "notes": snapshot.get("notes", ""),
                "last_seen": snapshot.get("last_seen", ""),
                "device_count": len(devices) if isinstance(devices, list) else 0,
                "local_ips": snapshot.get("local_ips", []),
                "access_urls": snapshot.get("access_urls", []),
            }
        )

    return sorted(summaries, key=lambda item: str(item.get("last_seen", "")), reverse=True)


def get_preferred_agent_id(requested_agent_id: str = "") -> str:
    normalized = sanitize_agent_id(requested_agent_id)
    if normalized:
        snapshot = get_agent_snapshot(normalized)
        if snapshot:
            return normalized

    summaries = list_agent_summaries()
    if summaries:
        return str(summaries[0]["agent_id"])
    return ""


def normalize_reported_device(device: dict[str, object]) -> dict[str, object]:
    ip_address = str(device.get("ip", "")).strip() or "Unknown"
    mac = normalize_mac(str(device.get("mac", "00:00:00:00:00:00")))
    base_name = str(device.get("system_name") or device.get("name") or "Unknown Alien").strip() or "Unknown Alien"
    payload = apply_profile(mac, base_name, ip_address if ip_address != "Unknown" else "")

    merged = {
        "ip": ip_address,
        "mac": mac,
        **payload,
    }

    for field in (
        "hostname",
        "manufacturer",
        "device_type",
        "guessed_label",
        "detection_note",
        "observed_sent_bytes_today",
        "observed_received_bytes_today",
        "observed_total_bytes_today",
        "usage_day",
    ):
        value = device.get(field)
        if value not in (None, ""):
            merged[field] = value

    if device.get("nickname"):
        merged["nickname"] = str(device["nickname"]).strip()
        merged["name"] = str(device["nickname"]).strip()

    if device.get("details"):
        merged["details"] = str(device["details"]).strip()

    merged["source"] = "agent"
    return merged


def upsert_agent_snapshot(payload: AgentReportRequest) -> dict[str, object]:
    agent_id = sanitize_agent_id(payload.agent_id)
    if not agent_id:
        raise HTTPException(status_code=400, detail="Invalid agent_id")

    devices = [
        normalize_reported_device(device)
        for device in payload.devices
        if isinstance(device, dict) and device.get("mac") and device.get("ip")
    ]

    scanned_at = payload.scanned_at.strip() or current_timestamp()
    snapshot = {
        "agent_id": agent_id,
        "label": payload.label.strip() or f"Agent {agent_id[:8]}",
        "network_name": payload.network_name.strip() or "Remote Network",
        "notes": payload.notes.strip(),
        "scanned_at": scanned_at,
        "last_seen": current_timestamp(),
        "local_ips": [str(ip).strip() for ip in payload.local_ips if str(ip).strip()],
        "access_urls": [str(url).strip() for url in payload.access_urls if str(url).strip()],
        "devices": dedupe_devices(devices),
    }

    with agent_snapshots_lock:
        agent_snapshots[agent_id] = snapshot

    save_agent_snapshots()
    return snapshot


def get_snapshot_devices_for_agent(agent_id: str) -> list[dict[str, object]]:
    snapshot = get_agent_snapshot(agent_id)
    if not snapshot:
        return []
    devices = snapshot.get("devices", [])
    return devices if isinstance(devices, list) else []


def format_bytes(byte_count: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(max(0, byte_count))
    for unit in units:
        if value < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{int(byte_count)} B"


def get_network_context() -> str:
    refresh_local_network_cache()
    subnet = get_local_subnet()
    addresses = get_local_ipv4_addresses()
    ip_line = ", ".join(addresses) if addresses else "Unavailable"
    return f"Network: {subnet}\nServer IPs: {ip_line}"


def build_device_title(device: dict[str, object]) -> str:
    for key in ("name", "guessed_label", "device_type", "hostname", "ip"):
        value = str(device.get(key, "")).strip()
        if value:
            return value
    return "Unknown device"


def build_device_report(device: dict[str, object]) -> str:
    lines = [
        f"Name: {build_device_title(device)}",
        f"IP: {device.get('ip', 'Unknown')}",
        f"MAC: {device.get('mac', 'Unknown')}",
        f"Type: {device.get('device_type', 'Unknown Device')}",
    ]

    nickname = str(device.get("nickname", "")).strip()
    system_name = str(device.get("system_name", "")).strip()
    hostname = str(device.get("hostname", "")).strip()
    manufacturer = str(device.get("manufacturer", "")).strip()
    guessed_label = str(device.get("guessed_label", "")).strip()
    details = str(device.get("details", "")).strip()
    detection_note = str(device.get("detection_note", "")).strip()

    if nickname:
        lines.append(f"Saved name: {nickname}")
    if system_name and system_name != nickname and system_name != build_device_title(device):
        lines.append(f"System name: {system_name}")
    if hostname:
        lines.append(f"Hostname: {hostname}")
    if manufacturer:
        lines.append(f"Manufacturer: {manufacturer}")
    if guessed_label:
        lines.append(f"Detected as: {guessed_label}")
    if details:
        lines.append(f"Details: {details}")
    if detection_note:
        lines.append(f"Detection note: {detection_note}")

    sent_bytes = int(device.get("observed_sent_bytes_today", 0))
    received_bytes = int(device.get("observed_received_bytes_today", 0))
    total_bytes = int(device.get("observed_total_bytes_today", sent_bytes + received_bytes))
    usage_day = str(device.get("usage_day", today_key()))
    lines.append(
        "Observed today: "
        f"{format_bytes(total_bytes)} total "
        f"(up {format_bytes(sent_bytes)}, down {format_bytes(received_bytes)}) on {usage_day}"
    )
    return "\n".join(lines)


def split_telegram_message(text: str, max_length: int = 3500) -> list[str]:
    normalized = text.strip()
    if not normalized:
        return []
    if len(normalized) <= max_length:
        return [normalized]

    chunks: list[str] = []
    current = ""
    blocks = [block.strip() for block in normalized.split("\n\n") if block.strip()]
    for block in blocks:
        candidate = block if not current else f"{current}\n\n{block}"
        if len(candidate) <= max_length:
            current = candidate
            continue

        if current:
            chunks.append(current)
            current = ""

        if len(block) <= max_length:
            current = block
            continue

        lines = block.splitlines()
        for line in lines:
            candidate = line if not current else f"{current}\n{line}"
            if len(candidate) <= max_length:
                current = candidate
            else:
                if current:
                    chunks.append(current)
                current = line

    if current:
        chunks.append(current)

    if len(chunks) <= 1:
        return chunks

    return [f"[{index + 1}/{len(chunks)}]\n{chunk}" for index, chunk in enumerate(chunks)]


async def send_telegram_messages(messages: list[str]) -> None:
    for message in messages:
        await send_telegram_alert(message)


async def send_device_event_alert(event_title: str, device: dict[str, object]) -> None:
    message = "\n".join(
        [
            event_title,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            get_network_context(),
            "",
            build_device_report(device),
        ]
    )
    await send_telegram_messages(split_telegram_message(message))


async def send_hourly_summary(devices: list[dict[str, object]]) -> None:
    header = "\n".join(
        [
            "Hourly network report",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            get_network_context(),
            f"Devices online: {len(devices)}",
        ]
    )

    blocks = [header]
    if not devices:
        blocks.append("No devices are currently online.")
    else:
        for index, device in enumerate(devices, start=1):
            blocks.append(f"Device {index}\n{build_device_report(device)}")

    await send_telegram_messages(split_telegram_message("\n\n".join(blocks)))


def get_local_ipv4_addresses() -> list[str]:
    addresses = set()

    try:
        hostname = socket.gethostname()
        for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = sockaddr[0]
            if ip.startswith("127."):
                continue
            if ipaddress.ip_address(ip).is_private:
                addresses.add(ip)
    except OSError:
        pass

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                addresses.add(ip)
    except OSError:
        pass

    return sorted(addresses)


def get_local_subnet() -> str:
    addresses = get_local_ipv4_addresses()
    if not addresses:
        return "192.168.1.1/24"

    network = ipaddress.ip_network(f"{addresses[0]}/24", strict=False)
    return str(network)


def refresh_local_network_cache() -> None:
    global local_network_cache, local_addresses_cache
    local_addresses_cache = get_local_ipv4_addresses()
    try:
        local_network_cache = ipaddress.ip_network(get_local_subnet(), strict=False)
    except ValueError:
        local_network_cache = None


def is_local_private_ip(ip_text: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError:
        return False

    if ip_obj.is_loopback:
        return False

    if local_network_cache is not None:
        return ip_obj in local_network_cache

    return ip_obj.is_private


def refresh_device_index(devices: list[dict[str, object]]) -> None:
    with usage_lock:
        latest_ip_to_mac.clear()
        for device in devices:
            latest_ip_to_mac[str(device["ip"])] = str(device["mac"])


def record_usage(mac: str, ip_address: str, direction: str, byte_count: int) -> None:
    if byte_count <= 0:
        return

    day = today_key()
    normalized_mac = normalize_mac(mac)

    with usage_lock:
        day_bucket = daily_usage.setdefault(day, {})
        device_bucket = day_bucket.setdefault(
            normalized_mac,
            {"sent_bytes": 0, "received_bytes": 0, "last_ip": ip_address, "updated_at": ""},
        )
        if direction == "sent":
            device_bucket["sent_bytes"] = int(device_bucket.get("sent_bytes", 0)) + byte_count
        else:
            device_bucket["received_bytes"] = int(device_bucket.get("received_bytes", 0)) + byte_count
        device_bucket["last_ip"] = ip_address
        device_bucket["updated_at"] = datetime.now().isoformat(timespec="seconds")


def get_usage_snapshot(mac: str) -> dict[str, object]:
    with usage_lock:
        day_bucket = daily_usage.get(today_key(), {})
        usage = day_bucket.get(normalize_mac(mac), {})

    sent_bytes = int(usage.get("sent_bytes", 0))
    received_bytes = int(usage.get("received_bytes", 0))
    return {
        "observed_sent_bytes_today": sent_bytes,
        "observed_received_bytes_today": received_bytes,
        "observed_total_bytes_today": sent_bytes + received_bytes,
        "usage_day": today_key(),
    }


def handle_observed_packet(packet) -> None:
    if IP is None or not packet.haslayer(IP):
        return

    ip_layer = packet[IP]
    packet_size = len(bytes(packet))
    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)

    src_mac = None
    dst_mac = None
    if Ether is not None and packet.haslayer(Ether):
        src_mac = normalize_mac(str(packet[Ether].src))
        dst_mac = normalize_mac(str(packet[Ether].dst))

    if is_local_private_ip(src_ip):
        candidate_mac = src_mac or latest_ip_to_mac.get(src_ip)
        if candidate_mac and candidate_mac != "ff:ff:ff:ff:ff:ff":
            record_usage(candidate_mac, src_ip, "sent", packet_size)

    if is_local_private_ip(dst_ip):
        candidate_mac = dst_mac or latest_ip_to_mac.get(dst_ip)
        if candidate_mac and candidate_mac != "ff:ff:ff:ff:ff:ff":
            record_usage(candidate_mac, dst_ip, "received", packet_size)


def traffic_observer_loop() -> None:
    traffic_status["active"] = False

    if sniff is None or IP is None:
        traffic_status["supported"] = False
        traffic_status["note"] = "Packet sniffing is unavailable in this Python environment."
        return

    traffic_status["supported"] = True
    traffic_status["active"] = True
    traffic_status["note"] = (
        "Observed daily traffic is counted from this computer's point of view. "
        "It is most accurate when this machine can capture LAN traffic."
    )

    last_save = time.monotonic()
    while not traffic_stop_event.is_set():
        try:
            sniff(store=False, timeout=3, prn=handle_observed_packet)
        except Exception as exc:
            traffic_status["active"] = False
            traffic_status["note"] = f"Traffic observer unavailable: {exc}"
            save_daily_usage()
            return

        if time.monotonic() - last_save >= 20:
            save_daily_usage()
            last_save = time.monotonic()

    traffic_status["active"] = False
    save_daily_usage()


def get_device_profile(mac: str) -> dict[str, str]:
    return device_profiles.get(mac, {"nickname": "", "details": ""})


def lookup_manufacturer(mac: str) -> str:
    if scapy_conf is None or not hasattr(scapy_conf, "manufdb"):
        return ""

    try:
        manufacturer = str(scapy_conf.manufdb._get_manuf(mac)).strip()
    except Exception:
        return ""

    if not manufacturer or manufacturer.lower() == mac.lower():
        return ""
    return manufacturer


def lookup_hostname(ip_address: str) -> str:
    try:
        hostname = socket.gethostbyaddr(ip_address)[0].strip().rstrip(".")
    except OSError:
        return ""

    if not hostname or hostname == ip_address:
        return ""
    return hostname


def infer_device_type(ip_address: str, hostname: str, manufacturer: str, details: str) -> tuple[str, str]:
    text = f"{hostname} {manufacturer} {details}".lower()

    if ip_address.endswith(".1") or "gateway" in text or "router" in text or "h1601" in text:
        return "Router", "Likely gateway/router detected from IP or hostname"
    if "lg" in text or "webos" in text:
        return "Smart TV", "Likely TV detected from LG/webOS signature"
    if "samsung" in text and ("tv" in text or "smart" in text):
        return "Smart TV", "Likely TV detected from Samsung TV signature"
    if "android-tv" in text or "google tv" in text or "chromecast" in text:
        return "Smart TV", "Likely TV/streaming device detected from hostname"
    if "printer" in text or "hp" in text or "epson" in text or "canon" in text:
        return "Printer", "Likely printer detected from hostname/manufacturer"
    if "redmi" in text or "xiaomi" in text or "iphone" in text or "mobile" in text or "phone" in text:
        return "Phone", "Likely phone detected from hostname/manufacturer"
    if "ipad" in text or "tablet" in text:
        return "Tablet", "Likely tablet detected from hostname/manufacturer"
    if "laptop" in text or "desktop" in text or "pc" in text:
        return "Computer", "Likely computer detected from hostname/manufacturer"
    if "tp-link" in text:
        return "Network Device", "Likely TP-Link networking equipment"
    if manufacturer:
        return "Unknown Device", "Manufacturer detected but device type is uncertain"
    return "Unknown Device", "Not enough local information to identify device type"


def apply_profile(mac: str, base_name: str, ip_address: str = "") -> dict[str, object]:
    profile = get_device_profile(mac)
    has_custom_identity = bool(profile.get("nickname") or profile.get("details"))
    is_unknown = base_name == "Unknown Alien" and not has_custom_identity
    display_name = profile.get("nickname") or base_name
    details = profile.get("details", "").strip()
    hostname = lookup_hostname(ip_address) if ip_address else ""
    manufacturer = lookup_manufacturer(mac)
    device_type, detection_note = infer_device_type(ip_address, hostname, manufacturer, details)
    guessed_label = " ".join(part for part in [manufacturer, device_type] if part and part != "Unknown Device").strip()

    if is_unknown and not details:
        details = "Needs identification"

    return {
        "name": display_name,
        "system_name": base_name,
        "nickname": profile.get("nickname", ""),
        "details": details,
        "is_unknown": is_unknown,
        "hostname": hostname,
        "manufacturer": manufacturer,
        "device_type": device_type,
        "guessed_label": guessed_label,
        "detection_note": detection_note,
    }


def scan_with_scapy(cidr: str) -> list[dict[str, object]]:
    if not all((ARP, Ether, srp)):
        return []

    try:
        arp = ARP(pdst=cidr)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        result = srp(ether / arp, timeout=2, verbose=0)[0]
    except Exception as exc:
        print(f"Scapy scan failed: {exc}")
        return []

    devices = []
    for _, received in result:
        mac = normalize_mac(received.hwsrc)
        base_name = DEFAULT_DEVICE_PROFILES.get(mac, {}).get("nickname", "Unknown Alien")
        payload = apply_profile(mac, base_name, received.psrc)
        devices.append({"ip": received.psrc, "mac": mac, **payload})
    return devices


def scan_with_arp_cache() -> list[dict[str, object]]:
    try:
        completed = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        print(f"ARP fallback failed: {exc}")
        return []

    devices = []
    for match in ARP_ENTRY_PATTERN.finditer(completed.stdout):
        ip = match.group("ip")
        mac = normalize_mac(match.group("mac"))
        if mac == "ff:ff:ff:ff:ff:ff":
            continue
        base_name = DEFAULT_DEVICE_PROFILES.get(mac, {}).get("nickname", "Unknown Alien")
        payload = apply_profile(mac, base_name, ip)
        devices.append({"ip": ip, "mac": mac, **payload})
    return devices


def dedupe_devices(devices: list[dict[str, object]]) -> list[dict[str, object]]:
    unique = {}
    for device in devices:
        unique[str(device["mac"])] = device
    return sorted(
        unique.values(),
        key=lambda item: (str(item["is_unknown"]), str(item["name"]), str(item["ip"]), str(item["mac"])),
    )


def get_network_devices() -> list[dict[str, object]]:
    with scan_lock:
        subnet = get_local_subnet()
        devices = scan_with_scapy(subnet)
        if not devices:
            devices = scan_with_arp_cache()
        return dedupe_devices(devices)


async def collect_local_devices_snapshot() -> list[dict[str, object]]:
    loop = asyncio.get_running_loop()
    devices = await loop.run_in_executor(None, get_network_devices)
    refresh_device_index(devices)

    for device in devices:
        device.update(get_usage_snapshot(str(device["mac"])))
        device["source"] = "local"

    return devices


async def collect_devices_snapshot(requested_agent_id: str = "") -> tuple[list[dict[str, object]], dict[str, object]]:
    preferred_agent_id = get_preferred_agent_id(requested_agent_id)
    if preferred_agent_id:
        snapshot = get_agent_snapshot(preferred_agent_id)
        if snapshot:
            devices = get_snapshot_devices_for_agent(preferred_agent_id)
            meta = {
                "source": "agent",
                "agent_id": preferred_agent_id,
                "agent_label": snapshot.get("label", ""),
                "network_name": snapshot.get("network_name", ""),
                "last_seen": snapshot.get("last_seen", ""),
                "scanned_at": snapshot.get("scanned_at", ""),
            }
            return devices, meta

    devices = await collect_local_devices_snapshot()
    return devices, {
        "source": "local",
        "agent_id": "",
        "agent_label": "",
        "network_name": "Local Scanner",
        "last_seen": current_timestamp(),
        "scanned_at": current_timestamp(),
    }


async def monitor_network_loop() -> None:
    global known_devices_state, last_summary_hour_key, monitor_bootstrapped

    monitor_status["active"] = True
    monitor_status["note"] = "Telegram network monitor is running."

    try:
        while True:
            refresh_local_network_cache()
            devices = await collect_local_devices_snapshot()
            devices_by_mac = {str(device["mac"]): device for device in devices}
            now_text = datetime.now().isoformat(timespec="seconds")
            monitor_status["last_scan"] = now_text

            if not monitor_bootstrapped:
                known_devices_state = devices_by_mac
                monitor_bootstrapped = True
            else:
                previous_macs = set(known_devices_state)
                current_macs = set(devices_by_mac)

                joined = [devices_by_mac[mac] for mac in sorted(current_macs - previous_macs)]
                left = [known_devices_state[mac] for mac in sorted(previous_macs - current_macs)]

                for device in joined:
                    await send_device_event_alert("Device joined the network", device)
                    if device.get("is_unknown"):
                        reported_aliens.add(str(device["mac"]))

                for device in left:
                    await send_device_event_alert("Device left the network", device)

                known_devices_state = devices_by_mac

            current_hour_key = datetime.now().strftime("%Y-%m-%d %H")
            if current_hour_key != last_summary_hour_key:
                await send_hourly_summary(devices)
                last_summary_hour_key = current_hour_key
                monitor_status["last_summary"] = datetime.now().isoformat(timespec="seconds")

            await asyncio.sleep(NETWORK_SCAN_INTERVAL_SECONDS)
    except asyncio.CancelledError:
        monitor_status["active"] = False
        monitor_status["note"] = "Telegram network monitor stopped."
        raise
    except Exception as exc:
        monitor_status["active"] = False
        monitor_status["note"] = f"Telegram network monitor stopped: {exc}"
        print(f"Network monitor error: {exc}")


@app.on_event("startup")
async def startup_event() -> None:
    global traffic_thread, monitor_task
    refresh_local_network_cache()
    traffic_stop_event.clear()
    if traffic_thread is None or not traffic_thread.is_alive():
        traffic_thread = threading.Thread(target=traffic_observer_loop, daemon=True)
        traffic_thread.start()
    if monitor_task is None or monitor_task.done():
        monitor_task = asyncio.create_task(monitor_network_loop())


@app.on_event("shutdown")
async def shutdown_event() -> None:
    global monitor_task
    traffic_stop_event.set()
    if monitor_task is not None:
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass
        monitor_task = None
    save_daily_usage()


@app.get("/")
async def read_index() -> FileResponse:
    return FileResponse(INDEX_FILE)


@app.get("/index.html")
async def read_index_html() -> FileResponse:
    return FileResponse(INDEX_FILE)


@app.get("/health")
async def healthcheck() -> JSONResponse:
    return JSONResponse({"status": "ok"})


@app.get("/server-info")
async def server_info(agent: str = "") -> JSONResponse:
    addresses = get_local_ipv4_addresses()
    access_urls = [f"http://{ip}:{SERVER_PORT}" for ip in addresses]
    preferred_agent_id = get_preferred_agent_id(agent)
    preferred_snapshot = get_agent_snapshot(preferred_agent_id) if preferred_agent_id else None
    return JSONResponse(
        {
            "host": SERVER_HOST,
            "port": SERVER_PORT,
            "local_ips": addresses,
            "access_urls": access_urls,
            "tip": "Open one of these URLs on a phone connected to the same Wi-Fi network.",
            "traffic_observer_supported": traffic_status["supported"],
            "traffic_observer_active": traffic_status["active"],
            "traffic_note": traffic_status["note"],
            "telegram_enabled": bool(TELEGRAM_TOKEN and TELEGRAM_CHAT_ID),
            "telegram_chat_id": TELEGRAM_CHAT_ID,
            "monitor_active": monitor_status["active"],
            "monitor_last_scan": monitor_status["last_scan"],
            "monitor_last_summary": monitor_status["last_summary"],
            "monitor_note": monitor_status["note"],
            "data_source": "agent" if preferred_snapshot else "local",
            "active_agent_id": preferred_agent_id,
            "active_agent_label": preferred_snapshot.get("label", "") if preferred_snapshot else "",
            "active_network_name": preferred_snapshot.get("network_name", "") if preferred_snapshot else "Local Scanner",
            "active_agent_last_seen": preferred_snapshot.get("last_seen", "") if preferred_snapshot else "",
            "agents": list_agent_summaries(),
        }
    )


@app.get("/devices")
async def list_devices(agent: str = "") -> JSONResponse:
    devices, meta = await collect_devices_snapshot(agent)
    return JSONResponse({"devices": devices, "meta": meta})


@app.get("/agents")
async def list_agents() -> JSONResponse:
    return JSONResponse(list_agent_summaries())


@app.post("/agent/register")
async def register_agent(payload: AgentRegisterRequest, x_agent_secret: str | None = Header(default=None)) -> JSONResponse:
    if not verify_agent_secret(x_agent_secret):
        raise HTTPException(status_code=403, detail="Invalid agent secret")

    agent_id = sanitize_agent_id(payload.label) or uuid4().hex[:12]
    suffix = 1
    while get_agent_snapshot(agent_id):
        suffix += 1
        agent_id = f"{sanitize_agent_id(payload.label) or 'agent'}-{suffix}"

    snapshot = {
        "agent_id": agent_id,
        "label": payload.label.strip() or f"Agent {agent_id[:8]}",
        "network_name": payload.network_name.strip() or "Remote Network",
        "notes": payload.notes.strip(),
        "scanned_at": "",
        "last_seen": "",
        "local_ips": [],
        "access_urls": [],
        "devices": [],
    }

    with agent_snapshots_lock:
        agent_snapshots[agent_id] = snapshot

    save_agent_snapshots()
    return JSONResponse(
        {
            "agent_id": agent_id,
            "label": snapshot["label"],
            "network_name": snapshot["network_name"],
            "dashboard_path": f"/?agent={agent_id}",
        }
    )


@app.post("/agent/report")
async def receive_agent_report(payload: AgentReportRequest, x_agent_secret: str | None = Header(default=None)) -> JSONResponse:
    if not verify_agent_secret(x_agent_secret):
        raise HTTPException(status_code=403, detail="Invalid agent secret")

    snapshot = upsert_agent_snapshot(payload)
    return JSONResponse(
        {
            "ok": True,
            "agent_id": snapshot["agent_id"],
            "device_count": len(snapshot["devices"]),
            "last_seen": snapshot["last_seen"],
            "dashboard_path": f"/?agent={snapshot['agent_id']}",
        }
    )


@app.put("/devices/{mac}/profile")
async def update_device_profile(mac: str, payload: DeviceProfileUpdate) -> JSONResponse:
    normalized_mac = normalize_mac(mac)
    nickname = payload.nickname.strip()
    details = payload.details.strip()

    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized_mac):
        raise HTTPException(status_code=400, detail="Invalid MAC address")

    if nickname or details:
        device_profiles[normalized_mac] = {"nickname": nickname, "details": details}
    else:
        device_profiles.pop(normalized_mac, None)

    save_device_profiles()

    base_name = DEFAULT_DEVICE_PROFILES.get(normalized_mac, {}).get("nickname", "Unknown Alien")
    profile = apply_profile(normalized_mac, base_name)
    return JSONResponse({"mac": normalized_mac, **profile})


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        requested_agent_id = websocket.query_params.get("agent", "")
        while True:
            devices, meta = await collect_devices_snapshot(requested_agent_id)
            await websocket.send_json({"devices": devices, "meta": meta})
            await asyncio.sleep(5)
    except WebSocketDisconnect:
        print("WebSocket client disconnected.")
    except Exception as exc:
        print(f"WebSocket error: {exc}")


if __name__ == "__main__":
    uvicorn.run("main:app", host=SERVER_HOST, port=SERVER_PORT, reload=False)
