import json
import os
import time
from datetime import datetime
from pathlib import Path

import httpx

import main


BASE_DIR = Path(__file__).resolve().parent
AGENT_CONFIG_FILE = BASE_DIR / "agent_config.json"
SERVER_URL = os.getenv("NETWORK_PULSE_SERVER_URL", "http://127.0.0.1:8000").rstrip("/")
AGENT_LABEL = os.getenv("NETWORK_PULSE_AGENT_LABEL", "Home Agent").strip()
AGENT_NETWORK_NAME = os.getenv("NETWORK_PULSE_AGENT_NETWORK_NAME", "Home Wi-Fi").strip()
AGENT_NOTES = os.getenv("NETWORK_PULSE_AGENT_NOTES", "").strip()
AGENT_SECRET = os.getenv("NETWORK_PULSE_AGENT_SECRET", "").strip()
REPORT_INTERVAL_SECONDS = int(os.getenv("NETWORK_PULSE_AGENT_INTERVAL_SECONDS", "60"))


def load_agent_config() -> dict[str, str]:
    if not AGENT_CONFIG_FILE.exists():
        return {}
    try:
        data = json.loads(AGENT_CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def save_agent_config(config: dict[str, str]) -> None:
    AGENT_CONFIG_FILE.write_text(
        json.dumps(config, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def build_headers() -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if AGENT_SECRET:
        headers["x-agent-secret"] = AGENT_SECRET
    return headers


def ensure_agent_id(client: httpx.Client) -> str:
    config = load_agent_config()
    existing = str(config.get("agent_id", "")).strip()
    if existing:
        return existing

    response = client.post(
        f"{SERVER_URL}/agent/register",
        headers=build_headers(),
        json={
            "label": AGENT_LABEL,
            "network_name": AGENT_NETWORK_NAME,
            "notes": AGENT_NOTES,
        },
    )
    response.raise_for_status()
    payload = response.json()
    agent_id = str(payload["agent_id"]).strip()
    config["agent_id"] = agent_id
    save_agent_config(config)
    print(f"Registered agent: {agent_id}")
    print(f"Dashboard path: {payload.get('dashboard_path', '/')}")
    return agent_id


def collect_devices() -> list[dict[str, object]]:
    main.refresh_local_network_cache()
    devices = main.get_network_devices()
    main.refresh_device_index(devices)
    for device in devices:
        device.update(main.get_usage_snapshot(str(device["mac"])))
        device["source"] = "agent"
    return devices


def build_report(agent_id: str) -> dict[str, object]:
    local_ips = main.get_local_ipv4_addresses()
    return {
        "agent_id": agent_id,
        "label": AGENT_LABEL,
        "network_name": AGENT_NETWORK_NAME,
        "notes": AGENT_NOTES,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "local_ips": local_ips,
        "access_urls": [f"http://{ip}:{main.SERVER_PORT}" for ip in local_ips],
        "devices": collect_devices(),
    }


def run() -> None:
    with httpx.Client(timeout=20.0) as client:
        agent_id = ensure_agent_id(client)
        print(f"Sending reports to: {SERVER_URL}")
        print(f"Report interval: {REPORT_INTERVAL_SECONDS} seconds")
        while True:
            report = build_report(agent_id)
            try:
                response = client.post(
                    f"{SERVER_URL}/agent/report",
                    headers=build_headers(),
                    json=report,
                )
                response.raise_for_status()
                payload = response.json()
                print(
                    f"[{datetime.now().strftime('%H:%M:%S')}] "
                    f"Uploaded {payload.get('device_count', 0)} devices for agent {payload.get('agent_id', agent_id)}"
                )
            except Exception as exc:
                print(f"Agent upload failed: {exc}")
            time.sleep(REPORT_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
