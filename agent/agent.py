"""Register this host and continuously upload traceable capture flows."""

import os
import argparse
import platform
import re
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

import requests
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def local_ip(interface=None):
    """Return this host's interface address without requiring internet routing."""
    if platform.system() == "Darwin":
        interface = interface or os.getenv("CYBERSHIELD_CAPTURE_INTERFACE", "en0")
        try:
            result = subprocess.run(
                ["ipconfig", "getifaddr", interface],
                check=True,
                capture_output=True,
                text=True,
                timeout=3,
            )
            address = result.stdout.strip()
            if address:
                return address
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            result = subprocess.run(
                ["ifconfig", interface],
                check=True,
                capture_output=True,
                text=True,
                timeout=3,
            )
            for address in re.findall(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})\b", result.stdout):
                if not address.startswith("127."):
                    return address
        except (OSError, subprocess.SubprocessError):
            pass

    # Hostname resolution is local and does not require a route to a made-up
    # external address. It may still return only loopback while disconnected.
    try:
        addresses = socket.getaddrinfo(socket.gethostname(), None)
        for family, _, _, _, sockaddr in addresses:
            address = sockaddr[0].split("%", 1)[0]
            try:
                parsed = socket.inet_pton(family, address)
            except OSError:
                continue
            if family == socket.AF_INET and not address.startswith("127."):
                return address
            if family == socket.AF_INET6 and parsed != bytes(16) and not address.startswith("fe80:"):
                return address
    except OSError:
        pass

    # Keep local API registration possible when no interface address exists.
    # Capture/upload will still report its own network errors normally.
    return "127.0.0.1"


def get_agent_id():
    identity_file = Path(__file__).resolve().parent / "agent_id.txt"
    if identity_file.exists():
        identity = identity_file.read_text(encoding="utf-8").strip()
        if identity:
            return identity
    identity = str(uuid.uuid4())
    identity_file.write_text(identity, encoding="utf-8")
    return identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="capture, score, upload once, then exit")
    parser.add_argument("--capture-time", type=int, default=None, help="capture duration in seconds")
    parser.add_argument("--interface", default=None, help="network interface to capture")
    args = parser.parse_args()

    enrollment_token = os.getenv("CYBERSHIELD_AGENT_ENROLLMENT_TOKEN", "")

    server_url = os.getenv("CYBERSHIELD_SERVER_URL", "http://127.0.0.1:5000").rstrip("/")
    agent_id = get_agent_id()
    agent_key_path = Path(__file__).resolve().parent / "agent_key.txt"
    agent_key = agent_key_path.read_text(encoding="utf-8").strip() if agent_key_path.exists() else ""
    if not agent_key and not enrollment_token:
        raise SystemExit(
            "First registration needs CYBERSHIELD_AGENT_ENROLLMENT_TOKEN; "
            "after enrollment the per-agent key is stored in agent/agent_key.txt."
        )
    host = socket.gethostname()
    interface = args.interface or os.getenv("CYBERSHIELD_CAPTURE_INTERFACE", "en0")
    registration = {
        "agent_id": agent_id,
        "hostname": host,
        "ip_address": local_ip(interface),
        "operating_system": platform.system(),
    }
    print(f"Registering CyberShield agent {host}…", flush=True)
    registration_headers = (
        {"X-Agent-Key": agent_key} if agent_key
        else {"X-Enrollment-Token": enrollment_token}
    )
    response = requests.post(
        f"{server_url}/register", json=registration,
        headers=registration_headers, timeout=15
    )
    response.raise_for_status()
    response_data = response.json()
    if response_data.get("agent_key"):
        agent_key = response_data["agent_key"]
        agent_key_path.write_text(agent_key + "\n", encoding="utf-8")
        agent_key_path.chmod(0o600)
    if not agent_key:
        raise SystemExit("The server did not return an agent credential.")
    headers = {"X-Agent-Key": agent_key}
    print(f"Registered agent {agent_id}.", flush=True)

    capture_time = args.capture_time or int(os.getenv("CYBERSHIELD_CAPTURE_TIME", "15"))
    interval = int(os.getenv("CYBERSHIELD_CAPTURE_INTERVAL", "2"))
    capture_dir = BASE_DIR / "data" / "captures"
    capture_dir.mkdir(parents=True, exist_ok=True)
    collector = BASE_DIR / "agent" / "flow_collector_v7_14.py"
    extractor = BASE_DIR / "agent" / "live_feature_pipeline.py"
    print(
        "Running a single capture." if args.once
        else "Continuous capture is running. Press Ctrl+C to stop.",
        flush=True,
    )

    cycle = 0
    while True:
        cycle += 1
        capture_id = uuid.uuid4().hex
        pcap_path = capture_dir / f"{capture_id}.pcap"
        collector_csv = capture_dir / f"{capture_id}_collector.csv"
        features_csv = capture_dir / f"{capture_id}_features.csv"
        flows_json = capture_dir / f"{capture_id}_flows.json"
        history_state = capture_dir / ".unsw-flow-history.json"
        env = os.environ.copy()
        env.update({
            "CYBERSHIELD_CAPTURE_TIME": str(capture_time),
            "CYBERSHIELD_CAPTURE_INTERFACE": interface,
            "CYBERSHIELD_CAPTURE_PCAP": str(pcap_path),
            "CYBERSHIELD_CAPTURE_CSV": str(collector_csv),
        })

        print(f"\nCapture cycle {cycle}: {capture_id}", flush=True)
        try:
            subprocess.run(
                [sys.executable, str(collector)], cwd=BASE_DIR, env=env, check=True
            )
            result = subprocess.run(
                [sys.executable, str(extractor), "--pcap", str(pcap_path),
                 "--output", str(features_csv), "--capture-id", capture_id,
                 "--json-output", str(flows_json), "--history-state", str(history_state)],
                cwd=BASE_DIR, env=env, check=True, capture_output=True, text=True,
                timeout=capture_time + 240,
            )
            print(result.stdout.strip(), flush=True)
            import json

            if not flows_json.is_file():
                print("Feature extractor did not emit an upload payload; skipping upload.", flush=True)
                time.sleep(interval)
                continue
            payload = json.loads(flows_json.read_text(encoding="utf-8"))
            flows = payload.get("flows", [])
            if not flows:
                print(
                    "No flows found in this capture. No telemetry was uploaded; "
                    "check the interface and generate network activity, then retry.",
                    flush=True,
                )
                if args.once:
                    raise SystemExit(2)
                time.sleep(interval)
                continue
            response = requests.post(
                f"{server_url}/network-flows",
                json={"agent_id": agent_id, "capture_id": capture_id, "flows": flows},
                headers=headers,
                timeout=120,
            )
            response.raise_for_status()
            summary = response.json()
            print(
                "Uploaded: "
                f"{summary['stored_flows']} flows, {summary['scored_flows']} scored, "
                f"{summary['alerts_created']} alerts.",
                flush=True,
            )
        except subprocess.CalledProcessError as error:
            print(f"Capture or feature extraction failed (exit {error.returncode}).", flush=True)
            if error.stderr:
                print(error.stderr.strip(), flush=True)
            if args.once:
                raise SystemExit(error.returncode or 1) from error
        except (requests.RequestException, OSError, ValueError) as error:
            print(f"Capture cycle failed: {error}", flush=True)
            if args.once:
                raise SystemExit(1) from error
        if args.once:
            break
        time.sleep(interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nCyberShield agent stopped.", flush=True)
