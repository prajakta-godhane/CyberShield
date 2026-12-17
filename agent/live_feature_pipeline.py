"""Build all 42 UNSW-NB15 model features from Argus, Zeek, and flow history."""

import argparse
import csv
import ipaddress
import json
import math
import os
import shutil
import subprocess
import tempfile
import uuid
from collections import deque
from collections import defaultdict
from pathlib import Path

import joblib
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "models" / "cybershield_live_model_v1.joblib"
ARGUS_CONFIG = BASE_DIR / "argus.conf"
DEFAULT_PCAP = BASE_DIR / "data" / "live_capture_v7_14.pcap"
DEFAULT_OUTPUT = BASE_DIR / "data" / "mapped_live_features.csv"
FEATURE_PIPELINE_VERSION = "2.0.0"

ARGUS_FIELDS = (
    "stime,ltime,dur,proto,saddr,sport,daddr,dport,state,spkts,dpkts,"
    "sbytes,dbytes,rate,sttl,dttl,sload,dload,sloss,dloss,sintpkt,dintpkt,"
    "sjit,djit,swin,stcpb,dtcpb,dwin,tcprtt,synack,ackdat"
)

ARGUS_TO_MODEL = {
    "dur": "Dur",
    "spkts": "SrcPkts",
    "dpkts": "DstPkts",
    "sbytes": "SrcBytes",
    "dbytes": "DstBytes",
    "rate": "Rate",
    "sttl": "sTtl",
    "dttl": "dTtl",
    "sload": "SrcLoad",
    "dload": "DstLoad",
    "sloss": "SrcLoss",
    "dloss": "DstLoss",
    "sinpkt": "SIntPkt",
    "dinpkt": "DIntPkt",
    "sjit": "SrcJitter",
    "djit": "DstJitter",
    "swin": "SrcWin",
    "stcpb": "SrcTCPBase",
    "dtcpb": "DstTCPBase",
    "dwin": "DstWin",
    "tcprtt": "TcpRtt",
    "synack": "SynAck",
    "ackdat": "AckDat",
}

# The installed Argus 5.0.4/ra build emits SIntPkt, DIntPkt, SJit, and DJit
# values in microseconds even though the UNSW-NB15 feature contract records
# these fields in milliseconds. This scale was verified against packet
# timestamps from 117 locally captured flows. Handshake fields (tcprtt,
# synack, ackdat) are already in seconds and must not use this conversion.
ARGUS_INTERPACKET_TO_UNSW_SCALE = 0.001
ARGUS_INTERPACKET_FIELDS = ("sinpkt", "dinpkt", "sjit", "djit")

KNOWN_SERVICES = {
    "-", "dns", "http", "smtp", "ftp-data", "ftp", "ssh", "pop3",
    "dhcp", "snmp", "ssl", "irc", "radius",
}


class FeatureExtractionError(RuntimeError):
    """Raised when required packet-analysis tools or input data are missing."""


def finite_number(value):
    if value is None or str(value).strip() in {"", "-", "(empty)", "nan"}:
        return None
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    return result if math.isfinite(result) else None


def normalize_argus_interpacket_times(numeric):
    """Convert this Argus build's inter-packet metrics from µs to UNSW ms."""
    for name in ARGUS_INTERPACKET_FIELDS:
        if numeric.get(name) is not None:
            numeric[name] *= ARGUS_INTERPACKET_TO_UNSW_SCALE
    return numeric


def normalized_ip(value):
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return str(value).strip().lower()


def canonical_flow_key(proto, src_ip, src_port, dst_ip, dst_port):
    endpoints = sorted(
        (
            (normalized_ip(src_ip), int(src_port) if str(src_port).strip() else -1),
            (normalized_ip(dst_ip), int(dst_port) if str(dst_port).strip() else -1),
        )
    )
    return str(proto).lower(), tuple(endpoints)


def read_zeek_log(path):
    """Read a standard Zeek tab-separated log and return row dictionaries."""
    fields = None
    rows = []
    with Path(path).open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if line.startswith("#fields\t"):
                fields = line.rstrip("\n").split("\t")[1:]
            elif line.startswith("#") or not line.strip():
                continue
            elif fields:
                values = line.rstrip("\n").split("\t")
                rows.append(dict(zip(fields, values)))
    return rows


def collect_argus_rows(pcap_path, temporary_dir):
    argus_bin = shutil.which(os.getenv("CYBERSHIELD_ARGUS_BIN", "argus"))
    ra_bin = shutil.which(os.getenv("CYBERSHIELD_RA_BIN", "ra"))
    if not argus_bin or not ra_bin:
        raise FeatureExtractionError(
            "Argus and ra are required. Install them with `brew install argus`."
        )

    argus_file = Path(temporary_dir) / "capture.argus"
    command = [argus_bin, "-r", str(pcap_path), "-w", str(argus_file)]
    if ARGUS_CONFIG.is_file():
        command.extend(["-F", str(ARGUS_CONFIG)])
    result = subprocess.run(command, capture_output=True, text=True, timeout=180)
    if result.returncode != 0:
        raise FeatureExtractionError(
            f"Argus could not process the capture: {result.stderr.strip()}"
        )
    if not argus_file.is_file() or argus_file.stat().st_size == 0:
        return []

    result = subprocess.run(
        [ra_bin, "-n", "-u", "-r", str(argus_file), "-c", ",", "-s", ARGUS_FIELDS],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if result.returncode != 0:
        raise FeatureExtractionError(
            f"Argus report conversion failed: {result.stderr.strip()}"
        )
    return list(csv.DictReader(result.stdout.splitlines()))


def collect_zeek_rows(pcap_path, temporary_dir):
    zeek_bin = shutil.which(os.getenv("CYBERSHIELD_ZEEK_BIN", "zeek"))
    if not zeek_bin:
        raise FeatureExtractionError(
            "Zeek is required to classify flow services. Install it with `brew install zeek`."
        )

    result = subprocess.run(
        [zeek_bin, "-r", str(pcap_path)],
        cwd=temporary_dir,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if result.returncode != 0:
        raise FeatureExtractionError(
            f"Zeek could not process the capture: {result.stderr.strip()}"
        )
    return {
        name: read_zeek_log(Path(temporary_dir) / f"{name}.log")
        if (Path(temporary_dir) / f"{name}.log").is_file() else []
        for name in ("conn", "http", "ftp")
    }


def index_zeek_connections(rows):
    indexed = defaultdict(list)
    for row in rows:
        try:
            key = canonical_flow_key(
                row["proto"],
                row["id.orig_h"],
                row["id.orig_p"],
                row["id.resp_h"],
                row["id.resp_p"],
            )
            indexed[key].append(row)
        except (KeyError, TypeError, ValueError):
            continue
    for connections in indexed.values():
        connections.sort(key=lambda row: finite_number(row.get("ts")) or 0.0)
    return indexed


def match_zeek_connection(argus_row, zeek_index, used_uids):
    try:
        key = canonical_flow_key(
            argus_row["Proto"],
            argus_row["SrcAddr"],
            argus_row["Sport"],
            argus_row["DstAddr"],
            argus_row["Dport"],
        )
        started = finite_number(argus_row.get("StartTime"))
        duration = finite_number(argus_row.get("Dur"))
        if started is None or duration is None:
            return None
    except (KeyError, TypeError, ValueError):
        return None

    choices = []
    for row in zeek_index.get(key, []):
        uid = row.get("uid")
        if uid in used_uids:
            continue
        row_time = finite_number(row.get("ts"))
        if row_time is None:
            continue
        delta = abs(row_time - started)
        if delta <= max(3.0, duration + 1.0):
            choices.append((delta, row_time, row))
    if not choices:
        return None
    _, _, matched = min(choices, key=lambda item: item[0])
    if matched.get("uid"):
        used_uids.add(matched["uid"])
    return matched


def normalize_service(value):
    services = [part.strip().lower() for part in str(value or "-").split(",")]
    for candidate in services:
        if candidate in KNOWN_SERVICES and candidate != "-":
            return candidate
    return "-"


def map_argus_row(row, zeek_row, session_id, capture_id, app_logs):
    protocol = str(row.get("Proto", "")).strip().lower()
    state = str(row.get("State", "")).strip()
    numeric = {}
    for target, source in ARGUS_TO_MODEL.items():
        numeric[target] = finite_number(row.get(source))
    normalize_argus_interpacket_times(numeric)

    packet_counts = {name: numeric[name] for name in ("spkts", "dpkts")}
    try:
        src_port = int(row["Sport"]) if str(row.get("Sport", "")).strip() else None
        dst_port = int(row["Dport"]) if str(row.get("Dport", "")).strip() else None
    except (TypeError, ValueError):
        src_port = dst_port = None
    source_ip = normalized_ip(row.get("SrcAddr", "")) or None
    destination_ip = normalized_ip(row.get("DstAddr", "")) or None
    session_id_value = int(session_id)
    duration = numeric["dur"] or 0.0

    src_packets = int(packet_counts["spkts"] or 0)
    dst_packets = int(packet_counts["dpkts"] or 0)
    src_bytes = int(round(numeric["sbytes"] or 0.0))
    dst_bytes = int(round(numeric["dbytes"] or 0.0))
    flow = {
        "session_id": session_id_value,
        "protocol": protocol.upper() or "UNKNOWN",
        "source_ip": source_ip,
        "source_port": src_port,
        "destination_ip": destination_ip,
        "destination_port": dst_port,
        "total_packets": src_packets + dst_packets,
        "total_bytes": src_bytes + dst_bytes,
        "duration": duration,
        "connection_status": state or "UNKNOWN",
        "capture_status": "CAPTURE_ENDED",
        "direction_confirmed": src_packets > 0,
        "captured_at_epoch": finite_number(row.get("LastTime")),
        "capture_id": capture_id,
        "source_tool": "Argus + Zeek",
        "feature_pipeline_version": FEATURE_PIPELINE_VERSION,
        "model_features": None,
        "inference_status": "skipped",
    }

    def skip(reason):
        flow["inference_reason"] = reason
        return flow, reason

    if not protocol or not state or state == "-":
        return skip("Protocol or Argus state was unavailable")
    if packet_counts["spkts"] is None or packet_counts["dpkts"] is None:
        return skip("Directional packet counts were unavailable")
    if packet_counts["spkts"] < 1:
        return skip("Flow source direction was not observed")
    if not zeek_row:
        return skip("No matching Zeek connection record")

    # Argus leaves a direction's TTL blank when no packets were observed there.
    for name, count_name in (("sttl", "spkts"), ("dttl", "dpkts")):
        if numeric[name] is None and packet_counts[count_name] == 0:
            numeric[name] = 0.0

    # A single packet has no inter-packet interval; two packets have no jitter
    # difference to measure. The dataset represents these cases as zero.
    for name, count_name, minimum in (
        ("sinpkt", "spkts", 1),
        ("dinpkt", "dpkts", 1),
        ("sjit", "spkts", 2),
        ("djit", "dpkts", 2),
    ):
        if numeric[name] is None and packet_counts[count_name] <= minimum:
            numeric[name] = 0.0

    # TCP-only measurements are zero for non-TCP flows in the UNSW features.
    tcp_only = ("swin", "stcpb", "dtcpb", "dwin", "tcprtt", "synack", "ackdat")
    if protocol != "tcp":
        for name in tcp_only:
            numeric[name] = 0.0
    else:
        for name, count_name in (("swin", "spkts"), ("stcpb", "spkts"),
                                 ("dwin", "dpkts"), ("dtcpb", "dpkts")):
            if numeric[name] is None and packet_counts[count_name] == 0:
                numeric[name] = 0.0
        for name in ("tcprtt", "synack", "ackdat"):
            if numeric[name] is None:
                numeric[name] = 0.0

    for name in ("dur", "rate", "sbytes", "dbytes", "sload", "dload",
                 "sloss", "dloss"):
        if numeric[name] is None:
            return skip(f"Required Argus value {name} was unavailable")

    if numeric["sttl"] is None or numeric["dttl"] is None:
        return skip("TTL values were unavailable for observed packet directions")
    for name in ("sinpkt", "dinpkt", "sjit", "djit"):
        if numeric[name] is None:
            return skip(f"Required timing value {name} was unavailable")

    for name, count_name in (("swin", "spkts"), ("stcpb", "spkts"),
                             ("dwin", "dpkts"), ("dtcpb", "dpkts")):
        if numeric[name] is None:
            return skip(f"Required TCP value {name} was unavailable")

    uid = zeek_row.get("uid")
    http_rows = app_logs["http"].get(uid, []) if uid else []
    ftp_rows = app_logs["ftp"].get(uid, []) if uid else []
    features = {
        "dur": numeric["dur"],
        "proto": protocol,
        "service": normalize_service(zeek_row.get("service")),
        "state": state,
        "spkts": src_packets,
        "dpkts": dst_packets,
        "sbytes": src_bytes,
        "dbytes": dst_bytes,
        "rate": numeric["rate"],
        "sttl": numeric["sttl"],
        "dttl": numeric["dttl"],
        "sload": numeric["sload"],
        "dload": numeric["dload"],
        "sloss": numeric["sloss"],
        "dloss": numeric["dloss"],
        "sinpkt": numeric["sinpkt"],
        "dinpkt": numeric["dinpkt"],
        "sjit": numeric["sjit"],
        "djit": numeric["djit"],
        "swin": numeric["swin"],
        "stcpb": numeric["stcpb"],
        "dtcpb": numeric["dtcpb"],
        "dwin": numeric["dwin"],
        "tcprtt": numeric["tcprtt"],
        "synack": numeric["synack"],
        "ackdat": numeric["ackdat"],
        "smean": int(round(src_bytes / src_packets)) if src_packets else 0,
        "dmean": int(round(dst_bytes / dst_packets)) if dst_packets else 0,
        "trans_depth": max((int(finite_number(item.get("trans_depth")) or 0) for item in http_rows), default=0),
        "response_body_len": sum(int(finite_number(item.get("response_body_len")) or 0) for item in http_rows),
        "is_ftp_login": int(any(
            item.get("user") not in (None, "", "<unknown>")
            and item.get("password") not in (None, "", "<unknown>")
            for item in ftp_rows
        )),
        "ct_ftp_cmd": sum(bool(item.get("command") and item.get("command") != "-") for item in ftp_rows),
        "ct_flw_http_mthd": sum(
            str(item.get("method", "")).upper() in {"GET", "POST"}
            for item in http_rows
        ),
        "is_sm_ips_ports": int(
            bool(src_port is not None and dst_port is not None)
            and source_ip == destination_ip
            and src_port == dst_port
        ),
    }

    if any(value is None for value in features.values()):
        return skip("At least one live model feature is unavailable")

    flow["model_features"] = features
    flow["inference_status"] = "ready"
    flow["inference_reason"] = ""
    return flow, None


def ttl_band(value):
    value = finite_number(value)
    if value is None:
        return -1
    if value <= 32:
        return 0
    if value <= 64:
        return 1
    if value <= 128:
        return 2
    return 3


def add_connection_history(flows, state_path):
    """Add UNSW 100-connection context counters and persist only the last 100."""
    state_path = Path(state_path)
    history = []
    if state_path.is_file():
        try:
            history = json.loads(state_path.read_text(encoding="utf-8"))
            if not isinstance(history, list):
                history = []
        except (OSError, json.JSONDecodeError):
            history = []
    history = history[-100:]

    for flow in sorted(flows, key=lambda item: finite_number(item.get("captured_at_epoch")) or 0):
        source = flow.get("source_ip") or ""
        destination = flow.get("destination_ip") or ""
        source_port = flow.get("source_port")
        destination_port = flow.get("destination_port")
        features = flow.get("model_features")
        protocol = str(flow.get("protocol") or "").lower()
        service = (features or {}).get("service", "-")
        state = (features or {}).get("state", flow.get("connection_status", "-"))
        sttl = (features or {}).get("sttl")
        dttl = (features or {}).get("dttl")

        recent = (history + [{
            "source_ip": source, "destination_ip": destination,
            "source_port": source_port, "destination_port": destination_port,
            "protocol": protocol, "service": service, "state": state,
            "sttl_band": ttl_band(sttl), "dttl_band": ttl_band(dttl),
        }])[-100:]
        if features is not None:
            matching = lambda prior, field: prior.get(field) == {
                "source_ip": source, "destination_ip": destination,
                "source_port": source_port, "destination_port": destination_port,
                "service": service, "state": state,
                "sttl_band": ttl_band(sttl), "dttl_band": ttl_band(dttl),
            }[field]
            features.update({
                "ct_srv_src": min(63, sum(p.get("service") == service and p.get("source_ip") == source for p in recent)),
                "ct_state_ttl": min(6, sum(p.get("state") == state and p.get("sttl_band") == ttl_band(sttl) and p.get("dttl_band") == ttl_band(dttl) for p in recent)),
                "ct_dst_ltm": min(63, sum(p.get("destination_ip") == destination for p in recent)),
                "ct_src_dport_ltm": min(63, sum(p.get("source_ip") == source and p.get("destination_port") == destination_port for p in recent)),
                "ct_dst_sport_ltm": min(63, sum(p.get("destination_ip") == destination and p.get("source_port") == source_port for p in recent)),
                "ct_dst_src_ltm": min(63, sum(p.get("source_ip") == source and p.get("destination_ip") == destination for p in recent)),
                "ct_src_ltm": min(63, sum(p.get("source_ip") == source for p in recent)),
                "ct_srv_dst": min(63, sum(p.get("service") == service and p.get("destination_ip") == destination for p in recent)),
            })
            if set(features) != set(MODEL_FEATURES):
                flow["model_features"] = None
                flow["inference_status"] = "skipped"
                flow["inference_reason"] = "Extracted feature names do not match the 42-feature model"
            else:
                flow["inference_status"] = "ready"
                flow["inference_reason"] = ""

        history.append(recent[-1])
        history = history[-100:]

    state_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = state_path.with_suffix(state_path.suffix + ".tmp")
    temporary_path.write_text(json.dumps(history), encoding="utf-8")
    temporary_path.replace(state_path)


def process_pcap(pcap_path=DEFAULT_PCAP, output_path=DEFAULT_OUTPUT, capture_id=None, json_output=None, history_state=None):
    pcap_path = Path(pcap_path).expanduser().resolve()
    output_path = Path(output_path).expanduser().resolve() if output_path else None
    if not pcap_path.is_file():
        raise FileNotFoundError(f"Capture PCAP not found: {pcap_path}")
    if not MODEL_PATH.is_file():
        raise FileNotFoundError(f"Live model not found: {MODEL_PATH}")

    capture_id = capture_id or uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="cybershield-features-") as temporary_dir:
        argus_rows = collect_argus_rows(pcap_path, temporary_dir)
        zeek_logs = collect_zeek_rows(pcap_path, temporary_dir)

    zeek_index = index_zeek_connections(zeek_logs["conn"])
    app_logs = {
        name: defaultdict(list) for name in ("http", "ftp")
    }
    for name in ("http", "ftp"):
        for row in zeek_logs[name]:
            if row.get("uid"):
                app_logs[name][row["uid"]].append(row)
    used_uids = set()
    records = []
    flows = []
    ready = 0

    for index, argus_row in enumerate(argus_rows, start=1):
        zeek_row = match_zeek_connection(argus_row, zeek_index, used_uids)
        flow, reason = map_argus_row(argus_row, zeek_row, index, capture_id, app_logs)
        if flow is None:
            reason = reason or "Feature extraction did not produce a model row"
            records.append({
                "capture_id": capture_id,
                "session_id": index,
                "model_ready": False,
                "inference_reason": reason,
            })
            continue

        flows.append(flow)
        model_ready = flow["model_features"] is not None
        ready += int(model_ready)
        records.append({
            "capture_id": capture_id,
            "session_id": index,
            "model_ready": model_ready,
            "inference_reason": flow.get("inference_reason", ""),
            **(flow["model_features"] or {}),
        })

    add_connection_history(flows, history_state or (BASE_DIR / "data" / "captures" / ".unsw-flow-history.json"))
    ready = sum(flow.get("model_features") is not None for flow in flows)
    feature_by_session = {flow["session_id"]: flow.get("model_features") for flow in flows}
    for record in records:
        features = feature_by_session.get(record.get("session_id"))
        if features:
            record.update(features)
            record["model_ready"] = True
            record["inference_reason"] = ""
    result = {
        "capture_id": capture_id,
        "flows": flows,
        "total_flows": len(argus_rows),
        "model_ready_flows": ready,
        "unscored_flows": len(argus_rows) - ready,
        "model_feature_count": len(MODEL_FEATURES),
    }

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        metadata = ["capture_id", "session_id", "model_ready", "inference_reason"]
        output_columns = metadata + [
            name for name in MODEL_FEATURES
            if any(name in record for record in records)
        ]
        pd.DataFrame(records, columns=output_columns).to_csv(output_path, index=False)
        result["output_path"] = str(output_path)
    if json_output:
        json_path = Path(json_output).expanduser().resolve()
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, allow_nan=False), encoding="utf-8")
        result["json_output"] = str(json_path)

    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, default=DEFAULT_PCAP)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--capture-id", default=None)
    parser.add_argument("--json-output", type=Path, default=None)
    parser.add_argument("--history-state", type=Path, default=None)
    args = parser.parse_args()

    try:
        result = process_pcap(args.pcap, args.output, args.capture_id, args.json_output, args.history_state)
    except (FeatureExtractionError, FileNotFoundError, ValueError) as error:
        parser.exit(1, f"Feature extraction failed: {error}\n")

    print("Capture ID:", result["capture_id"])
    print("Argus flows:", result["total_flows"])
    print("Model-ready flows:", result["model_ready_flows"])
    print("Unscored flows:", result["unscored_flows"])
    print("Model feature count:", result["model_feature_count"])
    print("Feature output:", result["output_path"])
    if result.get("json_output"):
        print("Flow upload payload:", result["json_output"])
    print("Live inference is performed by the authenticated Flask API.")


PACKAGE = joblib.load(MODEL_PATH) if MODEL_PATH.is_file() else {}
MODEL_FEATURES = list(PACKAGE.get("features") or getattr(PACKAGE.get("model"), "feature_names_in_", []))

if __name__ == "__main__":
    main()
