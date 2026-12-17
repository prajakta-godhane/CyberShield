"""Load only bundled UNSW sample flows into an isolated demo database."""

import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from app.api import (  # noqa: E402
    assess_feature_domain,
    make_prediction_records,
    package,
    threshold,
)
from app.db import get_db_connection  # noqa: E402


FIXTURE = BASE / "demo" / "unsw_sample_flows.json"
DEMO_AGENT_ID = "demo-unsw-nb15-sensor"


def main():
    if not FIXTURE.is_file():
        raise SystemExit(f"Demo fixture not found: {FIXTURE}")
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    rows = fixture.get("rows")
    if not isinstance(rows, list) or not rows:
        raise SystemExit("Demo fixture contains no sample flows")

    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """INSERT INTO agents (agent_id, hostname, ip_address, operating_system, status)
               VALUES (%s, 'CyberShield demo sensor', '127.0.0.1', 'Demo', 'Active')
               ON DUPLICATE KEY UPDATE hostname = VALUES(hostname), status = 'Active'""",
            (DEMO_AGENT_ID,),
        )
        cursor.execute("SELECT COUNT(*) FROM network_flows WHERE agent_id = %s", (DEMO_AGENT_ID,))
        if int(cursor.fetchone()[0]) > 0:
            print("Demo sample data already exists; no rows were added.")
            connection.rollback()
            return

        ready_indices = [i for i, row in enumerate(rows) if not assess_feature_domain(row["model_features"])]
        scores_by_index = {}
        if ready_indices:
            scores = make_prediction_records([rows[i]["model_features"] for i in ready_indices])
            scores_by_index = dict(zip(ready_indices, scores))

        for index, row in enumerate(rows):
            probability = scores_by_index.get(index)
            prediction = None if probability is None else "Attack" if probability >= threshold else "Normal"
            record = {
                "capture_id": f"demo-unsw-{index + 1:04d}",
                "source_tool": "UNSW-NB15 demo replay",
                "feature_pipeline_version": "demo-fixture-1.0",
                "demo_ground_truth": row["ground_truth"],
                "demo_attack_category": row["attack_category"],
                "model_features": row["model_features"],
                "model_prediction": prediction,
                "attack_probability": probability,
                "model_threshold": threshold if probability is not None else None,
                "model_name": package["model_name"] if probability is not None else None,
                "model_version": package["model_version"] if probability is not None else None,
                "inference_status": "ready" if probability is not None else "needs_review",
                "inference_reason": "" if probability is not None else "Demo input outside the active UNSW training profile",
                "session_id": index + 1,
                "captured_at_epoch": None,
            }
            cursor.execute(
                """INSERT INTO network_flows (
                    agent_id, session_id, protocol, source_ip, source_port,
                    destination_ip, destination_port, total_packets, total_bytes,
                    duration, connection_status, capture_status, direction_confirmed,
                    flow_data
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'DEMO', 'REPLAY', TRUE, %s)""",
                (
                    DEMO_AGENT_ID, index + 1, row["protocol"], row["source_ip"],
                    row["source_port"], row["destination_ip"], row["destination_port"],
                    row["total_packets"], row["total_bytes"], row["duration"],
                    json.dumps(record, allow_nan=False),
                ),
            )
            flow_id = int(cursor.lastrowid)
            if prediction == "Attack":
                record["provenance"] = {"capture_id": record["capture_id"], "source_flow_id": flow_id, "session_id": index + 1}
                cursor.execute(
                    """INSERT INTO security_alerts (agent_id, prediction, probability, threshold_value, details)
                       VALUES (%s, %s, %s, %s, %s)""",
                    (DEMO_AGENT_ID, prediction, probability, threshold, json.dumps(record, allow_nan=False)),
                )
        connection.commit()
        print(f"Loaded {len(rows)} UNSW-NB15 example flows into the isolated demo database.")
    except Exception:
        connection.rollback()
        raise
    finally:
        cursor.close()
        connection.close()


if __name__ == "__main__":
    main()
