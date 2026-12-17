"""Backfill saved outcomes for alert rows that already identify their source flow.

This is an additive, idempotent data repair. By default it only reports the
eligible row count; pass --apply to write the missing prediction metadata.
Alerts without a source_flow_id cannot be safely backfilled.
"""

import argparse
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
from app.db import get_db_connection


ELIGIBLE_SQL = """
    SELECT COUNT(*) AS eligible,
           COUNT(DISTINCT nf.flow_id) AS distinct_flows,
           SUM(nf.flow_id IS NULL) AS missing_source
    FROM security_alerts sa
    LEFT JOIN network_flows nf ON nf.flow_id = CAST(
        JSON_UNQUOTE(JSON_EXTRACT(sa.details, '$.provenance.source_flow_id'))
        AS UNSIGNED
    )
    WHERE JSON_EXTRACT(sa.details, '$.provenance.source_flow_id') IS NOT NULL
      AND nf.flow_id IS NOT NULL
      AND JSON_EXTRACT(nf.flow_data, '$.model_prediction') IS NULL
      AND sa.prediction IN ('Attack', 'Normal')
"""


BACKFILL_SQL = """
    UPDATE network_flows nf
    JOIN security_alerts sa ON nf.flow_id = CAST(
        JSON_UNQUOTE(JSON_EXTRACT(sa.details, '$.provenance.source_flow_id'))
        AS UNSIGNED
    )
    SET nf.flow_data = JSON_SET(
        nf.flow_data,
        '$.model_prediction', sa.prediction,
        '$.attack_probability', sa.probability,
        '$.model_threshold', sa.threshold_value,
        '$.model_name', COALESCE(
            JSON_UNQUOTE(JSON_EXTRACT(sa.details, '$.provenance.model_name')),
            'CyberShield Historical Model'
        ),
        '$.model_version', COALESCE(
            JSON_UNQUOTE(JSON_EXTRACT(sa.details, '$.provenance.model_version')),
            'legacy'
        ),
        '$.inference_status', 'scored',
        '$.outcome_backfilled_from_alert_id', sa.alert_id
    )
    WHERE JSON_EXTRACT(sa.details, '$.provenance.source_flow_id') IS NOT NULL
      AND JSON_EXTRACT(nf.flow_data, '$.model_prediction') IS NULL
      AND sa.prediction IN ('Attack', 'Normal')
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply", action="store_true",
        help="write missing outcomes for alerts with a linked source flow",
    )
    args = parser.parse_args()

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(ELIGIBLE_SQL)
        before = cursor.fetchone()
        print(
            f"Eligible alert rows: {before['eligible']}; "
            f"distinct source flows: {before['distinct_flows']}; "
            "source-less alerts are excluded."
        )
        if not args.apply:
            connection.rollback()
            print("Dry run only. Re-run with --apply to backfill these linked rows.")
            return

        if before["eligible"] != before["distinct_flows"]:
            raise RuntimeError("Multiple alerts map to the same flow; refusing ambiguous repair")

        cursor.execute(BACKFILL_SQL)
        changed = cursor.rowcount
        if changed != before["eligible"]:
            raise RuntimeError(
                f"Expected to backfill {before['eligible']} rows, changed {changed}; rolling back"
            )
        connection.commit()
        print(f"Backfilled {changed} source-linked flow outcomes.")
    except Exception:
        connection.rollback()
        raise
    finally:
        cursor.close()
        connection.close()


if __name__ == "__main__":
    main()
