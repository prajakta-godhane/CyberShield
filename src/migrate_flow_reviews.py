"""Idempotently add the analyst-review table without changing existing rows."""

import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
from app.db import get_db_connection  # noqa: E402


CREATE_FLOW_REVIEWS = """
CREATE TABLE IF NOT EXISTS flow_reviews (
  review_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  flow_id BIGINT NOT NULL,
  verdict VARCHAR(24) NOT NULL,
  reviewer VARCHAR(128) NOT NULL,
  notes VARCHAR(2000) NULL,
  model_prediction VARCHAR(16) NULL,
  attack_probability DECIMAL(9, 8) NULL,
  model_threshold DECIMAL(9, 8) NULL,
  model_name VARCHAR(255) NULL,
  model_version VARCHAR(100) NULL,
  feature_pipeline_version VARCHAR(40) NULL,
  capture_id VARCHAR(64) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_flow_reviews_flow_id (flow_id, review_id),
  INDEX idx_flow_reviews_verdict_created (verdict, created_at),
  CONSTRAINT fk_flow_reviews_flow
    FOREIGN KEY (flow_id) REFERENCES network_flows (flow_id)
    ON UPDATE CASCADE
    ON DELETE CASCADE,
  CONSTRAINT chk_flow_reviews_verdict
    CHECK (verdict IN ('benign', 'malicious', 'inconclusive'))
) ENGINE=InnoDB
"""


def main():
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(CREATE_FLOW_REVIEWS)
        connection.commit()
        print("flow_reviews table is ready; existing flow and alert rows were not modified.")
    except Exception:
        connection.rollback()
        raise
    finally:
        cursor.close()
        connection.close()


if __name__ == "__main__":
    main()
