CREATE DATABASE IF NOT EXISTS cybershield
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE cybershield;

CREATE TABLE IF NOT EXISTS agents (
  agent_id VARCHAR(64) NOT NULL PRIMARY KEY,
  hostname VARCHAR(255) NOT NULL,
  ip_address VARCHAR(45) NOT NULL,
  operating_system VARCHAR(100) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'Active',
  registered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_alerts (
  alert_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  agent_id VARCHAR(64) NULL,
  prediction VARCHAR(16) NOT NULL,
  probability DECIMAL(9, 8) NOT NULL,
  threshold_value DECIMAL(9, 8) NOT NULL,
  details JSON NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_security_alerts_created_at (created_at),
  INDEX idx_security_alerts_agent_created (agent_id, created_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS network_flows (
  flow_id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  agent_id VARCHAR(64) NOT NULL,
  session_id BIGINT UNSIGNED NULL,
  protocol VARCHAR(16) NULL,
  source_ip VARCHAR(45) NULL,
  source_port INT UNSIGNED NULL,
  destination_ip VARCHAR(45) NULL,
  destination_port INT UNSIGNED NULL,
  total_packets BIGINT UNSIGNED NOT NULL DEFAULT 0,
  total_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  duration DOUBLE NOT NULL DEFAULT 0,
  connection_status VARCHAR(64) NULL,
  capture_status VARCHAR(64) NULL,
  direction_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
  flow_data JSON NOT NULL,
  captured_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_network_flows_captured_at (captured_at),
  INDEX idx_network_flows_agent_captured (agent_id, captured_at),
  CONSTRAINT fk_network_flows_agent
    FOREIGN KEY (agent_id) REFERENCES agents (agent_id)
    ON UPDATE CASCADE
    ON DELETE CASCADE
) ENGINE=InnoDB;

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
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS app_users (
  user_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(128) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(24) NOT NULL DEFAULT 'analyst',
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_app_users_role CHECK (role IN ('admin', 'analyst'))
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS agent_api_keys (
  agent_id VARCHAR(64) NOT NULL PRIMARY KEY,
  key_hash CHAR(64) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at TIMESTAMP NULL,
  CONSTRAINT fk_agent_api_keys_agent FOREIGN KEY (agent_id)
    REFERENCES agents (agent_id) ON UPDATE CASCADE ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS api_rate_limits (
  bucket_key CHAR(64) NOT NULL PRIMARY KEY,
  bucket_period BIGINT NOT NULL,
  request_count INT UNSIGNED NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_api_rate_limits_updated (updated_at)
) ENGINE=InnoDB;
