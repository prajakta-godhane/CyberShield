# CyberShield

## Demo video

[Watch or download the CyberShield demo video](demo/CyberShield_Demo.m4v). The recording shows the local Docker demo with replayed UNSW-NB15 sample data; it is not a live capture demonstration.

CyberShield is a network-flow monitoring and intrusion-detection project. A local sensor captures packets, groups them into bidirectional flows, derives a 42-feature UNSW-NB15-compatible vector, and sends the flow to a Flask API. The API validates feature values against its training profile, scores in-domain flows with the active model, stores flow provenance, and creates alerts for positive model predictions. Analysts review predictions against independently labeled flows in the dashboard.

**A model prediction is a triage signal, not proof of an attack.** The included public demo uses replayed UNSW-NB15 examples with documentation-only synthetic IP addresses. It is isolated from the local capture database and does not contain your private network captures.

## Current model and validation

The active live model is the 42-feature Random Forest artifact at `models/cybershield_live_model_v1.joblib`. A 42-feature XGBoost candidate is also available under `models/candidate_comparison/`. Both were evaluated against the same 82,332-row official UNSW-NB15 testing split. The checked-in report is `models/candidate_comparison/same_split_evaluation.json`.

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | False-positive rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Random Forest (active) | 92.78% | 96.80% | 89.85% | 93.20% | 98.41% | 3.64% |
| XGBoost (42-feature candidate) | 93.03% | 95.90% | 91.23% | 93.51% | 98.34% | 4.78% |

The XGBoost candidate has slightly higher aggregate recall/F1, while the active Random Forest has higher precision and a lower false-positive rate at its stored threshold. This is a trade-off, not a universal winner. Category recall and descriptive threshold trade-offs are in the JSON report. Do not tune a production threshold on the held-out test set. These benchmark figures **do not measure accuracy on your local live network**. Local performance remains unmeasured until enough representative traffic is independently labeled; the dashboard reports those review-based metrics separately.

See the human-readable [comparison report](models/candidate_comparison/REPORT.md) for per-category recall and threshold trade-offs.

The fixture and benchmark data come from UNSW-NB15's official testing split. UNSW states the dataset is free for academic research, requires attribution, and requires agreement for commercial use. See the [official dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset) and cite the dataset papers if you publish or present results. Confirm the dataset terms before commercial use or redistribution.

## Architecture

- **Sensor:** `agent/agent.py` invokes the packet/flow collector and live feature pipeline. Packet capture on macOS may require administrator privileges and access to a capture interface.
- **API:** `app/api.py` serves session-authenticated dashboard routes, per-agent authenticated ingestion, feature validation, model inference, alerts, flow review, and health status.
- **Database:** MySQL stores sensors, flows, alert records, dashboard users, hashed agent keys, rate-limit buckets, and analyst reviews.
- **Dashboard:** `frontend/` is a React/Vite application with Overview, Devices, Alerts, Network Activity, Model Validation, and Settings pages.
- **Public demo stack:** `compose.yaml` runs a new MySQL database, seeds sample data, starts the API with Gunicorn, then serves the dashboard through Caddy. The demo is read-only for telemetry: enrollment, live uploads, manual predictions, and flow-review writes are disabled.

## Local development

Requirements: Python version compatible with `requirements.txt`, Node.js/npm, and a local MySQL server. Packet capture additionally needs the collector dependencies and OS permissions.

1. Create your virtual environment, install Python dependencies, and install frontend dependencies:

   ```sh
   python3 -m venv venv
   source venv/bin/activate
   python -m pip install -r requirements.txt
   cd frontend && npm ci && cd ..
   ```

2. Create `.env` from `.env.example`. Set the local MySQL connection values and unique random values for `FLASK_SECRET_KEY` and `CYBERSHIELD_AGENT_ENROLLMENT_TOKEN`. Never commit `.env`.

3. Prepare the existing database and create the first dashboard administrator:

   ```sh
   python src/migrate_security_auth.py
   python src/create_user.py
   ```

   The user script prompts for a password (minimum 12 characters) without echoing it. The migration is additive. Back up any database before applying schema changes.

4. In one terminal, start the local API; in another, start the dashboard:

   ```sh
   gunicorn --bind 127.0.0.1:5000 --workers 2 --threads 4 app.api:app
   ```

   ```sh
   cd frontend && npm run dev
   ```

5. Open the Vite URL printed by npm and log in with the account created above. The frontend sends API requests to the local API through its Vite proxy. The dashboard auto-refreshes; Settings controls the interval.

### Enrolling a local sensor

Set `CYBERSHIELD_SERVER_URL` to the API address, configure `CYBERSHIELD_AGENT_ENROLLMENT_TOKEN` in the local ignored `.env`, then run the sensor from the project root:

```sh
sudo "$PWD/venv/bin/python" agent/agent.py
```

On first enrollment, the server returns a randomly generated per-agent credential. The agent stores it in ignored `agent/agent_key.txt` with owner-only permissions and uses it only for future registration and flow uploads. The enrollment token is only for initial enrollment; rotate an agent credential if its file is exposed. Captures remain on the sensor host, and the agent uploads flow metadata/features rather than the PCAP file.

## Run the isolated sample demo with Docker

The Docker stack is intended for a public demo. It uses a separate named database volume, replayed sample flow rows, a non-root MySQL application account, an API-only database network, Gunicorn, and Caddy. It does not import the local `.env` database settings or local capture directory.

1. Install Docker Engine/Desktop with Compose v2.
2. Create a root `.env` from `.env.example`. Use distinct random secrets for the four `*_PASSWORD`/token/secret values. Set `DOMAIN` to a DNS name pointed at the host for public automatic HTTPS. `localhost` is for local-only testing.
3. Start the stack:

   ```sh
   docker compose up --build -d
   docker compose ps
   docker compose logs -f api web
   ```

4. Create a dashboard login inside the container (it prompts for the password):

   ```sh
   docker compose exec api python src/create_user.py
   ```

5. Visit `https://<your-domain>` after DNS points to the host and firewall rules allow TCP 80/443 (and UDP 443 for HTTP/3). Confirm the browser shows Caddy's valid certificate.

The public compose configuration defaults to demo mode; no live local traffic is sent to the host. Never mount your capture directory, local `.env`, or agent key into a public container. Live collection on a public host is intentionally not enabled by this demo stack.

To remove the demo and its database volume, run `docker compose down -v`. This deletes the demo database.

## Security notes

- Dashboard endpoints require a login session. Passwords are stored as Werkzeug hashes; sessions use HTTP-only, SameSite=Lax cookies. Set `SESSION_COOKIE_SECURE=true` for HTTPS deployments.
- Each sensor has its own high-entropy key; MySQL stores a SHA-256 digest. A key is accepted only by the sensor registration/upload paths, never by browser JavaScript. Set a strong one-time enrollment token and rotate sensor keys after suspected exposure.
- Login, enrollment, and upload rate limits are shared across Gunicorn workers via MySQL. Proxy IP handling is disabled by default; configure `TRUSTED_PROXY_COUNT` only for the actual trusted reverse-proxy chain.
- The demo database is not published to the host. MySQL uses a separate non-root application user and the database network is not externally reachable.
- Secrets belong in host environment files or a secrets manager and must never be checked into Git. Keep `.env` and `agent/agent_key.txt` private.
- The deployment still needs host hardening, backups, monitoring, key-management/rotation procedures, dependency review, and a secret manager for a real production service. The dashboard demo account is not provisioned by default.
- Local live accuracy is not established. Do not use this model as an autonomous blocker or claim production detection quality without independent, representative local labels and a held-out validation set.

## Model evaluation commands

With the UNSW-NB15 CSV splits in `data/` and the candidate artifacts available, compare both models on the exact official test split:

```sh
python src/evaluate_models_report.py
```

Run the local unit checks with `python -m unittest discover -s tests -v`.

Training scripts in `src/` are experimental/reproducibility tools. Re-train only with documented splits and evaluate threshold choices on validation data, leaving a final hold-out set untouched.

## Known scope limits

- A single laptop sensor sees only traffic visible to its selected interface. It does not automatically monitor every device on the LAN.
- Live flow features are an approximation/mapping of the 42 UNSW-NB15 training fields. Domain checks mark out-of-range inputs for review; passing checks does not prove distribution equivalence.
- Dataset benchmark performance does not transfer directly to unseen local networks. Independent labels, drift checks, and a local validation holdout are still required.
- The Docker/Caddy stack is prepared for deployment, but it must be exercised on the selected host/domain before calling the deployed service production-ready.
