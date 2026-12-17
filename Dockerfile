FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
RUN groupadd --system app && useradd --system --gid app --home-dir /app app
COPY requirements.txt ./requirements.txt
RUN python -m pip install --upgrade pip && python -m pip install -r requirements.txt
COPY app ./app
COPY src ./src
COPY demo ./demo
COPY models/cybershield_live_model_v1.joblib ./models/cybershield_live_model_v1.joblib
COPY models/unsw_nb15_live_feature_profile.json ./models/unsw_nb15_live_feature_profile.json
USER app
EXPOSE 5000
CMD ["gunicorn", "--bind=0.0.0.0:5000", "--workers=2", "--threads=4", "--timeout=120", "--access-logfile=-", "--error-logfile=-", "app.api:app"]
