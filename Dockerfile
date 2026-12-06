FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MAZZER_STATE_FILE=/data/mazzer_state.json \
    MAZZER_FIRMWARE_DIR=/data/firmware

WORKDIR /app

COPY pyproject.toml requirements.txt README.md ./
COPY mazzer_mqtt ./mazzer_mqtt

RUN pip install --no-cache-dir . \
    && useradd --system --uid 1000 --create-home mazzer \
    && mkdir -p /data/firmware \
    && chown -R mazzer:mazzer /app /data

USER mazzer

VOLUME ["/data"]

ENTRYPOINT ["python", "-m", "mazzer_mqtt"]
