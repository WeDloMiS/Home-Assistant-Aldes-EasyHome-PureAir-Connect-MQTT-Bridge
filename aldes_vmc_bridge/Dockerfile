# Python/OpenSSL base; legacy TLS compatibility is configured in fake_iothub.py.
FROM python:3.12-slim

ENV PYTHONWARNINGS="ignore::DeprecationWarning" \
    PYTHONDONTWRITEBYTECODE=1

# Paho 1.x callback API is used by the bridge.
RUN pip install --no-cache-dir "paho-mqtt==1.6.1" cryptography

WORKDIR /app
COPY diagnostics.py fake_iothub.py run.py /app/

CMD ["python3", "-u", "/app/run.py"]
