#!/usr/bin/env python3
"""Add-on entry point: HA options -> environment variables -> fake_iothub.py."""
import json
import os
import re
import runpy
import signal
import sys
import urllib.request

OPTIONS_FILE = os.getenv("OPTIONS_FILE", "/data/options.json")
APP_FILE = os.getenv("APP_FILE", "/app/fake_iothub.py")

def _stop(signum, frame):
    print(f"[addon] signal {signum} received, clean shutdown", flush=True)
    sys.exit(0)

def supervisor_mqtt():
    """Mosquitto broker credentials provided by the Supervisor (the 'mqtt' service)."""
    token = os.getenv("SUPERVISOR_TOKEN")
    if not token:
        return {}
    req = urllib.request.Request(
        "http://supervisor/services/mqtt",
        headers={"Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r).get("data") or {}
    except Exception as e:
        print(f"[add-on] Supervisor's MQTT service is unavailable: {e}", flush=True)
        return {}


def main():
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    with open(OPTIONS_FILE, encoding="utf-8") as f:
        opt = json.load(f)

    mac = (opt.get("device_mac") or "").strip().upper().replace(":", "").replace("-", "")
    if not re.fullmatch(r"[0-9A-F]{12}", mac):
        sys.exit("[add-on] FATAL: The 'device_mac' option is required (Wi-Fi module MAC address, 12 hex characters).")

    host = (opt.get("mqtt_host") or "").strip()
    port = opt.get("mqtt_port") or 1883
    user = opt.get("mqtt_user") or ""
    pwd = opt.get("mqtt_password") or ""
    if not host:  # automatic mode: ask the Supervisor
        svc = supervisor_mqtt()
        host = svc.get("host") or "core-mosquitto"
        port = svc.get("port") or port
        user = svc.get("username") or user
        pwd = svc.get("password") or pwd

    suffix = opt.get("device_suffix", "_EASYH")
    timeout = opt.get("telemetry_timeout_minutes", 30)
    if type(timeout) is not int or not 15 <= timeout <= 1440:
        sys.exit("[add-on] FATAL: telemetry_timeout_minutes must be in 15..1440.")
    interval = opt.get("diagnostics_interval_seconds", 60)
    if type(interval) is not int or not 10 <= interval <= 300:
        sys.exit("[add-on] FATAL: diagnostics_interval_seconds must be in 10..300.")
    bool_options = {
        "diagnostics_enabled": (True, "DIAGNOSTICS_ENABLED"),
        "log_mqtt_puback": (False, "LOG_MQTT_PUBACK"),
        "log_mqtt_publish_fields": (False, "LOG_MQTT_PUBLISH_FIELDS"),
        "enforce_keepalive": (True, "ENFORCE_KEEPALIVE"),
        "telemetry_watchdog": (True, "TELEMETRY_WATCHDOG"),
        "log_mqtt_ping": (True, "LOG_MQTT_PING"),
    }
    settings = {}
    for key, (default, env_key) in bool_options.items():
        value = opt.get(key, default)
        if type(value) is not bool:
            sys.exit(f"[add-on] FATAL: {key} must be a boolean.")
        settings[env_key] = str(value).lower()
    os.environ.update({
        "DEVICE_MAC": mac,
        "DEVICE_SUFFIX": suffix,
        "DEVICE_NAME": opt.get("device_name") or "Aldes VMC",
        "DEVICE_MODEL": opt.get("device_model") or "EasyHome PureAir",
        "BRIDGE_TOPIC_PREFIX": opt.get("topic_prefix") or "aldes/vmc",
        "UPSTREAM_MQTT_HOST": host,
        "UPSTREAM_MQTT_PORT": str(port),
        "UPSTREAM_MQTT_USER": user,
        "UPSTREAM_MQTT_PASS": pwd,
        "CERT_DIR": os.getenv("CERT_DIR", "/data"),   # persists between restarts
        "LOG_FILE": os.getenv("LOG_FILE", "/dev/null"),  # the logs go to the Log tab
        "TELEMETRY_TIMEOUT_MINUTES": str(timeout),
        "DIAGNOSTICS_INTERVAL_SECONDS": str(interval),
        **settings,
    })
    print(f"[add-on] MQTT {host}:{port} (auth: {'oui' if user else 'non'}), "
          f"device {mac}{suffix}", flush=True)
    runpy.run_path(APP_FILE, run_name="__main__")


if __name__ == "__main__":
    main()
