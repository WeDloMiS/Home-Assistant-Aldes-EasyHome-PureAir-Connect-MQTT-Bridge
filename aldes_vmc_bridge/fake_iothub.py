"""Local MQTT/TLS endpoint for one configured Aldes Connect Box.

The device speaks MQTT 3.1.1 over TLS to this bridge; Mosquitto remains
the upstream broker. This is a deliberately limited compatibility endpoint,
not a general-purpose MQTT broker or Azure authentication service.
"""
import itertools
import json
import os
import queue
import re
import socket
import ssl
import math
import struct
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __package__:
    from . import diagnostics
else:
    import diagnostics

CERT_DIR = Path(os.getenv("CERT_DIR", "/data"))
CERT_DIR.mkdir(parents=True, exist_ok=True)
CERT_FILE = CERT_DIR / "fake_azure.crt"
KEY_FILE = CERT_DIR / "fake_azure.key"
SERVER_CN = "aldesiotsuite.azure-devices.net"

UPSTREAM_HOST = os.getenv("UPSTREAM_MQTT_HOST", "127.0.0.1")
UPSTREAM_PORT = int(os.getenv("UPSTREAM_MQTT_PORT", "1883"))
UPSTREAM_USER = os.getenv("UPSTREAM_MQTT_USER", "") or None
UPSTREAM_PASS = os.getenv("UPSTREAM_MQTT_PASS", "") or None
PREFIX = os.getenv("BRIDGE_TOPIC_PREFIX", "aldes/vmc")
LOG_FILE = os.getenv("LOG_FILE", "/dev/null")

# Device identity — DEVICE_MAC is REQUIRED
_DEVICE_MAC_RAW = os.getenv("DEVICE_MAC", "").upper().replace(":", "").replace("-", "")
if not re.fullmatch(r"[0-9A-F]{12}", _DEVICE_MAC_RAW):
    sys.exit("FATAL: DEVICE_MAC env var is required (12 hex chars, with or without ':')")
_DEVICE_SUFFIX = os.getenv("DEVICE_SUFFIX", "_EASYH")  # Override for other Aldes products
_DEVICE_ID_DEFAULT = _DEVICE_MAC_RAW + _DEVICE_SUFFIX
DEVICE_NAME = os.getenv("DEVICE_NAME", "Aldes VMC")
DEVICE_MODEL = os.getenv("DEVICE_MODEL", "EasyHome PureAir")
HA_DISCOVERY_PREFIX = os.getenv("HA_DISCOVERY_PREFIX", "homeassistant")

HOST = "0.0.0.0"
PORT = 8883
VERSION = "1.3.0"


def env_bool(name, default):
    value = os.getenv(name)
    if value is None:
        return default
    if value.lower() in ("true", "1", "yes"):
        return True
    if value.lower() in ("false", "0", "no"):
        return False
    raise ValueError(f"{name} must be a boolean")


ENFORCE_KEEPALIVE = env_bool("ENFORCE_KEEPALIVE", True)
TELEMETRY_WATCHDOG = env_bool("TELEMETRY_WATCHDOG", True)
DIAGNOSTICS_ENABLED = env_bool("DIAGNOSTICS_ENABLED", True)
DIAGNOSTICS_INTERVAL = int(os.getenv("DIAGNOSTICS_INTERVAL_SECONDS", "60"))
if not 10 <= DIAGNOSTICS_INTERVAL <= 300:
    raise ValueError("Invalid diagnostics interval")
LOG_MQTT_PUBLISH_FIELDS = env_bool("LOG_MQTT_PUBLISH_FIELDS", False)
LOG_MQTT_PUBACK = env_bool("LOG_MQTT_PUBACK", False)
SESSION_IDS = itertools.count(1)
LOG_MQTT_PING = env_bool("LOG_MQTT_PING", True)
TELEMETRY_TIMEOUT_MINUTES = int(os.getenv("TELEMETRY_TIMEOUT_MINUTES", "30"))
if not 15 <= TELEMETRY_TIMEOUT_MINUTES <= 1440:
    raise ValueError("TELEMETRY_TIMEOUT_MINUTES must be between 15 and 1440")
TELEMETRY_TIMEOUT = TELEMETRY_TIMEOUT_MINUTES * 60

TLS_HANDSHAKE_TIMEOUT = 15
CONNECT_TIMEOUT = 15
PACKET_TIMEOUT = 15
POLL_INTERVAL = 1
SEND_TIMEOUT = 5
MAX_PACKET_SIZE = 64 * 1024
MAX_CONNECTIONS = 8
MAX_PENDING_COMMANDS = 16
COMMAND_TTL = 15


# ---------- logging ----------

_log_lock = threading.Lock()
_log_fp = None
try:
    Path(LOG_FILE).parent.mkdir(parents=True, exist_ok=True)
    _log_fp = open(LOG_FILE, "a", encoding="utf-8", buffering=1)
except Exception:
    pass


def log(msg):
    line = f"[{datetime.now().isoformat(timespec='milliseconds')}] {msg}"
    with _log_lock:
        print(line, flush=True)
        if _log_fp:
            try:
                _log_fp.write(line + "\n")
            except Exception:
                pass


# ---------- self-signed cert ----------

def gen_cert():
    if CERT_FILE.exists() and KEY_FILE.exists():
        KEY_FILE.chmod(0o600)
        return
    log(f"generating self-signed cert for {SERVER_CN}...")
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FakeAzure"),
        x509.NameAttribute(NameOID.COMMON_NAME, SERVER_CN),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365 * 10))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(SERVER_CN),
                x509.DNSName("*.azure-devices.net"),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    CERT_FILE.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    with os.fdopen(os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fp:
        os.fchmod(fp.fileno(), 0o600)
        fp.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    log(f"cert written: {CERT_FILE}")


# ---------- minimal MQTT 3.1.1 codec ----------

CONNECT, CONNACK, PUBLISH, PUBACK, SUBSCRIBE, SUBACK, PINGREQ, PINGRESP, DISCONNECT = (
    1, 2, 3, 4, 8, 9, 12, 13, 14
)


class ProtocolError(Exception):
    """Malformed or unsupported MQTT control packet."""


class SessionClosed(Exception):
    """Expected termination with a diagnostic reason."""


def read_remaining_length(read_one):
    value = 0
    multiplier = 1
    for _ in range(4):
        digit = read_one()[0]
        value += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            if value > MAX_PACKET_SIZE:
                raise ProtocolError("packet exceeds maximum size")
            return value
        multiplier *= 128
    raise ProtocolError("malformed remaining length")


def encode_remaining_length(length):
    if not 0 <= length <= MAX_PACKET_SIZE:
        raise ProtocolError("packet exceeds maximum size")
    out = b""
    while True:
        digit = length & 0x7F
        length >>= 7
        if length > 0:
            digit |= 0x80
        out += bytes([digit])
        if length == 0:
            break
    return out


def parse_u16(buf, off):
    if off + 2 > len(buf):
        raise ProtocolError("truncated integer")
    return struct.unpack_from(">H", buf, off)[0], off + 2


def parse_binary(buf, off):
    n, off = parse_u16(buf, off)
    if off + n > len(buf):
        raise ProtocolError("truncated MQTT field")
    return buf[off:off + n], off + n


def parse_string(buf, off):
    raw, off = parse_binary(buf, off)
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("invalid UTF-8") from exc
    if "\x00" in value:
        raise ProtocolError("invalid MQTT string")
    return value, off


def packet_id(buf, off):
    value, off = parse_u16(buf, off)
    if value == 0:
        raise ProtocolError("zero packet identifier")
    return value, off


def encode_string(s):
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b


# ---------- upstream bridge to user's Mosquitto ----------

class UpstreamBridge:
    def __init__(self):
        import paho.mqtt.client as mqtt
        self.client = mqtt.Client(client_id="aldes-mitm-bridge", clean_session=True)
        self.diag = None
        if DIAGNOSTICS_ENABLED:
            self.diag = diagnostics.Diagnostics(CERT_DIR / "diagnostics.json",
                                                DIAGNOSTICS_INTERVAL, VERSION, log)
            self.client.will_set(f"{PREFIX}/diagnostics/availability", "offline", qos=1, retain=True)
        if UPSTREAM_USER:
            self.client.username_pw_set(UPSTREAM_USER, UPSTREAM_PASS)
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        self.client.on_message = self._on_message
        self.client.reconnect_delay_set(min_delay=1, max_delay=60)
        self.cmd_callbacks = []
        self._connect()

    def _connect(self):
        # The network loop handles both initial connection failures and
        # subsequent broker restarts without blocking the TLS listener.
        self.client.connect_async(UPSTREAM_HOST, UPSTREAM_PORT, keepalive=60)
        self.client.loop_start()
        log(f"upstream MQTT connecting to {UPSTREAM_HOST}:{UPSTREAM_PORT}")

    def _on_connect(self, client, userdata, flags, rc):
        log(f"upstream on_connect rc={rc}")
        if rc != 0:
            return
        client.subscribe(f"{PREFIX}/cmd/#")
        publish_ha_discovery(client)
        diagnostics.discover(client, PREFIX, HA_DISCO_PREFIX, DEVICE_BLOCK,
                             DIAGNOSTICS_INTERVAL, bool(self.diag))
        if self.diag:
            log(f"HA discovery: {len(diagnostics.ENTITIES)} additional diagnostics")
            client.subscribe(f"{HA_DISCO_PREFIX}/status")
            self.diag.broker_connected()
        else:
            for topic in ("availability", "statistics", "telemetry"):
                client.publish(f"{PREFIX}/diagnostics/{topic}", "", qos=1, retain=True)

    def _on_disconnect(self, client, userdata, rc):
        log(f"upstream MQTT disconnected rc={rc}")

    def _on_message(self, client, userdata, msg):
        if msg.topic == f"{HA_DISCO_PREFIX}/status":
            if self.diag and msg.payload == b"online":
                self.diag.refresh()
            return
        # Never replay a command retained on Mosquitto during a reconnect.
        if msg.retain:
            log("upstream retained command ignored")
            return
        for cb in self.cmd_callbacks:
            try:
                cb(msg.topic, msg.payload)
            except Exception as e:
                log(f"cmd callback error: {type(e).__name__}")

    def publish(self, subtopic, payload, qos=0, retain=False):
        topic = f"{PREFIX}/{subtopic}"
        try:
            if not self.client.is_connected():
                log(f"upstream offline: publication not forwarded ({subtopic})")
                return False
            result = self.client.publish(topic, payload, qos=qos, retain=retain)
            if result.rc != 0:
                log(f"upstream publish failed rc={result.rc} ({subtopic})")
                return False
            return True
        except Exception as e:
            log(f"upstream publish error: {type(e).__name__}")
            return False

    def close(self):
        if self.diag:
            self.diag.shutdown()
            self.diag.flush(self)
            if self.client.is_connected():
                info = self.client.publish(f"{PREFIX}/diagnostics/availability", "offline",
                                           qos=1, retain=True)
                try:
                    info.wait_for_publish(timeout=2)
                except (RuntimeError, ValueError):
                    log("Diagnostics: offline publication not confirmed")
        self.client.disconnect()
        self.client.loop_stop()


bridge = None


# ---------- Home Assistant MQTT Discovery ----------

DEVICE_ID = os.getenv("DEVICE_ID", "") or _DEVICE_ID_DEFAULT
DEVICE_MAC = _DEVICE_MAC_RAW
HA_DISCO_PREFIX = HA_DISCOVERY_PREFIX
EVENTS_TOPIC = f"{PREFIX}/raw/devices/{DEVICE_ID}/messages/events/"
CMD_TOPIC = f"{PREFIX}/cmd/devices/{DEVICE_ID}/messages/devicebound"

DEVICE_BLOCK = {
    "identifiers": [f"aldes_vmc_{DEVICE_MAC}"],
    "name": DEVICE_NAME,
    "manufacturer": "Aldes",
    "model": DEVICE_MODEL,
    "sw_version": "Connect Box (HF-LPB100)",
}

# Each tuple: (object_id, friendly_name, payload_key, dict_extra)
def _t10(k):
    return "{{ (value_json." + k + " | float / 10) | round(1) if value_json." + k + " is defined else none }}"


SENSORS = [
    ("kitchen_temperature", "Température cuisine", "TmpCu", {"device_class": "temperature", "unit_of_measurement": "°C", "state_class": "measurement", "value_template": _t10("TmpCu")}),
    ("kitchen_humidity", "Humidité cuisine", "HrCu", {"device_class": "humidity", "unit_of_measurement": "%", "state_class": "measurement"}),
    ("bath1_temperature", "Température salle de bain", "TmpBa1", {"device_class": "temperature", "unit_of_measurement": "°C", "state_class": "measurement", "value_template": _t10("TmpBa1")}),
    ("bath1_humidity", "Humidité salle de bain", "HrBa1", {"device_class": "humidity", "unit_of_measurement": "%", "state_class": "measurement"}),
    ("bath2_temperature", "Température toilettes", "TmpBa2", {"device_class": "temperature", "unit_of_measurement": "°C", "state_class": "measurement", "value_template": _t10("TmpBa2")}),
    ("bath2_humidity", "Humidité toilettes", "HrBa2", {"device_class": "humidity", "unit_of_measurement": "%", "state_class": "measurement"}),
    ("co2", "CO₂", "CO2", {"device_class": "carbon_dioxide", "unit_of_measurement": "ppm", "state_class": "measurement"}),
    ("mode_raw", "Mode (brut)", "ConVe", {"icon": "mdi:fan"}),
    ("pwm_real", "Vitesse réelle", "PwmReal", {"entity_category": "diagnostic", "state_class": "measurement"}),
    ("pwm_qai", "Vitesse demandée (capteurs)", "PwmQai", {"entity_category": "diagnostic", "state_class": "measurement"}),
    ("var_hr", "Variation humidité", "VarHR", {"unit_of_measurement": "%", "icon": "mdi:cloud-percent", "state_class": "measurement"}),
    ("fw_wifi", "Firmware WiFi", "Vers_W", {"icon": "mdi:chip", "entity_category": "diagnostic"}),
    ("fw_uc", "Firmware MCU", "Vers_UC", {"icon": "mdi:chip", "entity_category": "diagnostic"}),
]

MODES = {
    "V": "Quotidien",
    "W": "Vacances",
    "X": "Invités",
    "Y": "Boost",
    "Z": "Programme",
}


def publish_ha_discovery(client):
    """Publish HA MQTT Discovery configs for all VMC entities. Called once on bridge connect."""
    log("publishing HA discovery...")
    base_id = f"aldes_vmc_{DEVICE_MAC}"

    # Sensors
    for obj_id, name, key, extra in SENSORS:
        cfg = {
            "name": name,
            "unique_id": f"{base_id}_{obj_id}",
            "state_topic": f"{PREFIX}/fields/{key}",
            "json_attributes_topic": f"{PREFIX}/fields/{key}",
            "json_attributes_template": "{{ dict(received_at=value_json.get('received_at')) | to_json }}",
            "value_template": f"{{{{ value_json.{key} | default(none) }}}}",
            "device": DEVICE_BLOCK,
            **extra,
        }
        topic = f"{HA_DISCO_PREFIX}/sensor/{base_id}/{obj_id}/config"
        client.publish(topic, json.dumps(cfg), qos=1, retain=True)

    # Mode select : 4 ventilation modes + Programme. Vacances auto-resolves now / now+1d
    # via a special "macro" topic the broker translates server-side (date math is hard in Jinja).
    mode_select_cfg = {
        "name": "Mode",
        "unique_id": f"{base_id}_mode",
        "state_topic": f"{PREFIX}/fields/ConVe",
        "value_template": "{% set m = {'W':'Holiday','V':'Daily','Y':'Boost','X':'Guest'} %}{{ m.get(value_json.ConVe, 'Unknown') }}",
        "command_topic": f"{PREFIX}/cmd/macro/_select",
        "command_template": "{{ value }}",
        "options": ["Holiday", "Daily", "Guest", "Boost"],
        "icon": "mdi:fan-clock",
        "device": DEVICE_BLOCK,
    }
    client.publish(
        f"{HA_DISCO_PREFIX}/select/{base_id}/mode/config",
        json.dumps(mode_select_cfg), qos=1, retain=True,
    )

    # Quick-action buttons via macro topics (broker translates server-side)
    macro_topic = f"{PREFIX}/cmd/macro"
    macros = [
        ("quotidien", "Daily", "mdi:fan-speed-2"),
        ("invites",   "Guest",   "mdi:fan-speed-3"),
        ("boost",     "Boost",     "mdi:fan-plus"),
        ("vacances",  "Holiday",  "mdi:bag-suitcase"),
    ]
    for _old in ("vacances1j", "vacances7j", "vacances_stop", "programme"):
        client.publish(f"{HA_DISCO_PREFIX}/button/{base_id}/btn_{_old}/config", "", qos=1, retain=True)
    for key, name, icon in macros:
        cfg = {
            "name": name,
            "unique_id": f"{base_id}_btn_{key}",
            "command_topic": f"{macro_topic}/{key}",
            "payload_press": "1",
            "icon": icon,
            "device": DEVICE_BLOCK,
        }
        client.publish(
            f"{HA_DISCO_PREFIX}/button/{base_id}/btn_{key}/config",
            json.dumps(cfg), qos=1, retain=True,
        )

    log(f"HA discovery: {len(SENSORS)} sensors + 1 select + {len(macros)} buttons")


# ---------- per-client MQTT handler ----------

# Only the connection's owner thread reads/writes its SSLSocket. Paho's
# callback thread queues commands and never shares the TLS I/O directly.
sessions = {}
sessions_lock = threading.Lock()
MEASUREMENT_FIELDS = frozenset({
    "TmpCu", "HrCu", "TmpBa1", "HrBa1", "TmpBa2", "HrBa2",
    "CO2", "PwmQai", "PwmReal", "VarHR",
})
BOX_EVENTS_TOPIC = f"devices/{DEVICE_ID}/messages/events/"


LOG_FIELDS = frozenset(sensor[2] for sensor in SENSORS) | {"productid", "week_planning"}


def valid_fields(data):
    """Keep only known usable fields, with the original units and no imputation."""
    if not isinstance(data, dict) or data.get("productid", DEVICE_ID) != DEVICE_ID:
        return {}
    fields = {}
    for _, _, key, _ in SENSORS:
        x = data.get(key)
        if key == "ConVe":
            if isinstance(x, str) and x in MODES:
                fields[key] = x
        elif key.startswith("Vers_") and isinstance(x, str) and x.strip() and len(x) <= 128:
            fields[key] = x
        elif isinstance(x, (str, int, float)) and not isinstance(x, bool):
            try:
                value = float(x)
            except (ValueError, OverflowError):
                continue
            if math.isfinite(value):
                fields[key] = value if isinstance(x, str) else x
    return fields


def inspect_publish(topic, payload, fields=None):
    if topic != BOX_EVENTS_TOPIC:
        return False, "other_topic"
    try:
        data = json.loads(payload)
    except (ValueError, RecursionError):
        return False, "invalid_json"
    if not isinstance(data, dict):
        return False, "non_object"
    usable = valid_fields(data)
    if fields is not None:
        fields.update(usable)
    measurement = not MEASUREMENT_FIELDS.isdisjoint(usable)
    if not LOG_MQTT_PUBLISH_FIELDS:
        return measurement, ""
    fields = sorted(LOG_FIELDS.intersection(data))
    return measurement, (f"fields={','.join(fields) or '-'} other_fields={len(data)-len(fields)} "
                         f"measurement={int(measurement)}")


def is_measurement(topic, payload):
    return inspect_publish(topic, payload)[0]


def tcp_snapshot(sock):
    # Linux UAPI struct tcp_info, native byte order, through tcpi_total_retrans.
    # Only the TLS worker queries the socket, before shutdown.
    if sys.platform != "linux" or not hasattr(socket, "TCP_INFO"):
        return None
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
        unacked, rtt_us, total_retrans = struct.unpack_from("=24xI40xI28xI", raw)
        return dict(unacked=unacked, rtt_us=rtt_us, total_retrans=total_retrans)
    except (OSError, AttributeError, TypeError, ValueError, struct.error):
        return None


class Session:
    def __init__(self, sock, addr):
        self.sock = sock
        self.addr = addr
        self.sid = next(SESSION_IDS)
        self.last_rx = self.last_tx = None
        self.last_ping = self.tcp = None
        self.ping_count = self.publish_count = 0
        self.publish_at = self.publish_id = self.publish_bytes = None
        self.ack_result = self.ack_ms = None
        self.diag = bridge.diag if bridge else None
        self.started = self.progress = time.monotonic()
        self.connected_at = None
        self.last_packet = None
        self.last_telemetry = None
        self.keepalive = 0
        self.client_id = None
        self.pkt_id = 0
        self.stop_event = threading.Event()
        self.stop_reason = None
        self.stop_lock = threading.Lock()
        self.context_lock = threading.Lock()
        self.commands = queue.Queue(maxsize=MAX_PENDING_COMMANDS)

    def close_context(self, now):
        def age(stamp):
            return None if stamp is None else round(max(0, now - stamp), 3)

        with self.context_lock:
            return dict(ping_count=self.ping_count, publish_count=self.publish_count,
                        last_ping_age_s=age(self.last_ping), last_rx=self.last_rx, last_tx=self.last_tx,
                        last_publish_age_s=age(self.publish_at), last_publish_bytes=self.publish_bytes,
                        last_publish_id=self.publish_id, last_puback=self.ack_result,
                        last_puback_duration_ms=float(self.ack_ms) if self.ack_ms is not None else None,
                        tcp=self.tcp)

    def close_summary(self, now):
        def age(stamp):
            return "-" if stamp is None else f"{now-stamp:.3f}"

        tcp = self.tcp or {}
        return (f"session_duration_s={age(self.connected_at)} last_rx={self.last_rx} "
                f"last_tx={self.last_tx} last_publish_age_s={age(self.publish_at)} "
                f"last_publish_bytes={self.publish_bytes if self.publish_bytes is not None else '-'} "
                f"last_publish_id={self.publish_id or '-'} last_puback={self.ack_result or '-'} "
                f"last_puback_duration_ms={self.ack_ms or '-'} "
                f"last_ping_age_s={age(self.last_ping)} ping_count={self.ping_count} "
                f"publish_count={self.publish_count} tcp_unacked={tcp.get('unacked', '-')} "
                f"tcp_total_retrans={tcp.get('total_retrans', '-')} tcp_rtt_us={tcp.get('rtt_us', '-')}")

    def request_stop(self, reason):
        with self.stop_lock:
            if not self.stop_event.is_set():
                self.stop_reason = reason
                self.stop_event.set()

    def check_deadlines(self, frame_deadline=None):
        self.progress = time.monotonic()
        if self.stop_event.is_set():
            raise SessionClosed(self.stop_reason)
        now = time.monotonic()
        if self.connected_at is None:
            if now - self.started >= CONNECT_TIMEOUT:
                raise SessionClosed("connect_timeout")
        else:
            if (ENFORCE_KEEPALIVE and self.keepalive
                    and now - self.last_packet >= self.keepalive * 1.5):
                raise SessionClosed("keepalive_timeout")
            if TELEMETRY_WATCHDOG:
                last = self.last_telemetry if self.last_telemetry is not None else self.connected_at
                if now - last >= TELEMETRY_TIMEOUT:
                    raise SessionClosed("telemetry_timeout")
        if frame_deadline is not None and now >= frame_deadline:
            raise SessionClosed("packet_timeout")

    def read_exact(self, size, frame_deadline=None, idle=False):
        buf = bytearray()
        while len(buf) < size:
            self.check_deadlines(frame_deadline)
            if idle and not buf and self.client_id:
                self.drain_commands()
            try:
                chunk = self.sock.recv(size - len(buf))
            except socket.timeout:
                continue
            if not chunk:
                raise SessionClosed("peer_closed" if not buf and idle else "truncated_packet")
            buf.extend(chunk)
        self.check_deadlines(frame_deadline)
        return bytes(buf)

    def read_packet(self):
        head = self.read_exact(1, idle=True)[0]
        deadline = time.monotonic() + PACKET_TIMEOUT
        length = read_remaining_length(lambda: self.read_exact(1, deadline))
        payload = self.read_exact(length, deadline)
        self.check_deadlines(deadline)
        return head >> 4, head & 0xF, payload

    def write(self, packet):
        self.check_deadlines()
        self.sock.settimeout(SEND_TIMEOUT)
        try:
            self.sock.sendall(packet)
            self.last_tx = {2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 9: "SUBACK",
                            13: "PINGRESP"}.get(packet[0] >> 4)
        except socket.timeout as exc:
            raise SessionClosed("send_timeout") from exc
        finally:
            self.sock.settimeout(POLL_INTERVAL)

    def record_ack(self, result, start):
        elapsed = f"{(time.monotonic()-start)*1000:.2f}"
        with self.context_lock:
            self.ack_result, self.ack_ms = result, elapsed

    def mark_packet(self, kind, measurement=False, publish_id=None, publish_bytes=None):
        with self.context_lock:
            self.last_packet = time.monotonic()
            self.last_rx = kind
            if kind == "PINGREQ":
                self.ping_count += 1
                self.last_ping = self.last_packet
            elif kind == "PUBLISH":
                self.publish_count += 1
                self.publish_at = self.last_packet
                self.publish_id, self.publish_bytes = publish_id, publish_bytes
                self.ack_result = self.ack_ms = None
            if measurement:
                self.last_telemetry = self.last_packet
        if self.diag:
            self.diag.packet(self, kind, measurement)
            if kind == "PINGREQ" or kind == "PUBLISH":
                self.diag.transport(self, tcp_snapshot(self.sock))

    def queue_command(self, topic, payload, qos):
        if self.stop_event.is_set():
            return False
        if isinstance(payload, str):
            payload = payload.encode()
        if qos not in (0, 1) or not topic or "+" in topic or "#" in topic:
            return False
        try:
            if len(topic.encode("utf-8")) > 65535:
                return False
            if len(encode_string(topic)) + len(payload) + 2 > MAX_PACKET_SIZE:
                return False
            self.commands.put_nowait((time.monotonic(), topic, payload, qos))
            return True
        except (queue.Full, UnicodeError, struct.error):
            return False

    def drain_commands(self):
        # Limit each pass so inbound MQTT control packets cannot be starved.
        for _ in range(MAX_PENDING_COMMANDS):
            self.check_deadlines()
            try:
                queued_at, topic, payload, qos = self.commands.get_nowait()
            except queue.Empty:
                return
            if time.monotonic() - queued_at > COMMAND_TTL:
                log(f"{self.addr} stale queued command dropped")
                continue
            body = encode_string(topic)
            if qos == 1:
                self.pkt_id = (self.pkt_id % 65535) + 1
                body += struct.pack(">H", self.pkt_id)
            body += payload
            self.write(bytes([0x30 | (qos << 1)]) + encode_remaining_length(len(body)) + body)
            if self.diag:
                self.diag.mode_sent(self, payload)
            log(f"inject: sent to {self.client_id} qos={qos} ({len(payload)} bytes)")

    def register(self, cid, keepalive):
        self.client_id = cid
        self.connected_at = self.last_packet = time.monotonic()
        self.keepalive = keepalive
        self.keepalive_limit = keepalive * 1.5 if ENFORCE_KEEPALIVE and keepalive else None
        self.last_rx = "CONNECT"
        with sessions_lock:
            old = sessions.get(cid)
            sessions[cid] = self
            if self.diag:
                self.diag.connected(self)
        if old is not None and old is not self:
            old.request_stop("superseded_session")

    def unregister(self):
        with sessions_lock:
            if sessions.get(self.client_id) is self:
                del sessions[self.client_id]
                if self.diag:
                    self.diag.closed(self, self.stop_reason or "unknown")

    def close(self):
        self.request_stop("closed")
        if self.connected_at is not None and (self.diag or LOG_MQTT_PUBACK):
            self.tcp = tcp_snapshot(self.sock)
        self.unregister()
        # A TCP FIN is sufficient to trigger the Box's normal reconnection.
        # Do not call unwrap(): waiting for a peer TLS close_notify could hang.
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def send_publish_to_box(client_id, topic, payload, qos=1):
    with sessions_lock:
        sess = sessions.get(client_id)
    if not sess:
        log(f"inject: client {client_id} not connected")
        return False
    if not sess.queue_command(topic, payload, qos):
        log(f"inject: command rejected or queue full for {client_id}")
        return False
    return True


def handle_connect(sess, flags, payload):
    if flags != 0 or sess.client_id is not None:
        raise ProtocolError("invalid or duplicate CONNECT")
    proto, off = parse_string(payload, 0)
    if off + 4 > len(payload):
        raise ProtocolError("truncated CONNECT")
    level, cflags = payload[off:off + 2]
    off += 2
    keepalive, off = parse_u16(payload, off)
    if proto != "MQTT" or level != 4:
        sess.write(bytes([0x20, 0x02, 0x00, 0x01]))
        raise SessionClosed("unsupported_protocol")
    will = bool(cflags & 0x04)
    will_qos = (cflags >> 3) & 3
    if cflags & 1 or will_qos == 3 or (not will and (will_qos or cflags & 0x20)):
        raise ProtocolError("invalid CONNECT flags")
    if cflags & 0x40 and not cflags & 0x80:
        raise ProtocolError("invalid credential flags")
    cid, off = parse_string(payload, off)
    if will:
        # Parse but do not implement broker Will delivery in this endpoint.
        _, off = parse_string(payload, off)
        _, off = parse_binary(payload, off)
    if cflags & 0x80:
        _, off = parse_string(payload, off)
    if cflags & 0x40:
        _, off = parse_binary(payload, off)
    if off != len(payload):
        raise ProtocolError("invalid CONNECT payload length")
    if cid != DEVICE_ID:
        sess.write(bytes([0x20, 0x02, 0x00, 0x02]))
        raise SessionClosed("unexpected_client_id")
    sess.write(bytes([0x20, 0x02, 0x00, 0x00]))
    sess.register(cid, keepalive)
    limit = keepalive * 1.5 if ENFORCE_KEEPALIVE and keepalive else "disabled"
    log(f"[S{sess.sid}] {sess.addr} CONNECT proto=MQTT level=4 keepalive={keepalive} "
        f"client_id={cid} timeout={limit}")
    if bridge:
        bridge.publish("_meta/connect", cid)


def handle_packet(sess, ptype, flags, payload):
    if ptype == CONNECT:
        handle_connect(sess, flags, payload)
        return
    if not sess.client_id:
        raise ProtocolError("CONNECT required first")
    if ptype == PUBLISH:
        qos = (flags >> 1) & 3
        if qos not in (0, 1):
            raise ProtocolError("unsupported PUBLISH QoS")
        topic, off = parse_string(payload, 0)
        if not topic or "+" in topic or "#" in topic:
            raise ProtocolError("invalid PUBLISH topic")
        pkt_id = None
        if qos:
            pkt_id, off = packet_id(payload, off)
        msg = payload[off:]
        fields = {}
        measurement, detail = inspect_publish(topic, msg, fields)
        if flags & 9:  # DUP or RETAIN: keep raw traffic, never certify a new observation
            fields.clear()
            measurement = False
        received = diagnostics.utc()
        sess.mark_packet("PUBLISH", measurement, pkt_id, len(msg))
        log(f"[S{sess.sid}] RX PUBLISH qos={qos} bytes={len(msg)}"
            + (f" id={pkt_id} dup={int(bool(flags & 8))}" if LOG_MQTT_PUBACK else "")
            + (f" {detail}" if LOG_MQTT_PUBLISH_FIELDS else ""))
        if qos == 1:
            if LOG_MQTT_PUBACK:
                log(f"[S{sess.sid}] TX PUBACK id={pkt_id}")
            start = time.monotonic()
            try:
                sess.write(bytes([0x40, 0x02]) + struct.pack(">H", pkt_id))
            except Exception as exc:
                sess.record_ack("failed", start)
                if LOG_MQTT_PUBACK:
                    log(f"[S{sess.sid}] PUBACK id={pkt_id} failed={type(exc).__name__} "
                        f"duration_ms={sess.ack_ms}")
                raise
            sess.record_ack("write_ok", start)
            if LOG_MQTT_PUBACK:
                log(f"[S{sess.sid}] PUBACK id={pkt_id} write_ok "
                    f"duration_ms={sess.ack_ms}")
        with sessions_lock:
            owner = sessions.get(sess.client_id) is sess
        if owner and fields:
            if sess.diag and "ConVe" in fields:
                sess.diag.mode_seen(sess, fields["ConVe"])
            if bridge:
                for key, value in fields.items():
                    bridge.publish(f"fields/{key}", json.dumps({key: value, "received_at": received}),
                                   retain=True)
        if bridge:
            bridge.publish(f"raw/{topic.replace('$', '_').replace('#', '_')}", msg, retain=True)
        return
    if ptype == SUBSCRIBE:
        if flags != 2:
            raise ProtocolError("invalid SUBSCRIBE flags")
        pkt_id, off = packet_id(payload, 0)
        topics = []
        while off < len(payload):
            topic, off = parse_string(payload, off)
            if not topic or off >= len(payload) or payload[off] > 2:
                raise ProtocolError("invalid subscription")
            topics.append((topic, payload[off]))
            off += 1
        if not topics:
            raise ProtocolError("empty subscription")
        sess.mark_packet("SUBSCRIBE")
        body = struct.pack(">H", pkt_id) + bytes(min(q, 1) for _, q in topics)
        sess.write(bytes([0x90]) + encode_remaining_length(len(body)) + body)
        log(f"{sess.addr} SUBSCRIBE pkt_id={pkt_id} topics={len(topics)}")
        return
    if ptype == PINGREQ and flags == 0 and not payload:
        sess.mark_packet("PINGREQ")
        sess.write(bytes([0xD0, 0x00]))
        if LOG_MQTT_PING:
            log(f"{sess.addr} PINGREQ -> PINGRESP")
        return
    if ptype == PUBACK and flags == 0 and len(payload) == 2:
        pkt_id, _ = packet_id(payload, 0)
        sess.mark_packet("PUBACK")
        if LOG_MQTT_PUBACK:
            log(f"[S{sess.sid}] RX PUBACK id={pkt_id}")
        return
    if ptype == DISCONNECT and flags == 0 and not payload:
        sess.mark_packet("DISCONNECT")
        raise SessionClosed("client_disconnect")
    # Unsupported/malformed packets are not considered proof of session health.
    raise ProtocolError(f"unsupported or malformed control packet type={ptype}")


def handle_client(tls_sock, addr):
    log(f"NEW CONNECTION from {addr}")
    sess = Session(tls_sock, addr)
    reason = "peer_closed"
    try:
        tls_sock.settimeout(POLL_INTERVAL)
        while True:
            ptype, flags, payload = sess.read_packet()
            handle_packet(sess, ptype, flags, payload)
    except SessionClosed as exc:
        reason = str(exc)
    except ProtocolError as exc:
        reason = f"protocol_error: {exc}"
    except ssl.SSLError as exc:
        reason = f"tls_error: {type(exc).__name__}"
    except ConnectionResetError:
        reason = "connection_reset"
    except OSError as exc:
        reason = f"io_error: {type(exc).__name__}"
    except Exception as exc:
        reason = f"unexpected_error: {type(exc).__name__}"
    finally:
        ended = time.monotonic()
        sess.request_stop(reason)
        sess.close()
        if LOG_MQTT_PUBACK:
            log(f"[S{sess.sid}] CLOSE {sess.close_summary(ended)} reason={sess.stop_reason}")
        log(f"{addr} closed (client_id={sess.client_id}, reason={reason})")


def serve_client(ctx, client, addr, slots):
    """Handshake in a bounded worker, never in the accept loop."""
    try:
        client.settimeout(TLS_HANDSHAKE_TIMEOUT)
        tls = ctx.wrap_socket(client, server_side=True)
        handle_client(tls, addr)
    except (ssl.SSLError, OSError) as exc:
        log(f"{addr} TLS handshake failed: {type(exc).__name__}")
        client.close()
    finally:
        slots.release()


def _macro_payload(macro):
    """Translate a high-level macro name to the proper Aldes JSON-RPC payload."""
    from datetime import datetime, timedelta, timezone
    m = macro.strip().lower().replace("é", "e").replace("è", "e")
    m = {"daily": "quotidien", "guest": "invites", "holiday": "vacances"}.get(m, m)
    if m in ("quotidien", "v", "v2"):
        return '{"method":"changeMode","params":["V"]}'
    if m in ("invites", "guests", "v3", "kitchen", "cuisine", "x"):
        return '{"method":"changeMode","params":["X"]}'
    if m in ("boost", "v4", "max", "y"):
        return '{"method":"changeMode","params":["Y"]}'
    if m in ("programme", "z"):
        return '{"method":"changeMode","params":["Z"]}'
    if m in ("override_on", "cmo_on"):
        return '{"method":"changeCMO","params":[1]}'
    if m in ("override_off", "cmo_off"):
        return '{"method":"changeCMO","params":[0]}'
    if m == "vacances_stop":
        # Cancelling holidays: send epoch placeholder per APK
        epoch = "00010101000000Z"
        return '{"method":"changeMode","params":["W' + epoch + epoch + '"]}'
    if m.startswith("vacances") or m == "w":
        # vacances / vacances1j / vacances7j / vacances14j → now → now + N days (default 1)
        days = 1
        for n in (14, 7, 3, 1):
            if m.endswith(f"{n}j") or m.endswith(f"{n}d"):
                days = n; break
        fmt = "%Y%m%d%H%M%SZ"
        start = datetime.now(timezone.utc).strftime(fmt)
        end = (datetime.now(timezone.utc) + timedelta(days=days)).strftime(fmt)
        return '{"method":"changeMode","params":["W' + start + end + '"]}'
    return None


def cmd_callback(topic, payload):
    """Forward injection commands to the box.
    Two routes:
      aldes/vmc/cmd/macro/<name>   -> macro translation (V1/V3/Boost/Vacances1J/...)
      aldes/vmc/cmd/<azure_topic>  -> raw forward (e.g. devices/.../messages/devicebound)
    """
    if not topic.startswith(f"{PREFIX}/cmd/"):
        return
    relative = topic[len(f"{PREFIX}/cmd/"):]

    # Macro mode:
    #   aldes/vmc/cmd/macro/<name>           -> use <name>
    #   aldes/vmc/cmd/macro/_select payload  -> use payload as macro name (HA select)
    if relative.startswith("macro/"):
        macro_name = relative[len("macro/"):]
        if macro_name == "_select":
            try:
                macro_name = payload.decode("utf-8").strip()
            except Exception:
                macro_name = ""
        translated = _macro_payload(macro_name)
        if not translated:
            log("unknown macro dropped")
            return
        relative = f"devices/{DEVICE_ID}/messages/devicebound/%24.to=%2Fdevices%2F{DEVICE_ID}%2Fmessages%2FdeviceBound"
        _d = json.loads(translated)
        _d = {"id": int(time.time()) % 100000, "jsonrpc": "2.0", **_d}
        payload = json.dumps(_d, separators=(",", ":")).encode()
        log("mode macro translated")

    # Send only to the configured Box. Commands are never replayed after
    # a disconnect or delivered to an unexpected client's session.
    send_publish_to_box(DEVICE_ID, relative, payload)


def main():
    global bridge
    gen_cert()
    bridge = UpstreamBridge()
    bridge.cmd_callbacks.append(cmd_callback)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CERT_FILE), str(KEY_FILE))
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # HF-LPB100 firmware speaks legacy TLS (small set of older ciphers).
    # Relax everything so we can negotiate.
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (AttributeError, ValueError):
        pass
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError as e:
        log(f"set_ciphers err: {e}")

    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, PORT))
        sock.listen(MAX_CONNECTIONS)
        log(f"Aldes VMC Local Bridge {VERSION}")
        log(f"fake Azure IoT Hub listening on {HOST}:{PORT} (TLS, CN={SERVER_CN})")
        log(f"bridging captured PUBLISHes to mqtt://{UPSTREAM_HOST}:{UPSTREAM_PORT} prefix={PREFIX}")
        log(f"watchdog: keepalive={ENFORCE_KEEPALIVE} telemetry={TELEMETRY_WATCHDOG} "
            f"timeout={TELEMETRY_TIMEOUT_MINUTES}min log_ping={LOG_MQTT_PING}")
        log(f"traces: log_mqtt_puback={LOG_MQTT_PUBACK} "
            f"log_mqtt_publish_fields={LOG_MQTT_PUBLISH_FIELDS}")
        sock.settimeout(POLL_INTERVAL)
        while True:
            if bridge.diag:
                bridge.diag.flush(bridge)
            try:
                client, addr = sock.accept()
            except socket.timeout:
                continue
            if not slots.acquire(blocking=False):
                log(f"{addr} connection rejected: worker limit")
                client.close()
                continue
            try:
                threading.Thread(target=serve_client, args=(ctx, client, addr, slots),
                                 daemon=True).start()
            except RuntimeError:
                client.close()
                slots.release()
                log(f"{addr} connection worker could not start")
    finally:
        sock.close()
        with sessions_lock:
            active = list(sessions.values())
        for sess in active:
            sess.request_stop("bridge_shutdown")
        bridge.close()


if __name__ == "__main__":
    main()
