"""MQTT diagnostics. Workers update memory only. The listener flushes snapshots."""
from collections import deque
from datetime import datetime, timezone
import json
import math
import os
import threading
import time

# Discovery key, French label, state topic, JSON field, value type
ENTITIES = (
    ("pont_connecte", "Pont connecté", "heartbeat", "online", "binary"),
    ("session_mqtt", "Session MQTT", "session", "connected", "binary"),
    ("dernier_signal_pont", "Dernier signal pont", "heartbeat", "at", "timestamp"),
    ("dernier_paquet_mqtt", "Dernier paquet MQTT", "session", "last_packet_at", "timestamp"),
    ("derniere_telemetrie", "Dernière télémétrie", "telemetry", "last_telemetry_at", "timestamp"),
    ("debut_session", "Début session", "session", "connected_at", "timestamp"),
    ("keepalive", "Keepalive", "session", "keepalive_seconds", "duration"),
    ("derniere_deconnexion", "Dernière déconnexion", "statistics", "last_disconnect_at", "timestamp"),
    ("motif_deconnexion", "Motif déconnexion", "statistics", "last_disconnect_reason", "text"),
    ("derniere_reconnexion", "Dernière reconnexion", "statistics", "last_reconnect_at", "timestamp"),
    ("duree_derniere_coupure", "Durée dernière coupure", "statistics", "last_downtime_seconds", "duration"),
    ("deconnexions", "Déconnexions", "statistics", "disconnections", "count"),
    ("reconnexions", "Reconnexions", "statistics", "reconnections", "count"),
    ("timeouts_keepalive", "Timeouts keepalive", "statistics", "keepalive_timeouts", "count"),
    ("timeouts_telemetrie", "Timeouts télémétrie", "statistics", "telemetry_timeouts", "count"),
    ("reconnexions_mosquitto", "Reconnexions Mosquitto", "statistics", "broker_reconnections", "count"),
)
REASONS = {"keepalive_timeout", "telemetry_timeout", "client_disconnect", "connection_closed",
           "connection_reset", "tls_error", "protocol_error", "session_replaced",
           "bridge_shutdown", "send_timeout", "unknown"}


MAX_CLOSURES = 10


def valid_closure(row):
    # Only republish known metadata, even after a damaged or edited save file.
    counts = {"session_id", "ping_count", "publish_count"}
    optional = {"last_publish_id", "last_publish_bytes"}
    times = {"last_ping_age_s", "last_publish_age_s", "last_puback_duration_ms"}
    choices = {"reason": REASONS, "last_puback": (None, "failed", "write_ok"),
               "last_rx": ("CONNECT", "SUBSCRIBE", "PUBLISH", "PINGREQ", "PUBACK", "DISCONNECT"),
               "last_tx": (None, "CONNACK", "SUBACK", "PUBLISH", "PINGRESP", "PUBACK")}
    if not isinstance(row, dict) or row.keys() != (
            counts | optional | times | set(choices) | {"at", "session_duration_seconds", "tcp"}):
        return False

    def integer(n):
        return type(n) is int and 0 <= n < 2**63

    def duration(n):
        return type(n) in (float, int) and 0 <= n < 1e15

    tcp = row["tcp"]
    return (isinstance(row["at"], str) and len(row["at"]) == 29
            and datetime.fromisoformat(row["at"]).tzinfo is not None
            and all(integer(row[k]) for k in counts)
            and all(row[k] is None or integer(row[k]) for k in optional)
            and all(row[k] is None or duration(row[k]) for k in times)
            and duration(row["session_duration_seconds"])
            and all(row[k] in values for k, values in choices.items())
            and (tcp is None or (isinstance(tcp, dict)
                 and tcp.keys() == {"unacked", "rtt_us", "total_retrans"}
                 and all(integer(n) for n in tcp.values()))))


def discover(client, prefix, discovery, device, interval, enabled):
    base = device["identifiers"][0]
    root = prefix + "/diagnostics/"
    for key, name, topic, field, kind in ENTITIES:
        domain = "binary_sensor" if kind == "binary" else "sensor"
        path = f"{discovery}/{domain}/{base}/diag_{key}/config"
        if not enabled:
            client.publish(path, "", qos=1, retain=True)
            continue
        cfg = dict(name=name, unique_id=f"{base}_diag_{key}", device=device,
                   entity_category="diagnostic", state_topic=root + topic,
                   value_template="{{ value_json." + field + " }}")
        if topic in ("heartbeat", "session"):
            cfg.update(availability_topic=root + "availability", expire_after=interval * 3)
        if kind == "binary":
            cfg.update(device_class="connectivity",
                       value_template="{{ 'ON' if value_json." + field + " else 'OFF' }}")
        elif kind == "timestamp":
            cfg.update(device_class="timestamp")
        elif kind == "duration":
            cfg.update(device_class="duration", unit_of_measurement="s")
        elif kind == "count":
            cfg.update(state_class="total_increasing")
        if field == "connected":
            cfg.update(json_attributes_topic=root + topic,
                       json_attributes_template=(
                           "{{ dict(ping_count=value_json.get('ping_count'), "
                           "publish_count=value_json.get('publish_count'), "
                           "mode_command=value_json.get('mode_command'), tcp=value_json.get('tcp'), "
                           "last_ping_at=value_json.get('last_ping_at')) | to_json }}"))
        if field == "disconnections":
            cfg.update(json_attributes_topic=root + topic,
                       json_attributes_template=(
                           "{{ dict(value_json.windows, "
                           "last_session_duration_seconds=value_json.get('last_session_duration_seconds'), "
                           "recent_closures=value_json.get('recent_closures', []), "
                           "disconnect_reasons=value_json.get('disconnect_reasons')) | to_json }}"))
        client.publish(path, json.dumps(cfg), qos=1, retain=True)


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Diagnostics:
    def __init__(self, path, interval, version, log):
        self.path, self.interval, self.version, self.log = path, interval, version, log
        self.lock = threading.RLock()
        self.owner = self.down_since = None
        self.mode_deadline = None
        self.session = {"connected": False, "connected_at": None, "last_packet_at": None,
                        "keepalive_seconds": None}
        self.events = deque(maxlen=64)
        self.seen_broker = self.dirty = self.stopped = False
        self.retry_save = 0
        self.next_tick = 0
        self.pending = set()
        self.data = {field: 0 if kind == "count" else None
                     for _, _, topic, field, kind in ENTITIES if topic in ("statistics", "telemetry")}
        self.data.update(history=[], recent_closures=[], since=utc(), last_session_duration_seconds=None,
                         disconnect_reasons=dict.fromkeys(sorted(REASONS | {"legacy"}), 0))
        try:
            saved = json.loads(path.read_text())
            self.validate(saved)
            self.data = saved
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, OverflowError, RecursionError):
            log("Diagnostics: unreadable statistics, starting new counters")

    def validate(self, saved):
        if not isinstance(saved, dict):
            raise ValueError
        # No packet context can be reconstructed for pre-1.2.2 closures.
        saved.setdefault("recent_closures", [])
        # 1.2.0 only distinguished watchdog counts. Never infer earlier causes.
        if saved.keys() == self.data.keys() - {"last_session_duration_seconds", "disconnect_reasons"}:
            counts = self.data["disconnect_reasons"].copy()
            counts["keepalive_timeout"] = saved["keepalive_timeouts"]
            counts["telemetry_timeout"] = saved["telemetry_timeouts"]
            counts["legacy"] = saved["disconnections"] - sum(counts.values())
            saved.update(last_session_duration_seconds=None, disconnect_reasons=counts)
        if saved.keys() != self.data.keys():
            raise ValueError
        for key, value in saved.items():
            if key == "recent_closures":
                try:
                    valid = (isinstance(value, list) and len(value) <= MAX_CLOSURES
                             and all(valid_closure(row) for row in value))
                except (TypeError, ValueError, OverflowError):
                    valid = False
                if not valid:
                    self.log("Diagnostics: invalid closure history, keeping counters")
                    saved[key] = []
            elif key == "history":
                if (not isinstance(value, list) or len(value) > 1024 or
                        any(type(t) not in (int, float) or not 0 <= t < 1e12 for t in value)):
                    raise ValueError
            elif key == "last_disconnect_reason":
                if value is not None and value not in REASONS:
                    raise ValueError
            elif key.endswith("_at") or key == "since":
                if value is not None or key == "since":
                    if datetime.fromisoformat(value).tzinfo is None:
                        raise ValueError
            elif key == "disconnect_reasons":
                if (not isinstance(value, dict) or value.keys() != self.data[key].keys()
                        or any(type(n) is not int or n < 0 for n in value.values())
                        or sum(value.values()) != saved["disconnections"]
                        or value["keepalive_timeout"] != saved["keepalive_timeouts"]
                        or value["telemetry_timeout"] != saved["telemetry_timeouts"]):
                    raise ValueError
            elif key in ("last_downtime_seconds", "last_session_duration_seconds"):
                if value is not None and (type(value) not in (int, float) or
                                          not math.isfinite(value) or value < 0):
                    raise ValueError
            elif type(value) is not int or value < 0:
                raise ValueError

    def broker_connected(self):
        with self.lock:
            if self.seen_broker:
                self.data["broker_reconnections"] += 1
            self.seen_broker = self.dirty = True
            self.refresh()

    def refresh(self):
        with self.lock:
            self.next_tick = 0
            self.pending.update(("statistics", "telemetry", "session"))

    def connected(self, session):
        with self.lock:
            if self.stopped:
                return
            if self.owner is not None:
                self.closed(self.owner, "session_replaced")
            now = utc()
            event = "connected"
            if self.down_since is not None:
                self.data["reconnections"] += 1
                self.data.update(last_reconnect_at=now,
                                 last_downtime_seconds=round(time.monotonic() - self.down_since, 3))
                self.down_since = None
                self.dirty = True
                self.pending.add("statistics")
                event = "reconnected"
            self.mode_deadline = None
            self.owner = session
            self.session = dict(connected=True, session_id=session.sid, connected_at=now,
                                last_packet_at=now, last_packet_type="CONNECT",
                                ping_count=0, publish_count=0, last_ping_at=None,
                                keepalive_seconds=session.keepalive,
                                keepalive_timeout_seconds=session.keepalive_limit)
            self.events.append(dict(event=event, at=now, session_id=session.sid))
            self.pending.add("session")

    def transport(self, session, tcp):
        with self.lock:
            if session is self.owner:
                self.session["tcp"] = tcp
                self.pending.add("session")

    def mode_sent(self, session, payload):
        # Record only the four selectable targets after the worker wrote the frame.
        try:
            request = json.loads(payload)
            mode = request["params"][0]
            if request["method"] != "changeMode" or not isinstance(mode, str):
                return
        except (ValueError, TypeError, IndexError, KeyError, RecursionError):
            return
        if mode.startswith("W") and len(mode) == 31 and not mode.startswith("W0001"):
            mode = "W"
        if mode not in ("V", "W", "X", "Y"):
            return
        with self.lock:
            if session is self.owner:
                self.mode_deadline = time.monotonic() + 900
                self.session["mode_command"] = dict(target=mode, sent_at=utc(), status="pending")
                self.pending.add("session")

    def expire_mode(self, tick):
        if self.mode_deadline is not None and tick >= self.mode_deadline:
            self.session["mode_command"] = dict(self.session["mode_command"], status="unconfirmed")
            self.mode_deadline = None
            self.pending.add("session")

    def mode_seen(self, session, mode):
        with self.lock:
            if session is not self.owner:
                return
            self.expire_mode(time.monotonic())
            if self.mode_deadline is not None:
                item = self.session["mode_command"]
                match = mode == item["target"]
                self.session["mode_command"] = dict(item, observed=mode, observed_at=utc(),
                                                    status="observed" if match else "pending")
                if match:
                    self.mode_deadline = None
                self.pending.add("session")

    def packet(self, session, kind, measurement):
        with self.lock:
            if self.owner is not session:
                return
            now = utc()
            self.session.update(last_packet_at=now, last_packet_type=kind,
                                ping_count=session.ping_count, publish_count=session.publish_count)
            if kind == "PINGREQ":
                self.session["last_ping_at"] = now
            self.pending.add("session")
            if measurement:
                self.data["last_telemetry_at"] = now
                self.dirty = True
                self.pending.add("telemetry")

    def closed(self, session, reason):
        with self.lock:
            if session is None or self.owner is not session:
                return
            self.owner = None
            reason = reason.split(":")[0]
            reason = {"peer_closed": "connection_closed", "io_error": "unknown",
                      "truncated_packet": "protocol_error", "packet_timeout": "protocol_error"}.get(reason, reason)
            if reason not in REASONS:
                reason = "unknown"
            now = utc()
            self.down_since = time.monotonic()
            duration = round(self.down_since - session.connected_at, 3)
            # Replace the nested mapping so an in-flight flush remains consistent.
            counts = self.data["disconnect_reasons"].copy()
            counts[reason] += 1
            self.data.update(last_disconnect_at=now, last_disconnect_reason=reason,
                             last_session_duration_seconds=duration, disconnect_reasons=counts)
            self.data["disconnections"] += 1
            if reason in ("keepalive_timeout", "telemetry_timeout"):
                self.data[reason + "s"] += 1
                self.data["history"] = (self.data["history"] + [time.time()])[-1024:]
            self.mode_deadline = None
            self.session = dict(connected=False, connected_at=None, last_packet_at=None,
                                keepalive_seconds=None)
            closure = dict(at=now, reason=reason, session_id=session.sid,
                           session_duration_seconds=duration, **session.close_context(self.down_since))
            self.data["recent_closures"] = ([closure] + self.data["recent_closures"])[:MAX_CLOSURES]
            self.events.append(dict(event="disconnected", **closure))
            self.dirty = True
            self.pending.update(("session", "statistics"))

    def shutdown(self):
        with self.lock:
            self.stopped = True
            self.closed(self.owner, "bridge_shutdown")

    def flush(self, bridge):
        # No disk or MQTT I/O under the worker lock.
        with self.lock:
            tick = time.monotonic()
            self.expire_mode(tick)
            if tick >= self.next_tick and not self.stopped:
                self.next_tick = tick + self.interval
                self.pending.update(("heartbeat", "session", "statistics"))
            if self.retry_save and (tick >= self.retry_save or self.stopped):
                self.dirty = True
            if not (self.pending or self.dirty or self.events):
                return
            save, self.dirty = self.dirty, False
            pending, self.pending = self.pending, set()
            snapshot, session = self.data.copy(), self.session.copy()
            events = list(self.events)
            self.events.clear()
            healthy = self.owner is None or tick - self.owner.progress < 30
        if save:
            try:
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(snapshot))
                os.replace(tmp, self.path)
                self.retry_save = 0
            except OSError:
                self.retry_save = tick + 60
                self.log("Diagnostics: statistics write failed, retry scheduled")
        if not bridge.client.is_connected():
            return  # reconnect schedules a full snapshot, never replay live events
        history = snapshot.pop("history")
        now = time.time()
        snapshot["windows"] = {f"watchdogs_{h}h": sum(0 <= now-t < h*3600 for t in history)
                               for h in (6, 24)}
        snapshot["windows"]["since"] = snapshot.pop("since")
        telemetry = dict(last_telemetry_at=snapshot.pop("last_telemetry_at"))

        def send(topic, values, retain=False):
            bridge.publish("diagnostics/" + topic, json.dumps(dict(schema_version=1, **values)),
                           retain=retain)

        if "heartbeat" in pending and healthy:
            bridge.publish("diagnostics/availability", "online", retain=True)
            send("heartbeat", dict(at=utc(), online=True, version=self.version))
        if "session" in pending and healthy:
            send("session", session)
        if "telemetry" in pending:
            send("telemetry", telemetry, True)
        if "statistics" in pending:
            send("statistics", snapshot, True)
        for event in events:
            send("events", event)
