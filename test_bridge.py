"""Offline regression tests. No real broker, hardware or network access required."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import sys

TMP = tempfile.TemporaryDirectory()
with mock.patch.dict(os.environ, {
    "DEVICE_MAC": "001122334455",
    "DEVICE_SUFFIX": "_EASYH",
    "DEVICE_ID": "",
    "CERT_DIR": TMP.name,
    "LOG_FILE": os.devnull,
    "BRIDGE_TOPIC_PREFIX": "aldes/vmc",
    "ENFORCE_KEEPALIVE": "true",
    "TELEMETRY_WATCHDOG": "true",
    "TELEMETRY_TIMEOUT_MINUTES": "30",
    "LOG_MQTT_PING": "true",
    "DIAGNOSTICS_ENABLED": "true",
    "DIAGNOSTICS_INTERVAL_SECONDS": "60",
    "LOG_MQTT_PUBACK": "false",
    "LOG_MQTT_PUBLISH_FIELDS": "false",
}):
    spec = importlib.util.spec_from_file_location(
        "aldes_vmc_bridge.aldes_bridge_test", Path(__file__).parent / "aldes_vmc_bridge/fake_iothub.py"
    )
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)


def packet(head, body=b""):
    return bytes([head]) + b.encode_remaining_length(len(body)) + body


def connect_packet(keepalive=180, cid=None):
    body = (b.encode_string("MQTT") + bytes([4, 0xC2])
            + struct.pack(">H", keepalive) + b.encode_string(cid or b.DEVICE_ID)
            + b.encode_string("test-user") + b.encode_string("synthetic-secret"))
    return packet(0x10, body)


def read_exact(sock, size):
    out = b""
    while len(out) < size:
        chunk = sock.recv(size - len(out))
        if not chunk:
            raise EOFError("connection closed")
        out += chunk
    return out


class Sessions(unittest.TestCase):
    def setUp(self):
        self.patches = [
            mock.patch.object(b, "POLL_INTERVAL", 0.02),
            mock.patch.object(b, "CONNECT_TIMEOUT", 0.3),
            mock.patch.object(b, "PACKET_TIMEOUT", 0.2),
            mock.patch.object(b, "bridge", mock.Mock()),
            mock.patch.object(b, "log", mock.Mock()),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.connections = []

    def tearDown(self):
        for client, worker in self.connections:
            client.close()
            worker.join(2)
            self.assertFalse(worker.is_alive())
        self.assertFalse(b.sessions)

    def start(self, keepalive=180, cid=None, connect=True, tls=False):
        server, client = socket.socketpair()
        client.settimeout(3)
        if tls:
            b.gen_cert()
            srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv.load_cert_chain(str(b.CERT_FILE), str(b.KEY_FILE))
            cli = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            cli.check_hostname = False
            cli.verify_mode = ssl.CERT_NONE  # Only the in-process self-signed test peer.
            slots = threading.BoundedSemaphore(1)
            slots.acquire()
            worker = threading.Thread(target=b.serve_client,
                                      args=(srv, server, ("test", 0), slots), daemon=True)
            worker.start()
            client = cli.wrap_socket(client, server_hostname=b.SERVER_CN)
        else:
            worker = threading.Thread(target=b.handle_client, args=(server, ("test", 0)), daemon=True)
            worker.start()
        self.connections.append((client, worker))
        if connect:
            client.sendall(connect_packet(keepalive, cid))
            self.assertEqual(read_exact(client, 4), b"\x20\x02\x00\x00")
        return client, worker

    def ping(self, client):
        client.sendall(b"\xc0\x00")
        self.assertEqual(read_exact(client, 2), b"\xd0\x00")

    def publish(self, client, data, topic=None):
        client.sendall(packet(0x32, b.encode_string(topic or b.BOX_EVENTS_TOPIC)
                              + b"\x00\x07" + data))
        self.assertEqual(read_exact(client, 4), b"\x40\x02\x00\x07")

    def wait_closed(self, client, worker, reason):
        self.assertEqual(client.recv(1), b"")
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertIn(f"reason={reason}", str(b.log.call_args_list))

    def test_tls_ping_publish_discovery_payload(self):
        client, _ = self.start(tls=True)
        client.sendall(packet(0x82, b"\x00\x09" +
                              b.encode_string(f"devices/{b.DEVICE_ID}/messages/devicebound/#") + b"\x01"))
        self.assertEqual(read_exact(client, 5), b"\x90\x03\x00\x09\x01")
        self.ping(client)
        raw = b'{"TmpCu":205,"CO2":476}'
        self.publish(client, raw)
        # PUBACK is transmitted before republishing; wait for worker to dispatch.
        client.sendall(b"\xc0\x00")
        self.assertEqual(read_exact(client, 2), b"\xd0\x00")
        b.bridge.publish.assert_any_call("raw/" + b.BOX_EVENTS_TOPIC, raw, retain=True)
        self.assertNotIn("synthetic-secret", str(b.log.call_args_list))
        self.assertNotIn("test-user", str(b.log.call_args_list))

    def test_tls_diagnostics_and_puback(self):
        diag = b.bridge.diag = b.diagnostics.Diagnostics(Path(TMP.name)/"tls.json", 60, b.VERSION, b.log)
        with mock.patch.object(b, "LOG_MQTT_PUBACK", True):
            client, worker = self.start(tls=True)
            self.ping(client)
            self.assertIsNone(diag.data["last_telemetry_at"])
            self.publish(client, b'{"TmpCu":203,"private":"synthetic-secret"}')
            stamp = diag.data["last_telemetry_at"]
            self.assertIsNotNone(stamp)
            self.publish(client, b'{"CO2":null}')
            self.ping(client)
            self.assertEqual(stamp, diag.data["last_telemetry_at"])
            self.assertEqual(diag.session["last_packet_type"], "PINGREQ")
            client.sendall(packet(0xe0))
            # DISCONNECT has no reply. A TCP FIN without TLS close_notify
            # can surface as BrokenPipeError on a subsequent OpenSSL read.
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertFalse(diag.session["connected"])
            self.assertIn("reason=client_disconnect", str(b.log.call_args_list))
            self.assertEqual(diag.data["last_disconnect_reason"], "client_disconnect")
            logs = str(b.log.call_args_list)
            self.assertIn("PUBACK id=7 write_ok", logs)
            row, = diag.data["recent_closures"]
            self.assertEqual((row["ping_count"], row["publish_count"]), (2, 2))
            self.assertEqual(row["last_rx"], "DISCONNECT")
            self.assertEqual(row["last_tx"], "PINGRESP")
            self.assertEqual(row["last_puback"], "write_ok")
            self.assertNotIn("synthetic-secret", logs)

    def test_publish_ping_peer_closed(self):
        diag = b.bridge.diag = b.diagnostics.Diagnostics(Path(TMP.name)/"peer.json", 60, b.VERSION, b.log)
        with mock.patch.object(b, "LOG_MQTT_PUBACK", True):
            client, worker = self.start()
            self.publish(client, b'{"CO2":0}'.ljust(120))
            self.ping(client)
            client.shutdown(socket.SHUT_WR)
            self.wait_closed(client, worker, "peer_closed")
        logs = str(b.log.call_args_list)
        self.assertIn("last_rx=PINGREQ last_tx=PINGRESP", logs)
        self.assertIn("last_publish_bytes=120 last_publish_id=7 last_puback=write_ok", logs)
        self.assertRegex(logs, r"last_puback_duration_ms=\d+\.\d{2}")
        self.assertNotIn("fields=", logs)
        self.assertEqual(diag.data["disconnect_reasons"]["connection_closed"], 1)
        self.assertEqual(diag.data["history"], [])

    def test_fields_without_ack_logs(self):
        with mock.patch.object(b, "LOG_MQTT_PUBLISH_FIELDS", True):
            client, worker = self.start(tls=True)
            data = b'{"private-key":"hidden","productid":"001122334455_EASYH","CO2":null,"TmpCu":0}'
            self.publish(client, data)
            self.publish(client, b'{"CO2":null}')
            self.publish(client, b'['*2000)
            self.publish(client, b'[]')
            self.publish(client, data, "unrelated")
            self.ping(client)
            client.sendall(packet(0xe0))
            worker.join(2)
        logs = str(b.log.call_args_list)
        self.assertIn("fields=CO2,TmpCu,productid other_fields=1 measurement=1", logs)
        self.assertIn("fields=CO2 other_fields=0 measurement=0", logs)
        for marker in ("invalid_json", "non_object", "other_topic"):
            self.assertIn(marker, logs)
        for sensitive in ("private-key", "hidden", "TX PUBACK"):
            self.assertNotIn(sensitive, logs)
        b.bridge.publish.assert_any_call("raw/" + b.BOX_EVENTS_TOPIC, data, retain=True)

    def test_silent_client_keepalive_and_reconnect(self):
        client, worker = self.start(keepalive=1)
        self.wait_closed(client, worker, "keepalive_timeout")
        fresh, _ = self.start()
        self.ping(fresh)

    def test_ping_does_not_refresh_telemetry(self):
        with mock.patch.object(b, "TELEMETRY_TIMEOUT", 0.35):
            client, worker = self.start()
            for _ in range(3):
                self.ping(client)
                time.sleep(0.06)
            self.publish(client, b'{"Vers_UC":53}')
            self.wait_closed(client, worker, "telemetry_timeout")

    def test_measurement_refreshes_telemetry(self):
        with mock.patch.object(b, "TELEMETRY_TIMEOUT", 0.45):
            client, _ = self.start()
            time.sleep(0.25)
            self.publish(client, b'{"TmpCu":201}')
            time.sleep(0.25)
            self.ping(client)  # Beyond initial timeout but within refreshed timeout.

    def test_keepalive_zero_does_not_disable_telemetry(self):
        with mock.patch.object(b, "TELEMETRY_TIMEOUT", 0.12):
            client, worker = self.start(keepalive=0)
            self.wait_closed(client, worker, "telemetry_timeout")

    def test_keepalive_correctly_extended_by_pings(self):
        client, _ = self.start(keepalive=1)
        for _ in range(4):
            time.sleep(0.45)
            self.ping(client)

    def test_incomplete_packet_times_out(self):
        client, worker = self.start()
        client.sendall(b"\x30\x7f\x00")
        self.wait_closed(client, worker, "packet_timeout")

    def test_connect_timeout(self):
        client, worker = self.start(connect=False)
        self.wait_closed(client, worker, "connect_timeout")

    def test_oversize_packet_rejected(self):
        client, worker = self.start()
        client.sendall(b"\x30\x80\x80\x05")
        self.wait_closed(client, worker, "protocol_error: packet exceeds maximum size")

    def test_invalid_client_id(self):
        client, worker = self.start(connect=False)
        client.sendall(connect_packet(cid="unexpected-device"))
        self.assertEqual(read_exact(client, 4), b"\x20\x02\x00\x02")
        self.wait_closed(client, worker, "unexpected_client_id")

    def test_duplicate_session_does_not_unregister_replacement(self):
        old_client, old_worker = self.start()
        new_client, _ = self.start()
        self.wait_closed(old_client, old_worker, "superseded_session")
        self.assertTrue(b.send_publish_to_box(b.DEVICE_ID, b.CMD_TOPIC, b"test"))
        head, length = read_exact(new_client, 2)
        self.assertEqual(head, 0x32)
        body = read_exact(new_client, length)
        topic, off = b.parse_string(body, 0)
        self.assertEqual(topic, b.CMD_TOPIC)
        self.assertEqual(body[off + 2:], b"test")
        self.ping(new_client)

    def test_stale_command_not_sent(self):
        client, _ = self.start()
        with b.sessions_lock:
            session = b.sessions[b.DEVICE_ID]
        session.commands.put_nowait((time.monotonic() - 60, b.CMD_TOPIC, b"old", 1))
        self.ping(client)
        self.ping(client)
        self.assertIn("stale queued command dropped", str(b.log.call_args_list))


class Compatibility(unittest.TestCase):
    def test_linux_tcp_info(self):
        sock = mock.Mock()
        raw = bytearray(104)
        for offset, value in ((24, 2), (68, 12000), (100, 5)):
            struct.pack_into("=I", raw, offset, value)
        sock.getsockopt.return_value = bytes(raw)
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(
                socket, "TCP_INFO", 11, create=True):
            self.assertEqual(b.tcp_snapshot(sock), dict(unacked=2, rtt_us=12000, total_retrans=5))
            sock.getsockopt.assert_called_once_with(socket.IPPROTO_TCP, 11, 104)
            sock.getsockopt.return_value = bytes(raw[:-1])
            self.assertIsNone(b.tcp_snapshot(sock))
            sock.getsockopt.side_effect = OSError("unavailable")
            self.assertIsNone(b.tcp_snapshot(sock))
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertIsNone(b.tcp_snapshot(sock))

    def test_publish_fields_option(self):
        from aldes_vmc_bridge import run
        path = Path(TMP.name) / "options.json"
        options = dict(device_mac="001122334455", mqtt_host="test")
        with mock.patch.dict(os.environ), mock.patch.object(run, "OPTIONS_FILE", path), \
                mock.patch.object(run.signal, "signal"), mock.patch.object(run.runpy, "run_path"), \
                mock.patch("builtins.print"):
            for value in (None, True, False):
                if value is not None:
                    options["log_mqtt_publish_fields"] = value
                path.write_text(json.dumps(options))
                run.main()
                self.assertEqual(os.environ["LOG_MQTT_PUBLISH_FIELDS"], str(bool(value)).lower())
            options["log_mqtt_publish_fields"] = "true"
            path.write_text(json.dumps(options))
            with self.assertRaises(SystemExit):
                run.main()

    def test_measurement_classification(self):
        for payload in (b'{}', b'{"week_planning":" "}', b'{"CO2":null}', b'not-json'):
            self.assertFalse(b.is_measurement(b.BOX_EVENTS_TOPIC, payload))
        self.assertTrue(b.is_measurement(b.BOX_EVENTS_TOPIC, b'{"CO2":0}'))
        self.assertFalse(b.is_measurement("other/topic", b'{"CO2":476}'))

    def test_config_discovery_unchanged(self):
        client = mock.Mock()
        with mock.patch.object(b, "log"):
            b.publish_ha_discovery(client)
        configs = [(call.args[0], json.loads(call.args[1])) for call in client.publish.call_args_list
                   if call.args[1]]
        counts = {kind: sum(f"/{kind}/" in topic for topic, _ in configs)
                  for kind in ("sensor", "select", "button")}
        self.assertEqual(counts, {"sensor": 13, "select": 1, "button": 4})
        self.assertTrue(all(cfg["unique_id"].startswith("aldes_vmc_001122334455_")
                            for _, cfg in configs))
        select = next(cfg for topic, cfg in configs if "/select/" in topic)
        self.assertEqual(select["options"], ["Holiday", "Daily", "Guest", "Boost"])

    def test_upstream_async_and_retained_commands(self):
        paho = types.ModuleType("paho")
        mqtt = types.ModuleType("paho.mqtt")
        client_module = types.ModuleType("paho.mqtt.client")
        paho.mqtt = mqtt
        mqtt.client = client_module
        client_module.Client = mock.Mock()
        with mock.patch.dict(sys.modules, {"paho": paho, "paho.mqtt": mqtt,
                                           "paho.mqtt.client": client_module}), mock.patch.object(b, "log"):
            upstream = b.UpstreamBridge()
            client = upstream.client
            client.connect_async.assert_called_once()
            client.loop_start.assert_called_once()
            client.reconnect_delay_set.assert_called_once_with(min_delay=1, max_delay=60)
            cb = mock.Mock()
            upstream.cmd_callbacks.append(cb)
            upstream._on_message(client, None, types.SimpleNamespace(retain=True, topic="test", payload=b"x"))
            cb.assert_not_called()
            upstream._on_message(client, None, types.SimpleNamespace(retain=False, topic="test", payload=b"x"))
            cb.assert_called_once_with("test", b"x")
            client.is_connected.return_value = False
            self.assertFalse(upstream.publish("raw/test", b"x"))
            client.publish.assert_not_called()
            upstream._on_connect(client, None, {}, 5)
            client.subscribe.assert_not_called()
            upstream._on_connect(client, None, {}, 0)
            client.subscribe.assert_any_call(f"{b.PREFIX}/cmd/#")
            client.will_set.assert_called_once_with("aldes/vmc/diagnostics/availability",
                                                    "offline", qos=1, retain=True)
            client.subscribe.assert_any_call("homeassistant/status")
            upstream.diag.next_tick = 99999
            upstream._on_message(client, None, types.SimpleNamespace(
                topic="homeassistant/status", payload=b"online", retain=False))
            self.assertEqual(upstream.diag.next_tick, 0)
            self.assertEqual(cb.call_count, 1)
            client.is_connected.return_value = True
            upstream.close()
            client.publish.assert_any_call("aldes/vmc/diagnostics/availability", "offline",
                                           qos=1, retain=True)
            with mock.patch.object(b, "DIAGNOSTICS_ENABLED", False):
                disabled = b.UpstreamBridge()
                self.assertIsNone(disabled.diag)
                disabled.close()


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "diagnostics.json"
        self.bridge = mock.Mock()
        self.diag = self.bridge.diag = self.load()
        patch = mock.patch.object(b, "bridge", self.bridge)
        patch.start()
        self.addCleanup(patch.stop)
        self.session = self.connect()

    def load(self):
        return b.diagnostics.Diagnostics(self.path, 60, b.VERSION, mock.Mock())

    def connect(self):
        session = b.Session(mock.Mock(), "test")
        session.register(b.DEVICE_ID, 180)
        self.addCleanup(session.close)
        return session

    def last(self, topic):
        calls = self.bridge.publish.call_args_list
        return json.loads([c.args[1] for c in calls if c.args[0] == "diagnostics/" + topic][-1])

    def test_discovery_field_contract(self):
        client = mock.Mock()
        b.publish_ha_discovery(client)
        configs = [json.loads(c.args[1]) for c in client.publish.call_args_list if c.args[1]]
        fields = {cfg["state_topic"]: cfg for cfg in configs if "json_attributes_topic" in cfg}
        self.assertEqual(set(fields), {f"{b.PREFIX}/fields/{key}" for _, _, key, _ in b.SENSORS})
        for topic, cfg in fields.items():
            self.assertEqual(cfg["json_attributes_topic"], topic)
            self.assertIn("received_at", cfg["json_attributes_template"])

    def test_invalid_mode_and_replaced_session(self):
        for payload in [b"{}", b"null", b"[]", b"invalid", b._macro_payload("override_on").encode()]:
            self.diag.mode_sent(self.session, payload)
        self.assertNotIn("mode_command", self.diag.session)
        new = self.connect()
        self.diag.mode_sent(new, b._macro_payload("Daily").encode())
        self.diag.mode_seen(self.session, "V")
        self.assertEqual(self.diag.session["mode_command"]["status"], "pending")

    def test_partial_and_replay(self):
        def receive(payload, flags=0):
            body = b.encode_string(b.BOX_EVENTS_TOPIC) + json.dumps(payload).encode()
            b.handle_packet(self.session, b.PUBLISH, flags, body)
        receive({"CO2": 562, "HrCu": None, "TmpCu": "bad", "VarHR": False})
        receive({"TmpCu": 177})
        stamp = self.session.last_telemetry
        receive({"CO2": 650}, 1)
        b.handle_packet(self.session, b.PUBLISH, 10, b.encode_string(b.BOX_EVENTS_TOPIC) + b'\x00\x01{"CO2":650}')
        receive({"productid": "other", "CO2": 650})
        receive({"HrCu": "NaN"})
        self.assertEqual(self.session.last_telemetry, stamp)
        calls = self.bridge.publish.call_args_list
        fields = [c for c in calls if c.args[0].startswith("fields/")]
        self.assertEqual([c.args[0] for c in fields], ["fields/CO2", "fields/TmpCu"])
        self.assertTrue(all(c.kwargs["retain"] and json.loads(c.args[1])["received_at"] for c in fields))
        self.assertEqual(len([c for c in calls if c.args[0].startswith("raw/")]), 6)

    def test_mode_written_then_observed(self):
        self.session.queue_command("test", b._macro_payload("Boost").encode(), 1)
        self.assertNotIn("mode_command", self.diag.session)
        self.session.drain_commands()
        def mode(value, flags):
            body = b.encode_string(b.BOX_EVENTS_TOPIC) + json.dumps({"ConVe":value}).encode()
            b.handle_packet(self.session, b.PUBLISH, flags, body)
        mode("Y", 1)
        mode("V", 0)
        self.assertEqual(self.diag.session["mode_command"]["status"], "pending")
        mode("Y", 0)
        self.assertEqual(self.diag.session["mode_command"]["status"], "observed")

    def test_mode_expiration(self):
        self.diag.mode_sent(self.session, b._macro_payload("Holiday").encode())
        self.assertEqual(self.diag.session["mode_command"]["target"], "W")
        self.diag.expire_mode(self.diag.mode_deadline)
        self.diag.mode_seen(self.session, "W")
        self.assertEqual(self.diag.session["mode_command"]["status"], "unconfirmed")
        self.connect()
        self.assertNotIn("mode_command", self.diag.session)

    def test_discovery_and_cleanup(self):
        client = mock.Mock()
        args = (client, b.PREFIX, b.HA_DISCO_PREFIX, b.DEVICE_BLOCK, 60)
        b.diagnostics.discover(*args, True)
        calls = client.publish.call_args_list
        self.assertEqual(len(calls), 16)
        self.assertEqual(sum("/binary_sensor/" in c.args[0] for c in calls), 2)
        configs = [json.loads(c.args[1]) for c in calls]
        self.assertEqual(len({c["unique_id"] for c in configs}), 16)
        self.assertTrue(all(c["device"] == b.DEVICE_BLOCK and c["entity_category"] == "diagnostic"
                            for c in configs))
        client.reset_mock()
        b.diagnostics.discover(*args, False)
        self.assertEqual([c.args[0] for c in calls], [c.args[0] for c in client.publish.call_args_list])
        self.assertTrue(all(c.args[1] == "" and c.kwargs["retain"] for c in client.publish.call_args_list))

    def test_replacement_ignores_late_packets_and_close(self):
        new = self.connect()
        self.session.mark_packet("PUBLISH", True)
        self.session.close()
        self.assertIs(self.diag.owner, new)
        self.assertIsNone(self.diag.data["last_telemetry_at"])
        self.assertEqual(self.diag.data["disconnections"], 1)
        self.assertEqual(self.diag.data["reconnections"], 1)
        self.assertEqual(self.diag.data["last_disconnect_reason"], "session_replaced")

    def test_watchdogs_and_restart(self):
        self.session.mark_packet("PUBLISH", True)
        self.session.request_stop("keepalive_timeout")
        self.session.close()
        new = self.connect()
        new.request_stop("telemetry_timeout")
        new.close()
        self.diag.flush(self.bridge)
        restored = self.load()
        self.assertEqual(restored.data, self.diag.data)
        self.assertFalse(restored.session["connected"])
        self.assertEqual(restored.data["keepalive_timeouts"], 1)
        self.assertEqual(restored.data["telemetry_timeouts"], 1)
        self.assertEqual(restored.data["reconnections"], 1)
        self.assertFalse(self.path.with_suffix(".tmp").exists())

    def test_session_duration_and_reasons(self):
        start = self.session.connected_at
        self.session.request_stop("connection_reset")
        with mock.patch.object(time, "monotonic", return_value=start+10759.573):
            self.session.close()
        self.diag.flush(self.bridge)
        self.assertEqual(self.last("events")["session_duration_seconds"], 10759.573)
        stats = self.last("statistics")
        self.assertEqual(stats["last_session_duration_seconds"], 10759.573)
        self.assertIsNone(stats["last_downtime_seconds"])
        self.assertEqual(stats["disconnect_reasons"]["connection_reset"], 1)
        self.assertEqual(self.load().data, self.diag.data)
        self.connect()
        self.connect()
        self.diag.shutdown()
        counts = self.diag.data["disconnect_reasons"]
        self.assertEqual(counts["session_replaced"], 1)
        self.assertEqual(counts["bridge_shutdown"], 1)
        self.assertEqual(sum(counts.values()), 3)

    def test_watchdog_context_without_verbose_logs(self):
        session = self.session
        start = session.connected_at
        payload = b'{"CO2":500,"private":"synthetic-secret"}'.ljust(282)
        body = b.encode_string(b.BOX_EVENTS_TOPIC) + b"\x00\x9d" + payload
        tcp = dict(unacked=1, total_retrans=3, rtt_us=405)
        with mock.patch.object(time, "monotonic", return_value=start+59) as clock, \
                mock.patch.object(b, "tcp_snapshot", return_value=tcp) as read_tcp, \
                mock.patch.object(b, "log"):
            b.handle_packet(session, b.PINGREQ, 0, b"")
            clock.return_value += 23.101
            b.handle_packet(session, b.PUBLISH, 2, body)
            self.diag.flush(self.bridge)
            live = self.last("session")
            self.assertEqual((live["ping_count"], live["publish_count"]), (1, 1))
            self.assertIsNotNone(live["last_ping_at"])
            clock.return_value += 270.284
            with self.assertRaisesRegex(b.SessionClosed, "keepalive_timeout"):
                session.check_deadlines()
            session.request_stop("keepalive_timeout")
            session.close()
            self.assertEqual(live["tcp"], tcp)
            self.assertEqual(read_tcp.call_args_list, [mock.call(session.sock)] * 3)
            self.diag.flush(self.bridge)
        row = self.last("statistics")["recent_closures"][0]
        self.assertEqual(row["last_ping_age_s"], 293.385)
        self.assertEqual(row["last_publish_age_s"], 270.284)
        self.assertEqual(row["last_publish_bytes"], 282)
        self.assertEqual(row["last_publish_id"], 157)
        self.assertEqual(row["last_puback"], "write_ok")
        self.assertEqual(row["last_puback_duration_ms"], 0)
        self.assertEqual(row["tcp"], tcp)
        self.assertEqual(self.last("events"), dict(row, event="disconnected", schema_version=1))
        self.assertNotIn("synthetic-secret", self.path.read_text())
        self.assertEqual(self.load().data["recent_closures"], [row])
        summary = session.close_summary(start+352.385)
        self.assertIn("last_ping_age_s=293.385 ping_count=1 publish_count=1", summary)
        self.assertIn("tcp_unacked=1 tcp_total_retrans=3 tcp_rtt_us=405", summary)

    def test_session_counts_and_replacement(self):
        self.session.mark_packet("PINGREQ")
        self.session.mark_packet("PINGREQ")
        self.session.mark_packet("PUBLISH")
        new = self.connect()
        self.session.close()
        self.diag.flush(self.bridge)
        row, = self.last("statistics")["recent_closures"]
        self.assertEqual((row["ping_count"], row["publish_count"]), (2, 1))
        self.assertEqual(row["reason"], "session_replaced")
        self.assertIsNone(row["tcp"])
        live = self.last("session")
        self.assertEqual((live["ping_count"], live["publish_count"]), (0, 0))
        self.assertIsNone(live["last_ping_at"])
        new.close()
        row = self.diag.data["recent_closures"][0]
        self.assertIsNone(row["last_ping_age_s"])
        self.assertIsNone(row["last_publish_age_s"])
        self.assertIsNone(row["last_puback"])

    def test_bounded_history_offline_and_restart(self):
        self.bridge.client.is_connected.return_value = False
        session = self.session
        ids = []
        for i in range(12):
            ids.insert(0, session.sid)
            session.request_stop("peer_closed")
            session.close()
            self.diag.flush(self.bridge)
            session = self.connect()
        self.bridge.publish.assert_not_called()
        restored = self.load()
        self.assertEqual(restored.data["disconnections"], 12)
        restored.broker_connected()
        self.bridge.client.is_connected.return_value = True
        restored.flush(self.bridge)
        rows = self.last("statistics")["recent_closures"]
        self.assertEqual([row["session_id"] for row in rows], ids[:10])
        self.assertFalse(any(c.args[0].endswith("events") for c in self.bridge.publish.call_args_list))

    def test_migrate_121_and_discard_invalid_context_only(self):
        self.diag.shutdown()
        old = dict(self.diag.data)
        row = old.pop("recent_closures")[0]
        self.path.write_text(json.dumps(old))
        self.assertEqual(self.load().data, dict(old, recent_closures=[]))
        for bad in [dict(row, secret="hidden"), dict(row, publish_count=-1),
                    dict(row, tcp={"private": 1}), dict(row, last_ping_age_s=float("nan"))]:
            self.path.write_text(json.dumps(dict(old, recent_closures=[bad])))
            self.assertEqual(self.load().data, dict(old, recent_closures=[]))

    def test_migrate_statistics_120(self):
        old = dict(self.diag.data, disconnections=8, keepalive_timeouts=3,
                   telemetry_timeouts=1, history=[time.time()], reconnections=6)
        del old["disconnect_reasons"], old["last_session_duration_seconds"], old["recent_closures"]
        self.path.write_text(json.dumps(old))
        migrated = self.load()
        self.assertEqual({k: migrated.data[k] for k in old}, old)
        self.assertIsNone(migrated.data["last_session_duration_seconds"])
        counts = migrated.data["disconnect_reasons"]
        self.assertEqual(counts["legacy"], 4)
        self.assertEqual(counts["keepalive_timeout"], 3)
        self.assertEqual(counts["telemetry_timeout"], 1)
        migrated.broker_connected()
        migrated.flush(self.bridge)
        self.assertEqual(self.load().data, migrated.data)
        counts["legacy"] = -1
        self.path.write_text(json.dumps(migrated.data))
        self.assertEqual(self.load().data["disconnections"], 0)

    def test_qos_zero_clears_previous_ack(self):
        topic = b.encode_string(b.BOX_EVENTS_TOPIC)
        with mock.patch.object(b, "LOG_MQTT_PUBACK", True), mock.patch.object(b, "log"):
            b.handle_packet(self.session, b.PUBLISH, 2, topic + b"\x00\x07{}")
            b.handle_packet(self.session, b.PUBLISH, 0, topic)
        summary = self.session.close_summary(self.session.publish_at + 15.704)
        self.assertIn("last_publish_age_s=15.704 last_publish_bytes=0", summary)
        self.assertIn("last_publish_id=- last_puback=- last_puback_duration_ms=-", summary)
        self.session.close()
        row = self.diag.data["recent_closures"][0]
        self.assertIsNone(row["last_puback"])
        self.assertIsNone(row["last_puback_duration_ms"])
        self.assertEqual(row["last_publish_bytes"], 0)

    def test_window_expiry(self):
        now = time.time()
        self.diag.data["history"] = [now-86401, now-21601, now-1]
        self.diag.flush(self.bridge)
        windows = self.last("statistics")["windows"]
        self.assertEqual(windows["watchdogs_6h"], 1)
        self.assertEqual(windows["watchdogs_24h"], 2)

    def test_corrupt_file_and_write_failure(self):
        for raw in ("{", "[]", json.dumps(dict(self.diag.data, history=["broken"]))):
            self.path.write_text(raw)
            self.assertEqual(self.load().data["disconnections"], 0)
        self.diag.broker_connected()
        with mock.patch.object(os, "replace", side_effect=OSError):
            self.diag.flush(self.bridge)
        self.assertTrue(self.last("session")["connected"])
        self.diag.shutdown()
        self.diag.flush(self.bridge)
        self.assertEqual(self.load().data["last_disconnect_reason"], "bridge_shutdown")

    def test_reconnect_no_live_event_replay(self):
        self.diag.broker_connected()
        self.bridge.client.is_connected.return_value = False
        self.diag.flush(self.bridge)
        self.bridge.publish.assert_not_called()
        self.diag.broker_connected()
        self.bridge.client.is_connected.return_value = True
        self.diag.flush(self.bridge)
        self.assertEqual(self.last("statistics")["broker_reconnections"], 1)
        topics = {c.args[0].split("/")[-1]: c.kwargs["retain"]
                  for c in self.bridge.publish.call_args_list}
        self.assertEqual(topics, dict(availability=True, session=False, heartbeat=False,
                                      statistics=True, telemetry=True))

    def test_blocked_worker_no_heartbeat(self):
        self.session.progress -= 31
        self.diag.flush(self.bridge)
        self.assertFalse(any(c.args[0].endswith(("heartbeat", "session"))
                             for c in self.bridge.publish.call_args_list))

    def test_failed_connack_keeps_active_session(self):
        failed = b.Session(mock.Mock(), "test")
        failed.sock.sendall.side_effect = socket.timeout
        with self.assertRaises(b.SessionClosed):
            b.handle_connect(failed, 0, connect_packet()[2:])
        failed.close()
        self.assertIs(self.diag.owner, self.session)
        self.assertEqual(self.diag.data["disconnections"], 0)

    def test_puback_error_and_qos_zero(self):
        topic = b.encode_string(b.BOX_EVENTS_TOPIC)
        with mock.patch.object(b, "LOG_MQTT_PUBACK", True), mock.patch.object(b, "log") as log:
            b.handle_packet(self.session, b.PUBLISH, 0, topic + b"{}")
            self.session.sock.sendall.assert_not_called()
            self.session.sock.sendall.side_effect = socket.timeout
            with self.assertRaises(b.SessionClosed):
                b.handle_packet(self.session, b.PUBLISH, 10, topic + b"\x00\x07{}")
            self.assertIn("id=7 dup=1", str(log.call_args_list))
            self.assertIn("PUBACK id=7 failed=", str(log.call_args_list))
            self.assertIn("last_puback=failed", self.session.close_summary(time.monotonic()))
            self.session.request_stop("send_timeout")
            self.session.close()
            row = self.diag.data["recent_closures"][0]
            self.assertEqual(row["last_puback"], "failed")
            self.assertEqual(row["last_publish_id"], 7)


if __name__ == "__main__":
    unittest.main()
