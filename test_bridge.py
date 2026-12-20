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
}):
    spec = importlib.util.spec_from_file_location(
        "aldes_bridge_test", Path(__file__).parent / "aldes_vmc_bridge/fake_iothub.py"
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
            client.subscribe.assert_called_once_with(f"{b.PREFIX}/cmd/#")
            upstream.close()


if __name__ == "__main__":
    unittest.main()
