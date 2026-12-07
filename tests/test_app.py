import base64
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime
from unittest.mock import MagicMock, patch

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import app as rg


class FakeCursor:
    def __init__(self, fetchone_seq=None, fetchall_seq=None, rowcount=1):
        self._fetchone_seq = list(fetchone_seq or [])
        self._fetchall_seq = list(fetchall_seq or [])
        self.rowcount = rowcount
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        return self.rowcount

    def fetchone(self):
        return self._fetchone_seq.pop(0) if self._fetchone_seq else None

    def fetchall(self):
        return self._fetchall_seq.pop(0) if self._fetchall_seq else []


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor
        self.committed = False
        self.closed = False

    def cursor(self):
        return self._cursor

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class RiverGuardUnitAndSecurityTests(unittest.TestCase):
    def setUp(self):
        self._tmp_dir = tempfile.TemporaryDirectory()
        self._orig_db_path = rg.db_path
        rg.db_path = os.path.join(self._tmp_dir.name, "test_river.db")

        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "DATABASE_URL", "DB_URL", "DB_HOST", "DB_PORT", "DB_ENGINE",
                "DB_USER", "DB_PASSWORD", "DB_NAME", "DB_SSL", "DB_SSL_DISABLED",
                "GATEWAY_API_KEY", "GATEWAY_ENC_SECRET", "REQUIRE_ENCRYPTED_GATEWAY",
            )
        }
        for k in self._saved_env:
            os.environ.pop(k, None)

        rg.reset_rate_limits()
        with rg._cache_lock:
            rg._telemetry_cache["rows"] = None
            rg._telemetry_cache["updated_at"] = 0.0

        rg.init_db()
        rg.app.config["TESTING"] = True
        self.client = rg.app.test_client()
        self.api_key = rg.get_gateway_api_key()

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        rg.db_path = self._orig_db_path
        rg.reset_rate_limits()
        with rg._cache_lock:
            rg._telemetry_cache["rows"] = None
            rg._telemetry_cache["updated_at"] = 0.0
        rg.init_db()
        self._tmp_dir.cleanup()

    # ------------------------------------------------------------------
    # 1. ENUM & DOMAIN LOGIC TESTS
    # ------------------------------------------------------------------
    def test_enums_and_threat_calculation(self):
        self.assertEqual(rg.ThreatMode.from_raw(1), rg.ThreatMode.SAFE)
        self.assertEqual(rg.ThreatMode.from_raw("2"), rg.ThreatMode.WARNING)
        self.assertEqual(rg.ThreatMode.from_raw(3), rg.ThreatMode.CRITICAL)
        self.assertEqual(rg.ThreatMode.from_raw("invalid"), rg.ThreatMode.SAFE)
        self.assertEqual(rg.ThreatMode.from_raw(99, default=rg.ThreatMode.WARNING), rg.ThreatMode.WARNING)

        self.assertEqual(rg.ThreatMode.from_distance(120), rg.ThreatMode.CRITICAL)
        self.assertEqual(rg.ThreatMode.from_distance(179), rg.ThreatMode.CRITICAL)
        self.assertEqual(rg.ThreatMode.from_distance(180), rg.ThreatMode.WARNING)
        self.assertEqual(rg.ThreatMode.from_distance(300), rg.ThreatMode.WARNING)
        self.assertEqual(rg.ThreatMode.from_distance(301), rg.ThreatMode.SAFE)
        self.assertEqual(rg.ThreatMode.from_distance(999), rg.ThreatMode.SAFE)

        self.assertEqual(rg.NodeStatus.from_raw("online"), rg.NodeStatus.ONLINE)
        self.assertEqual(rg.NodeStatus.from_raw("OFFLINE"), rg.NodeStatus.OFFLINE)
        self.assertEqual(rg.NodeStatus.from_raw(None), rg.NodeStatus.ONLINE)

        self.assertEqual(
            rg.compute_threat_mode([
                {"distance": 100, "status": "OFFLINE"},
                {"distance": 240, "status": "ONLINE"},
                {"distance": 350, "status": "ONLINE"},
            ]),
            rg.ThreatMode.WARNING,
        )
        self.assertEqual(
            rg.compute_threat_mode([
                {"distance": 150, "status": "ONLINE"},
                {"distance": 250, "status": "ONLINE"},
            ]),
            rg.ThreatMode.CRITICAL,
        )
        self.assertEqual(
            rg.compute_threat_mode([{"distance": 400, "status": "ONLINE"}]),
            rg.ThreatMode.SAFE,
        )

    def test_select_primary_node_and_phone_validation(self):
        nodes = [
            {"id": 1, "distance": 999, "status": "ONLINE"},
            {"id": 2, "distance": 210, "status": "ONLINE"},
            {"id": 3, "distance": 140, "status": "OFFLINE"},
        ]
        self.assertEqual(rg.select_primary_node(nodes)["id"], 2)
        self.assertEqual(rg.select_primary_node([{"id": 1, "distance": 999, "status": "ONLINE"}])["id"], 1)
        self.assertEqual(rg.select_primary_node([{"id": 2, "distance": 999, "status": "OFFLINE"}])["id"], 2)

        self.assertEqual(rg.validate_and_normalize_phone("09171234567"), "+639171234567")
        self.assertEqual(rg.validate_and_normalize_phone("+639171234567"), "+639171234567")
        self.assertIsNone(rg.validate_and_normalize_phone(None))
        self.assertIsNone(rg.validate_and_normalize_phone(""))
        self.assertIsNone(rg.validate_and_normalize_phone("0917 123 4567"))
        self.assertIsNone(rg.validate_and_normalize_phone("091712345"))
        self.assertIsNone(rg.validate_and_normalize_phone("abcdef12345"))

    # ------------------------------------------------------------------
    # 2. AES-256-CBC + HMAC-SHA256 & MITM SECURITY TESTS
    # ------------------------------------------------------------------
    def test_encryption_roundtrip_opacity_and_mitm_tampering(self):
        secret_msg = '{"mode":3,"nodes":[{"id":1,"distance":135,"battery":88,"rssi":-72,"status":"ONLINE"}]}'
        env = rg.encrypt_gateway_payload(secret_msg)
        wire_json = json.dumps(env)

        # Opacity check: MITM proxy sees ZERO plaintext keywords or sensor values
        self.assertNotIn("135", wire_json)
        self.assertNotIn("ONLINE", wire_json)
        self.assertNotIn("nodes", wire_json)
        self.assertEqual(rg.decrypt_gateway_payload(env), secret_msg)

        # MITM Test A: Flip a single byte in ciphertext -> rejected by HMAC
        tampered = dict(env)
        raw_ct = bytearray(base64.b64decode(env["data"]))
        raw_ct[0] ^= 0xFF
        tampered["data"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
        with self.assertRaises(rg.PayloadSecurityError):
            rg.decrypt_gateway_payload(tampered)

        # MITM Test B: Replay attack with stale timestamp (>300s old) -> rejected
        old_env = rg.encrypt_gateway_payload("hello", timestamp=int(time.time()) - 900)
        with self.assertRaises(rg.PayloadSecurityError):
            rg.decrypt_gateway_payload(old_env)

        # MITM Test C: Malformed / unsupported version / invalid timestamp / bad block alignment
        with self.assertRaises(rg.PayloadSecurityError):
            rg.decrypt_gateway_payload({"bad": "envelope"})
        with self.assertRaises(rg.PayloadSecurityError):
            rg.decrypt_gateway_payload({**env, "v": 2})
        with self.assertRaises(rg.PayloadSecurityError):
            rg.decrypt_gateway_payload({**env, "ts": "not-an-int"})

        # Bad ciphertext block size with valid HMAC -> rejected during AES check
        _, mac_key = rg.derive_gateway_keys()
        bad_iv = base64.b64encode(b"short").decode("ascii")
        bad_data = base64.b64encode(b"123").decode("ascii")
        bad_sig = rg.hmac.new(mac_key, f"1:0:{bad_iv}:{bad_data}".encode(), rg.hashlib.sha256).hexdigest()
        with self.assertRaises(rg.PayloadSecurityError):
            rg.decrypt_gateway_payload({"v": 1, "ts": 0, "iv": bad_iv, "data": bad_data, "sig": bad_sig})

        # Valid 16-byte IV + 16-byte corrupted ciphertext with valid HMAC -> PKCS7 unpad fails
        bad_iv2 = base64.b64encode(b"0" * 16).decode("ascii")
        bad_ct2 = base64.b64encode(b"1" * 16).decode("ascii")
        bad_sig2 = rg.hmac.new(mac_key, f"1:0:{bad_iv2}:{bad_ct2}".encode(), rg.hashlib.sha256).hexdigest()
        with self.assertRaises(rg.PayloadSecurityError):
            rg.decrypt_gateway_payload({"v": 1, "ts": 0, "iv": bad_iv2, "data": bad_ct2, "sig": bad_sig2})

    def test_security_headers_and_encrypted_gateway_endpoints(self):
        # Register a mobile number
        reg = self.client.post(
            "/api/register",
            json={"mobile_number": "09178889999", "full_name": "Juan", "privacy_consent": True},
        )
        self.assertEqual(reg.status_code, 201)

        # Verify defense-in-depth HTTP headers
        self.assertEqual(reg.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(reg.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(reg.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("max-age=31536000", reg.headers.get("Strict-Transport-Security", ""))
        self.assertIn("default-src 'self'", reg.headers.get("Content-Security-Policy", ""))
        self.assertIn("no-store", reg.headers.get("Cache-Control", ""))

        # Encrypted GET /api/get_numbers hides raw phone number completely on wire
        enc_nums = self.client.get(
            "/api/get_numbers",
            headers={"X-API-Key": self.api_key, "X-Encrypted": "1"},
        )
        self.assertEqual(enc_nums.status_code, 200)
        raw_body = enc_nums.get_data(as_text=True)
        self.assertNotIn("9178889999", raw_body)
        self.assertEqual(rg.decrypt_gateway_payload(enc_nums.get_json()), "+639178889999")

        # Encrypted POST /api/upload hides sensor payload and returns encrypted ACK
        telemetry = {"mode": 2, "nodes": [{"id": 1, "distance": 225, "battery": 91, "rssi": -74, "status": "ONLINE"}]}
        env = rg.encrypt_gateway_payload(telemetry)
        up = self.client.post(
            "/api/upload",
            json=env,
            headers={"X-API-Key": self.api_key, "X-Encrypted": "1"},
        )
        self.assertEqual(up.status_code, 200)
        ack = json.loads(rg.decrypt_gateway_payload(up.get_json()))
        self.assertEqual(ack["status"], "OK")
        self.assertEqual(ack["mode"], int(rg.ThreatMode.WARNING))

        # Tampered encrypted POST /api/upload -> 403 Forbidden
        bad_env = dict(env)
        bad_env["sig"] = "0" * 64
        tamper_res = self.client.post("/api/upload", json=bad_env, headers={"X-API-Key": self.api_key})
        self.assertEqual(tamper_res.status_code, 403)

        # Decrypted non-dict JSON -> 400; malformed decrypted JSON -> 400
        not_dict_env = rg.encrypt_gateway_payload("[1, 2, 3]")
        self.assertEqual(
            self.client.post("/api/upload", json=not_dict_env, headers={"X-API-Key": self.api_key}).status_code,
            400,
        )
        bad_json_env = rg.encrypt_gateway_payload("not-json{")
        self.assertEqual(
            self.client.post("/api/upload", json=bad_json_env, headers={"X-API-Key": self.api_key}).status_code,
            400,
        )

        # Enforce REQUIRE_ENCRYPTED_GATEWAY=true rejects plaintext on both endpoints
        os.environ["REQUIRE_ENCRYPTED_GATEWAY"] = "true"
        self.assertEqual(
            self.client.post("/api/upload", json=telemetry, headers={"X-API-Key": self.api_key}).status_code,
            400,
        )
        self.assertEqual(
            self.client.get("/api/get_numbers", headers={"X-API-Key": self.api_key}).status_code,
            400,
        )

    def test_simulated_mitm_proxy_interception(self):
        """Simulates a MITM HTTP proxy (Charles/mitmproxy/Burp) inspecting & tampering wire payloads."""
        self.client.post(
            "/api/register",
            json={"mobile_number": "09181112222", "privacy_consent": True},
        )

        # 1. Proxy captures raw response bytes of encrypted GET /api/get_numbers
        enc_resp = self.client.get(
            "/api/get_numbers",
            headers={"X-API-Key": self.api_key, "X-Encrypted": "1"},
        )
        self.assertEqual(enc_resp.status_code, 200)
        captured_response_wire = enc_resp.get_data(as_text=True)
        self.assertNotIn("09181112222", captured_response_wire)
        self.assertNotIn("9181112222", captured_response_wire)

        # 2. Proxy captures raw request bytes of encrypted POST /api/upload
        env_payload = rg.encrypt_gateway_payload(
            {"mode": 3, "nodes": [{"id": 1, "distance": 115, "battery": 85, "rssi": -65, "status": "ONLINE"}]}
        )
        captured_request_wire = json.dumps(env_payload)
        self.assertNotIn("115", captured_request_wire)
        self.assertNotIn("ONLINE", captured_request_wire)

        # 3. Proxy tampers with timestamp/ciphertext in flight -> server rejects with HTTP 403
        tampered = json.loads(captured_request_wire)
        tampered["ts"] = tampered["ts"] + 1
        res = self.client.post(
            "/api/upload",
            data=json.dumps(tampered),
            content_type="application/json",
            headers={"X-API-Key": self.api_key, "X-Encrypted": "1"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.get_json()["error"], "Payload integrity verification failed")

        # 4. Unmodified encrypted request succeeds and returns opaque encrypted ACK
        ok_res = self.client.post(
            "/api/upload",
            data=captured_request_wire,
            content_type="application/json",
            headers={"X-API-Key": self.api_key, "X-Encrypted": "1"},
        )
        self.assertEqual(ok_res.status_code, 200)
        self.assertNotIn("OK", ok_res.get_data(as_text=True))
        ack = json.loads(rg.decrypt_gateway_payload(ok_res.get_json()))
        self.assertEqual(ack["status"], "OK")

    # ------------------------------------------------------------------
    # 3. GATEWAY API AUTH & UPLOAD PAYLOAD VARIANTS
    # ------------------------------------------------------------------
    def test_gateway_auth_variants_and_upload_formats(self):
        # Missing / invalid key -> 401
        self.assertEqual(self.client.get("/api/get_numbers").status_code, 401)
        self.assertEqual(self.client.get("/api/get_numbers", headers={"X-API-Key": "wrong"}).status_code, 401)

        # Bearer token & query api_key auth work
        self.assertEqual(
            self.client.get("/api/get_numbers", headers={"Authorization": f"Bearer {self.api_key}"}).status_code,
            200,
        )
        self.assertEqual(self.client.get(f"/api/get_numbers?api_key={self.api_key}").status_code, 200)

        # Empty upload -> 400
        self.assertEqual(
            self.client.post("/api/upload", json={}, headers={"X-API-Key": self.api_key}).status_code,
            400,
        )

        # Form POST with node_id (Fin02 style)
        r_form = self.client.post(
            "/api/upload",
            data={"mode": "1", "node_id": "2", "distance": "330", "battery": "90", "rssi": "-70", "status": "ONLINE"},
            headers={"X-API-Key": self.api_key},
        )
        self.assertEqual(r_form.status_code, 200)

        # Legacy node1/node2/node3 payload via raw body (non-JSON content-type)
        r_legacy = self.client.post(
            "/api/upload",
            data=json.dumps({"node1": 280, "node2": 210, "node3": 150}),
            content_type="text/plain",
            headers={"X-API-Key": self.api_key},
        )
        self.assertEqual(r_legacy.status_code, 200)

        # GET /api/get_latest reads DB then serves cached copy
        first_latest = self.client.get("/api/get_latest")
        self.assertEqual(first_latest.status_code, 200)
        rows = first_latest.get_json()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["mode"], int(rg.ThreatMode.CRITICAL))
        self.assertEqual(rows[0]["mode_label"], "CRITICAL")

        # Cache hit path
        cached_latest = self.client.get("/api/get_latest")
        self.assertEqual(cached_latest.status_code, 200)
        self.assertEqual(cached_latest.get_json(), rows)

        # Corrupt nodes_json fallback in SQLite
        conn = rg.get_sqlite_connection()
        conn.execute(
            "INSERT INTO sensor_logs (node_id, global_mode, node1_distance, nodes_json) VALUES (1, 1, 320, '{bad')"
        )
        conn.commit()
        conn.close()
        with rg._cache_lock:
            rg._telemetry_cache["rows"] = None
        fallback_rows = self.client.get("/api/get_latest").get_json()
        self.assertEqual(fallback_rows[0]["nodes"][0]["distance"], 320)

    # ------------------------------------------------------------------
    # 4. ALL 5 DOCUMENTED USE CASES & RATE LIMITING
    # ------------------------------------------------------------------
    def test_all_five_use_cases_and_rate_limits(self):
        # UC1: View Water Monitoring
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/register").status_code, 200)
        self.assertEqual(self.client.get("/login").status_code, 200)

        # UC2: Register Mobile Number validations & success
        r_no_consent = self.client.post("/api/register", json={"mobile_number": "09171112222", "privacy_consent": False})
        self.assertEqual(r_no_consent.status_code, 400)

        r_bad_phone = self.client.post("/api/register", json={"mobile_number": "0917 111", "privacy_consent": True})
        self.assertEqual(r_bad_phone.status_code, 400)
        self.assertEqual(r_bad_phone.get_json()["error"], "Invalid Phone Number Format")

        r_ok = self.client.post(
            "/api/register",
            json={
                "mobile_number": "09171112222",
                "full_name": "Resident A",
                "location": "Brgy. Poblacion",
                "additional_details": "Near bridge",
                "privacy_consent": True,
            },
        )
        self.assertEqual(r_ok.status_code, 201)
        self.assertEqual(r_ok.get_json()["message"], "Registration Successful")

        r_dup = self.client.post("/api/register", json={"mobile_number": "+639171112222", "privacy_consent": True})
        self.assertEqual(r_dup.status_code, 409)
        self.assertEqual(r_dup.get_json()["error"], "Number Already Registered")

        # Check all /api/get_numbers output modes
        self.assertEqual(
            self.client.get("/api/get_numbers", headers={"X-API-Key": self.api_key}).get_data(as_text=True),
            "+639171112222",
        )
        self.assertTrue(
            self.client.get("/api/get_numbers?with_ids=1", headers={"X-API-Key": self.api_key})
            .get_data(as_text=True)
            .endswith(":+639171112222")
        )
        self.assertEqual(
            self.client.get("/api/get_numbers?format=json", headers={"X-API-Key": self.api_key}).get_json()["count"],
            1,
        )

        # Unauthorized admin endpoints -> 401
        self.assertEqual(self.client.get("/api/admin/numbers").status_code, 401)
        self.assertEqual(self.client.delete("/api/admin/numbers/1").status_code, 401)

        # UC3: Admin Login (invalid then valid)
        bad_login = self.client.post("/login", data={"identifier": "admin", "password": "wrong"})
        self.assertIn("Incorrect Username or password", bad_login.get_data(as_text=True))

        good_login = self.client.post("/login", data={"identifier": "admin", "password": "riverguard2026"})
        self.assertEqual(good_login.status_code, 302)
        # Already logged in redirects away from /login
        self.assertEqual(self.client.get("/login").status_code, 302)

        # UC4: Admin View & Delete Registered Numbers
        rows = self.client.get("/api/admin/numbers").get_json()
        self.assertEqual(len(rows), 1)
        rec_id = rows[0]["id"]

        self.assertEqual(self.client.delete(f"/api/admin/numbers/{rec_id}").status_code, 200)
        self.assertEqual(self.client.delete(f"/api/admin/numbers/{rec_id}").status_code, 404)

        # UC5: Admin Logout
        self.assertEqual(self.client.get("/logout").status_code, 302)
        self.assertEqual(self.client.get("/api/admin/numbers").status_code, 401)

        # Rate limit check on /login and /api/register
        rg.reset_rate_limits()
        for _ in range(10):
            self.client.post("/login", data={"identifier": "admin", "password": "bad"})
        throttled_login = self.client.post("/login", data={"identifier": "admin", "password": "bad"})
        self.assertEqual(throttled_login.status_code, 429)

        rg.reset_rate_limits()
        for _ in range(15):
            self.client.post("/api/register", json={"mobile_number": "bad", "privacy_consent": True})
        throttled_reg = self.client.post("/api/register", json={"mobile_number": "bad", "privacy_consent": True})
        self.assertEqual(throttled_reg.status_code, 429)

    # ------------------------------------------------------------------
    # 5. CLOUD BACKEND DETECTION, MYSQL & POSTGRESQL MOCKED PATHS & ERRORS
    # ------------------------------------------------------------------
    def test_backend_detection_and_health(self):
        health = self.client.get("/api/health").get_json()
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["db_backend"], "sqlite")
        self.assertFalse(health["persistent"])
        self.assertEqual(health["gateway_encryption"], "AES-256-CBC+HMAC-SHA256")
        self.assertFalse(rg.is_mysql_configured())

        os.environ["DATABASE_URL"] = "mysql+pymysql://u:p@host.tidbcloud.com:4000/rg"
        self.assertEqual(rg.detect_configured_backend(), rg.DbBackend.MYSQL)

        os.environ["DATABASE_URL"] = "postgresql://u:p@ep.neon.tech/neondb"
        self.assertEqual(rg.detect_configured_backend(), rg.DbBackend.POSTGRESQL)

        os.environ.pop("DATABASE_URL")
        os.environ["DB_HOST"] = "db.example.com"
        self.assertEqual(rg.detect_configured_backend(), rg.DbBackend.MYSQL)

        os.environ["DB_PORT"] = "5432"
        self.assertEqual(rg.detect_configured_backend(), rg.DbBackend.POSTGRESQL)

    def test_mysql_connection_init_error1049_and_crud(self):
        os.environ["DATABASE_URL"] = "mysql://user:p%40ss@gateway01.aws.tidbcloud.com:4000/riverguard_db"
        init_cursor = FakeCursor(fetchone_seq=[None, None, None, {"cnt": 0}])
        init_conn = FakeConnection(init_cursor)

        with patch.object(rg, "HAS_PYMYSQL", True), patch.object(rg.pymysql, "connect", return_value=init_conn):
            rg.init_db()
            self.assertEqual(rg.get_db_backend(), rg.DbBackend.MYSQL)
            self.assertTrue(rg.is_mysql_configured())
            self.assertTrue(init_conn.committed)

        # Test Error 1049 automatic database creation path
        os.environ.pop("DATABASE_URL")
        os.environ["DB_HOST"] = "gateway01.aws.tidbcloud.com"
        os.environ["DB_USER"] = "root"
        os.environ["DB_PASSWORD"] = "pw"
        os.environ["DB_NAME"] = "riverguard_db"
        err_1049 = rg.pymysql.err.OperationalError(1049, "Unknown database")
        helper_conn = FakeConnection(FakeCursor())
        final_conn = FakeConnection(FakeCursor())

        with patch.object(rg.pymysql, "connect", side_effect=[err_1049, helper_conn, final_conn]):
            conn = rg.get_mysql_connection()
            self.assertIs(conn, final_conn)

        # Non-1049 operational error re-raises
        err_1045 = rg.pymysql.err.OperationalError(1045, "Access denied")
        with patch.object(rg.pymysql, "connect", side_effect=err_1045):
            with self.assertRaises(rg.pymysql.err.OperationalError):
                rg.get_mysql_connection()

        # _ensure_mysql_database_exists fallback loop when connect fails
        with patch.object(rg.pymysql, "connect", side_effect=RuntimeError("down")):
            self.assertEqual(rg._ensure_mysql_database_exists({"host": "h"}, "riverguard_db"), "riverguard_db")

        # Exercise Cloud MySQL route branches (upload, get_latest, get_numbers, register, login, admin list/delete)
        os.environ["DB_HOST"] = "gateway01.aws.tidbcloud.com"
        rg._active_db_backend = rg.DbBackend.MYSQL
        rg._active_env_sig = rg._current_db_env_sig()

        upload_conn = FakeConnection(
            FakeCursor(fetchall_seq=[[{"id": 1, "distance": 210, "battery": 95, "rssi": -68, "status": "ONLINE"}]])
        )
        with patch.object(rg, "get_cloud_connection", return_value=upload_conn):
            res = self.client.post(
                "/api/upload",
                json={"nodes": [{"id": 1, "distance": 210, "battery": 95, "rssi": -68, "status": "ONLINE"}]},
                headers={"X-API-Key": self.api_key},
            )
            self.assertEqual(res.status_code, 200)

        latest_conn = FakeConnection(
            FakeCursor(fetchall_seq=[[
                {
                    "timestamp": datetime(2026, 12, 7, 12, 0, 0),
                    "global_mode": 2,
                    "node1_distance": 210,
                    "nodes_json": json.dumps([{"id": 1, "distance": 210, "battery": 95, "rssi": -68, "status": "ONLINE"}]),
                }
            ]])
        )
        with patch.object(rg, "get_cloud_connection", return_value=latest_conn):
            self.assertEqual(self.client.get("/api/get_latest").status_code, 200)

        nums_conn = FakeConnection(FakeCursor(fetchall_seq=[[{"id": 5, "mobile_number": "+639175550000"}]]))
        with patch.object(rg, "get_cloud_connection", return_value=nums_conn):
            r_nums = self.client.get("/api/get_numbers", headers={"X-API-Key": self.api_key})
            self.assertEqual(r_nums.get_data(as_text=True), "+639175550000")

        reg_conn = FakeConnection(FakeCursor(fetchone_seq=[None]))
        with patch.object(rg, "get_cloud_connection", return_value=reg_conn):
            self.assertEqual(
                self.client.post("/api/register", json={"mobile_number": "09175550000", "privacy_consent": True}).status_code,
                201,
            )

        reg_dup_conn = FakeConnection(FakeCursor(fetchone_seq=[{"id": 1}]))
        with patch.object(rg, "get_cloud_connection", return_value=reg_dup_conn):
            self.assertEqual(
                self.client.post("/api/register", json={"mobile_number": "09175550000", "privacy_consent": True}).status_code,
                409,
            )

        pw_hash = rg.generate_password_hash("secret123")
        login_conn = FakeConnection(
            FakeCursor(fetchone_seq=[{"id": 1, "username": "admin", "email": "admin@riverguard.com", "password_hash": pw_hash}])
        )
        with patch.object(rg, "get_cloud_connection", return_value=login_conn):
            self.assertEqual(self.client.post("/login", data={"identifier": "admin", "password": "secret123"}).status_code, 302)

        list_conn = FakeConnection(
            FakeCursor(fetchall_seq=[[
                {
                    "id": 5,
                    "mobile_number": "+639175550000",
                    "full_name": "Ana",
                    "location": "Bridge",
                    "additional_details": "",
                    "created_at": datetime(2026, 12, 7, 12, 0, 0),
                }
            ]])
        )
        with patch.object(rg, "get_cloud_connection", return_value=list_conn):
            self.assertEqual(len(self.client.get("/api/admin/numbers").get_json()), 1)

        del_conn = FakeConnection(FakeCursor(rowcount=1))
        with patch.object(rg, "get_cloud_connection", return_value=del_conn):
            self.assertEqual(self.client.delete("/api/admin/numbers/5").status_code, 200)

        # MySQL init failure fallback & missing PyMySQL warning
        with patch.object(rg, "HAS_PYMYSQL", False):
            rg.init_db()
            self.assertEqual(rg.get_db_backend(), rg.DbBackend.SQLITE)
            self.assertIn("db_warning", self.client.get("/api/health").get_json())

        with patch.object(rg, "HAS_PYMYSQL", True), patch.object(rg, "get_mysql_connection", side_effect=RuntimeError("net")):
            rg.init_db()
            self.assertEqual(rg.get_db_backend(), rg.DbBackend.SQLITE)

    def test_postgres_connection_init_and_upload(self):
        fake_psycopg2 = MagicMock()
        fake_psycopg2.extras = MagicMock()
        fake_psycopg2.extras.RealDictCursor = object()

        pg_init_conn = FakeConnection(FakeCursor(fetchone_seq=[{"cnt": 0}]))
        fake_psycopg2.connect.return_value = pg_init_conn

        os.environ["DATABASE_URL"] = "postgres://pguser:pgpass@ep-demo.neon.tech/neondb"
        with patch.object(rg, "HAS_PSYCOPG2", True), patch.object(rg, "psycopg2", fake_psycopg2, create=True):
            rg.init_db()
            self.assertEqual(rg.get_db_backend(), rg.DbBackend.POSTGRESQL)
            self.assertTrue(pg_init_conn.committed)

            # Exercise PostgreSQL ON CONFLICT upload query
            pg_up_conn = FakeConnection(
                FakeCursor(fetchall_seq=[[{"id": 1, "distance": 160, "battery": 90, "rssi": -60, "status": "ONLINE"}]])
            )
            fake_psycopg2.connect.return_value = pg_up_conn
            r = self.client.post(
                "/api/upload",
                json={"nodes": [{"id": 1, "distance": 160, "battery": 90, "rssi": -60, "status": "ONLINE"}]},
                headers={"X-API-Key": self.api_key},
            )
            self.assertEqual(r.status_code, 200)

            # Host-based PG connection branch
            os.environ.pop("DATABASE_URL")
            os.environ["DB_HOST"] = "pg.example.com"
            os.environ["DB_PORT"] = "5432"
            conn = rg.get_postgres_connection()
            self.assertIs(conn, pg_up_conn)

        # Missing psycopg2 fallback & init exception fallback
        os.environ["DATABASE_URL"] = "postgresql://u:p@host/db"
        with patch.object(rg, "HAS_PSYCOPG2", False):
            rg.init_db()
            self.assertEqual(rg.get_db_backend(), rg.DbBackend.SQLITE)

        with patch.object(rg, "HAS_PSYCOPG2", True), patch.object(rg, "get_postgres_connection", side_effect=RuntimeError("pg down")):
            rg.init_db()
            self.assertEqual(rg.get_db_backend(), rg.DbBackend.SQLITE)

    def test_error_handlers_never_leak_internal_exceptions(self):
        # Simulate internal DB crash on all API routes and verify generic safe errors (no stack/msg leak)
        secret_err = RuntimeError("SENSITIVE_DB_PASSWORD_LEAK")

        with patch.object(rg, "get_sqlite_connection", side_effect=secret_err):
            r_up = self.client.post("/api/upload", json={"node1": 250}, headers={"X-API-Key": self.api_key})
            self.assertEqual(r_up.status_code, 500)
            self.assertNotIn("SENSITIVE_DB_PASSWORD_LEAK", r_up.get_data(as_text=True))

            r_lat = self.client.get("/api/get_latest")
            self.assertEqual(r_lat.status_code, 500)
            self.assertNotIn("SENSITIVE_DB_PASSWORD_LEAK", r_lat.get_data(as_text=True))

            r_num_txt = self.client.get("/api/get_numbers", headers={"X-API-Key": self.api_key})
            self.assertEqual(r_num_txt.status_code, 500)
            self.assertNotIn("SENSITIVE_DB_PASSWORD_LEAK", r_num_txt.get_data(as_text=True))

            r_num_json = self.client.get("/api/get_numbers?format=json", headers={"X-API-Key": self.api_key})
            self.assertEqual(r_num_json.status_code, 500)
            self.assertNotIn("SENSITIVE_DB_PASSWORD_LEAK", r_num_json.get_data(as_text=True))

            r_reg = self.client.post("/api/register", json={"mobile_number": "09170001111", "privacy_consent": True})
            self.assertEqual(r_reg.status_code, 500)
            self.assertNotIn("SENSITIVE_DB_PASSWORD_LEAK", r_reg.get_data(as_text=True))

        # Log in first then trigger DB crash on admin endpoints
        self.client.post("/login", data={"identifier": "admin", "password": "riverguard2026"})
        with patch.object(rg, "get_sqlite_connection", side_effect=secret_err):
            r_adm = self.client.get("/api/admin/numbers")
            self.assertEqual(r_adm.status_code, 500)
            self.assertNotIn("SENSITIVE_DB_PASSWORD_LEAK", r_adm.get_data(as_text=True))

            r_del = self.client.delete("/api/admin/numbers/1")
            self.assertEqual(r_del.status_code, 500)
            self.assertEqual(r_del.get_json()["error"], "Delete Operation Failed. Please Try Again")


if __name__ == "__main__":
    unittest.main(verbosity=2)
