import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from voipms_mcp.catalog import CATALOG, risk  # noqa: E402
from voipms_mcp.core import (Config, GateError, VoipMsClient,  # noqa: E402
                             sign_approval)
from voipms_mcp.server import Server, tool_definitions  # noqa: E402


def fake_transport(calls):
    def transport(url, form, timeout):
        calls.append(dict(form))
        return {"status": "success", "echo_method": form["method"]}
    return transport


def make_client(calls, **overrides):
    base = dict(api_username="you@example.com", api_password="test-only",
                approval_secret="approval-test-secret",
                enabled_risks=frozenset({"write", "spend", "send",
                                         "delete"}),
                max_spend_per_call=5.0, max_spend_per_day=10.0,
                max_sends_per_day=2, max_deletes_per_day=2,
                max_writes_per_day=5)
    base.update(overrides)
    return VoipMsClient(Config(**base), transport=fake_transport(calls))


def approval(method, params, max_spend=0.0, secret="approval-test-secret",
             ttl=600):
    expires = int(time.time()) + ttl
    return {"expires_at": expires, "max_spend": max_spend,
            "signature": sign_approval(secret, method, params, expires,
                                       max_spend)}


class CatalogTests(unittest.TestCase):
    def test_full_scope_domains_present(self):
        domains = {m["domain"] for m in CATALOG.values()}
        for expected in ("balance", "dids", "subaccounts", "routing",
                         "voicemail", "sms", "fax", "cdr", "recordings",
                         "callback", "disa", "sip_uri"):
            self.assertIn(expected, domains)
        self.assertGreaterEqual(len(CATALOG), 170)

    def test_risk_classification(self):
        self.assertEqual(risk("getBalance"), "read")
        self.assertEqual(risk("searchDIDsCAN"), "read")
        self.assertEqual(risk("setDIDRouting"), "write")
        self.assertEqual(risk("orderDID"), "spend")
        self.assertEqual(risk("sendSMS"), "send")
        self.assertEqual(risk("sendFAXMessage"), "send")
        self.assertEqual(risk("cancelDID"), "delete")
        self.assertEqual(risk("deleteSMS"), "delete")
        self.assertEqual(risk("e911Provision"), "spend")
        self.assertEqual(risk("e911Info"), "read")

    def test_every_method_has_a_tool(self):
        names = {t["name"] for t in tool_definitions()}
        for method in CATALOG:
            self.assertIn(f"voipms_{method}", names)


class GateTests(unittest.TestCase):
    def test_read_is_open(self):
        calls = []
        out = make_client(calls).call("getBalance", {"advanced": 1})
        self.assertEqual(out["status"], "success")
        self.assertEqual(calls[0]["method"], "getBalance")

    def test_write_denied_by_default(self):
        calls = []
        client = make_client(calls, enabled_risks=frozenset())
        with self.assertRaises(GateError):
            client.call("setDIDRouting",
                        {"did": "5550100", "routing": "account:100001"})
        self.assertEqual(calls, [])

    def test_write_needs_signed_approval(self):
        calls = []
        client = make_client(calls)
        params = {"did": "5550100", "routing": "account:100001"}
        with self.assertRaises(GateError):
            client.call("setDIDRouting", params)
        out = client.call("setDIDRouting", params,
                          approval("setDIDRouting", params))
        self.assertEqual(out["status"], "success")

    def test_approval_bound_to_exact_params(self):
        calls = []
        client = make_client(calls)
        signed = approval("sendSMS", {"did": "5550100", "dst": "5550101",
                                      "message": "hello"}, 0.01)
        with self.assertRaises(GateError):
            client.call("sendSMS",
                        {"did": "5550100", "dst": "5550199",
                         "message": "hello"}, signed)
        self.assertEqual(calls, [])

    def test_expired_approval_denied(self):
        calls = []
        client = make_client(calls)
        params = {"did": "5550100"}
        with self.assertRaises(GateError):
            client.call("cancelDID", params,
                        approval("cancelDID", params, ttl=-10))

    def test_spend_caps(self):
        calls = []
        client = make_client(calls)
        params = {"did": "5550100", "routing": "account:100001"}
        with self.assertRaises(GateError):
            client.call("orderDID", params,
                        approval("orderDID", params, max_spend=99.0))
        self.assertEqual(calls, [])

    def test_send_daily_cap_and_audit_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = os.path.join(tmp, "audit.jsonl")
            calls = []
            client = make_client(calls, audit_path=audit,
                                 max_sends_per_day=1)
            params = {"did": "5550100", "dst": "5550101",
                      "message": "private body"}
            client.call("sendSMS", params,
                        approval("sendSMS", params, 0.01))
            with self.assertRaises(GateError):
                client.call("sendSMS", params,
                            approval("sendSMS", params, 0.01))
            text = Path(audit).read_text()
            self.assertNotIn("private body", text)
            self.assertNotIn("test-only", text)
            entries = [json.loads(x) for x in text.splitlines()]
            self.assertEqual(entries[1]["prev"], entries[0]["hash"])

    def test_dry_run_makes_no_network_call(self):
        calls = []
        client = make_client(calls, dry_run=True)
        out = client.call("getDIDsInfo")
        self.assertEqual(out["status"], "dry_run")
        self.assertEqual(calls, [])

    def test_unknown_method_denied(self):
        with self.assertRaises(GateError):
            make_client([]).call("notARealMethod")


class ServerTests(unittest.TestCase):
    def test_mcp_initialize_list_call(self):
        server = Server(make_client([]))
        init = server.handle({"jsonrpc": "2.0", "id": 1,
                              "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"],
                         "voipms-mcp")
        listed = server.handle({"jsonrpc": "2.0", "id": 2,
                                "method": "tools/list"})
        self.assertGreater(len(listed["result"]["tools"]), 170)
        called = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "voipms_getBalance",
                       "arguments": {"params": {}}}})
        self.assertFalse(called["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
