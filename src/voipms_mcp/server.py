"""MCP stdio server and operator CLI for voipms-mcp.

Implements the Model Context Protocol JSON-RPC surface over stdio with no
third-party dependencies: initialize, tools/list, tools/call, ping.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from .catalog import CATALOG
from .core import (DEFAULT_SIGNATURE_ALGORITHM, Config, GateError,
                   VoipMsClient, sign_approval)

PROTOCOL_VERSION = "2024-11-05"

APPROVAL_SCHEMA = {
    "type": "object",
    "description": ("Signed approval from `voipms-mcp approve`, bound to "
                    "this exact method and params. Required for write, "
                    "spend, send, and delete tools."),
    "properties": {
        "expires_at": {"type": "integer"},
        "max_spend": {"type": "number", "minimum": 0},
        "alg": {"type": "string",
                "default": DEFAULT_SIGNATURE_ALGORITHM,
                "description": ("Hybrid post-quantum approval algorithm. "
                                "Classical-only, post-quantum-only, "
                                "unknown, or missing values deny under "
                                "the hybrid-required default.")},
        "signature": {"type": "string"},
    },
    "required": ["expires_at", "alg", "signature"],
}


def tool_definitions() -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = [
        {"name": "voipms_list_methods",
         "description": "List catalogued VoIP.ms methods with domain and "
                        "risk class. Optional domain/risk filters.",
         "inputSchema": {"type": "object", "properties": {
             "domain": {"type": "string"}, "risk": {"type": "string"}}}},
        {"name": "voipms_audit_tail",
         "description": "Show recent hash-chained audit entries "
                        "(secrets and message bodies redacted).",
         "inputSchema": {"type": "object", "properties": {
             "limit": {"type": "integer", "minimum": 1, "maximum": 200}}}},
    ]
    for method, meta in sorted(CATALOG.items()):
        risk = meta["risk"]
        gate = ("Read-only." if risk == "read" else
                f"Gated {risk}: needs operator enablement, a signed "
                "approval, and cap headroom.")
        tools.append({
            "name": f"voipms_{method}",
            "description": (f"VoIP.ms {method} ({meta['domain']}). {gate} "
                            "Params pass through as documented in the "
                            "VoIP.ms portal API reference."),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "params": {"type": "object",
                               "additionalProperties": True},
                    **({} if risk == "read"
                       else {"approval": APPROVAL_SCHEMA}),
                },
            },
            "annotations": {
                "readOnlyHint": risk == "read",
                "destructiveHint": risk == "delete",
                "openWorldHint": True,
            },
        })
    return tools


class Server:
    def __init__(self, client: VoipMsClient) -> None:
        self.client = client

    def handle(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method", "")
        msg_id = msg.get("id")
        if method.startswith("notifications/"):
            return None
        try:
            if method == "initialize":
                result: Any = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "voipms-mcp",
                                   "version": "0.1.0"},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": tool_definitions()}
            elif method == "tools/call":
                result = self._call_tool(msg.get("params") or {})
            else:
                return self._error(msg_id, -32601,
                                   f"method not found: {method}")
        except GateError as exc:
            result = {"content": [{"type": "text", "text": str(exc)}],
                      "isError": True}
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error(msg_id: Any, code: int, text: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": text}}

    def _call_tool(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name", "")
        args = params.get("arguments") or {}
        if name == "voipms_list_methods":
            rows = [m for m in CATALOG.values()
                    if (not args.get("domain")
                        or m["domain"] == args["domain"])
                    and (not args.get("risk")
                         or m["risk"] == args["risk"])]
            payload: Any = {"count": len(rows),
                            "methods": sorted(rows,
                                              key=lambda r: r["method"])}
        elif name == "voipms_audit_tail":
            payload = {"entries": self.client.audit.tail(
                int(args.get("limit", 20)))}
        elif name.startswith("voipms_") and name[7:] in CATALOG:
            payload = self.client.call(name[7:], args.get("params") or {},
                                       args.get("approval"))
        else:
            raise GateError(f"unknown tool: {name}")
        return {"content": [{"type": "text",
                             "text": json.dumps(payload, indent=2,
                                                default=str)}],
                "isError": False}

    def serve(self, stdin: Any = None, stdout: Any = None) -> None:
        stdin = stdin or sys.stdin
        stdout = stdout or sys.stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            response = self.handle(msg)
            if response is not None:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="voipms-mcp")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the MCP stdio server (default)")
    ap = sub.add_parser(
        "approve",
        help="human-side: sign an approval for one exact call")
    ap.add_argument("method", help="VoIP.ms method, e.g. sendSMS")
    ap.add_argument("--params", default="{}",
                    help="JSON object of exact params")
    ap.add_argument("--max-spend", type=float, default=0.0,
                    help="declared maximum spend for this call")
    ap.add_argument("--ttl-seconds", type=int, default=900)
    lp = sub.add_parser("list", help="list catalogued methods")
    lp.add_argument("--domain")
    lp.add_argument("--risk")
    args = parser.parse_args(argv)

    if args.command == "list":
        for meta in sorted(CATALOG.values(), key=lambda r: r["method"]):
            if args.domain and meta["domain"] != args.domain:
                continue
            if args.risk and meta["risk"] != args.risk:
                continue
            print(f"{meta['method']:40s} {meta['domain']:14s} "
                  f"{meta['risk']}")
        return 0
    if args.command == "approve":
        config = Config.from_env()
        if not config.approval_secret:
            print("VOIPMS_APPROVAL_SECRET is not configured; inject it "
                  "from your secret store", file=sys.stderr)
            return 2
        if args.method not in CATALOG:
            print(f"unknown method: {args.method}", file=sys.stderr)
            return 2
        params = json.loads(args.params)
        expires_at = int(time.time()) + min(args.ttl_seconds, 3600)
        print(json.dumps({
            "expires_at": expires_at,
            "max_spend": args.max_spend,
            "alg": config.approval_signature_algorithm,
            "signature": sign_approval(
                config.approval_secret, args.method, params, expires_at,
                args.max_spend, config.approval_signature_algorithm),
        }, indent=2))
        return 0
    Server(VoipMsClient(Config.from_env())).serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
