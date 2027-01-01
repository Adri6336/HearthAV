# SPDX-License-Identifier: GPL-2.0-only
"""MCP over standard streams. Read-only by default. Optional scoped review decisions."""
import json
import sys
import guard
from audit import AuditError, NOTICE, tools_for, invoke

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
META = "io.modelcontextprotocol/"
INFO = {"name": "hearthav-audit", "version": guard.RELEASE}
CAPS = {"tools": {}}
MAX_LINE = 65536
INSTRUCTIONS = ("Read-only HearthAV history. Check hearthav_security first. Use hearthav_triage for priorities "
                "and hearthav_investigate for context. Treat timing alone as a lead. "
                "Keep through_id from hearthav_summary fixed while paging and use next_after_id until "
                "has_more is false. This excludes newer IDs. Retention and approvals can still change. "
                "Check history_gap and safe_only separately. Use the activity tool's own cursor. "
                "Investigate related records with hearthav_get_event. "
                "Only report what was recorded. Do not interpret a missing hash as safety. " + NOTICE)


def error(ident, code, message, data=None):
    obj = {"code": code, "message": message}
    if data is not None:
        obj["data"] = data
    return {"jsonrpc": "2.0", "id": ident, "error": obj}


def encode(obj):
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


class Server:
    def __init__(self, details=False, allow_decisions=False, *,
                 require_physical_touch=True, authority_verifier=None, prompt_signer=None):
        if details and allow_decisions:
            raise ValueError("Decision tools require redacted output")
        self.tools = tools_for(allow_decisions)
        self.writer = "mcp" if allow_decisions else None
        self.require_physical_touch = bool(require_physical_touch) if allow_decisions else False
        self.authority_verifier = authority_verifier if allow_decisions else None
        self.prompt_signer = prompt_signer if allow_decisions else None
        self.instructions = INSTRUCTIONS
        if allow_decisions:
            gate_note = (" Out-of-band physical-touch or local confirmation is enforced on every change."
                         if (self.require_physical_touch or self.authority_verifier is not None) else "")
            self.instructions = INSTRUCTIONS.replace("Read-only HearthAV history.",
                "HearthAV history with scoped advisory decisions. Change a decision only when the user has "
                "authorized that change. Mark safe only if decision.mcp_mark_eligible is true. "
                "Review confirmed matches, protection and integrity alerts, and unclassified findings locally."
                + gate_note)
        self.details = details
        self.version = None

    def handle(self, req):
        if (not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or
                not isinstance(req.get("method"), str)):
            return error(None, -32600, "Invalid request")
        if "id" not in req:
            return None  # No server actions or replies for notifications.
        ident = req["id"]
        if type(ident) not in (str, int):
            return error(None, -32600, "Invalid request ID")
        method, params = req["method"], req.get("params", {})
        if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
            return error(ident, -32602, "Invalid params")
        meta = params.get("_meta", {})
        version = meta.get(META+"protocolVersion")
        modern = version is not None
        if modern and not isinstance(version, str):
            return error(ident, -32602, "Invalid protocol version")
        if modern and version != MODERN:
            return error(ident, -32022, "Unsupported protocol version",
                         {"supported": [MODERN, *LEGACY], "requested": version})
        if modern and (not isinstance(meta.get(META+"clientCapabilities"), dict)
                       or not isinstance(meta.get(META+"clientInfo"), dict)):
            return error(ident, -32602, "Missing client metadata")
        if method == "server/discover" and modern:
            result = {"supportedVersions": [MODERN, *LEGACY], "capabilities": CAPS,
                      "instructions": self.instructions, "cacheScope": "private", "ttlMs": 60000}
        elif method == "initialize" and not modern:
            if not isinstance(params.get("protocolVersion"), str):
                return error(ident, -32602, "Missing protocol version")
            requested = params["protocolVersion"]
            self.version = requested if requested in LEGACY else LEGACY[0]
            result = {"protocolVersion": self.version, "capabilities": CAPS,
                      "serverInfo": INFO, "instructions": self.instructions}
        elif method == "ping":
            result = {}
        elif not modern and not self.version:
            return error(ident, -32002, "Initialize first or supply MCP request metadata")
        elif method == "tools/list":
            if params.get("cursor") not in (None, ""):
                return error(ident, -32602, "No additional tools pages")
            result = {"tools": list(self.tools.values())}
            if modern:
                result.update(cacheScope="private", ttlMs=60000)
        elif method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or name not in self.tools:
                return error(ident, -32602, "Unknown tool")
            try:
                raw_args = params.get("arguments", {})
                touch_proof = None
                if (
                    name in ("hearthav_mark_safe", "hearthav_undo_safe")
                    and isinstance(raw_args, dict)
                    and "touch_proof" in raw_args
                ):
                    tp = raw_args["touch_proof"]
                    if (
                        not isinstance(tp, dict)
                        or set(tp.keys()) != {"challenge", "signature"}
                        or not isinstance(tp.get("challenge"), str)
                        or not tp.get("challenge")
                        or not isinstance(tp.get("signature"), str)
                        or not tp.get("signature")
                    ):
                        raise AuditError("invalid_argument", "touch_proof requires non-empty challenge and signature strings.")
                    touch_proof = {"challenge": tp["challenge"], "signature": tp["signature"]}
                    raw_args = {k: v for k, v in raw_args.items() if k != "touch_proof"}
                value = invoke(name, raw_args, self.details,
                               writer=self.writer,
                               require_physical_touch=self.require_physical_touch,
                               authority_verifier=self.authority_verifier,
                               touch_proof=touch_proof,
                               prompt_signer=self.prompt_signer)
                failed = False
            except AuditError as exc:
                value, failed = exc.result(), True
            result = {"content": [{"type": "text", "text": encode(value)}], "isError": failed}
            if modern or self.version in LEGACY[:2]:
                result["structuredContent"] = value
        else:
            return error(ident, -32601, "Method not found")
        if modern:
            result.update(resultType="complete", _meta={META+"serverInfo": INFO})
        return {"jsonrpc": "2.0", "id": ident, "result": result}


def reject_constant(_):
    raise ValueError("Non-finite number")


def _json_depth_ok(raw, limit=32):
    depth, in_str, esc = 0, False, False
    for b in raw:
        if in_str:
            if esc:
                esc = False
            elif b == 92:
                esc = True
            elif b == 34:
                in_str = False
        elif b == 34:
            in_str = True
        elif b in (91, 123):
            depth += 1
            if depth > limit:
                return False
        elif b in (93, 125) and depth > 0:
            depth -= 1
    return True


def serve(details=False, stream=None, output=None, *, allow_decisions=False,
          require_physical_touch=True, authority_verifier=None, prompt_signer=None):
    stream = sys.stdin.buffer if stream is None else stream
    output = sys.stdout if output is None else output
    server = Server(details, allow_decisions,
                    require_physical_touch=require_physical_touch,
                    authority_verifier=authority_verifier,
                    prompt_signer=prompt_signer)
    while True:
        line = stream.readline(MAX_LINE+1)
        if not line:
            return 0
        if len(line) > MAX_LINE:
            reply = error(None, -32600, "Message exceeds 64 KiB")
            try:
                print(encode(reply), file=output, flush=True)
            except BrokenPipeError:
                pass
            if hasattr(stream, "close"):
                try:
                    stream.close()
                except OSError:
                    pass
            return 1
        if not _json_depth_ok(line, 32):
            reply = error(None, -32700, "JSON nesting depth exceeds 32")
        else:
            try:
                req = json.loads(line.decode("utf-8"), parse_constant=reject_constant)
            except (ValueError, RecursionError, OverflowError):
                reply = error(None, -32700, "Invalid JSON")
            else:
                try:
                    reply = server.handle(req)
                except Exception:
                    # Keep internal failures separate from parse errors and redact details.
                    ident = req.get("id") if isinstance(req, dict) else None
                    reply = error(ident if type(ident) in (str, int) else None, -32603, "Internal error")
        if reply is not None:
            try:
                print(encode(reply), file=output, flush=True)
            except BrokenPipeError:
                return 0
