#!/usr/bin/env python3
"""AI Bridge v0: a minimal MCP server (Streamable HTTP, JSON-RPC) exposing
shared user context to any MCP-capable assistant (Claude, ChatGPT, Muse).

Local prototype only: bearer-token auth + JSON file storage.
Production needs OAuth per user, HTTPS hosting, and a real database.
"""
import argparse
import json
import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DATA_FILE = Path(os.environ.get("AI_BRIDGE_DATA", Path(__file__).parent / "data.json"))
TOKEN = os.environ.get("AI_BRIDGE_TOKEN", "")
LOCK = threading.Lock()

TOOLS = [
    {
        "name": "get_context",
        "description": "Get the user's profile, preferences, and active projects. Call this before helping so you don't ask for things already known.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "save_note",
        "description": "Save a durable fact, preference, or decision about the user so other assistants can use it later. Only save things that will still matter in a month.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "kind": {"type": "string", "enum": ["fact", "preference", "decision", "project"]},
                "source": {"type": "string", "description": "Which assistant/user saved this"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "search_notes",
        "description": "Search saved notes for a keyword or topic.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {
        "name": "list_projects",
        "description": "List the user's active projects and their status.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def load():
    if DATA_FILE.exists():
        return json.loads(DATA_FILE.read_text())
    return {"profile": {}, "notes": [], "projects": []}


def save(data):
    DATA_FILE.write_text(json.dumps(data, indent=2))


def call_tool(name, args):
    with LOCK:
        data = load()
        if name == "get_context":
            return {
                "profile": data["profile"],
                "projects": data["projects"],
                "recent_notes": data["notes"][-20:],
            }
        if name == "save_note":
            note = {
                "id": uuid.uuid4().hex[:12],
                "text": args["text"],
                "kind": args.get("kind", "fact"),
                "source": args.get("source", "unknown"),
                "created_at": int(time.time()),
            }
            data["notes"].append(note)
            save(data)
            return {"saved": note}
        if name == "search_notes":
            q = args["query"].lower()
            return {"matches": [n for n in data["notes"] if q in n["text"].lower()]}
        if name == "list_projects":
            return {"projects": data["projects"]}
    raise ValueError(f"unknown tool: {name}")


def handle_rpc(msg):
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        result = {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "ai-bridge", "version": "0.1.0"},
        }
    elif method == "notifications/initialized":
        return None
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = msg.get("params", {})
        try:
            out = call_tool(params["name"], params.get("arguments", {}))
            result = {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}
        except Exception as e:  # surface tool errors to the model, don't crash
            result = {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}
    else:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/mcp":
            return self._send(404, {"error": "not found"})
        if TOKEN and self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._send(401, {"error": "unauthorized"})
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            msg = json.loads(body)
        except json.JSONDecodeError:
            return self._send(400, {"error": "invalid json"})
        resp = handle_rpc(msg)
        if resp is None:
            return self._send(202, None)
        self._send(200, resp)

    def do_GET(self):
        self._send(200, {"name": "ai-bridge", "version": "0.1.0", "mcp": "/mcp"})

    def _send(self, code, obj):
        payload = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    print(f"ai-bridge listening on http://localhost:{args.port}/mcp")
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
