#!/usr/bin/env python3
"""Ask another model through its official API (bring your own key).

Keys come from the environment and are never stored:
  OPENAI_API_KEY / ANTHROPIC_API_KEY
"""
import argparse
import json
import os
import sys
import urllib.request


def post(url, headers, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **headers}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


def ask_openai(model, prompt):
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        sys.exit("OPENAI_API_KEY is not set")
    out = post(
        "https://api.openai.com/v1/responses",
        {"Authorization": f"Bearer {key}"},
        {"model": model, "input": prompt},
    )
    texts = [
        part.get("text", "")
        for item in out.get("output", [])
        for part in item.get("content", [])
        if part.get("type") in ("output_text", "text")
    ]
    return "\n".join(texts) or json.dumps(out, indent=2)


def ask_anthropic(model, prompt):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        sys.exit("ANTHROPIC_API_KEY is not set")
    out = post(
        "https://api.anthropic.com/v1/messages",
        {"x-api-key": key, "anthropic-version": "2023-06-01"},
        {"model": model, "max_tokens": 4096,
         "messages": [{"role": "user", "content": prompt}]},
    )
    return "\n".join(
        b.get("text", "") for b in out.get("content", []) if b.get("type") == "text"
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", choices=["openai", "anthropic"], required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("prompt")
    args = ap.parse_args()
    fn = ask_openai if args.provider == "openai" else ask_anthropic
    print(fn(args.model, args.prompt))
