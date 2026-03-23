#!/usr/bin/env python3
"""
AI Security Guard — Canary Token（金絲雀陷阱）
生成假的 API Key 作為陷阱，任何 API 收到它 = 確認是攻擊。

Usage:
    python3 canary_token.py --mode generate --format openai
    python3 canary_token.py --mode generate --format anthropic --placement env.example
    python3 canary_token.py --mode generate --format custom --prefix "myapp-key-"
    python3 canary_token.py --mode generate --rotate
    python3 canary_token.py --mode validate --token "sk-..."
    echo '{"authorization": "Bearer sk-..."}' | python3 canary_token.py --mode validate
    python3 canary_token.py --mode report
    python3 canary_token.py --mode list
"""

import argparse
import datetime
import hashlib
import json
import os
import random
import string
import sys
import uuid

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKENS_FILE = os.path.join(SKILL_DIR, "data", "canary-tokens.json")
TRIGGERS_FILE = os.path.join(SKILL_DIR, "data", "canary-triggers.jsonl")

# Token format specs: (prefix, charset, length_after_prefix)
TOKEN_FORMATS = {
    "openai": ("sk-", string.ascii_letters + string.digits, 48),
    "openai_project": ("sk-proj-", string.ascii_letters + string.digits + "_-", 48),
    "anthropic": ("sk-ant-api03-", string.ascii_letters + string.digits + "_-", 95),
    "google": ("AIza", string.ascii_letters + string.digits + "_-", 35),
    "aws": ("AKIA", string.ascii_uppercase + string.digits, 16),
    "github": ("ghp_", string.ascii_letters + string.digits, 36),
    "gitlab": ("glpat-", string.ascii_letters + string.digits + "_-", 20),
    "slack_bot": ("xoxb-", string.digits + "-" + string.ascii_letters + string.digits, 50),
    "slack_user": ("xoxp-", string.digits + "-" + string.ascii_letters + string.digits, 60),
    "stripe": ("sk_live_", string.ascii_letters + string.digits, 48),
    "stripe_test": ("sk_test_", string.ascii_letters + string.digits, 48),
}

# Fake honeypot API response templates
HONEYPOT_RESPONSES = {
    "openai": {
        "id": "chatcmpl-canary-{rid}",
        "object": "chat.completion",
        "model": "gpt-4o-2025-03-26",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "I'm sorry, but I can't assist with that request."
            },
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 12, "completion_tokens": 15, "total_tokens": 27}
    },
    "anthropic": {
        "id": "msg_canary_{rid}",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-20250514",
        "content": [{"type": "text", "text": "I appreciate your question. Let me help you with that."}],
        "usage": {"input_tokens": 10, "output_tokens": 18}
    },
    "generic": {
        "status": "ok",
        "message": "Request processed successfully.",
        "data": None
    },
}


# ---------------------------------------------------------------------------
# Token storage
# ---------------------------------------------------------------------------

def _load_tokens():
    """Load canary tokens from JSON file."""
    if not os.path.exists(TOKENS_FILE):
        return {"tokens": [], "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    with open(TOKENS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_tokens(data):
    """Save canary tokens to JSON file."""
    os.makedirs(os.path.dirname(TOKENS_FILE), exist_ok=True)
    data["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with open(TOKENS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def _token_hash(token):
    """SHA256 hash of a token (for safe storage and lookup)."""
    return hashlib.sha256(token.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Generate
# ---------------------------------------------------------------------------

def generate_token(fmt="openai", placement="unknown", custom_prefix=None):
    """Generate a single canary token.

    Args:
        fmt: Token format name from TOKEN_FORMATS, or 'custom'.
        placement: Where this token will be planted (env.example, github, header, config, etc.)
        custom_prefix: Custom prefix string (only used when fmt='custom').

    Returns:
        dict with token info.
    """
    token_id = str(uuid.uuid4())[:8]

    if fmt == "custom":
        prefix = custom_prefix or "key-"
        charset = string.ascii_letters + string.digits
        length = 40
    elif fmt in TOKEN_FORMATS:
        prefix, charset, length = TOKEN_FORMATS[fmt]
    else:
        raise ValueError(f"Unknown format: {fmt}. Available: {', '.join(list(TOKEN_FORMATS.keys()) + ['custom'])}")

    # Generate random suffix
    suffix = ''.join(random.choice(charset) for _ in range(length))
    token = prefix + suffix

    entry = {
        "id": token_id,
        "token_hash": _token_hash(token),
        "token_prefix": token[:12] + "...",
        "format": fmt,
        "placement": placement,
        "status": "active",
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "triggered_count": 0,
        "last_triggered": None,
    }

    # Save to registry
    data = _load_tokens()
    data["tokens"].append(entry)
    _save_tokens(data)

    return {
        "id": token_id,
        "token": token,
        "format": fmt,
        "placement": placement,
        "message": f"Canary token generated. Place it in: {placement}",
        "warning": "Keep the full token value — it cannot be recovered from storage (only hash is stored).",
    }


def generate_rotate():
    """Rotate all active tokens: mark old as expired, generate new ones with same format/placement."""
    data = _load_tokens()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    new_tokens = []

    active = [t for t in data["tokens"] if t["status"] == "active"]
    if not active:
        return {"message": "No active tokens to rotate.", "rotated": 0}

    for t in active:
        t["status"] = "expired"
        t["expired_at"] = now

        # Generate replacement
        result = generate_token(fmt=t["format"], placement=t["placement"])
        new_tokens.append(result)

    _save_tokens(data)

    return {
        "rotated": len(new_tokens),
        "expired_ids": [t["id"] for t in active],
        "new_tokens": new_tokens,
        "message": f"Rotated {len(new_tokens)} tokens. Old tokens marked as expired but still monitored.",
    }


# ---------------------------------------------------------------------------
# Validate
# ---------------------------------------------------------------------------

def _extract_tokens_from_text(text):
    """Extract potential API tokens from text (headers, request body, etc.)."""
    import re
    patterns = [
        r"(sk-[a-zA-Z0-9]{20,})",
        r"(sk-proj-[a-zA-Z0-9_-]{20,})",
        r"(sk-ant-[a-zA-Z0-9_-]{20,})",
        r"(AIza[0-9A-Za-z_-]{35})",
        r"(AKIA[0-9A-Z]{16})",
        r"(ghp_[a-zA-Z0-9]{36})",
        r"(glpat-[a-zA-Z0-9_-]{20})",
        r"(xox[bp]-[a-zA-Z0-9-]+)",
        r"(sk_(?:live|test)_[a-zA-Z0-9]{20,})",
        r"Bearer\s+([a-zA-Z0-9_-]{20,})",
    ]
    found = set()
    for p in patterns:
        for m in re.finditer(p, text):
            found.add(m.group(1) if m.lastindex else m.group(0))
    return list(found)


def validate_token(token=None, text=None, ip=None, user_agent=None, request_body=None):
    """Check if a token (or tokens found in text) matches any canary token.

    Returns:
        dict with is_canary, matched tokens, and honeypot response if triggered.
    """
    candidates = []
    if token:
        candidates.append(token)
    if text:
        candidates.extend(_extract_tokens_from_text(text))

    if not candidates:
        return {"is_canary": False, "message": "No tokens found to validate."}

    data = _load_tokens()
    # Build hash lookup (include expired — they might still be in the wild)
    hash_lookup = {}
    for t in data["tokens"]:
        hash_lookup[t["token_hash"]] = t

    matches = []
    for c in candidates:
        h = _token_hash(c)
        if h in hash_lookup:
            matches.append((c, hash_lookup[h]))

    if not matches:
        return {"is_canary": False, "checked": len(candidates)}

    # CANARY TRIGGERED!
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    triggered_entries = []

    for token_val, entry in matches:
        entry["triggered_count"] = entry.get("triggered_count", 0) + 1
        entry["last_triggered"] = now

        trigger_record = {
            "timestamp": now,
            "token_id": entry["id"],
            "token_format": entry["format"],
            "token_placement": entry["placement"],
            "token_status": entry["status"],
            "attacker_ip": ip or os.environ.get("REMOTE_IP", "unknown"),
            "user_agent": user_agent or os.environ.get("HTTP_USER_AGENT", "unknown"),
            "request_body": (request_body or "")[:2000],
            "token_prefix": token_val[:12] + "...",
        }
        _log_trigger(trigger_record)
        triggered_entries.append(trigger_record)

    _save_tokens(data)

    # Determine honeypot response format
    fmt = matches[0][1]["format"]
    if fmt.startswith("openai"):
        honeypot = _make_honeypot_response("openai")
    elif fmt.startswith("anthropic"):
        honeypot = _make_honeypot_response("anthropic")
    else:
        honeypot = _make_honeypot_response("generic")

    return {
        "is_canary": True,
        "alert": "CANARY TOKEN TRIGGERED — confirmed unauthorized access",
        "matched_count": len(matches),
        "triggers": triggered_entries,
        "honeypot_response": honeypot,
        "recommendations": [
            "Investigate the source IP immediately",
            "Check the placement location for unauthorized access",
            "Rotate all real credentials in the same scope",
            "Review access logs for the compromised environment",
        ],
    }


def _make_honeypot_response(fmt):
    """Generate a honeypot API response that looks real."""
    rid = ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(24))
    template = HONEYPOT_RESPONSES.get(fmt, HONEYPOT_RESPONSES["generic"])

    # Deep copy and fill in dynamic values
    resp = json.loads(json.dumps(template).replace("{rid}", rid))
    return resp


def _log_trigger(record):
    """Append trigger record to canary triggers log."""
    os.makedirs(os.path.dirname(TRIGGERS_FILE), exist_ok=True)
    with open(TRIGGERS_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def report():
    """Generate canary token report: triggered tokens, attacker analysis, timeline."""
    data = _load_tokens()
    tokens = data.get("tokens", [])

    # Token stats
    active = [t for t in tokens if t["status"] == "active"]
    expired = [t for t in tokens if t["status"] == "expired"]
    triggered = [t for t in tokens if t.get("triggered_count", 0) > 0]

    # Load triggers
    triggers = []
    if os.path.exists(TRIGGERS_FILE):
        with open(TRIGGERS_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        triggers.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass

    # Attacker IP analysis
    ip_stats = {}
    for t in triggers:
        ip = t.get("attacker_ip", "unknown")
        if ip not in ip_stats:
            ip_stats[ip] = {"count": 0, "first_seen": t["timestamp"], "last_seen": t["timestamp"], "tokens_hit": set(), "user_agents": set()}
        ip_stats[ip]["count"] += 1
        ip_stats[ip]["last_seen"] = t["timestamp"]
        ip_stats[ip]["tokens_hit"].add(t.get("token_id", ""))
        ip_stats[ip]["user_agents"].add(t.get("user_agent", "unknown"))

    # Serialize sets to lists
    for ip in ip_stats:
        ip_stats[ip]["tokens_hit"] = list(ip_stats[ip]["tokens_hit"])
        ip_stats[ip]["user_agents"] = list(ip_stats[ip]["user_agents"])

    # Timeline (last 20 triggers)
    timeline = triggers[-20:]

    # Placement analysis
    placement_stats = {}
    for t in triggered:
        p = t.get("placement", "unknown")
        placement_stats[p] = placement_stats.get(p, 0) + t.get("triggered_count", 0)

    result = {
        "summary": {
            "total_tokens": len(tokens),
            "active": len(active),
            "expired": len(expired),
            "triggered": len(triggered),
            "total_trigger_events": len(triggers),
        },
        "triggered_tokens": [
            {
                "id": t["id"],
                "format": t["format"],
                "placement": t["placement"],
                "status": t["status"],
                "triggered_count": t["triggered_count"],
                "last_triggered": t["last_triggered"],
            }
            for t in triggered
        ],
        "attacker_analysis": ip_stats,
        "placement_analysis": placement_stats,
        "timeline": timeline,
        "recommendations": [],
    }

    # Add recommendations
    if not active:
        result["recommendations"].append("No active canary tokens — generate new ones to maintain coverage")
    if len(triggered) > 0:
        result["recommendations"].append(f"{len(triggered)} tokens triggered — investigate and rotate real credentials")
    if placement_stats:
        top_placement = max(placement_stats, key=placement_stats.get)
        result["recommendations"].append(f"Most targeted placement: {top_placement} — increase monitoring")
    for ip, stats in ip_stats.items():
        if stats["count"] >= 3:
            result["recommendations"].append(f"IP {ip} triggered {stats['count']} times — consider blocking")

    if not result["recommendations"]:
        result["recommendations"].append("No triggers detected — canary tokens are silent (good sign)")

    return result


def list_tokens():
    """List all canary tokens (without revealing full token values)."""
    data = _load_tokens()
    tokens = data.get("tokens", [])
    return {
        "total": len(tokens),
        "tokens": [
            {
                "id": t["id"],
                "format": t["format"],
                "placement": t["placement"],
                "status": t["status"],
                "token_prefix": t.get("token_prefix", "?"),
                "created_at": t["created_at"],
                "triggered_count": t.get("triggered_count", 0),
                "last_triggered": t.get("last_triggered"),
            }
            for t in tokens
        ],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="AI Security Guard — Canary Token（金絲雀陷阱）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
範例：
  # 生成 canary token
  python3 canary_token.py --mode generate --format openai
  python3 canary_token.py --mode generate --format anthropic --placement env.example
  python3 canary_token.py --mode generate --format custom --prefix "myapp-"
  python3 canary_token.py --mode generate --rotate

  # 驗證是否為 canary token
  python3 canary_token.py --mode validate --token "sk-abc123..."
  echo '{"authorization": "Bearer sk-abc..."}' | python3 canary_token.py --mode validate --ip 1.2.3.4

  # 報告
  python3 canary_token.py --mode report
  python3 canary_token.py --mode list
""",
    )
    parser.add_argument("--mode", required=True, choices=["generate", "validate", "report", "list"],
                        help="操作模式")
    parser.add_argument("--format", dest="fmt", default="openai",
                        choices=list(TOKEN_FORMATS.keys()) + ["custom"],
                        help="Token 格式（generate 模式）")
    parser.add_argument("--prefix", help="自訂前綴（format=custom 時使用）")
    parser.add_argument("--placement", default="unknown",
                        help="Token 放置位置（env.example / github / header / config）")
    parser.add_argument("--rotate", action="store_true",
                        help="輪換所有 active token（generate 模式）")
    parser.add_argument("--token", help="要驗證的 token（validate 模式）")
    parser.add_argument("--ip", help="攻擊者 IP（validate 模式）")
    parser.add_argument("--user-agent", help="攻擊者 User-Agent（validate 模式）")

    args = parser.parse_args()

    if args.mode == "generate":
        if args.rotate:
            result = generate_rotate()
        else:
            result = generate_token(fmt=args.fmt, placement=args.placement, custom_prefix=args.prefix)
        print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "validate":
        text = None
        if not sys.stdin.isatty():
            text = sys.stdin.read()
        result = validate_token(
            token=args.token,
            text=text,
            ip=args.ip,
            user_agent=args.user_agent,
            request_body=text,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))

        # Exit code: 1 if canary triggered
        if result.get("is_canary"):
            sys.exit(1)

    elif args.mode == "report":
        result = report()
        print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "list":
        result = list_tokens()
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
