#!/usr/bin/env python3
"""
AI Security Guard — IP 自動封鎖模組
分析攻擊日誌，自動封鎖惡意 IP。

Usage:
    python3 ip_blocker.py --mode analyze                    # 分析日誌找惡意 IP
    python3 ip_blocker.py --mode block --ip 1.2.3.4         # 手動封鎖 IP
    python3 ip_blocker.py --mode unblock --ip 1.2.3.4       # 手動解封 IP
    python3 ip_blocker.py --mode auto-block                 # 自動封鎖（依設定）
    python3 ip_blocker.py --mode generate-rules --format iptables
    python3 ip_blocker.py --mode show                       # 顯示封鎖清單
    python3 ip_blocker.py --mode cleanup                    # 清除過期封鎖
"""

import argparse
import datetime
import json
import os
import sys

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BLOCK_LIST_FILE = os.path.join(SKILL_DIR, "data", "block-list.json")
HONEYPOT_LOG = os.path.join(SKILL_DIR, "data", "honeypot-logs.jsonl")
SECURITY_LOG = os.path.join(SKILL_DIR, "data", "security-logs.jsonl")

DEFAULT_LIMIT = 3          # 攻擊 N 次後封鎖
DEFAULT_EXPIRE_HOURS = 24  # 自動解封時間（小時）
DEFAULT_WHITELIST = ["127.0.0.1", "::1", "localhost"]

# ---------------------------------------------------------------------------
# Block list management
# ---------------------------------------------------------------------------

def load_block_list():
    """Load block list from JSON file."""
    if not os.path.exists(BLOCK_LIST_FILE):
        return {"blocked": [], "whitelist": list(DEFAULT_WHITELIST), "metadata": {}}
    with open(BLOCK_LIST_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_block_list(data):
    """Save block list to JSON file."""
    os.makedirs(os.path.dirname(BLOCK_LIST_FILE), exist_ok=True)
    data["last_updated"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with open(BLOCK_LIST_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def is_whitelisted(ip, block_data):
    """Check if IP is in whitelist."""
    return ip in block_data.get("whitelist", DEFAULT_WHITELIST)


def is_blocked(ip, block_data):
    """Check if IP is currently blocked (and not expired)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    for entry in block_data.get("blocked", []):
        if entry["ip"] == ip:
            expires = datetime.datetime.fromisoformat(entry["expires_at"])
            if expires > now:
                return True
    return False


def block_ip(ip, reason="manual", expire_hours=DEFAULT_EXPIRE_HOURS, attack_count=0):
    """Add IP to block list."""
    data = load_block_list()

    if is_whitelisted(ip, data):
        return {"status": "skipped", "ip": ip, "reason": "IP 在白名單中"}

    now = datetime.datetime.now(datetime.timezone.utc)
    expires = now + datetime.timedelta(hours=expire_hours)

    # Check if already blocked — update if so
    for entry in data["blocked"]:
        if entry["ip"] == ip:
            entry["reason"] = reason
            entry["expires_at"] = expires.isoformat()
            entry["updated_at"] = now.isoformat()
            entry["attack_count"] = max(entry.get("attack_count", 0), attack_count)
            save_block_list(data)
            return {"status": "updated", "ip": ip, "expires_at": expires.isoformat()}

    entry = {
        "ip": ip,
        "reason": reason,
        "attack_count": attack_count,
        "blocked_at": now.isoformat(),
        "expires_at": expires.isoformat(),
    }
    data["blocked"].append(entry)
    save_block_list(data)
    return {"status": "blocked", "ip": ip, "expires_at": expires.isoformat()}


def unblock_ip(ip):
    """Remove IP from block list."""
    data = load_block_list()
    before = len(data["blocked"])
    data["blocked"] = [e for e in data["blocked"] if e["ip"] != ip]
    after = len(data["blocked"])
    save_block_list(data)
    if before == after:
        return {"status": "not_found", "ip": ip}
    return {"status": "unblocked", "ip": ip}


def cleanup_expired():
    """Remove expired block entries."""
    data = load_block_list()
    now = datetime.datetime.now(datetime.timezone.utc)
    before = len(data["blocked"])
    expired = []
    kept = []
    for entry in data["blocked"]:
        try:
            exp = datetime.datetime.fromisoformat(entry["expires_at"])
            if exp <= now:
                expired.append(entry["ip"])
            else:
                kept.append(entry)
        except (KeyError, ValueError):
            kept.append(entry)

    data["blocked"] = kept
    save_block_list(data)
    return {"removed": len(before) - len(kept) if isinstance(before, list) else before - len(kept),
            "expired_ips": expired, "remaining": len(kept)}


# ---------------------------------------------------------------------------
# Log analysis
# ---------------------------------------------------------------------------

def analyze_logs(limit=DEFAULT_LIMIT):
    """Analyze honeypot and security logs to find malicious IPs."""
    ip_attacks = {}  # ip -> list of attack entries

    # Read honeypot logs
    if os.path.exists(HONEYPOT_LOG):
        with open(HONEYPOT_LOG, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    ip = entry.get("ip", "unknown")
                    if ip == "unknown":
                        continue
                    if ip not in ip_attacks:
                        ip_attacks[ip] = []
                    ip_attacks[ip].append({
                        "source": "honeypot",
                        "timestamp": entry.get("timestamp", ""),
                        "payload_hash": entry.get("payload_hash", ""),
                    })
                except json.JSONDecodeError:
                    pass

    # Read security logs (if they have IP info)
    if os.path.exists(SECURITY_LOG):
        with open(SECURITY_LOG, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    ip = entry.get("source_ip", entry.get("ip", ""))
                    if not ip or ip == "unknown":
                        continue
                    severity = entry.get("severity", "LOW")
                    if severity in ("HIGH", "CRITICAL"):
                        if ip not in ip_attacks:
                            ip_attacks[ip] = []
                        ip_attacks[ip].append({
                            "source": "security_scanner",
                            "timestamp": entry.get("timestamp", ""),
                            "severity": severity,
                        })
                except json.JSONDecodeError:
                    pass

    # Find IPs exceeding the limit
    malicious = {}
    for ip, attacks in ip_attacks.items():
        if len(attacks) >= limit:
            malicious[ip] = {
                "attack_count": len(attacks),
                "first_seen": min((a["timestamp"] for a in attacks if a.get("timestamp")), default=""),
                "last_seen": max((a["timestamp"] for a in attacks if a.get("timestamp")), default=""),
                "sources": list(set(a["source"] for a in attacks)),
            }

    return {
        "total_ips_seen": len(ip_attacks),
        "malicious_ips": len(malicious),
        "limit_threshold": limit,
        "details": dict(sorted(malicious.items(), key=lambda x: -x[1]["attack_count"])),
    }


def auto_block(limit=DEFAULT_LIMIT, expire_hours=DEFAULT_EXPIRE_HOURS):
    """Analyze logs and automatically block IPs exceeding the limit."""
    analysis = analyze_logs(limit=limit)
    block_data = load_block_list()
    results = []

    for ip, info in analysis["details"].items():
        if is_whitelisted(ip, block_data):
            results.append({"ip": ip, "status": "skipped_whitelist"})
            continue
        result = block_ip(ip, reason=f"auto: {info['attack_count']} attacks",
                          expire_hours=expire_hours, attack_count=info["attack_count"])
        results.append(result)

    # Also cleanup expired
    cleanup = cleanup_expired()

    return {
        "analyzed": analysis["total_ips_seen"],
        "blocked_count": sum(1 for r in results if r.get("status") in ("blocked", "updated")),
        "skipped_whitelist": sum(1 for r in results if r.get("status") == "skipped_whitelist"),
        "expired_removed": cleanup.get("removed", 0),
        "results": results,
    }


# ---------------------------------------------------------------------------
# Firewall rule generation
# ---------------------------------------------------------------------------

def generate_rules(fmt="iptables"):
    """Generate firewall rules from the block list."""
    data = load_block_list()
    now = datetime.datetime.now(datetime.timezone.utc)
    active = []
    for entry in data.get("blocked", []):
        try:
            exp = datetime.datetime.fromisoformat(entry["expires_at"])
            if exp > now:
                active.append(entry)
        except (KeyError, ValueError):
            pass

    if not active:
        return {"format": fmt, "rules": [], "count": 0, "message": "無需封鎖的 IP"}

    rules = []
    if fmt == "iptables":
        rules.append("# AI Security Guard — auto-generated iptables rules")
        rules.append(f"# Generated: {now.isoformat()}")
        rules.append("")
        for entry in active:
            ip = entry["ip"]
            reason = entry.get("reason", "auto-blocked")
            rules.append(f"# {reason} (expires: {entry.get('expires_at', 'N/A')})")
            rules.append(f"iptables -A INPUT -s {ip} -j DROP")
        rules.append("")
        rules.append("# To apply: sudo bash <this-file>")

    elif fmt == "pf":
        rules.append("# AI Security Guard — auto-generated pf rules (macOS/BSD)")
        rules.append(f"# Generated: {now.isoformat()}")
        rules.append("")
        rules.append("table <blocked_ips> persist {")
        for entry in active:
            rules.append(f"    {entry['ip']}")
        rules.append("}")
        rules.append("block drop in quick from <blocked_ips>")

    elif fmt == "hostsdeny":
        rules.append("# AI Security Guard — auto-generated hosts.deny rules")
        rules.append(f"# Generated: {now.isoformat()}")
        rules.append("")
        for entry in active:
            ip = entry["ip"]
            rules.append(f"ALL: {ip}")

    else:
        return {"error": f"不支援的格式: {fmt}，支援：iptables, pf, hostsdeny"}

    return {"format": fmt, "count": len(active), "rules": "\n".join(rules)}


# ---------------------------------------------------------------------------
# Show block list
# ---------------------------------------------------------------------------

def show_block_list():
    """Display current block list with status."""
    data = load_block_list()
    now = datetime.datetime.now(datetime.timezone.utc)

    active = []
    expired = []
    for entry in data.get("blocked", []):
        try:
            exp = datetime.datetime.fromisoformat(entry["expires_at"])
            entry_copy = dict(entry)
            remaining = exp - now
            if remaining.total_seconds() > 0:
                entry_copy["remaining_hours"] = round(remaining.total_seconds() / 3600, 1)
                active.append(entry_copy)
            else:
                expired.append(entry_copy)
        except (KeyError, ValueError):
            active.append(entry)

    return {
        "active_blocks": len(active),
        "expired_blocks": len(expired),
        "whitelist": data.get("whitelist", []),
        "last_updated": data.get("last_updated", "N/A"),
        "blocked": active,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="AI Security Guard — IP 自動封鎖模組",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
範例：
  python3 ip_blocker.py --mode analyze                           # 分析日誌找惡意 IP
  python3 ip_blocker.py --mode analyze --limit 5                 # 5 次以上才列出
  python3 ip_blocker.py --mode auto-block                        # 自動封鎖（預設 3 次）
  python3 ip_blocker.py --mode auto-block --limit 5 --expire 48  # 5 次後封鎖，48 小時解封
  python3 ip_blocker.py --mode block --ip 1.2.3.4                # 手動封鎖
  python3 ip_blocker.py --mode block --ip 1.2.3.4 --expire 72   # 封鎖 72 小時
  python3 ip_blocker.py --mode unblock --ip 1.2.3.4              # 手動解封
  python3 ip_blocker.py --mode show                              # 顯示封鎖清單
  python3 ip_blocker.py --mode cleanup                           # 清除過期封鎖
  python3 ip_blocker.py --mode generate-rules --format iptables  # 生成防火牆規則
  python3 ip_blocker.py --mode generate-rules --format pf        # macOS pf 規則
  python3 ip_blocker.py --mode generate-rules --format hostsdeny # hosts.deny 規則
  python3 ip_blocker.py --mode whitelist-add --ip 10.0.0.1       # 加入白名單
  python3 ip_blocker.py --mode whitelist-remove --ip 10.0.0.1    # 移除白名單
""",
    )
    parser.add_argument("--mode", required=True,
                        choices=["analyze", "auto-block", "block", "unblock", "show",
                                 "cleanup", "generate-rules", "whitelist-add", "whitelist-remove"],
                        help="操作模式")
    parser.add_argument("--ip", help="目標 IP 位址")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT,
                        help=f"封鎖門檻：攻擊次數（預設 {DEFAULT_LIMIT}）")
    parser.add_argument("--expire", type=int, default=DEFAULT_EXPIRE_HOURS,
                        help=f"自動解封時間（小時，預設 {DEFAULT_EXPIRE_HOURS}）")
    parser.add_argument("--format", choices=["iptables", "pf", "hostsdeny"], default="iptables",
                        help="防火牆規則格式（預設 iptables）")
    parser.add_argument("--reason", default="manual", help="封鎖原因")

    args = parser.parse_args()

    if args.mode == "analyze":
        result = analyze_logs(limit=args.limit)
        print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "auto-block":
        result = auto_block(limit=args.limit, expire_hours=args.expire)
        print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "block":
        if not args.ip:
            print("Error: --ip 是必要參數", file=sys.stderr)
            sys.exit(1)
        result = block_ip(args.ip, reason=args.reason, expire_hours=args.expire)
        print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "unblock":
        if not args.ip:
            print("Error: --ip 是必要參數", file=sys.stderr)
            sys.exit(1)
        result = unblock_ip(args.ip)
        print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "show":
        result = show_block_list()
        print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "cleanup":
        result = cleanup_expired()
        print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "generate-rules":
        result = generate_rules(fmt=args.format)
        if "rules" in result and isinstance(result["rules"], str):
            print(result["rules"])
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2))

    elif args.mode == "whitelist-add":
        if not args.ip:
            print("Error: --ip 是必要參數", file=sys.stderr)
            sys.exit(1)
        data = load_block_list()
        if args.ip not in data.get("whitelist", []):
            data.setdefault("whitelist", list(DEFAULT_WHITELIST)).append(args.ip)
            save_block_list(data)
            print(json.dumps({"status": "added", "ip": args.ip}, ensure_ascii=False))
        else:
            print(json.dumps({"status": "already_exists", "ip": args.ip}, ensure_ascii=False))

    elif args.mode == "whitelist-remove":
        if not args.ip:
            print("Error: --ip 是必要參數", file=sys.stderr)
            sys.exit(1)
        data = load_block_list()
        wl = data.get("whitelist", [])
        if args.ip in wl:
            wl.remove(args.ip)
            save_block_list(data)
            print(json.dumps({"status": "removed", "ip": args.ip}, ensure_ascii=False))
        else:
            print(json.dumps({"status": "not_found", "ip": args.ip}, ensure_ascii=False))


if __name__ == "__main__":
    main()
