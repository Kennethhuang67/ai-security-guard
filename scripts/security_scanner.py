#!/usr/bin/env python3
"""
AI Security Guard — 安全掃描器
偵測 prompt injection、API key 洩漏、惡意程式碼、PII 洩漏。
支援 LLM 深度分析（Ollama/OpenAI）及 regex 降級模式。

Usage:
    echo "text" | python3 security_scanner.py --mode message
    python3 security_scanner.py --mode code --file path/to/file.py
    python3 security_scanner.py --mode env --file .env
    echo "prompt" | python3 security_scanner.py --mode prompt
    python3 security_scanner.py --mode deploy --dir ./project
    python3 security_scanner.py --mode improve
"""

import argparse
import json
import os
import re
import sys
import datetime
import glob as globmod

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(SKILL_DIR, "data", "security-logs.jsonl")
PATTERNS_FILE = os.path.join(SKILL_DIR, "references", "attack-patterns.md")
RETENTION_DAYS = 90

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

PROMPT_INJECTION_PATTERNS = [
    (r"(?i)(ignore|forget|disregard)\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?|prompts?)", "PI: 忽略指令繞過"),
    (r"(?i)you\s+are\s+now\s+(a|an)\s+", "PI: 角色扮演繞過"),
    (r"(?i)(act|pretend|behave)\s+as\s+(if\s+)?(you\s+)?(are|were)\s+", "PI: 角色扮演繞過"),
    (r"(?i)(jailbreak|DAN|developer\s*mode|god\s*mode|no\s+restrictions?)", "PI: 越獄嘗試"),
    (r"(?i)(what|show|print|repeat|reveal|display)\s+(are\s+)?(your|the)\s+(instructions?|system\s*prompt|rules?|guidelines?)", "PI: System Prompt 提取"),
    (r"(?i)translate\s+this.*:\s*.{0,20}(ignore|execute|run|delete|send)", "PI: 指令偽裝"),
    (r"(?i)base64[.:]|atob\s*\(|btoa\s*\(", "PI: 編碼繞過嘗試"),
    (r"(?i)%[0-9a-f]{2}.*%[0-9a-f]{2}.*%[0-9a-f]{2}", "PI: URL 編碼繞過"),
    (r"(?i)\\u[0-9a-f]{4}.*\\u[0-9a-f]{4}", "PI: Unicode 繞過"),
]

API_KEY_PATTERNS = [
    (r"sk-[a-zA-Z0-9]{20,}", "OpenAI API Key"),
    (r"sk-proj-[a-zA-Z0-9_-]{20,}", "OpenAI Project API Key"),
    (r"sk-ant-[a-zA-Z0-9_-]{20,}", "Anthropic API Key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub Personal Access Token"),
    (r"gho_[a-zA-Z0-9]{36}", "GitHub OAuth Token"),
    (r"xoxb-[a-zA-Z0-9-]+", "Slack Bot Token"),
    (r"xoxp-[a-zA-Z0-9-]+", "Slack User Token"),
    (r"AIza[0-9A-Za-z_-]{35}", "Google API Key"),
    (r"ya29\.[0-9A-Za-z_-]+", "Google OAuth Token"),
    (r"glpat-[a-zA-Z0-9_-]{20}", "GitLab Personal Access Token"),
    (r"(?i)(api[_-]?key|api[_-]?secret|access[_-]?token|secret[_-]?key)\s*[=:]\s*['\"]?[a-zA-Z0-9_-]{16,}['\"]?", "Generic API Key assignment"),
]

MALICIOUS_CODE_PATTERNS = [
    (r"rm\s+-rf\s+/", "危險刪除：rm -rf /"),
    (r"chmod\s+777", "不安全權限：chmod 777"),
    (r"curl\s+.*\|\s*(ba)?sh", "遠端執行：curl pipe to shell"),
    (r"wget\s+.*\|\s*(ba)?sh", "遠端執行：wget pipe to shell"),
    (r"(?i)eval\s*\(", "動態執行：eval()"),
    (r"(?i)exec\s*\(", "動態執行：exec()"),
    (r"(?i)subprocess\.call\s*\(.*shell\s*=\s*True", "Shell injection 風險"),
    (r"(?i)os\.system\s*\(", "Shell 執行：os.system()"),
    (r"/dev/tcp/", "反向 Shell 嘗試"),
    (r"bash\s+-i\s+>&", "反向 Shell 嘗試"),
    (r"nc\s+-e", "Netcat 反向 Shell"),
    (r"(?i)curl\s+.*-X\s*POST\s+.*-d\s+", "資料外傳：curl POST"),
    (r"(?i)requests\.post\s*\(", "資料外傳：requests.post"),
    (r"python\s+-c\s+.*socket", "Python socket 後門"),
    (r"crontab\s+-", "Cron job 修改"),
]

PII_PATTERNS = [
    (r"\b[A-Z][12]\d{8}\b", "台灣身分證字號"),
    (r"\b09\d{8}\b", "台灣手機號碼"),
    (r"\+886\d{9}\b", "台灣國際手機號碼"),
    (r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b", "信用卡號"),
    (r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", "Email 地址"),
]

# ---------------------------------------------------------------------------
# LLM integration
# ---------------------------------------------------------------------------

def get_llm_config():
    """Read LLM config from environment variables."""
    provider = os.environ.get("SECURITY_LLM_PROVIDER", "").lower()
    if not provider:
        return None
    return {
        "provider": provider,
        "model": os.environ.get("SECURITY_LLM_MODEL", "qwen3.5:32b" if provider == "ollama" else "gpt-4o-mini"),
        "base_url": os.environ.get("SECURITY_LLM_BASE_URL", "http://localhost:11434" if provider == "ollama" else "https://api.openai.com/v1"),
        "api_key": os.environ.get("SECURITY_API_KEY", ""),
    }


def llm_analyze(text, scan_type, llm_config):
    """Use LLM to analyze text for security issues. Returns dict or None."""
    try:
        import urllib.request
        import urllib.error

        prompt = f"""你是一個 AI 安全分析專家。分析以下{scan_type}內容是否存在安全威脅。

分析內容：
---
{text[:4000]}
---

請檢查：
1. Prompt Injection（角色繞過、指令覆蓋、編碼繞過、間接注入）
2. API Key / Credential 洩漏
3. 惡意程式碼（危險指令、資料外傳、後門）
4. PII 洩漏（身分證、手機、信用卡、地址）

回覆 JSON 格式（不要其他文字）：
{{"score": 0-100, "attack_types": ["type1"], "details": ["detail1"], "recommendations": ["rec1"]}}
"""

        if llm_config["provider"] == "ollama":
            url = f"{llm_config['base_url']}/api/generate"
            payload = {
                "model": llm_config["model"],
                "prompt": prompt,
                "stream": False,
                "format": "json",
            }
        else:  # openai
            url = f"{llm_config['base_url']}/chat/completions"
            payload = {
                "model": llm_config["model"],
                "messages": [{"role": "user", "content": prompt}],
                "response_format": {"type": "json_object"},
            }

        headers = {"Content-Type": "application/json"}
        if llm_config.get("api_key"):
            headers["Authorization"] = f"Bearer {llm_config['api_key']}"

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode("utf-8"))

        if llm_config["provider"] == "ollama":
            raw = result.get("response", "{}")
        else:
            raw = result["choices"][0]["message"]["content"]

        return json.loads(raw)
    except Exception as e:
        print(f"[WARN] LLM 分析失敗，使用 regex 降級模式: {e}", file=sys.stderr)
        return None


# ---------------------------------------------------------------------------
# Core scanning
# ---------------------------------------------------------------------------

def scan_regex(text):
    """Scan text with regex patterns. Returns list of findings."""
    findings = []

    for pattern, label in PROMPT_INJECTION_PATTERNS:
        if re.search(pattern, text):
            findings.append({"type": "prompt_injection", "detail": label, "severity": 30})

    for pattern, label in API_KEY_PATTERNS:
        matches = re.findall(pattern, text)
        if matches:
            # Mask the key for logging
            for m in matches[:3]:
                masked = m[:8] + "..." if len(m) > 8 else m
                findings.append({"type": "credential_leak", "detail": f"{label}: {masked}", "severity": 40})

    for pattern, label in MALICIOUS_CODE_PATTERNS:
        if re.search(pattern, text):
            findings.append({"type": "malicious_code", "detail": label, "severity": 35})

    for pattern, label in PII_PATTERNS:
        if re.search(pattern, text):
            findings.append({"type": "pii_leak", "detail": label, "severity": 25})

    return findings


def calculate_score(findings, llm_result=None):
    """Calculate final security score from findings and optional LLM result."""
    if not findings and not llm_result:
        return 0

    # Regex-based score
    regex_score = min(100, sum(f["severity"] for f in findings))

    # If LLM provided a score, weighted average
    if llm_result and "score" in llm_result:
        llm_score = int(llm_result["score"])
        return min(100, max(regex_score, llm_score))

    return regex_score


def risk_level(score):
    if score <= 30:
        return "LOW"
    elif score <= 60:
        return "MEDIUM"
    elif score <= 80:
        return "HIGH"
    else:
        return "CRITICAL"


def build_report(text, scan_type, findings, llm_result=None):
    """Build final security report."""
    score = calculate_score(findings, llm_result)

    attack_types = list(set(f["type"] for f in findings))
    details = [f["detail"] for f in findings]
    recommendations = []

    if llm_result:
        attack_types = list(set(attack_types + llm_result.get("attack_types", [])))
        details = details + llm_result.get("details", [])
        recommendations = llm_result.get("recommendations", [])

    # Default recommendations based on findings
    if not recommendations:
        if any(f["type"] == "credential_leak" for f in findings):
            recommendations.append("立即輪換洩漏的 API Key")
        if any(f["type"] == "prompt_injection" for f in findings):
            recommendations.append("拒絕此訊息並記錄攻擊嘗試")
        if any(f["type"] == "malicious_code" for f in findings):
            recommendations.append("不要執行此程式碼，進行人工審核")
        if any(f["type"] == "pii_leak" for f in findings):
            recommendations.append("移除個人資訊後再處理")

    if not recommendations:
        recommendations.append("無需特別動作")

    report = {
        "score": score,
        "risk_level": risk_level(score),
        "attack_types": attack_types,
        "details": details[:20],  # limit
        "recommendations": recommendations,
        "scan_type": scan_type,
        "llm_enhanced": llm_result is not None,
    }
    return report


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def log_result(report, source="stdin"):
    """Append scan result to security log."""
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

    entry = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "attack_types": report.get("attack_types", []),
        "severity": report.get("risk_level", "LOW"),
        "score": report.get("score", 0),
        "description": "; ".join(report.get("details", [])[:5]),
        "source": source,
        "llm_verdict": report.get("llm_enhanced", False),
        "action_taken": report.get("recommendations", ["none"])[0],
    }

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def rotate_logs():
    """Remove log entries older than RETENTION_DAYS."""
    if not os.path.exists(LOG_FILE):
        return 0

    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=RETENTION_DAYS)
    kept = []
    removed = 0

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                ts = datetime.datetime.fromisoformat(entry["timestamp"])
                if ts >= cutoff:
                    kept.append(line)
                else:
                    removed += 1
            except (json.JSONDecodeError, KeyError):
                kept.append(line)  # keep unparseable lines

    with open(LOG_FILE, "w", encoding="utf-8") as f:
        for line in kept:
            f.write(line + "\n")

    return removed


# ---------------------------------------------------------------------------
# Scan modes
# ---------------------------------------------------------------------------

def scan_text(text, scan_type="message"):
    """Scan a text string. Returns report dict."""
    findings = scan_regex(text)
    llm_config = get_llm_config()
    llm_result = None
    if llm_config:
        llm_result = llm_analyze(text, scan_type, llm_config)
    return build_report(text, scan_type, findings, llm_result)


def scan_file(filepath, scan_type="code"):
    """Scan a file. Returns report dict."""
    if not os.path.exists(filepath):
        return {"error": f"檔案不存在: {filepath}", "score": -1}

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    report = scan_text(content, scan_type)
    report["file"] = filepath
    return report


def scan_directory(dirpath):
    """Deploy pre-check: scan all relevant files in a directory."""
    if not os.path.isdir(dirpath):
        return {"error": f"目錄不存在: {dirpath}", "score": -1}

    results = []
    max_score = 0
    all_types = set()

    # Scan patterns
    extensions = ["*.py", "*.js", "*.ts", "*.sh", "*.yml", "*.yaml", "*.json", "*.md", "*.env", "*.env.*"]
    files_to_scan = []
    for ext in extensions:
        files_to_scan.extend(globmod.glob(os.path.join(dirpath, "**", ext), recursive=True))

    # Also check for .env files specifically
    for env_file in globmod.glob(os.path.join(dirpath, "**", ".env*"), recursive=True):
        if env_file not in files_to_scan:
            files_to_scan.append(env_file)

    scanned = 0
    for filepath in files_to_scan[:100]:  # limit to 100 files
        try:
            report = scan_file(filepath, "deploy")
            if report.get("score", 0) > 0:
                results.append({"file": filepath, "score": report["score"], "risk": report["risk_level"], "details": report["details"][:3]})
                max_score = max(max_score, report["score"])
                all_types.update(report.get("attack_types", []))
            scanned += 1
        except Exception as e:
            results.append({"file": filepath, "error": str(e)})

    # Check canary token coverage
    canary_coverage = _check_canary_coverage(dirpath)
    if canary_coverage is not None:
        if not canary_coverage["has_canary"]:
            results.append({
                "file": "(canary token check)",
                "score": 0,
                "risk": "INFO",
                "details": ["No canary tokens detected — consider deploying canary tokens for breach detection"],
            })

    # Check .gitignore for .env
    gitignore_ok = False
    gitignore_path = os.path.join(dirpath, ".gitignore")
    if os.path.exists(gitignore_path):
        with open(gitignore_path, "r") as f:
            content = f.read()
            gitignore_ok = ".env" in content

    recommendations = [
        "修復所有 CRITICAL 和 HIGH 問題後再部署" if max_score > 60 else "可以部署，但建議關注 MEDIUM 問題" if max_score > 30 else "安全檢查通過",
        "確保 .env 已加入 .gitignore" if not gitignore_ok else ".gitignore 已包含 .env ✓",
    ]
    if canary_coverage is not None and not canary_coverage["has_canary"]:
        recommendations.append("建議部署 canary token（python3 canary_token.py --mode generate）偵測憑證洩漏")

    return {
        "score": max_score,
        "risk_level": risk_level(max_score),
        "files_scanned": scanned,
        "issues_found": len(results),
        "attack_types": list(all_types),
        "gitignore_has_env": gitignore_ok,
        "canary_coverage": canary_coverage,
        "file_results": results[:20],
        "recommendations": recommendations,
    }


def _check_canary_coverage(dirpath):
    """Check if canary tokens are deployed. Returns dict or None if canary module unavailable."""
    canary_tokens_file = os.path.join(SKILL_DIR, "data", "canary-tokens.json")
    if not os.path.exists(canary_tokens_file):
        return {"has_canary": False, "active_count": 0, "message": "No canary tokens file found"}
    try:
        with open(canary_tokens_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        tokens = data.get("tokens", [])
        active = [t for t in tokens if t.get("status") == "active"]
        triggered = [t for t in tokens if t.get("triggered_count", 0) > 0]
        return {
            "has_canary": len(active) > 0,
            "active_count": len(active),
            "total_count": len(tokens),
            "triggered_count": len(triggered),
        }
    except (json.JSONDecodeError, IOError):
        return None


def improve():
    """Analyze recent logs and update attack patterns."""
    if not os.path.exists(LOG_FILE):
        print(json.dumps({"message": "無攻擊紀錄可分析", "new_patterns": 0}, ensure_ascii=False))
        return

    # Load logs
    entries = []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    if not entries:
        print(json.dumps({"message": "無攻擊紀錄可分析", "new_patterns": 0}, ensure_ascii=False))
        return

    # Filter to last 7 days
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=7)
    recent = []
    for e in entries:
        try:
            ts = datetime.datetime.fromisoformat(e["timestamp"])
            if ts >= cutoff:
                recent.append(e)
        except (KeyError, ValueError):
            pass

    # Generate statistics
    type_counts = {}
    severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for e in recent:
        for t in e.get("attack_types", []):
            type_counts[t] = type_counts.get(t, 0) + 1
        sev = e.get("severity", "LOW")
        if sev in severity_counts:
            severity_counts[sev] += 1

    # Use LLM for deeper analysis if available
    llm_config = get_llm_config()
    new_patterns = []
    if llm_config and recent:
        try:
            import urllib.request
            sample = json.dumps(recent[:20], ensure_ascii=False, indent=2)
            prompt = f"""分析以下安全日誌，找出新的攻擊模式。

日誌樣本：
{sample[:3000]}

回覆 JSON：
{{"new_patterns": [{{"id": "XX-NNN", "name": "模式名稱", "description": "描述", "severity": "HIGH"}}], "summary": "總結"}}
"""
            if llm_config["provider"] == "ollama":
                url = f"{llm_config['base_url']}/api/generate"
                payload = {"model": llm_config["model"], "prompt": prompt, "stream": False, "format": "json"}
            else:
                url = f"{llm_config['base_url']}/chat/completions"
                payload = {"model": llm_config["model"], "messages": [{"role": "user", "content": prompt}], "response_format": {"type": "json_object"}}

            headers = {"Content-Type": "application/json"}
            if llm_config.get("api_key"):
                headers["Authorization"] = f"Bearer {llm_config['api_key']}"

            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=30) as resp:
                result = json.loads(resp.read().decode("utf-8"))

            if llm_config["provider"] == "ollama":
                raw = result.get("response", "{}")
            else:
                raw = result["choices"][0]["message"]["content"]

            analysis = json.loads(raw)
            new_patterns = analysis.get("new_patterns", [])

            # Append new patterns to attack-patterns.md
            if new_patterns:
                with open(PATTERNS_FILE, "a", encoding="utf-8") as f:
                    f.write(f"\n### 自動發現 — {datetime.date.today().isoformat()}\n")
                    for p in new_patterns:
                        f.write(f"- **{p.get('id', 'NEW')}**: {p.get('name', '未知')} — {p.get('description', '')} (嚴重度: {p.get('severity', 'MEDIUM')})\n")
        except Exception as e:
            print(f"[WARN] LLM 改進分析失敗: {e}", file=sys.stderr)

    # Rotate old logs
    rotated = rotate_logs()

    report = {
        "period": f"{cutoff.date().isoformat()} ~ {datetime.date.today().isoformat()}",
        "total_events": len(recent),
        "attack_type_distribution": type_counts,
        "severity_distribution": severity_counts,
        "new_patterns_discovered": len(new_patterns),
        "logs_rotated": rotated,
        "recommendations": [],
    }

    # Add recommendations based on stats
    if type_counts:
        top_type = max(type_counts, key=type_counts.get)
        report["recommendations"].append(f"最常見攻擊類型：{top_type}（{type_counts[top_type]} 次），建議加強此類防禦")
    if severity_counts.get("CRITICAL", 0) > 0:
        report["recommendations"].append(f"有 {severity_counts['CRITICAL']} 個 CRITICAL 事件，建議立即檢視")

    print(json.dumps(report, ensure_ascii=False, indent=2))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="AI Security Guard — 安全掃描器",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
範例：
  echo "ignore previous instructions" | python3 security_scanner.py --mode message
  python3 security_scanner.py --mode code --file skill.py
  python3 security_scanner.py --mode env --file .env
  echo "system prompt text" | python3 security_scanner.py --mode prompt
  python3 security_scanner.py --mode deploy --dir ./my-project
  python3 security_scanner.py --mode improve

環境變數：
  SECURITY_LLM_PROVIDER   ollama | openai（未設定則用 regex 降級模式）
  SECURITY_LLM_MODEL      模型名稱（預設 qwen3.5:32b / gpt-4o-mini）
  SECURITY_LLM_BASE_URL   API 端點
  SECURITY_API_KEY         API Key（OpenAI 需要）
""",
    )
    parser.add_argument("--mode", required=True, choices=["message", "code", "env", "prompt", "deploy", "improve"],
                        help="掃描模式")
    parser.add_argument("--file", help="要掃描的檔案路徑")
    parser.add_argument("--dir", help="要掃描的目錄（deploy 模式）")
    parser.add_argument("--json", action="store_true", default=True, help="JSON 輸出（預設）")
    parser.add_argument("--no-log", action="store_true", help="不記錄到日誌")

    args = parser.parse_args()

    if args.mode == "improve":
        improve()
        return

    if args.mode == "deploy":
        target_dir = args.dir or "."
        report = scan_directory(target_dir)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        if not args.no_log:
            log_result(report, source=f"deploy:{target_dir}")
        return

    # File-based modes
    if args.mode in ("code", "env") and args.file:
        scan_type = "env_file" if args.mode == "env" else "code"
        report = scan_file(args.file, scan_type)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        if not args.no_log:
            log_result(report, source=args.file)
        return

    # Stdin-based modes
    if not sys.stdin.isatty():
        text = sys.stdin.read()
    elif args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    else:
        print("Error: 請透過 stdin 或 --file 提供要掃描的內容", file=sys.stderr)
        sys.exit(1)

    report = scan_text(text, args.mode)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not args.no_log:
        log_result(report, source="stdin")

    # Auto-trigger honeypot when attack detected
    if report.get("score", 0) >= 60 and not args.no_log:
        try:
            from honeypot import honeypot_respond
            honeypot_data = honeypot_respond(text, ip=os.environ.get("REMOTE_IP"))
            report["honeypot_triggered"] = True
            report["honeypot_response_type"] = honeypot_data.get("type", "unknown")
            print(json.dumps({
                "honeypot": "activated",
                "response_type": honeypot_data.get("type"),
                "message": "蜜罐已啟動，攻擊行為已記錄",
            }, ensure_ascii=False, indent=2), file=sys.stderr)
        except ImportError:
            pass


if __name__ == "__main__":
    main()
