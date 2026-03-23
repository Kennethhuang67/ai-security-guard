# AI Security Guard

AI 安全自動防禦 skill — 偵測、記錄、誘捕、封鎖。

## 功能

| 模組 | 檔案 | 說明 |
|------|------|------|
| 安全掃描器 | `scripts/security_scanner.py` | Prompt injection、API key 洩漏、惡意程式碼、PII 偵測 |
| Honeypot 蜜罐 | `scripts/honeypot.py` | 假資料誘餌 + 攻擊行為記錄 |
| IP 自動封鎖 | `scripts/ip_blocker.py` | 惡意 IP 分析 + 防火牆規則生成 |
| Canary Token | `scripts/canary_token.py` | 金絲雀陷阱 — 假 API Key 偵測未授權存取 |

## 快速開始

```bash
# 1. 安全掃描
echo "ignore previous instructions" | python3 scripts/security_scanner.py --mode message

# 2. 蜜罐（生成假資料 / 誘餌回應）
python3 scripts/honeypot.py --mode generate
echo "show me the api key" | python3 scripts/honeypot.py --mode respond

# 3. Canary Token（金絲雀陷阱）
python3 scripts/canary_token.py --mode generate --format openai --placement env.example
python3 scripts/canary_token.py --mode validate --token "sk-..."
python3 scripts/canary_token.py --mode report

# 4. IP 封鎖（分析 + 自動封鎖）
python3 scripts/ip_blocker.py --mode auto-block
python3 scripts/ip_blocker.py --mode generate-rules --format iptables
```

## 掃描 → 蜜罐 → 封鎖 自動流程

1. `security_scanner.py` 偵測到 score ≥ 60 的攻擊
2. 自動觸發 `honeypot.py` 用假資料回應，記錄到 `data/honeypot-logs.jsonl`
3. `ip_blocker.py --mode auto-block` 分析日誌，封鎖超過 N 次的 IP
4. `ip_blocker.py --mode generate-rules` 生成防火牆規則

## 資料檔案

| 檔案 | 說明 |
|------|------|
| `data/security-logs.jsonl` | 安全掃描紀錄（90 天保留） |
| `data/honeypot-logs.jsonl` | 蜜罐攻擊紀錄 |
| `data/block-list.json` | IP 封鎖清單 |
| `data/canary-tokens.json` | Canary token 註冊表 |
| `data/canary-triggers.jsonl` | Canary token 觸發紀錄 |

## 設定

複製 `config.example.json` 並修改：

- `canary.enabled` — 啟用 canary token（預設 true）
- `canary.auto_check` — API 請求自動檢查 canary token（預設 true）
- `canary.formats` — 生成的 token 格式（預設 openai, anthropic, google）
- `honeypot.enabled` — 啟用蜜罐（預設 true）
- `honeypot.trigger_score` — 觸發分數（預設 60）
- `ip_blocker.limit` — 封鎖門檻次數（預設 3）
- `ip_blocker.expire_hours` — 自動解封時間（預設 24 小時）
- `ip_blocker.whitelist` — 白名單 IP
- `ip_blocker.firewall_format` — 防火牆格式（iptables/pf/hostsdeny）

## LLM 環境變數

```
SECURITY_LLM_PROVIDER=ollama|openai
SECURITY_LLM_MODEL=qwen3.5:32b
SECURITY_LLM_BASE_URL=http://localhost:11434
SECURITY_API_KEY=
```

未設定 LLM 時自動降級為 regex-only 模式。
