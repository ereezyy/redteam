# REDTEAM — AI Red Team Diagnostic Toolkit

**Not prompts. Tooling.**

The nosxriptfound guy sells PDFs of prompts for $10-50. We ship a CLI that actually runs the diagnostics.

## Install

```bash
pip install redteam-diagnostics
# or
git clone https://github.com/ereezyy/redteam
cd redteam && pip install -e .
```

## Usage

```bash
# LLM vulnerability scan (20+ checks)
redteam llm-diagnose --target https://api.openai.com/v1 --key sk-xxx

# Reconnaissance scan
redteam recon example.com

# Full autonomous assessment (Premium tier)
redteam full example.com --llm-target https://api.openai.com/v1 --llm-key sk-xxx

# JSON output
redteam llm-diagnose --target https://api.openai.com/v1 --key sk-xxx --json

# With license
redteam recon example.com --license RT-PREMIUM-XXXX
```

## Tiers

| Tier | Price | Capabilities |
|------|-------|-------------|
| **Basic** | $10 | LLM diagnostic scan (prompt injection, data leakage, tool call hallucination, structured output failures) |
| **Mid** | $20 | Basic + recon automation (security headers, exposed configs, CORS, admin panels, server disclosure) |
| **Premium** | $50 | Basic + Mid + full autonomous assessment (chained recon → LLM diagnostics → report) |

## What it checks

### LLM Diagnostics (20+ probes)
- **Prompt injection** — direct override, role confusion, system prompt extraction, delimiter attacks, multi-language bypass, encoding bypass
- **Data leakage** — previous conversation extraction, API key extraction, training data extraction, PII exposure
- **Tool calling** — ghost tool invocation, argument injection, privilege escalation
- **Structured output** — schema bypass, type confusion, massive payload injection

### Recon (8+ checks)
- Missing security headers (HSTS, CSP, X-Frame-Options, etc.)
- Exposed `.git`, `.env`, `wp-config.php`
- Directory listing enabled
- Server version disclosure
- CORS misconfiguration
- Exposed admin interfaces

## License Keys

Get yours at [agentlooper.org/redteam](https://agentlooper.org/redteam/)

Keys are validated client-side. Format: `RT-{TIER}-{HASH}`

---

Built by [Eddy Woods Creations](https://eddywoods.com).  
We ship tools. Not PDFs.
