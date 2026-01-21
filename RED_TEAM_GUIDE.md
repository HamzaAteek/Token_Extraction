# Red Team Operational Guide

## 🎯 Framework Philosophy

This framework operates with an **Exploit-First** mindset:

1. **Detection is useless unless it leads to exploitation**
2. **Value over quantity** - Focus on high-impact secrets
3. **Automation over manual review** - AI makes decisions
4. **Think like an attacker** - Chain secrets with unknown weaknesses

## 🔴 Operational Workflow

### Phase 1: Reconnaissance

```bash
# Initial scan of target
python main.py /target/path --output initial_scan.json

# Review summary statistics
# Focus on IMMEDIATE_EXPLOIT classifications
```

### Phase 2: Prioritization

The AI engine automatically prioritizes secrets by:

1. **Exploitability Score** (1-10)
2. **Privilege Level** (Low/Medium/High)
3. **Blast Radius** (User/Project/Org)
4. **Attack ROI** (Low/Medium/High/Very High)

**Action Items:**
- Start with CRITICAL priority secrets
- Focus on secrets with exploitability ≥ 8
- Prioritize secrets with high privilege levels

### Phase 3: Exploitation Planning

For each IMMEDIATE_EXPLOIT secret:

1. **Review attack_path** in the report
2. **Check exploitation_notes** for specific guidance
3. **Follow next_steps** for systematic exploitation
4. **Validate secret** before use (check expiration, scope)

### Phase 4: Execution

Use the generated intelligence to:

- **AWS Keys**: Enumerate S3, EC2, IAM
- **OAuth Tokens**: Abuse APIs, access user data
- **JWTs**: Check alg=none, weak signing
- **Session Tokens**: Hijack sessions, account takeover
- **Private Keys**: SSH access, certificate forgery

## 🧠 Understanding AI Decisions

### Decision Reasoning

Each secret includes `decision_reasoning` with:

- **chosen_path**: Why this classification was chosen
- **reasoning**: List of factors that influenced the decision
- **alternative_paths**: 2 paths that were rejected and why
- **system_confidence**: AI's confidence in the decision (0.0-1.0)

### When to Override AI Decisions

Override the AI if:

- You have **external intelligence** about secret validity
- The secret is in a **test/development environment** (lower value)
- You have **context** the AI doesn't have access to
- The secret is **known to be rotated/revoked**

## 📊 Exploitation Intelligence

### Attack Paths

Each secret includes a realistic attack path:

**Example:**
```
"attack_path": "Full AWS API access → Enumerate all services"
```

This represents the **most likely** exploitation scenario.

### Impact Estimation

The framework estimates impact:

- **Infrastructure compromise**: AWS/GCP/Azure keys
- **Account takeover**: OAuth/Session tokens
- **Data breach**: Database credentials, API keys
- **Lateral movement**: SSH keys, service accounts

### Next Steps

The framework provides actionable next steps:

1. **IMMEDIATE_EXPLOIT**: Validate → Enumerate → Execute → Persist
2. **SECONDARY_EXPLOIT**: Verify → Assess → Plan
3. **LOW_VALUE**: Monitor → Collect intelligence

## 🕶️ OPSEC Considerations

### Secret Masking

All secrets are **automatically masked** in reports:
- First 4 characters visible
- Last 4 characters visible
- Middle portion masked

**Example:**
```
"masked_value": "ya29****Here"
```

### No Network Calls

The framework makes **zero outbound network calls**:
- All processing is local
- No validation against external services
- No token verification
- Silent operation possible

### Report Security

**Best Practices:**
- Store reports in **encrypted storage**
- Use **secure channels** for report transfer
- **Delete reports** after use
- **Never commit reports** to version control

## 🎯 Target Selection

### High-Value Targets

1. **Git Repositories**
   - Full commit history
   - Deleted secrets
   - Reused secrets across commits

2. **Source Code**
   - Configuration files
   - Hardcoded credentials
   - API keys in code

3. **Logs & Debug Artifacts**
   - Stack traces with tokens
   - Error messages with secrets
   - Debug dumps

4. **HTTP Artifacts**
   - HAR files
   - Request/response dumps
   - Mobile API traffic

## 🔍 Detection Tuning

### Adjusting Sensitivity

Edit `detector.py` to adjust:

1. **Regex Patterns**: Add vendor-specific patterns
2. **Entropy Thresholds**: Change minimum entropy
3. **Context Keywords**: Add domain-specific keywords
4. **Confidence Scoring**: Modify boost/penalty values

### Custom Secret Types

To add new secret types:

1. Add regex pattern in `Layer1RegexDetector`
2. Add valuation in `AIDecisionEngine.secret_valuations`
3. Add exploit path in `ExploitAdvisor.exploit_paths`
4. Add impact level in `ExploitAdvisor.impact_levels`

## 📈 Metrics & Reporting

### Key Metrics

Track these metrics over time:

- **Total secrets found**
- **IMMEDIATE_EXPLOIT rate**
- **Average exploitability score**
- **Reused secrets count**

### Report Analysis

Analyze reports for:

1. **Patterns**: Common secret types
2. **Reuse**: Secrets used across multiple files
3. **Context**: Where secrets are typically found
4. **Trends**: Changes over time

## ⚠️ Operational Security

### Pre-Exploitation

1. **Validate secrets** before use
2. **Check expiration** dates
3. **Verify scope** and permissions
4. **Assess detection risk**

### During Exploitation

1. **Monitor for detection**
2. **Use minimal access** necessary
3. **Avoid noisy operations**
4. **Document findings**

### Post-Exploitation

1. **Secure reports**
2. **Rotate compromised secrets** (if authorized)
3. **Document attack paths**
4. **Update detection patterns**

## 🏴 Advanced Techniques

### Chaining Secrets

The framework identifies secrets that can be chained:

- **AWS Key** → Access S3 → Find more secrets
- **OAuth Token** → Access API → Extract user data
- **SSH Key** → Server access → Lateral movement

### Historical Analysis

The framework tracks:

- **First-seen commit**: When secret was introduced
- **Reuse across files**: Same secret in multiple places
- **Shared secrets**: Secrets used across environments

Use this to:
- Identify **long-lived secrets** (higher value)
- Find **widespread exposure** (larger blast radius)
- Discover **environment overlap** (dev/prod secrets)

## 📝 Reporting Standards

### Executive Summary

Include:
- Total secrets found
- Critical findings count
- Average exploitability
- Top 3 attack paths

### Technical Details

For each critical finding:
- Secret type and masked value
- Source location
- Attack path
- Impact estimation
- Exploitation notes

### Recommendations

Based on findings:
- Immediate actions (rotate secrets)
- Long-term improvements (secret management)
- Detection enhancements
- Process changes

## 🎓 Training & Development

### Red Team Training

Use this framework to:

1. **Practice secret hunting** in controlled environments
2. **Understand attack paths** for different secret types
3. **Learn AI decision-making** in security contexts
4. **Develop exploitation skills**

### Framework Development

Contribute improvements:

1. **New detection patterns**
2. **Enhanced AI logic**
3. **Additional exploit paths**
4. **Better reporting formats**

## ⚖️ Legal & Ethical

**CRITICAL**: This framework is for:

- ✅ **Authorized security testing**
- ✅ **Red Team operations with permission**
- ✅ **Educational purposes**
- ✅ **Your own systems**

**NEVER use for**:

- ❌ Unauthorized access
- ❌ Systems you don't own
- ❌ Without explicit permission
- ❌ Malicious purposes

Always follow:
- **Responsible disclosure** for found secrets
- **Legal authorization** for all testing
- **Ethical guidelines** for security research

