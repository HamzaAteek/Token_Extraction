# Hybrid AI Red Team Secret Exploitation Framework

## 🎯 Overview

A **Hybrid Intelligence** Red Team framework that combines rule-based detection with non-rule-based AI decision-making. The framework finds leaked secrets, automatically determines exploitability using probabilistic reasoning, simulates real-world attack paths with graph-based reasoning, and prioritizes secrets by attack value. This tool operates like an autonomous Red Team analyst with an **Exploit-First** mindset.

## 🔴 Core Philosophy

- **Exploitability > Detection**: Detection is useless unless it leads to exploitation
- **Value > Quantity**: Quality over quantity
- **Automation > Manual review**: AI decides, not the user
- **Exploit-First**: Imagine how attackers could chain secrets with unknown weaknesses
- **Hybrid Intelligence**: Rule-based detection + AI-driven decisions

## 🏗️ Hybrid Architecture

The framework uses a **Hybrid Intelligence Architecture**:

1. **Scanner** (`scanner.py`): Scans Git repositories, source code, logs, and HTTP artifacts
2. **Detector** (`detector.py`): **Rule-based** 4-layer detection (Regex → Entropy → Context → Historical) - **detection only, no decisions**
3. **Token Normalizer** (`token_normalizer.py`): **NEW** - Normalizes tokens, generates fingerprints, extracts features
4. **AI Decision Engine** (`ai_engine.py`): **Non-rule-based** probabilistic reasoning, similarity matching, learning from patterns
5. **Exploit Advisor** (`exploit_advisor.py`): **Graph-based** attack path generation, attack chains, intelligent reasoning
6. **Report Generator** (`report_generator.py`): Outputs actionable JSON intelligence

### Architecture Flow

```
Scanner → Rule-Based Detector → Token Normalizer → Feature Extraction 
→ Non-Rule-Based AI → Graph-Based Exploit Reasoner → Report Generator
```

**See [HYBRID_ARCHITECTURE.md](HYBRID_ARCHITECTURE.md) for detailed architecture documentation.**

## 🚀 Usage

### Basic Usage

```bash
python main.py /path/to/target
```

### Save Report to File

```bash
python main.py /path/to/target --output report.json
```

### Silent Mode

```bash
python main.py /path/to/target --silent --output report.json
```

## 📊 Output Format

The framework generates JSON reports with the following structure:

```json
{
  "summary": {
    "total_secrets_found": 10,
    "immediate_exploit": 3,
    "secondary_exploit": 5,
    "low_value": 2,
    "critical_priority": 3,
    "high_priority": 5,
    "medium_priority": 2,
    "average_exploitability": 7.5,
    "reused_secrets": 2
  },
  "findings": [
    {
      "secret_type": "OAuth Bearer Token",
      "masked_value": "ya29.****",
      "source": "git_commit_history",
      "file": "src/config.js",
      "commit": "f3a91c2",
      "entropy": 5.12,
      "ai_decision": "IMMEDIATE_EXPLOIT",
      "attack_path": "Abuse API to access user data",
      "impact": "Account takeover",
      "priority": "CRITICAL",
      "exploitability_score": 8,
      "provider": "Google OAuth",
      "privilege_level": "medium",
      "blast_radius": "user",
      "attack_roi": "HIGH",
      "confidence": 0.85,
      "reused": false,
      "reuse_count": 1,
      "decision_reasoning": {
        "chosen_path": "IMMEDIATE_EXPLOIT",
        "reasoning": ["High exploitability score indicates immediate value"],
        "alternative_paths": [...],
        "system_confidence": 0.8
      },
      "exploitation_notes": [...],
      "next_steps": [...]
    }
  ]
}
```

## 🔍 Detection Layers

### Layer 1: Aggressive Regex
- Vendor-specific API keys (AWS, GCP, Azure)
- JWTs and OAuth tokens
- Session tokens
- Private keys (RSA, SSH, PEM)
- Base64/Hex encoded secrets

### Layer 2: Entropy Scoring
- Shannon entropy calculation
- Filters hashes and UUIDs
- Boosts score if entropy + context match

### Layer 3: Context Correlation
- Boosts confidence if near keywords: `token`, `secret`, `key`, `auth`, `bearer`, etc.
- Reduces confidence if near: `example`, `test`, `dummy`, `placeholder`

### Layer 4: Historical & Reuse Analysis
- Tracks first-seen commit
- Detects reuse across services
- Identifies shared secrets between environments

## 🧠 Hybrid AI Decision Engine

The **non-rule-based AI engine** uses probabilistic reasoning and learning:

### Classification (Probabilistic)
- **IMMEDIATE_EXPLOIT**: High probability of successful exploitation
- **SECONDARY_EXPLOIT**: Moderate probability, requires assessment
- **LOW_VALUE**: Low probability or invalid
- **IGNORE**: Very low probability, likely false positive

### Key Features
- **Probabilistic Reasoning**: Soft classifications with probability distributions
- **Similarity Matching**: Compares to previously observed secrets using cosine similarity
- **Learning System**: Knowledge base improves over time
- **Uncertainty Quantification**: Explicit confidence and uncertainty scores
- **Explainable**: Explains decisions with similarity to past secrets

### Example AI Reasoning
```
"This token closely resembles IMMEDIATE_EXPLOIT tokens previously 
observed in CI pipelines (similarity: 87%). Similar cases resulted 
in successful API abuse in approximately 72% of observed patterns.

Uncertainty level: 13%. Consider additional validation before exploitation."
```

For each decision, the engine provides:
- **Why** this decision was made (with similarity references)
- **Uncertainty** level explicitly stated
- **2 alternative paths** with probabilities
- **System confidence** score

## 💣 Exploit-First Logic (Graph-Based)

For every confirmed secret, the framework automatically generates:

- **Intelligent attack path**: Generated using graph-based reasoning
- **Attack chains**: Multi-step exploitation sequences
- **Impact estimation**: AI-confidence-adjusted impact assessment
- **Next steps**: Actionable exploitation guidance based on AI confidence

### Graph-Based Attack Paths

The exploit advisor builds attack graphs using NetworkX:
- **Nodes**: Secrets and attack primitives
- **Edges**: "enables" and "chains_to" relationships
- **Path Finding**: Discovers shortest/most effective sequences

### Example Attack Paths & Chains

- **AWS Key** → S3 enumeration → Data exfiltration
- **OAuth Token** → API abuse → Account takeover
- **JWT** → alg=none check → Token forgery → Privilege escalation
- **SSH Key + Session Token** → Server access → Session hijacking → Persistence

### AI-Confidence Based Selection
- **High confidence (>0.8)**: Aggressive exploitation paths
- **Medium confidence (0.6-0.8)**: Conservative validation paths
- **Low confidence (<0.6)**: Assessment and monitoring

## 📈 Risk & Value Scoring

Each secret receives:

- **Exploitability Score** (1-10)
- **Blast Radius** (User / Project / Org)
- **Privilege Level** (Low / Medium / High)
- **Attack ROI** (Low / Medium / High / Very High)

## 🕶️ OPSEC & Stealth

- **Automatic secret masking** in reports
- **No outbound network calls**
- **Silent mode** available
- **Local processing only**

## 🎯 Target Attack Surface

The framework aggressively scans:

1. **Git Repositories**: Full commit history, deleted secrets, reused secrets
2. **Source Code & Configurations**: .env, .yaml, .json, .ini, JS, TS, Python, PHP, Go
3. **Logs & Debug Artifacts**: Stack traces, debug dumps, error responses
4. **HTTP Artifacts**: Authorization headers, cookies, OAuth flows

## 🔐 High-Value Secrets Hunted

- Cloud API Keys (AWS, GCP, Azure)
- OAuth Bearer Tokens
- JWT Access & Refresh Tokens
- Session Tokens
- Private Keys (RSA / PEM / SSH)
- Webhooks & CI secrets

## 📦 Requirements

- Python 3.7+
- Core dependencies (see `requirements.txt`):
  - `numpy` - Numerical operations
  - `scikit-learn` - Clustering, similarity, ML algorithms
  - `networkx` - Graph-based reasoning
  - `joblib` - Model persistence

Install dependencies:
```bash
pip install -r requirements.txt
```

## ⚠️ Disclaimer

This framework is designed for **authorized security testing and Red Team operations only**. Unauthorized use against systems you don't own or have explicit permission to test is illegal and unethical.

## 📝 Code Comments

All code comments are in Arabic as specified in the requirements.

## 🏴 Final Goal

Create a weapon-grade autonomous Red Team framework capable of:

- Turning leaked secrets into real attack paths
- Making exploitation decisions without human input
- Mimicking how professional attackers think and act

