# Quick Start Guide

## Installation

No installation required! The framework uses only Python standard library.

**Requirements:**
- Python 3.7 or higher

## Basic Usage

### 1. Test the Framework

Run the test script to verify everything works:

```bash
python test_framework.py
```

This will:
- Create a test directory with sample secrets
- Run the framework
- Generate a test report

### 2. Scan a Target

Scan a directory or Git repository:

```bash
python main.py /path/to/target
```

### 3. Save Report

Save the report to a JSON file:

```bash
python main.py /path/to/target --output report.json
```

### 4. Silent Mode

Run in silent mode (no console output):

```bash
python main.py /path/to/target --silent --output report.json
```

## Example Output

The framework will output:

1. **Scanning Phase**: Shows how many files/artifacts were scanned
2. **Detection Phase**: Shows how many potential secrets were detected
3. **AI Analysis Phase**: Performs intelligent classification
4. **Report Generation**: Creates exploitation intelligence

### Sample Report Structure

```json
{
  "summary": {
    "total_secrets_found": 5,
    "immediate_exploit": 2,
    "secondary_exploit": 2,
    "low_value": 1,
    "critical_priority": 2,
    "high_priority": 2,
    "medium_priority": 1
  },
  "findings": [
    {
      "secret_type": "AWS_SECRET_ACCESS_KEY",
      "masked_value": "wJal****EXAMPLEKEY",
      "ai_decision": "IMMEDIATE_EXPLOIT",
      "attack_path": "Full AWS API access → Enumerate all services",
      "priority": "CRITICAL",
      "exploitability_score": 10
    }
  ]
}
```

## Understanding the Output

### AI Decision Classifications

- **IMMEDIATE_EXPLOIT**: High-value secret, ready for exploitation
- **SECONDARY_EXPLOIT**: Medium-value secret, requires assessment
- **LOW_VALUE**: Low confidence or invalid secret

### Priority Levels

- **CRITICAL**: Immediate exploitation recommended
- **HIGH**: High-value target
- **MEDIUM**: Requires further analysis

### Exploitability Score

Range: 1-10
- **8-10**: Highly exploitable
- **5-7**: Moderately exploitable
- **1-4**: Low exploitability

## Advanced Usage

### Scanning Specific File Types

The framework automatically scans:
- Git repositories (commit history, files)
- Source code (.js, .ts, .py, .php, .go, etc.)
- Configuration files (.env, .yaml, .json, .ini)
- Log files (*.log, *error*, *debug*)
- HTTP artifacts (*.har, *http*, *request*)

### Customizing Detection

Edit `detector.py` to:
- Add new regex patterns
- Adjust entropy thresholds
- Modify context keywords

### Customizing AI Decisions

Edit `ai_engine.py` to:
- Adjust secret valuations
- Modify exploitability scoring
- Change classification thresholds

## Troubleshooting

### No Secrets Found

- Verify the target path exists
- Check file permissions
- Ensure files contain actual secrets (not just examples)

### Low Confidence Scores

- Secrets may be in test/example files
- Context may not match expected patterns
- Entropy may be too low (likely hash/UUID)

### Framework Errors

- Ensure Python 3.7+
- Check file permissions
- Verify target path is accessible

## Best Practices

1. **Always use --output** to save reports
2. **Review reports carefully** before exploitation
3. **Validate secrets** before use
4. **Follow responsible disclosure** for found secrets
5. **Use silent mode** in automated environments

## Security Notes

- The framework **masks secrets** in reports automatically
- **No network calls** are made
- All processing is **local**
- Reports should be **securely stored**

## Next Steps

1. Run `test_framework.py` to verify setup
2. Scan a test directory
3. Review the generated report
4. Customize detection patterns if needed
5. Integrate into your Red Team workflow

