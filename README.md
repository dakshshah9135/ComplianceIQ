# 🛡️ ComplianceIQ — GRC Risk & Compliance Analyzer

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![Framework](https://img.shields.io/badge/Framework-NIST%20CSF%202.0-navy)
![License](https://img.shields.io/badge/License-MIT-green)
![Domain](https://img.shields.io/badge/Domain-GRC%20%7C%20Cybersecurity-purple)

A GRC (Governance, Risk & Compliance) assessment tool that maps an organization's security controls against the **NIST Cybersecurity Framework (CSF) 2.0**, generates a **risk register** with likelihood × impact scoring, identifies **compliance gaps**, and produces a professional **audit-ready HTML report**.

## Features
- 📋 **NIST CSF 2.0 Assessment** — all 106 subcategories across 22 categories and 6 functions (Govern, Identify, Protect, Detect, Respond, Recover)
- 📊 **Maturity Scoring** — 5-level scale (Not Implemented → Adaptive) per control with gap analysis  
- ⚠️ **Risk Register** — Likelihood × Impact matrix, risk heatmap, risk treatment tracking
- 🎯 **Gap Analysis** — Identifies and prioritizes subcategories below Repeatable maturity
- ✅ **Compliance %** — Share of all 106 subcategories rated Repeatable (3) or above; subcategories left out of the assessment count as 0
- 📈 **Radar Chart** — SVG radar chart of function-level maturity scores
- 🏢 **India-aware** — Risk scenarios include RBI/SEBI regulatory compliance context
- 💡 **Recommendations** — Prioritized, actionable remediation guidance
- 📄 **HTML Report** — Professional, audit-ready report with full evidence trail

## Usage
```bash
# Assess an organization
python complianceiq.py sample_assessments/sample_org.json

# Custom output
python complianceiq.py assessment.json --output my_report.html

# Terminal only (no report)
python complianceiq.py assessment.json --no-report
```

## Assessment File Format
Create a JSON file with your organization details and a maturity rating (0–4) for each CSF 2.0 subcategory. IDs use the CSF 2.0 two-digit format (`GV.OC-01`, `PR.AA-05`). Subcategories you leave out are scored as 0 (Not Implemented). IDs that are not CSF 2.0 subcategories (for example, CSF 1.1 IDs such as `PR.AC-1`) are ignored and listed as a warning.
```json
{
  "organization": { "name": "Acme Corp", "industry": "FinTech", ... },
  "control_assessments": {
    "GV.PO-01": { "maturity": 1, "notes": "Policy drafted, not yet approved." },
    "ID.AM-01": { "maturity": 2, "notes": "Hardware inventory partially complete." },
    "PR.AA-01": { "maturity": 3, "notes": "Identity lifecycle managed in AD." }
  },
  "risk_register": [
    { "id": "RSK-001", "title": "Data Breach", "likelihood": 4, "impact": 5, ... }
  ]
}
```

## Framework Source
`config/nist_csf.json` holds the active functions, categories and subcategories of [NIST CSF 2.0](https://www.nist.gov/cyberframework) (NIST CSWP 29, February 2024), generated from the CSF 2.0 Core export in the NIST Cybersecurity and Privacy Reference Tool. Subcategory text is NIST's wording. Withdrawn CSF 1.1 subcategories are not included.

## Maturity Levels
| Level | Label | Score |
|-------|-------|-------|
| 0 | Not Implemented | 0% |
| 1 | Partial | 25% |
| 2 | Risk Informed | 50% |
| 3 | Repeatable ✅ | 75% |
| 4 | Adaptive (Optimal) | 100% |

The labels borrow the names of the CSF Implementation Tiers. ComplianceIQ applies them per subcategory as a simple maturity scale; this is the tool's own scoring convention, not something CSF 2.0 defines.

## Project Structure
```
ComplianceIQ/
├── complianceiq.py              # CLI entry point
├── core/
│   ├── analyzer.py              # NIST CSF mapping, gap & risk scoring engine
│   └── reporter.py              # HTML report + radar chart + risk heatmap
├── config/
│   └── nist_csf.json            # NIST CSF 2.0 Core: 6 functions, 22 categories, 106 subcategories
└── sample_assessments/
    └── sample_org.json          # Fictional FinTech org assessment (106 subcategories, 8 risks)
```

## Author
**Daksh Shah** — B.Tech Cybersecurity, SAKEC Mumbai  
Interested in GRC Analysis, Risk Management, and Information Security compliance.  
[![LinkedIn](https://img.shields.io/badge/LinkedIn-daksh--shah9135-blue)](https://linkedin.com/in/daksh-shah9135)

MIT License — For authorized GRC assessment use only.
