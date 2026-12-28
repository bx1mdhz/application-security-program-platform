"""Application Security Program Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'owner-missing', 'title': 'No named AppSec program owner', 'severity': 'high', 'category': 'governance', 'kind': 'eq', 'key': 'appsec_owner_named', 'values': ['false'], 'good': 'true', 'fix': 'Name one accountable AppSec owner.'}, {'id': 'executive-sponsor-missing', 'title': 'No executive sponsor', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'executive_sponsor_named', 'values': ['false'], 'good': 'true', 'fix': 'Get sponsorship to enforce gates and fund tooling.'}, {'id': 'app-inventory-missing', 'title': 'No application inventory', 'severity': 'high', 'category': 'governance', 'kind': 'missing', 'key': 'application_inventory', 'values': [], 'good': 'cmdb-apps', 'fix': 'Inventory every app, owner and data classification.'}, {'id': 'risk-ranking-missing', 'title': 'Apps are not ranked by risk', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'apps_risk_ranked', 'values': ['false'], 'good': 'true', 'fix': 'Rank by exposure and data sensitivity; focus there first.'}, {'id': 'secure-sdlc-missing', 'title': 'No secure SDLC defined', 'severity': 'high', 'category': 'sdlc', 'kind': 'eq', 'key': 'secure_sdlc_defined', 'values': ['false'], 'good': 'true', 'fix': 'Define security steps per SDLC phase.'}, {'id': 'threat-modeling-missing', 'title': 'Threat modeling is not done for new features', 'severity': 'high', 'category': 'sdlc', 'kind': 'eq', 'key': 'threat_modeling_done', 'values': ['false'], 'good': 'true', 'fix': 'Threat-model significant changes before building.'}, {'id': 'security-requirements-missing', 'title': 'No security requirements/abuse cases', 'severity': 'medium', 'category': 'sdlc', 'kind': 'eq', 'key': 'security_requirements_defined', 'values': ['false'], 'good': 'true', 'fix': 'Write security requirements and abuse cases.'}, {'id': 'sast-missing', 'title': 'No SAST in CI', 'severity': 'high', 'category': 'testing', 'kind': 'eq', 'key': 'sast_in_ci', 'values': ['false'], 'good': 'true', 'fix': 'Run SAST on every pull request.'}, {'id': 'dast-missing', 'title': 'No DAST against staging', 'severity': 'medium', 'category': 'testing', 'kind': 'eq', 'key': 'dast_in_pipeline', 'values': ['false'], 'good': 'true', 'fix': 'Run DAST against a staging environment.'}, {'id': 'sca-missing', 'title': 'No dependency (SCA) scanning', 'severity': 'high', 'category': 'testing', 'kind': 'eq', 'key': 'sca_in_ci', 'values': ['false'], 'good': 'true', 'fix': 'Scan dependencies for known CVEs in CI.'}, {'id': 'secret-scanning-missing', 'title': 'No secret scanning in repos/CI', 'severity': 'critical', 'category': 'testing', 'kind': 'eq', 'key': 'secret_scanning_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Block commits containing secrets.'}, {'id': 'iac-scanning-missing', 'title': 'No IaC scanning', 'severity': 'medium', 'category': 'testing', 'kind': 'eq', 'key': 'iac_scanning_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Scan Terraform/Kubernetes manifests in CI.'}, {'id': 'container-scanning-missing', 'title': 'No container image scanning', 'severity': 'high', 'category': 'testing', 'kind': 'eq', 'key': 'container_scanning_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Scan images and block critical CVEs.'}, {'id': 'pentest-missing', 'title': 'No regular penetration testing', 'severity': 'high', 'category': 'testing', 'kind': 'eq', 'key': 'annual_pentest_done', 'values': ['false'], 'good': 'true', 'fix': 'Pentest critical apps at least yearly.'}, {'id': 'bug-bounty-missing', 'title': 'No disclosure/bug-bounty channel', 'severity': 'medium', 'category': 'testing', 'kind': 'eq', 'key': 'disclosure_channel_exists', 'values': ['false'], 'good': 'true', 'fix': 'Give researchers a safe reporting channel.'}, {'id': 'code-review-security-missing', 'title': 'Code review has no security checklist', 'severity': 'medium', 'category': 'sdlc', 'kind': 'eq', 'key': 'security_code_review_checklist', 'values': ['false'], 'good': 'true', 'fix': 'Add auth, input, crypto and logging checks to review.'}, {'id': 'branch-protection-off', 'title': 'Main branch is not protected', 'severity': 'high', 'category': 'sdlc', 'kind': 'eq', 'key': 'branch_protection_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Require reviews and passing checks to merge.'}, {'id': 'signed-commits-off', 'title': 'Commits/artifacts are not signed', 'severity': 'medium', 'category': 'supply', 'kind': 'eq', 'key': 'artifact_signing_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Sign artifacts and verify signatures at deploy.'}, {'id': 'sbom-missing', 'title': 'No SBOM generated', 'severity': 'medium', 'category': 'supply', 'kind': 'eq', 'key': 'sbom_generated', 'values': ['false'], 'good': 'true', 'fix': 'Generate an SBOM per release.'}, {'id': 'dependency-pinning-off', 'title': 'Dependencies are not pinned/locked', 'severity': 'medium', 'category': 'supply', 'kind': 'eq', 'key': 'dependencies_pinned', 'values': ['false'], 'good': 'true', 'fix': 'Pin versions with lockfiles and hashes.'}, {'id': 'critical-sla-slow', 'title': 'Critical vuln fix SLA is over 14 days', 'severity': 'high', 'category': 'remediation', 'kind': 'gt', 'key': 'critical_fix_sla_days', 'values': ['14'], 'good': '7', 'fix': 'Fix criticals within a week.'}, {'id': 'high-sla-slow', 'title': 'High vuln fix SLA is over 30 days', 'severity': 'medium', 'category': 'remediation', 'kind': 'gt', 'key': 'high_fix_sla_days', 'values': ['30'], 'good': '14', 'fix': 'Fix highs within two weeks.'}, {'id': 'exception-process-missing', 'title': 'No risk-exception process with expiry', 'severity': 'medium', 'category': 'remediation', 'kind': 'eq', 'key': 'exception_process_defined', 'values': ['false'], 'good': 'true', 'fix': 'Exceptions need owner, compensating controls and expiry.'}, {'id': 'backlog-unreviewed', 'title': 'Security backlog is not reviewed regularly', 'severity': 'medium', 'category': 'remediation', 'kind': 'eq', 'key': 'backlog_reviewed_monthly', 'values': ['false'], 'good': 'true', 'fix': 'Review and burn down the security backlog monthly.'}, {'id': 'developer-training-missing', 'title': 'Developers get no secure-coding training', 'severity': 'high', 'category': 'training', 'kind': 'eq', 'key': 'developer_training_done', 'values': ['false'], 'good': 'true', 'fix': 'Train developers yearly with hands-on labs.'}, {'id': 'champions-missing', 'title': 'No security champions in teams', 'severity': 'low', 'category': 'training', 'kind': 'eq', 'key': 'security_champions_exist', 'values': ['false'], 'good': 'true', 'fix': 'Name a champion per team.'}, {'id': 'onboarding-training-missing', 'title': 'New developers get no security onboarding', 'severity': 'medium', 'category': 'training', 'kind': 'eq', 'key': 'security_onboarding_done', 'values': ['false'], 'good': 'true', 'fix': 'Include security in developer onboarding.'}, {'id': 'auth-standard-missing', 'title': 'No standard auth library/pattern', 'severity': 'high', 'category': 'standards', 'kind': 'eq', 'key': 'auth_standard_defined', 'values': ['false'], 'good': 'true', 'fix': 'Standardise on one vetted auth approach (OIDC).'}, {'id': 'crypto-standard-missing', 'title': 'No cryptography standard', 'severity': 'high', 'category': 'standards', 'kind': 'eq', 'key': 'crypto_standard_defined', 'values': ['false'], 'good': 'true', 'fix': 'Ban home-grown crypto; standardise libraries/algorithms.'}, {'id': 'logging-standard-missing', 'title': 'No security logging standard', 'severity': 'medium', 'category': 'standards', 'kind': 'eq', 'key': 'security_logging_standard', 'values': ['false'], 'good': 'true', 'fix': 'Log auth, admin and data-access events centrally.'}, {'id': 'input-validation-standard-missing', 'title': 'No input-validation/output-encoding standard', 'severity': 'medium', 'category': 'standards', 'kind': 'eq', 'key': 'validation_standard_defined', 'values': ['false'], 'good': 'true', 'fix': 'Standardise validation and encoding helpers.'}, {'id': 'api-security-standard-missing', 'title': 'No API security standard', 'severity': 'high', 'category': 'standards', 'kind': 'eq', 'key': 'api_security_standard', 'values': ['false'], 'good': 'true', 'fix': 'Cover authz per object, rate limits and schema validation.'}, {'id': 'secrets-management-missing', 'title': 'Secrets are not in a vault/manager', 'severity': 'critical', 'category': 'standards', 'kind': 'eq', 'key': 'secrets_in_vault', 'values': ['false'], 'good': 'true', 'fix': 'Store secrets in a vault with rotation.'}, {'id': 'waf-missing', 'title': 'No WAF/rate limiting on public apps', 'severity': 'medium', 'category': 'runtime', 'kind': 'eq', 'key': 'waf_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Protect public apps with WAF and rate limits.'}, {'id': 'rasp-monitoring-missing', 'title': 'No runtime attack monitoring/alerting', 'severity': 'medium', 'category': 'runtime', 'kind': 'eq', 'key': 'runtime_monitoring_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Alert on exploitation attempts in production.'}, {'id': 'headers-standard-missing', 'title': 'Security headers are not standardised', 'severity': 'medium', 'category': 'runtime', 'kind': 'eq', 'key': 'security_headers_standard', 'values': ['false'], 'good': 'true', 'fix': 'Ship HSTS/CSP/nosniff by default.'}, {'id': 'tls-standard-missing', 'title': 'No TLS standard (versions/certs)', 'severity': 'medium', 'category': 'runtime', 'kind': 'eq', 'key': 'tls_standard_defined', 'values': ['false'], 'good': 'true', 'fix': 'Require TLS 1.2+, automate certificate renewal.'}, {'id': 'metrics-missing', 'title': 'AppSec metrics are not tracked', 'severity': 'medium', 'category': 'metrics', 'kind': 'eq', 'key': 'appsec_metrics_tracked', 'values': ['false'], 'good': 'true', 'fix': 'Track coverage, SLA compliance and escaped defects.'}, {'id': 'coverage-unknown', 'title': 'Scanning coverage across repos is unknown', 'severity': 'medium', 'category': 'metrics', 'kind': 'eq', 'key': 'scan_coverage_known', 'values': ['false'], 'good': 'true', 'fix': 'Measure what percentage of repos/apps are scanned.'}, {'id': 'false-positive-tuning-missing', 'title': 'Scanner false positives are not tuned', 'severity': 'low', 'category': 'metrics', 'kind': 'eq', 'key': 'scanner_tuning_done', 'values': ['false'], 'good': 'true', 'fix': 'Tune rules so developers trust findings.'}, {'id': 'gate-policy-missing', 'title': 'No build-gate policy for critical findings', 'severity': 'high', 'category': 'sdlc', 'kind': 'eq', 'key': 'build_gate_policy_defined', 'values': ['false'], 'good': 'true', 'fix': 'Block merges on new critical/high findings.'}, {'id': 'legacy-apps-unassessed', 'title': 'Legacy apps have not been assessed', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'legacy_apps_assessed', 'values': ['false'], 'good': 'true', 'fix': 'Assess or retire legacy applications.'}, {'id': 'third-party-apps-unreviewed', 'title': 'Third-party/SaaS apps are not reviewed', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'saas_apps_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Review SaaS data access and SSO before adoption.'}, {'id': 'incident-playbook-missing', 'title': 'No app-security incident playbook', 'severity': 'high', 'category': 'runtime', 'kind': 'eq', 'key': 'appsec_incident_playbook', 'values': ['false'], 'good': 'true', 'fix': 'Prepare playbooks for account takeover, data leak, defacement.'}, {'id': 'tabletop-missing', 'title': 'No tabletop exercises', 'severity': 'low', 'category': 'runtime', 'kind': 'eq', 'key': 'tabletop_exercises_done', 'values': ['false'], 'good': 'true', 'fix': 'Run a tabletop exercise yearly.'}, {'id': 'budget-missing', 'title': 'No AppSec budget', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'appsec_budget_allocated', 'values': ['false'], 'good': 'true', 'fix': 'Fund tooling, training and testing.'}, {'id': 'roadmap-missing', 'title': 'No AppSec roadmap/maturity model', 'severity': 'low', 'category': 'governance', 'kind': 'eq', 'key': 'appsec_roadmap_exists', 'values': ['false'], 'good': 'true', 'fix': 'Use a maturity model (e.g. SAMM/BSIMM) and roadmap.'}, {'id': 'policy-exceptions-forever', 'title': 'Policy exceptions never expire', 'severity': 'medium', 'category': 'remediation', 'kind': 'eq', 'key': 'exceptions_expire', 'values': ['false'], 'good': 'true', 'fix': 'Expire exceptions and re-review them.'}, {'id': 'prod-data-in-test', 'title': 'Production data is used in test environments', 'severity': 'high', 'category': 'sdlc', 'kind': 'eq', 'key': 'prod_data_masked_in_test', 'values': ['false'], 'good': 'true', 'fix': 'Mask/synthesise test data; never copy raw prod data.'}, {'id': 'feature-flags-unreviewed', 'title': 'Feature flags bypass security review', 'severity': 'low', 'category': 'sdlc', 'kind': 'eq', 'key': 'feature_flags_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Review flags that change auth or data exposure.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
