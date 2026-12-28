# Application Security Program Platform

BIG offline application security (AppSec) program platform: governance, secure SDLC, SAST/DAST/SCA/secret scanning, supply chain, remediation SLAs, training, standards, runtime protection, metrics, dashboard and roadmap.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "appsec_owner_named = false" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (50)

- [high] No named AppSec program owner (governance)
- [medium] No executive sponsor (governance)
- [high] No application inventory (governance)
- [medium] Apps are not ranked by risk (governance)
- [high] No secure SDLC defined (sdlc)
- [high] Threat modeling is not done for new features (sdlc)
- [medium] No security requirements/abuse cases (sdlc)
- [high] No SAST in CI (testing)
- [medium] No DAST against staging (testing)
- [high] No dependency (SCA) scanning (testing)
- [critical] No secret scanning in repos/CI (testing)
- [medium] No IaC scanning (testing)
- [high] No container image scanning (testing)
- [high] No regular penetration testing (testing)
- [medium] No disclosure/bug-bounty channel (testing)
- [medium] Code review has no security checklist (sdlc)
- [high] Main branch is not protected (sdlc)
- [medium] Commits/artifacts are not signed (supply)
- [medium] No SBOM generated (supply)
- [medium] Dependencies are not pinned/locked (supply)
- [high] Critical vuln fix SLA is over 14 days (remediation)
- [medium] High vuln fix SLA is over 30 days (remediation)
- [medium] No risk-exception process with expiry (remediation)
- [medium] Security backlog is not reviewed regularly (remediation)
- [high] Developers get no secure-coding training (training)
- [low] No security champions in teams (training)
- [medium] New developers get no security onboarding (training)
- [high] No standard auth library/pattern (standards)
- [high] No cryptography standard (standards)
- [medium] No security logging standard (standards)
- [medium] No input-validation/output-encoding standard (standards)
- [high] No API security standard (standards)
- [critical] Secrets are not in a vault/manager (standards)
- [medium] No WAF/rate limiting on public apps (runtime)
- [medium] No runtime attack monitoring/alerting (runtime)
- [medium] Security headers are not standardised (runtime)
- [medium] No TLS standard (versions/certs) (runtime)
- [medium] AppSec metrics are not tracked (metrics)
- [medium] Scanning coverage across repos is unknown (metrics)
- [low] Scanner false positives are not tuned (metrics)
- [high] No build-gate policy for critical findings (sdlc)
- [medium] Legacy apps have not been assessed (governance)
- [medium] Third-party/SaaS apps are not reviewed (governance)
- [high] No app-security incident playbook (runtime)
- [low] No tabletop exercises (runtime)
- [medium] No AppSec budget (governance)
- [low] No AppSec roadmap/maturity model (governance)
- [medium] Policy exceptions never expire (remediation)
- [high] Production data is used in test environments (sdlc)
- [low] Feature flags bypass security review (sdlc)

## License

MIT — see [LICENSE](LICENSE).
