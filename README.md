# X.509RAY

X.509RAY is a terminal-based TLS and X.509 certificate trust-chain auditor. It performs strict platform trust validation, safely falls back to unauthenticated forensic inspection when validation fails, applies the 200-day 2026 CA/Browser lifespan rule, and exports JSON telemetry.

## Run

```powershell
python -m pip install -r requirements.txt
python x509ray.py
python x509ray.py github.com www.google.com
python x509ray.py expired.badssl.com wrong.host.badssl.com
python x509ray.py github.com --port 443 --output reports/github_audit.json
```

Running without targets audits the built-in production endpoints and BadSSL attack simulations.
By default, the JSON report is written to `reports/x509ray_report.json`.

## Project Layout

```text
X.509RAY/
|-- x509ray.py
|-- requirements.txt
|-- README.md
`-- reports/
```

## Output

- Rich terminal panels for pass and fail results
- Executive audit matrix
- Cryptographic SHA-256 certificate fingerprint
- TLS protocol and cipher suite
- Rejection reason and OpenSSL verification code
- Certificate subject, issuer, SANs, validity, lifespan, and remaining days
- 2026 CA/Browser 200-day validity compliance
