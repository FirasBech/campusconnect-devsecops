# TP3 — Classification des vulnérabilités (CWE / OWASP)

Synthèse des findings des phases Code/Build/Test, classés par CWE et OWASP API
Security Top 10 (2023). Chaque ligne indique l'outil qui l'a détectée et le job
CI/CD qui la bloque (`allow_failure: false`).

## SAST — Semgrep (`semgrep_sast_report.json`, 8 findings / 9 règles)

| Règle | Fichier | CWE | OWASP API | Job CI bloquant |
|---|---|---|---|---|
| `jwt-alg-from-header-trusted` ×2 | `auth.py` | CWE-347 | API2 Broken Authentication | `semgrep_sast` |
| `jwt-weak-hardcoded-secret` | `auth.py` | CWE-798 | API2 Broken Authentication | `semgrep_sast` |
| `oauth-redirect-uri-no-allowlist` | `app.py` | CWE-601 | API8 Security Misconfiguration | `semgrep_sast` |
| `mass-assignment-sensitive-field-whitelisted` | `app.py` | CWE-915 | API3 Broken Object Property Level Authorization | `semgrep_sast` |
| `sensitive-field-in-json-response` (`password_hash`) | `app.py` | CWE-200 | API3 Broken Object Property Level Authorization | `semgrep_sast` |
| `ssrf-unvalidated-url-fetch` | `app.py` | CWE-918 | API7 Server-Side Request Forgery | `semgrep_sast` |
| `insecure-deserialization-pickle` | `app.py` | CWE-502 | API8 Security Misconfiguration | `semgrep_sast` |

La 9ᵉ règle (`ssti-user-controlled-template-string`) et la règle d'alerte
`oauth-callback-state-not-checked` (CWE-352) n'ont produit aucun finding sur ce
code : limite documentée de l'analyse par patterns — un finding absent ne prouve
pas l'absence de la faille (vérifié manuellement au TP2 : SSTI exploitable).

## SCA — Trivy fs (`trivy_fs_report.json`, `requirements.txt`)

25 vulnérabilités : 1 CRITICAL, 5 HIGH, 17 MEDIUM, 2 LOW.
PyJWT 2.9.0 (×16, correction 2.14.0), Werkzeug 3.0.3 (×6, correction 3.0.6),
requests 2.32.3 (×2, correction 2.32.4), Flask 3.0.3 (×1, correction 3.1.3).
Catégorie OWASP : API8 Security Misconfiguration / A06 Vulnerable and Outdated
Components. Job CI bloquant : `trivy_fs_sca_secrets` (HIGH,CRITICAL → exit 1).

## SCA image — Trivy image (`trivy_image_report.json`, SBOM `sbom_campusconnect.json`)

423 vulnérabilités dans l'image `campusconnect:latest` (214 MB) : 392 OS Debian 12.15
+ 31 paquets Python. Sévérités : 3 CRITICAL, 91 HIGH, 180 MEDIUM, 131 LOW, 18 UNKNOWN.
Le SBOM CycloneDX liste 122 composants. Job CI bloquant : scan image dans
`build_scan_and_dast` / `build_image_dast` (HIGH,CRITICAL → exit 1).

## Secrets — Trivy fs + Gitleaks

Trivy fs secrets : 0. Gitleaks (`gitleaks_report.json`) : 0 fuite sur le code.
Le secret en clair subsiste uniquement dans `docker-compose.audit.yml`
(`FLASK_SECRET: campus2026-compose-plaintext`), version d'audit corrigée dans
`docker-compose.yml` par `${FLASK_SECRET}` (variable d'environnement, jamais commitée).

## IaC — Trivy config

Dockerfile : 0 misconfiguration HIGH/CRITICAL. Audit manuel de
`docker-compose.audit.yml` (section 9.1 du sujet) : port applicatif publié sur
l'hôte, ni `user:` non-root ni `read_only: true`, secret en clair — corrigés dans
`docker-compose.yml` (`expose`, `user: "1000:1000"`, `read_only: true`, `${FLASK_SECRET}`).
Job CI bloquant : `trivy_iac`.

## DAST — OWASP ZAP (section 10)

Scans baseline exécutés (ZAP 2.17.1) : direct sur `http://host.docker.internal:5002`
(`zap-reports/zap_report.html`) et derrière le WAF sur
`http://host.docker.internal:8081` (`zap-waf-reports/zap-waf-report.html`, port hôte
8081 car 8080 est occupé par un autre conteneur local).
Résultat identique des deux côtés : **0 FAIL, 11 types d'alertes WARN, 57 PASS** —
le WAF en mode `DetectionOnly` ne modifie pas les réponses, il journalise.
Alertes : en-têtes de sécurité manquants (CSP, anti-clickjacking,
X-Content-Type-Options, Permissions-Policy, COEP), `Absence of Anti-CSRF Tokens`,
`Sub Resource Integrity Attribute Missing`, `Cross-Domain JavaScript Source File
Inclusion`, `User Controllable HTML Element Attribute (Potential XSS)`,
`Non-Storable Content`, `Modern Web Application` — CWE-200 / CWE-693 / OWASP
A05 Security Misconfiguration. Corrélation WAF : les sondes SQLi/XSS déclenchent
les règles CRS 942100 et 941100–941390 (score d'anomalie 8 et 23 ≥ seuil 5) —
voir `docs/operate.md`. ZAP signale, le WAF agit : en mode `Blocking`, les mêmes
sondes seraient rejetées avant d'atteindre l'application.

## Limites des outils

- **Semgrep** détecte des patterns, pas l'exploitabilité : relecture manuelle requise.
- **Trivy fs** ne voit que les dépendances déclarées ; **Trivy image** ajoute l'OS.
- **ZAP baseline** est passif (spider + règles passives) : ne remplace pas un DAST actif ni un test manuel.
- **WAF DetectionOnly** journalise sans bloquer ; passer `MODSEC_RULE_ENGINE: Blocking` pour rejeter.
