# Risk scoring (app/risk.py)

The score is a **sum of documented, capped rule weights (0–100)**. It is an explainable indicator of
observed risk signals, **not a calibrated probability of malware**. Every point is traceable to an
evidence ID in the report's *Risk score breakdown* table.

## Category caps

| Category | Cap | Sources |
|---|---|---|
| permissions | 30 | Sensitive permissions (`app/static/rules.py: SENSITIVE_PERMISSIONS`, 1–12 pts each) |
| permission_combinations | 20 | Known risky combinations (overlay+accessibility 12, SMS+internet 8, surveillance set 6, notifications+internet 5, dropper 4, boot+sensitive 3) |
| code_indicators | 25 | DEX string-table indicators (SMS send 6, accessibility automation 6, device-admin actions 6, SMS DB 5, root/su 5, dynamic code loading 4, …), packer detected 8 |
| configuration | 15 | debuggable 8, unsigned 10, debug certificate 5, test-only 4, cleartext 3, v1-only signature 2, allowBackup 0.5, exported components without permission (provider/service 2, receiver/activity 1, subtotal ≤ 6) |
| network | 15 | Suspicious endpoints (Telegram bot API / Discord webhook 6, ngrok 5, dynamic DNS / pastebin 4), MobSF bad domain 8, hardcoded IPs 3, plain HTTP URLs 1 |
| scanner | 12 | MobSF findings by severity (critical 5, high 3, medium 1) |
| dynamic | 35 | Sandbox signatures (high 8, medium 4, low 1) |
| identity | 15 | Google ON only: possible brand impersonation 15, possible identity mismatch 8 |

## Avoiding double counting

* Findings for the **same capability** (e.g. `SEND_SMS`, `READ_SMS`, `RECEIVE_SMS` → `sms`):
  strongest finding counts 100%, each additional one 25%, capability capped at 12 (permissions).
* A **code indicator that confirms a capability already scored from permissions** (e.g. SmsManager code
  + SMS permission) counts at 50%.
* Exported components share a 6-point subtotal.

## Category thresholds

| Result | Rule |
|---|---|
| High Risk | score ≥ 60 **and** at least one strong (high/critical) combination, code, network, dynamic, identity or scanner finding; or an existing sandbox score ≥ 8/10 |
| Suspicious | score ≥ 30 (also used when ≥ 60 but no strong indicator exists) |
| Inconclusive | static analysis failed; or score < 30 while the code is packed / no DEX was found |
| Low Risk Observed | everything else |

## Google ON/OFF

* OFF: identity evidence does not exist, so it cannot add points.
* ON: only `possible_brand_impersonation` and `possible_identity_mismatch` add points.
  `no_matching_listing`, `inconclusive` and `verification_unavailable` add **0** (absence of a listing is not evidence of malware).
* `exact_package_listing_found` adds 0 and **does not subtract** points, because a listing does not prove the APK is the official build.
  When the Play category makes a capability expected (e.g. SMS for Communication apps) this is stated as context in the rationale only.
