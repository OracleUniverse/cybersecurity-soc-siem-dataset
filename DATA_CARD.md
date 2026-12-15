# Cybersecurity SOC / SIEM Multi-Stage Attack Logs (6 Tables)

**100% Synthetic / Zero Real PII or Corporate IPs / MITRE ATT&CK®-Mapped**

This dataset models a realistic enterprise Security Operations Center (SOC) & SIEM pipeline across **6 linked Parquet tables**—designed for:
* **Multi-Stage Attack Detection & Security AI** (correlated `auth_events` → `network_flows` → `edr_soc_alerts` kill chains with zero single-table target leakage)
* **SIEM / SOAR Rule Engineering & Alert Triage** (realistic benign false-positive storms, MFA denials, and off-hours admin activity)
* **Data Engineering, DuckDB, Spark & Lakehouse Benchmarking** (25M rows in ZSTD Parquet + `ground_truth.json` + SHA-256 checksums)
* **Multilingual SOC Localization** (idiomatic cybersecurity terminology in `en`, `de`, `ar`, `es`, and `multi`)

---

## 1. Editions & Language Subfolders

| Locale Flag | Subfolder | Target Market & SOC Terminology |
| :--- | :--- | :--- |
| `--locale en` *(Default)* | `en/` | English (`en_US`, `en_GB`, `en_AU`) |
| `--locale de` | `de/` | German (`de_DE`, `de_AT`, `de_CH`) — DACH / BSI SOC |
| `--locale ar` | `ar/` | Arabic (`ar_JO`, `ar_SA`, `ar_AE`, `ar_QA`) — MENA / GCC SOC |
| `--locale es` | `es/` | Spanish (`es_ES`, `es_MX`, `es_CO`, `es_CL`) — Spain & LatAm |
| `--locale multi` | `multi/` | Mixed UTF-8 Stress Edition (EN + DE + AR + ES combined) |

| Pack Size | Total Rows | Format | Availability |
| :--- | :--- | :--- | :--- |
| **Free 100K Sample (`sample`)** | **100,025 rows** | Parquet (ZSTD) + `ground_truth.json` + `csv_preview_1000/` | GitHub / Hugging Face / Kaggle |
| **Full Commercial Pack (`full`)** | **25,000,200 rows** | Parquet (ZSTD) + `ground_truth.json` + `sha256sums.txt` | **Polar.sh ($49 / $99)** — links below |

### Full Commercial Pack — Instant Download (Polar.sh)
* **All-5 Languages Bundle (~125M total rows, $99):** https://buy.polar.sh/polar_cl_ds7f41CZFyP7PNt4Avk2wtzXXNFhWVaXNG7ag31PheO
* **English (`en`, 25M rows, $49):** https://buy.polar.sh/polar_cl_VFJeF1aAC3SBiJDcmQXlREnEnGHEUHjgokw2X2KUsOu
* **Arabic (`ar` MENA/GCC, 25M rows, $49):** https://buy.polar.sh/polar_cl_EnaydiEQM1i7PSApYjwsniJrcq2Gcuz7VOjyy4fWPVS
* **German (`de` DACH, 25M rows, $49):** https://buy.polar.sh/polar_cl_3fhtmVjZO93T1gIKt0e6PO0sCuJS64wR0vHnj39h71x
* **Spanish (`es`, 25M rows, $49):** https://buy.polar.sh/polar_cl_pQV91WY2KhEpSE62sUyoKO9vpBlLSBcz7RLUI1PoJgU
* **Multi UTF-8 (`multi`, 25M rows, $49):** https://buy.polar.sh/polar_cl_4nfdlFpQVo1SgoXIYwRSZhkpO8wgcw3y4cftR1qJmfi

---

## 2. Schema Overview (6 Linked Tables)

1. **`soc_sites.parquet`** — Enterprise sites, regions, SOC monitoring tiers (`1..3`), and headcount.
2. **`iam_users.parquet`** — IAM users, departments, roles, `is_privileged`, `mfa_enrolled`, and account status.
3. **`endpoints.parquet`** — Hostnames, OS families, asset roles (`Workstation`, `Domain Controller`, `Database Server`, `Cloud VM`, `Jump Host`), patch tiers, and synthetic `10.x.x.x` IPs.
4. **`auth_events.parquet`** — `OAuth2`/`Kerberos`/`SSH`/`RDP`/`VPN` logins, localized `auth_result`, MFA challenges, `geo_anomaly_flag`, RFC-5737/RFC-1918 synthetic IPs, and `is_attack_chain`.
5. **`network_flows.parquet`** — Src/dst endpoints, `dst_port`, `protocol` (`TCP`/`UDP`/`ICMP`), `bytes_in`, `bytes_out` (~1% intentional `NULL` sensor drops), and `is_attack_chain`.
6. **`edr_soc_alerts.parquet`** — MITRE ATT&CK® technique/tactic IDs (`T1110`, `T1078`, `T1021`, `T1048`, etc.), 24 varied localized `alert_title` templates, `severity`, `analyst_disposition`, and zero-leakage `is_attack_chain` (intentionally enriched to a **~3.7%–4.0%** positive rate vs. `<0.1%` in raw SOC logs for practical ML training). *(Note: standalone `Confirmed Incident` alerts on `is_attack_chain = 0` and analyst `Closed - False Positive` false negatives on `is_attack_chain = 1` are modeled intentionally so `analyst_disposition` does not leak the ground-truth label.)*

---

## 3. Trademark & Provenance Notice

* **Zero Real Data:** 100% algorithmically synthesized; uses only RFC-1918 (`10.x.x.x`) and RFC-5737 TEST-NET (`198.51.100.x`, `203.0.113.x`) synthetic IPs.
* **MITRE ATT&CK® Notice:** MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. This dataset is an independent synthetic benchmark and is not affiliated with or endorsed by MITRE.

---

---

## Verified Engineering, Network Physics, Behavioral Rules, Measurements & Glossary

### What This Dataset Solves
Multi-stage kill-chain correlation across authentication, network flows, and **EDR** ("Endpoint Detection and Response") alerts; **SIEM** ("Security Information and Event Management") / **SOAR** ("Security Orchestration, Automation, and Response") false-positive storm filtering; and multilingual **UTF-8** ("Unicode Transformation Format — 8-bit") lakehouse benchmarking.

### Verified Engineering, Protocol Physics & Behavioral Rules (`0` Violations)
* **Relational & Integrity Invariants:** `0` orphan **FK** ("Foreign Key") references across all 6 tables (`100,025` sample rows / `25,000,200` full rows), exact **PK** ("Primary Key") uniqueness, and **SHA-256** ("Secure Hash Algorithm 256-bit") checksums in **ZSTD** ("Zstandard Compression") Parquet.
* **Network & Protocol Physics:** **ICMP** ("Internet Control Message Protocol") traffic strictly enforces `dst_port = 0` and benign ICMP payloads `<= 1500` bytes; `src_endpoint_id != dst_endpoint_id` (`0` self-loops); `100%` unique `10.x.x.x` endpoint IPs; **RFC-1918** ("Private IPv4 Address Space") and **RFC-5737** ("TEST-NET Documentation IPv4 Space") synthetic IPs only (`~1%` intentional `NULL` sensor drops on `bytes_out`).
* **IAM & OS Realism:** `mfa_enrolled = 0 => mfa_challenged = 0` (**IAM** = "Identity and Access Management", **MFA** = "Multi-Factor Authentication"); `On Leave` accounts emit `0` benign `Success` logins; **Kerberos** ("Active Directory Internal Ticket Protocol") is strictly internal (`10.x.x.x`), **VPN** ("Virtual Private Network") is strictly external (`198.51.100.x` / `203.0.113.x`), and `geo_anomaly_flag = 0` on internal IPs; valid `asset_role ↔ os_family` pairings (no macOS Domain Controllers or Database Servers).
* **Behavioral & Zero-Leakage Controls:** Local business-hours + weekday/weekend seasonality, Zipfian noisy-user/host skew, benign false-positive storms mimicking kill chains, and uniform random millisecond **UTC** ("Coordinated Universal Time") timestamps across both classes (`0` timestamp leakage).

### Measured Zero-Leakage Benchmark
* **Single-Table Only (`edr_soc_alerts`):** **ROC-AUC** ("Receiver Operating Characteristic — Area Under the Curve") = **`0.6101`**, **PR-AUC** ("Precision-Recall Area Under the Curve") = **`0.0670`**, **Precision@100** ("Precision in Top 100 Ranked Alerts") = **`0.08`**
* **Temporal `±2h` Cross-Table Join (`edr_soc_alerts` + `auth_events` + `network_flows`):** **ROC-AUC** = **`0.9753`**, **PR-AUC** = **`0.4693`**, **Precision@100** = **`0.46`** *(naive `(user_id, endpoint_id)` correlation plateaus near `~0.47` PR-AUC because Stage-2 alerts fire on lateral Jump Hosts / Domain Controllers, rewarding multi-hop **GNN** ("Graph Neural Network") or lateral-flow models).*

### Acronym & Technical Glossary
* **SOC / SIEM / SOAR:** "Security Operations Center" / "Security Information and Event Management" / "Security Orchestration, Automation, and Response"
* **EDR:** "Endpoint Detection and Response"
* **IAM / MFA:** "Identity and Access Management" / "Multi-Factor Authentication"
* **ICMP / TCP / UDP:** "Internet Control Message Protocol" / "Transmission Control Protocol" / "User Datagram Protocol"
* **RDP / SSH / VPN / DC / OS:** "Remote Desktop Protocol" / "Secure Shell" / "Virtual Private Network" / "Domain Controller" / "Operating System"
* **ROC-AUC / PR-AUC / GNN:** "Receiver Operating Characteristic — Area Under the Curve" / "Precision-Recall Area Under the Curve" / "Graph Neural Network"
* **PII / RFC-1918 / RFC-5737:** "Personally Identifiable Information" / "Private IPv4 Address Space" / "TEST-NET Documentation IPv4 Space"
* **ZSTD / UTC / PK / FK / SHA-256:** "Zstandard Compression" / "Coordinated Universal Time" / "Primary Key" / "Foreign Key" / "Secure Hash Algorithm 256-bit"

## 4. Author, Custom B2B Orders & Contact

* **Author / Creator:** Mohammad Taisir
* **Email:** `oracleapix@gmail.com`
* **WhatsApp / Phone:** `00962777437216`
