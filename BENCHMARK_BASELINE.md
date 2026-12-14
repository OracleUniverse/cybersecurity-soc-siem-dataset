# SIEM Benchmark Baseline & Quickstart (DuckDB + Kill-Chain AUC)

Run all 3 analytical queries in under 1 second on `output_sample/en`:

```bash
pip install duckdb pandas pyarrow
python quickstart_duckdb.py output_sample/en
```

## 1. Three Copy-Paste DuckDB SQL Queries

### A. Top MITRE ATT&CK Techniques & Attack-Chain Rate
```sql
SELECT mitre_technique_id, mitre_tactic,
       COUNT(*) AS total_alerts,
       SUM(is_attack_chain) AS true_chain_alerts,
       ROUND(100.0 * AVG(is_attack_chain), 2) AS chain_pct
FROM 'output_sample/en/edr_soc_alerts.parquet'
GROUP BY 1, 2 ORDER BY 4 DESC;
```

### B. Failed Auth Bursts vs. Attack-Chain Correlation
```sql
SELECT u.is_privileged, a.auth_protocol, a.auth_result,
       COUNT(*) AS events, SUM(a.is_attack_chain) AS chain_events
FROM 'output_sample/en/auth_events.parquet' a
JOIN 'output_sample/en/iam_users.parquet' u ON a.user_id = u.user_id
GROUP BY 1, 2, 3 ORDER BY 5 DESC LIMIT 12;
```

### C. Temporal Cross-Table Kill-Chain Reconstruction (±2h Window)
```sql
SELECT al.alert_id, al.user_id, al.endpoint_id, al.mitre_technique_id,
       (
           SELECT COUNT(*)
           FROM 'output_sample/en/auth_events.parquet' au
           WHERE au.user_id = al.user_id
             AND au.endpoint_id = al.endpoint_id
             AND au.auth_result NOT IN ('Success', 'Erfolgreich', 'ناجح', 'Exitoso')
             AND au.event_ts_utc BETWEEN al.alert_ts_utc - INTERVAL '2 hours' AND al.alert_ts_utc
       ) AS failed_auth_2h,
       (
           SELECT COALESCE(MAX(fl.bytes_out), 0)
           FROM 'output_sample/en/network_flows.parquet' fl
           WHERE (fl.src_endpoint_id = al.endpoint_id OR fl.dst_endpoint_id = al.endpoint_id)
             AND fl.flow_ts_utc BETWEEN al.alert_ts_utc - INTERVAL '2 hours' AND al.alert_ts_utc + INTERVAL '15 minutes'
       ) AS max_bytes_out_win,
       al.is_attack_chain
FROM 'output_sample/en/edr_soc_alerts.parquet' al
ORDER BY al.is_attack_chain DESC, failed_auth_2h DESC
LIMIT 15;
```

## 2. Attack-Chain Detection Baseline (Zero-Leakage Proof)

Evaluated on `output_sample/en/edr_soc_alerts.parquet` (15,000 alerts; 70/30 stratified split, L2-regularized Logistic Regression):

| Feature Scope | Columns Used | Test ROC-AUC | PR-AUC (AP) | Precision@100 |
| :--- | :--- | :---: | :---: | :---: |
| **Single-Table Only** (`edr_soc_alerts`) | `mitre_technique_id`, `severity`, `analyst_disposition` | **0.6101** | **0.0670** | **0.08** |
| **Temporal Cross-Table Join** (`edr + auth_events + network_flows` ±2h) | Adds time-windowed per-`(user, endpoint)` failed auth count and `log1p(max_bytes_out)` | **0.9753** | **0.4693** | **0.46** |

> **Why naive `(user_id, endpoint_id)` correlation plateaus around `~0.47` PR-AUC:** Stage-2 alerts (50% of all chain alerts) fire on the lateral **Jump Host / Domain Controller**, while initial `auth_events` occur on the **Workstation**. Models or GNNs that also track multi-hop `user_id` + lateral flow edges (`src_endpoint_id → dst_endpoint_id`) unlock the remaining Stage-2 alerts.
