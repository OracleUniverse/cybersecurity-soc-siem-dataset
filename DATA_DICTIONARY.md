# Data Dictionary — Cybersecurity SOC / SIEM Multi-Stage Attack Dataset

Exact PyArrow / Parquet schema, types, foreign keys, and zero-leakage rules across all **6 tables** (`en`, `ar`, `de`, `es`, `multi`).

## Entity-Relationship Summary

```text
soc_sites (site_id PK)
   ├──< iam_users (user_id PK, home_site_id FK)
   ├──< endpoints (endpoint_id PK, site_id FK)
   │        ├──< auth_events (auth_event_id PK, user_id FK, endpoint_id FK, site_id FK)
   │        ├──< network_flows (flow_id PK, src_endpoint_id FK, dst_endpoint_id FK, site_id FK)
   │        └──< edr_soc_alerts (alert_id PK, user_id FK, endpoint_id FK, site_id FK)
```

* **`soc_sites.parquet`** *(Sample: 25 | Full: 200)*: `site_id` (`int32 PK`), `region_code` (`string`), `locale_code` (`string`), `site_name` (`string`), `soc_tier` (`int8`), `employee_count` (`int32`).
* **`iam_users.parquet`** *(Sample: 2,500 | Full: 100,000)*: `user_id` (`int32 PK`), `home_site_id` (`int32 FK`), `department` (`string`), `role_title` (`string`), `is_privileged` (`uint8`), `mfa_enrolled` (`uint8`), `account_status` (`string`).
* **`endpoints.parquet`** *(Sample: 2,500 | Full: 150,000)*: `endpoint_id` (`int32 PK`), `site_id` (`int32 FK`), `hostname` (`string`), `os_family` (`string`), `asset_role` (`string`), `patch_tier` (`int8`), `ip_address` (`string`).
* **`auth_events.parquet`** *(Sample: 35,000 | Full: 8,500,000)*: `auth_event_id` (`int64 PK`), `user_id` (`int32 FK`), `endpoint_id` (`int32 FK`), `site_id` (`int32 FK`), `event_ts_utc` (`timestamp[ms, tz=UTC]`), `auth_protocol` (`string`), `auth_result` (`string`), `mfa_challenged` (`uint8`), `geo_anomaly_flag` (`uint8`), `src_ip_synthetic` (`string`), `is_attack_chain` (`uint8`).
* **`network_flows.parquet`** *(Sample: 45,000 | Full: 12,750,000)*: `flow_id` (`int64 PK`), `src_endpoint_id` (`int32 FK`), `dst_endpoint_id` (`int32 FK`), `site_id` (`int32 FK`), `flow_ts_utc` (`timestamp[ms, tz=UTC]`), `dst_port` (`uint16`), `protocol` (`string`), `bytes_in` (`int64`), `bytes_out` (`int64`, nullable ~1% drops), `is_attack_chain` (`uint8`).
* **`edr_soc_alerts.parquet`** *(Sample: 15,000 | Full: 3,500,000)*: `alert_id` (`int64 PK`), `user_id` (`int32 FK`), `endpoint_id` (`int32 FK`), `site_id` (`int32 FK`), `alert_ts_utc` (`timestamp[ms, tz=UTC]`), `mitre_technique_id` (`string`), `mitre_tactic` (`string`), `alert_title` (`string`), `severity` (`string`), `analyst_disposition` (`string`), `is_attack_chain` (`uint8`).

## Author & Contact
* **Author / Creator:** Mohammad Taisir · **Email:** `oracleapix@gmail.com` · **WhatsApp / Phone:** `00962777437216`
