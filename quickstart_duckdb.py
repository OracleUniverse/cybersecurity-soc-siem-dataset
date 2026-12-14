import sys, duckdb

d = sys.argv[1] if len(sys.argv) > 1 else "output_sample/en"
con = duckdb.connect()

queries = {
    "1. MITRE ATT&CK Breakdown": f"""
        SELECT mitre_technique_id, mitre_tactic, COUNT(*) AS total_alerts,
               SUM(is_attack_chain) AS chain_alerts,
               ROUND(100.0 * AVG(is_attack_chain), 2) AS chain_pct
        FROM '{d}/edr_soc_alerts.parquet'
        GROUP BY 1, 2 ORDER BY 4 DESC
    """,
    "2. Privileged vs Auth Failures": f"""
        SELECT u.is_privileged, a.auth_protocol, a.auth_result,
               COUNT(*) AS events, SUM(a.is_attack_chain) AS chain_events
        FROM '{d}/auth_events.parquet' a
        JOIN '{d}/iam_users.parquet' u ON a.user_id = u.user_id
        GROUP BY 1, 2, 3 ORDER BY 5 DESC LIMIT 10
    """,
    "3. Temporal Cross-Table Kill-Chain Correlation (±2h)": f"""
        WITH top_al AS (
            SELECT alert_id, user_id, endpoint_id, alert_ts_utc, mitre_technique_id, is_attack_chain
            FROM '{d}/edr_soc_alerts.parquet'
            ORDER BY is_attack_chain DESC, alert_id
            LIMIT 50
        ),
        auth_c AS (
            SELECT a.alert_id, COUNT(*) AS failed_auth_2h
            FROM top_al a
            JOIN '{d}/auth_events.parquet' au
              ON au.user_id = a.user_id AND au.endpoint_id = a.endpoint_id
            WHERE au.auth_result NOT IN ('Success', 'Erfolgreich', 'ناجح', 'Exitoso')
              AND au.event_ts_utc BETWEEN a.alert_ts_utc - INTERVAL '2 hours' AND a.alert_ts_utc
            GROUP BY a.alert_id
        ),
        flow_ep AS (
            SELECT src_endpoint_id AS ep_id, flow_ts_utc, bytes_out FROM '{d}/network_flows.parquet'
            UNION ALL
            SELECT dst_endpoint_id AS ep_id, flow_ts_utc, bytes_out FROM '{d}/network_flows.parquet'
        ),
        flow_c AS (
            SELECT a.alert_id, MAX(COALESCE(fl.bytes_out, 0)) AS max_bytes_out_win
            FROM top_al a
            JOIN flow_ep fl ON fl.ep_id = a.endpoint_id
            WHERE fl.flow_ts_utc BETWEEN a.alert_ts_utc - INTERVAL '2 hours' AND a.alert_ts_utc + INTERVAL '15 minutes'
            GROUP BY a.alert_id
        )
        SELECT a.alert_id, a.user_id, a.endpoint_id, a.mitre_technique_id,
               COALESCE(ac.failed_auth_2h, 0) AS failed_auth_2h,
               COALESCE(fc.max_bytes_out_win, 0) AS max_bytes_out_win,
               a.is_attack_chain
        FROM top_al a
        LEFT JOIN auth_c ac ON a.alert_id = ac.alert_id
        LEFT JOIN flow_c fc ON a.alert_id = fc.alert_id
        ORDER BY a.is_attack_chain DESC, failed_auth_2h DESC LIMIT 10
    """,
}

for title, sql in queries.items():
    print(f"\n=== {title} ===")
    print(con.execute(sql).df().to_string(index=False))
