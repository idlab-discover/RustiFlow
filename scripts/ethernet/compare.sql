-- Set $candidate and $reference to campaign UUIDs. Positive deltas mean higher values.
WITH medians AS (
    SELECT r.id, r.host, r.backend, r.gbps, r.size, r.export_mode,
           c.context->>'rx' AS rx, coalesce(c.context->>'peer_ip', '') AS peer_ip,
           coalesce(c.context->>'local_ip', '') AS local_ip,
           coalesce(c.context->>'tx', '') AS tx,
           (c.context->>'seconds')::INTEGER AS duration_s,
           count(*) AS repetitions, median(offered_gbps) AS gbps_offered,
           median(capture_cpu_pct) AS cpu_pct, median(peak_rss_mib) AS rss_mib,
           max(ring_dropped) AS worst_ring_drops,
           median((metrics->>'capture_shutdown_s')::DOUBLE) AS shutdown_s
    FROM results r JOIN campaigns c ON r.id = c.id
    WHERE r.id IN ($candidate, $reference) AND r.status = 'complete'
    GROUP BY ALL
)
SELECT b.gbps AS target_gbps, b.size, b.export_mode, a.repetitions AS reference_n,
       b.repetitions AS candidate_n, round(a.gbps_offered, 4) AS reference_gbps,
       round(b.gbps_offered, 4) AS candidate_gbps,
       round(b.gbps_offered - a.gbps_offered, 4) AS delta_gbps,
       round(b.cpu_pct - a.cpu_pct, 2) AS delta_cpu_points,
       round(b.rss_mib - a.rss_mib, 2) AS delta_rss_mib,
       b.worst_ring_drops - a.worst_ring_drops AS delta_worst_ring_drops,
       round(b.shutdown_s - a.shutdown_s, 3) AS delta_shutdown_s
FROM medians a JOIN medians b USING (host, backend, gbps, size, export_mode, rx,
                                     peer_ip, local_ip, tx, duration_s)
WHERE a.id = $reference AND b.id = $candidate
ORDER BY target_gbps, size, export_mode;
