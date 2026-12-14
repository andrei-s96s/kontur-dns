CREATE DATABASE IF NOT EXISTS dns_security;

CREATE TABLE IF NOT EXISTS dns_security.dns_events
(
    event_id UUID,
    timestamp DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),
    node_uuid UUID,
    sensor_name LowCardinality(String),
    client_ip IPv6,
    domain String,
    query_type LowCardinality(String),
    response_code LowCardinality(String),
    action LowCardinality(String),
    categories Array(LowCardinality(String)),
    rule_id Nullable(UUID),
    rule_name String,
    client_group LowCardinality(String),
    cache_hit Nullable(UInt8),
    upstream_servers Array(String),
    upstream_latency_ms Array(Float32),
    outgoing_queries Nullable(UInt32),
    response_time_ms Nullable(Float32),
    config_revision UInt64,
    created_at DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (sensor_name, timestamp, action, domain, event_id)
TTL timestamp + INTERVAL 90 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS dns_security.dns_stats_minute
(
    minute DateTime('UTC'),
    sensor_name LowCardinality(String),
    queries AggregateFunction(count),
    blocked AggregateFunction(countIf, UInt8),
    cache_hits AggregateFunction(countIf, UInt8)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(minute)
ORDER BY (sensor_name, minute);

CREATE MATERIALIZED VIEW IF NOT EXISTS dns_security.dns_stats_minute_mv
TO dns_security.dns_stats_minute AS
SELECT
    toStartOfMinute(timestamp) AS minute,
    sensor_name,
    countState() AS queries,
    countIfState(action = 'block') AS blocked,
    countIfState(ifNull(cache_hit, 0) = 1) AS cache_hits
FROM dns_security.dns_events
GROUP BY minute, sensor_name;
