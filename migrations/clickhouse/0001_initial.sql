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
