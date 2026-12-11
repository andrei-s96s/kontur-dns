INSERT INTO dns_security.dns_events
    (event_id, timestamp, node_uuid, sensor_name, client_ip, domain, query_type,
     response_code, action, categories, rule_name, cache_hit, response_time_ms, config_revision)
SELECT
    generateUUIDv4(),
    now64(3) - toIntervalSecond(1 + (number * 59) % 21600),
    toUUID('00000000-0000-4000-8000-000000000001'),
    'synthetic-lab',
    toIPv6('2001:db8::1'),
    if(number % 5 = 0, 'ads.example.org', 'service.lab.test'),
    'A',
    if(number % 5 = 0, 'NXDOMAIN', 'NOERROR'),
    if(number % 5 = 0, 'block', 'allow'),
    [],
    if(number % 5 = 0, 'Block example tracking', 'Default Allow'),
    number % 3 = 0,
    1 + number % 17,
    1
FROM numbers(480)
WHERE NOT EXISTS (
    SELECT 1 FROM dns_security.dns_events
    WHERE sensor_name = 'synthetic-lab' AND timestamp > now() - INTERVAL 6 HOUR
);
