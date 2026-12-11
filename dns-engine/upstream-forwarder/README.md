# Upstream forwarding modes

`settings.upstream_mode` is `balanced` (default) or `parallel`. The mode applies
only to the default recursive upstreams in `settings.upstreams`. An empty list
still means independent recursion. Explicit forwarding zones, including PTR
reverse zones, continue to use PowerDNS directly.

`balanced` keeps the existing native PowerDNS forwarder selection, speed cache,
throttling and retry behaviour. Existing settings files need no migration.

`parallel` starts this static Go helper on a kernel-selected IPv4 loopback port
inside the DNS container. PowerDNS forwards its default zone to that port. The
helper sends the question to each configured recursive upstream concurrently.
The first matching, complete `NOERROR` or `NXDOMAIN` response wins. Empty
`NOERROR` answers (NODATA) are valid. `SERVFAIL`, `REFUSED`, malformed answers,
wrong questions and transport failures do not win while another candidate
remains. If every candidate fails, the helper returns `SERVFAIL`.

UDP answers with TC set are retried over TCP to the same upstream before they
can win. TCP queries remain TCP. Query flags and EDNS options are preserved,
and response flags and DNS records are retained. PowerDNS still owns DNSSEC
validation, both caches, local zones and policy processing. The helper does not
cache answers or depend on the panel, ClickHouse or HTTP services.

## DNSSEC boundary

The race checks DNS message integrity, matching question and response code.
It does not independently validate DNSSEC. PowerDNS validates the selected
answer under its existing policy. If that answer is DNSSEC bogus, PowerDNS
can return `SERVFAIL`; it cannot resume the completed race with a slower
candidate. DNSSEC validation is never disabled to make a candidate succeed.

## Resource and telemetry bounds

The shared upstream deadline is 1200ms, leaving room before PowerDNS's default
1500ms network deadline. A maximum of 1024 requests run simultaneously. Losing
network exchanges are cancelled and their sockets closed after a winner.

Telemetry goes to a bounded queue and an optional loopback UDP receiver, using
a per-helper-instance random token. Full or unavailable telemetry never delays DNS.
It records the actual winning upstream IP, original DNS ID/question/transport,
start timestamp, elapsed time and attempted query count. The count includes all
initial parallel attempts and any TCP fallbacks started before the decision;
it does not wait for cancelled losers. The journal correlates this with
PowerDNS's outgoing messages and hides the internal helper endpoint. Missing
or ambiguous correlations must remain unattributed.

The Python supervisor starts and checks a candidate helper and Recursor
configuration before replacing the previous Recursor. It keeps the previous
helper alive until the new revision is active, so recovery can restart the
previous configuration. A helper restart reuses its original endpoint.

## Targeted checks

```sh
go test -race ./...
```

Tests use temporary loopback UDP/TCP servers for error-first races, successful
and negative answers, no-response deadlines, UDP truncation/TCP fallback,
DNSSEC flag preservation, mismatched questions and winning-upstream telemetry.

PowerDNS references:

- [Forwarding settings and DNSSEC](https://docs.powerdns.com/recursor/yamlsettings.html#recursor-forward-zones-recurse)
- [Recursor speed and DNS caches](https://docs.powerdns.com/recursor/performance.html#recursor-caches)
- [miekg/dns client behaviour](https://github.com/miekg/dns/blob/v1.1.72/client.go)
