package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type probeRecord struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     uint32 `json:"ttl"`
}

type probeExtendedError struct {
	Code uint16 `json:"code"`
	Text string `json:"text"`
}

func probeExtendedErrors(answer *dns.Msg) []probeExtendedError {
	result := make([]probeExtendedError, 0)
	if opt := answer.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			if ede, ok := option.(*dns.EDNS0_EDE); ok {
				result = append(result, probeExtendedError{Code: ede.InfoCode, Text: ede.ExtraText})
			}
		}
	}
	return result
}

func probeRecords(records []dns.RR) []probeRecord {
	result := make([]probeRecord, 0, len(records))
	for _, record := range records {
		if len(result) >= 256 {
			break
		}
		header := record.Header()
		result = append(result, probeRecord{header.Name, dns.TypeToString[header.Rrtype], strings.TrimPrefix(record.String(), header.String()), header.Ttl})
	}
	return result
}

func localProbe(name, kind, transport string, dnssec bool) error {
	qtype, ok := dns.StringToType[strings.ToUpper(kind)]
	if !ok || (transport != "udp" && transport != "tcp") {
		return errors.New("unsupported DNS probe")
	}
	if _, ok = dns.IsDomainName(dns.Fqdn(name)); !ok || len(name) > 253 {
		return errors.New("invalid DNS name")
	}
	request := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
	// Request the validation result without asking for DNSSEC records.
	request.AuthenticatedData = dnssec
	request.SetEdns0(1232, false)
	client := &dns.Client{Net: transport, Timeout: 3 * time.Second}
	started := time.Now()
	answer, _, err := client.Exchange(request, "127.0.0.1:5354")
	if err != nil {
		return err
	}
	fallback := answer.Truncated && transport == "udp"
	if fallback {
		client.Net = "tcp"
		answer, _, err = client.Exchange(request, "127.0.0.1:5354")
		if err != nil {
			return err
		}
	}
	if !validResponse(request, answer) {
		return errors.New("DNS response does not match request")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"query": map[string]any{"name": dns.Fqdn(name), "qtype": strings.ToUpper(kind), "transport": transport, "node": "local", "dnssec": dnssec},
		"rcode": dns.RcodeToString[answer.Rcode], "answers": probeRecords(answer.Answer),
		"authority": probeRecords(answer.Ns), "additional": probeRecords(answer.Extra),
		"latency_ms":    float64(time.Since(started).Microseconds()) / 1000,
		"authoritative": answer.Authoritative, "recursion_available": answer.RecursionAvailable,
		"authenticated_data": answer.AuthenticatedData, "truncated": answer.Truncated,
		"tcp_fallback": fallback, "resolver": "127.0.0.1:5354", "extended_errors": probeExtendedErrors(answer),
	})
}
