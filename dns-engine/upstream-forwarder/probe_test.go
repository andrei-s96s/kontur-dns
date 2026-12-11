package main

import (
	"github.com/miekg/dns"
	"testing"
)

func TestProbeRecordsPreserveTypeTTLAndRdata(t *testing.T) {
	record, err := dns.NewRR("_ldap._tcp.example.org. 300 IN SRV 0 100 389 ad.example.org.")
	if err != nil {
		t.Fatal(err)
	}
	records := probeRecords([]dns.RR{record})
	if len(records) != 1 || records[0].Type != "SRV" || records[0].TTL != 300 || records[0].Content != "0 100 389 ad.example.org." {
		t.Fatalf("bad probe output: %#v", records)
	}
	if err := localProbe("example.org", "INVALID", "udp"); err == nil {
		t.Fatal("invalid type accepted")
	}
}
