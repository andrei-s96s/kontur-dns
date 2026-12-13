package main

import (
	"testing"

	"github.com/miekg/dns"
)

func TestProbeExtendedErrors(t *testing.T) {
	answer := new(dns.Msg)
	if errors := probeExtendedErrors(answer); len(errors) != 0 {
		t.Fatalf("unexpected errors without EDNS: %#v", errors)
	}
	answer.SetEdns0(1232, false)
	answer.IsEdns0().Option = []dns.EDNS0{
		&dns.EDNS0_PADDING{Padding: []byte{0}},
		&dns.EDNS0_EDE{InfoCode: 22, ExtraText: "delegation example.net"},
		&dns.EDNS0_EDE{InfoCode: 23},
	}
	errors := probeExtendedErrors(answer)
	if len(errors) != 2 || errors[0] != (probeExtendedError{22, "delegation example.net"}) || errors[1] != (probeExtendedError{23, ""}) {
		t.Fatalf("unexpected extended errors: %#v", errors)
	}
}

func TestProbeRecordsPreserveTypeTTLAndRdata(t *testing.T) {
	record, err := dns.NewRR("_ldap._tcp.example.org. 300 IN SRV 0 100 389 ad.example.org.")
	if err != nil {
		t.Fatal(err)
	}
	records := probeRecords([]dns.RR{record})
	if len(records) != 1 || records[0].Type != "SRV" || records[0].TTL != 300 || records[0].Content != "0 100 389 ad.example.org." {
		t.Fatalf("bad probe output: %#v", records)
	}
	if err := localProbe("example.org", "INVALID", "udp", false); err == nil {
		t.Fatal("invalid type accepted")
	}
}
