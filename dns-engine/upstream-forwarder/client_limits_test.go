package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestClientLimitsShareIPAndSubnetBudgets(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.10")
	second := netip.MustParseAddr("192.0.2.11")
	other := netip.MustParseAddr("198.51.100.10")
	now := time.Unix(1000, 0)
	l := newClientLimits(clientLimitSettings{PerIP: 2, PerSubnet: 3, Prefix: 24})
	for _, address := range []netip.Addr{first, first, second} {
		if !l.allow(address, now) {
			t.Fatal("denied before limit")
		}
	}
	if l.allow(first, now) || l.allow(second, now) || !l.allow(other, now) {
		t.Fatal("IP, subnet or independent client budget incorrect")
	}
	if !l.allow(first, now.Add(time.Second)) {
		t.Fatal("bucket did not refill")
	}
}

func TestExhaustedBudgetRejectsAllTransportsBeforeBackend(t *testing.T) {
	source := netip.MustParseAddrPort("192.0.2.10:7777")
	ingress := clientIngress{network: netip.MustParsePrefix("192.0.2.0/24")}
	budget := newClientLimits(clientLimitSettings{PerIP: 1, Prefix: 24})
	ingress.limits.Store(budget)
	budget.allow(source.Addr(), time.Now())
	message := new(dns.Msg).SetQuestion("test.example.", dns.TypeA)
	for _, transport := range []struct {
		port uint16
		udp  bool
	}{{53, true}, {53, false}, {853, false}} {
		_, err := ingress.resolve(context.Background(), message, source, transport.port, transport.udp)
		if !errors.Is(err, errClientLimited) || dnsFailureCode(err) != dns.RcodeRefused {
			t.Fatalf("unexpected error for port %v, udp=%v: %v", transport.port, transport.udp, err)
		}
	}
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/dns-query?dns="+base64.RawURLEncoding.EncodeToString(wire), nil)
	request.RemoteAddr = source.String()
	recorder := httptest.NewRecorder()
	ingress.serveDoH(recorder, request)
	if recorder.Code != http.StatusTooManyRequests || ingress.rejected.Load() != 4 {
		t.Fatalf("DoH status %d, total rejected %d", recorder.Code, ingress.rejected.Load())
	}
}
