package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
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

func TestDoHClientIdentityUsesTrustedSocketOnly(t *testing.T) {
	ingress := clientIngress{network: netip.MustParsePrefix("192.0.2.0/24")}
	request := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	request.RemoteAddr = "198.51.100.10:1234"
	request.Header.Set("X-Kontur-DNS-Client", "192.0.2.10:5678")
	recorder := httptest.NewRecorder()
	ingress.serveDoH(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("direct request trusted the forwarded IP: %d", recorder.Code)
	}

	path := filepath.Join(t.TempDir(), "dns.sock")
	listener, err := ingress.startDoHProxy(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.close()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	proxied, err := http.NewRequest(http.MethodGet, "http://proxy/dns-query", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxied.Header = request.Header.Clone()
	response, err := client.Do(proxied)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("proxied request should pass the ACL and fail on missing DNS payload: %d", response.StatusCode)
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
