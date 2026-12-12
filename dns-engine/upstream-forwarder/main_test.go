package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func upstream(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	packet, err := net.ListenPacket("udp4", listener.Addr().String())
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	ready := make(chan struct{}, 2)
	udp := &dns.Server{PacketConn: packet, Handler: handler, NotifyStartedFunc: func() { ready <- struct{}{} }}
	tcp := &dns.Server{Listener: listener, Handler: handler, NotifyStartedFunc: func() { ready <- struct{}{} }}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	<-ready
	<-ready
	t.Cleanup(func() { _ = udp.Shutdown(); _ = tcp.Shutdown() })
	return listener.Addr().String()
}

func question() *dns.Msg {
	query := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	query.CheckingDisabled = true
	query.SetEdns0(1232, true)
	return query
}

func resolver(servers ...string) *forwarder {
	return &forwarder{servers: servers, timeout: time.Second, slots: make(chan struct{}, 16)}
}

func answer(query *dns.Msg, rcode int) *dns.Msg {
	response := new(dns.Msg).SetRcode(query, rcode)
	response.RecursionAvailable = true
	if rcode == dns.RcodeSuccess {
		response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name,
			Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 42}, A: net.IPv4(192, 0, 2, 25)}}
	}
	return response
}

func TestErrorResponseDoesNotWinRace(t *testing.T) {
	for _, code := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeFormatError} {
		t.Run(dns.RcodeToString[code], func(t *testing.T) {
			failure := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q, code)) })
			valid := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
				time.Sleep(25 * time.Millisecond)
				_ = w.WriteMsg(answer(q, dns.RcodeSuccess))
			})
			query := question()
			result := resolver(failure, valid).resolve(query, "udp")
			if result.message == nil || result.message.Rcode != dns.RcodeSuccess || result.address != valid {
				t.Fatalf("fast error defeated successful upstream: %+v", result)
			}
			if result.message.Id != query.Id {
				t.Fatal("client DNS ID was not restored")
			}
			if result.attempts != 2 {
				t.Fatal("parallel attempts were not counted")
			}
		})
	}
}

func TestFirstSuccessfulResponseDoesNotWaitForOtherUpstreams(t *testing.T) {
	release := make(chan struct{})
	// Release blocked server before its Cleanup waits for outstanding handlers.
	slow := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		<-release
		_ = w.WriteMsg(answer(q, dns.RcodeSuccess))
	})
	defer close(release)
	fast := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q, dns.RcodeSuccess)) })
	result := resolver(slow, fast).resolve(question(), "udp")
	if result.message == nil || result.address != fast {
		t.Fatalf("did not return the available successful response: %+v", result)
	}
}

func TestUDPBlackholeUsesTCPBeforeDeadline(t *testing.T) {
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if _, tcp := w.RemoteAddr().(*net.TCPAddr); tcp {
			_ = w.WriteMsg(answer(q, dns.RcodeSuccess))
		}
	})
	f := resolver(server)
	f.timeout = 500 * time.Millisecond
	started := time.Now()
	result := f.resolve(question(), "udp")
	if result.message == nil || result.message.Rcode != dns.RcodeSuccess || result.address != server {
		t.Fatalf("TCP fallback did not recover a blackholed UDP upstream: %+v", result)
	}
	if result.attempts != 2 || time.Since(started) >= f.timeout {
		t.Fatalf("fallback exceeded deadline or attempts were lost: %+v", result)
	}
}

func TestNegativeAnswersAndEmptyAnswersAreValid(t *testing.T) {
	for _, code := range []int{dns.RcodeNameError, dns.RcodeSuccess} {
		t.Run(dns.RcodeToString[code], func(t *testing.T) {
			server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
				_ = w.WriteMsg(new(dns.Msg).SetRcode(q, code))
			})
			result := resolver(server).resolve(question(), "udp")
			if result.message == nil || result.message.Rcode != code || len(result.message.Answer) != 0 {
				t.Fatal("valid NXDOMAIN or NOERROR/NODATA was discarded")
			}
		})
	}
}

func TestAllFailedUpstreamsDoNotProduceAWinningAddress(t *testing.T) {
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q, dns.RcodeServerFailure)) })
	result := resolver(server).resolve(question(), "udp")
	if result.message != nil || result.address != "" {
		t.Fatal("an upstream error was accepted as a winning answer")
	}
}

func TestUnresponsiveUpstreamRespectsTotalDeadline(t *testing.T) {
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {})
	f := resolver(server)
	f.timeout = 50 * time.Millisecond
	started := time.Now()
	result := f.resolve(question(), "udp")
	if result.message != nil || time.Since(started) > 500*time.Millisecond {
		t.Fatal("unresponsive upstream exceeded the total deadline")
	}
}

func TestTruncatedUDPResponseFallsBackToTCPAndPreservesDNSSEC(t *testing.T) {
	protocols := make(chan string, 4)
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if !q.CheckingDisabled || q.IsEdns0() == nil || !q.IsEdns0().Do() {
			t.Error("CD or EDNS DO flag was lost")
		}
		response := answer(q, dns.RcodeSuccess)
		if _, tcp := w.RemoteAddr().(*net.TCPAddr); !tcp {
			protocols <- "udp"
			response.Answer = nil
			response.Truncated = true
		} else {
			protocols <- "tcp"
			response.AuthenticatedData = true
		}
		_ = w.WriteMsg(response)
	})
	result := resolver(server).resolve(question(), "udp")
	if result.message == nil || result.message.Truncated || !result.message.AuthenticatedData || len(result.message.Answer) != 1 {
		t.Fatal("TCP fallback did not return the complete DNSSEC response")
	}
	if <-protocols != "udp" || <-protocols != "tcp" {
		t.Fatal("missing UDP -> TCP fallback")
	}
	if result.attempts != 2 {
		t.Fatal("TCP fallback was not counted as another query attempt")
	}
}

func TestTCPQueriesUseTCPUpstream(t *testing.T) {
	protocol := make(chan string, 2)
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		protocol <- w.RemoteAddr().Network()
		_ = w.WriteMsg(answer(q, dns.RcodeSuccess))
	})
	result := resolver(server).resolve(question(), "tcp")
	if result.message == nil || <-protocol != "tcp" {
		t.Fatal("TCP query was not forwarded over TCP")
	}
}

func TestMismatchedQuestionCannotWin(t *testing.T) {
	bad := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		response := answer(q, dns.RcodeSuccess)
		response.Question[0].Name = "different.test."
		_ = w.WriteMsg(response)
	})
	good := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		time.Sleep(20 * time.Millisecond)
		_ = w.WriteMsg(answer(q, dns.RcodeSuccess))
	})
	result := resolver(bad, good).resolve(question(), "udp")
	if result.message == nil || result.address != good {
		t.Fatal("a response for a different question won the race")
	}
}

func TestForwarderServesUDPAndTCPAndRecordsActualWinner(t *testing.T) {
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q, dns.RcodeSuccess)) })
	f := resolver(server)
	f.token = "test-token"
	f.events = make(chan telemetry, 4)
	endpoint := upstream(t, f.ServeDNS)
	for _, transport := range []string{"udp", "tcp"} {
		query := question()
		response, _, err := (&dns.Client{Net: transport}).Exchange(query, endpoint)
		if err != nil || response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
			t.Fatalf("%s query failed: %v", transport, err)
		}
		event := <-f.events
		if event.Winner != "127.0.0.1" || event.ID != query.Id || event.Transport != map[string]string{"udp": "UDP", "tcp": "TCP"}[transport] || event.Token != "test-token" || event.StartedAtUnixUS <= 0 || event.ClientPort == 0 {
			t.Fatalf("incorrect winning upstream telemetry: %+v", event)
		}
	}
}

func TestForwarderReturnsServfailWhenEveryUpstreamFails(t *testing.T) {
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q, dns.RcodeRefused)) })
	f := resolver(server)
	f.events = make(chan telemetry, 1)
	endpoint := upstream(t, f.ServeDNS)
	response, _, err := (&dns.Client{}).Exchange(question(), endpoint)
	if err != nil || response.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL after every upstream failed: %v", err)
	}
	event := <-f.events
	if event.Winner != "" || event.AttemptedQueries != 2 {
		t.Fatalf("a failed upstream was presented as a winner: %+v", event)
	}
}

func TestUDPResponseSizeIsHonouredAndTCPRetainsFullAnswer(t *testing.T) {
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		response := new(dns.Msg).SetReply(q)
		for range 15 {
			response.Answer = append(response.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name,
				Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"012345678901234567890123456789012345678901234567890123456789"}})
		}
		if _, tcp := w.RemoteAddr().(*net.TCPAddr); !tcp {
			response.Truncate(512)
		}
		_ = w.WriteMsg(response)
	})
	endpoint := upstream(t, resolver(server).ServeDNS)
	query := new(dns.Msg).SetQuestion("large.test.", dns.TypeTXT)
	// Ask upstream for a full packet so the helper enforces the client's 512B
	// limit after its own upstream TCP fallback has completed.
	conn, err := (&dns.Client{Net: "udp", UDPSize: dns.MaxMsgSize}).Dial(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if err = conn.WriteMsg(query); err != nil {
		t.Fatal(err)
	}
	packet, err := conn.ReadMsgHeader(nil)
	udp := new(dns.Msg)
	if err != nil || udp.Unpack(packet) != nil || !udp.Truncated || len(packet) > 512 {
		t.Fatalf("UDP response exceeded the client's limit: error=%v size=%d response=%v", err, len(packet), udp)
	}
	tcp, _, err := (&dns.Client{Net: "tcp"}).Exchange(query, endpoint)
	if err != nil || tcp.Truncated || len(tcp.Answer) != 15 {
		t.Fatalf("TCP did not retain the complete response: %v", err)
	}
}

func TestExplicitTransportModes(t *testing.T) {
	for _, test := range []struct {
		mode     string
		success  bool
		attempts int
	}{
		{"udp", false, 1},
		{"tcp", true, 1},
		{"udp_tcp", true, 2},
		{"udp_tcp_parallel", true, 2},
	} {
		t.Run(test.mode, func(t *testing.T) {
			server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
				if _, tcp := w.RemoteAddr().(*net.TCPAddr); tcp {
					_ = w.WriteMsg(answer(q, dns.RcodeSuccess))
				} else {
					response := answer(q, dns.RcodeSuccess)
					response.Truncated = true
					_ = w.WriteMsg(response)
				}
			})
			f := resolver(server)
			f.transports = map[string]string{server: test.mode}
			result := f.resolve(question(), "udp")
			if (result.message != nil) != test.success || result.attempts != test.attempts {
				t.Fatalf("unexpected result for transport %s: %+v", test.mode, result)
			}
		})
	}
}

func TestBackupOnlyReceivesQueriesWhenPrimaryFails(t *testing.T) {
	primary := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		code := dns.RcodeSuccess
		if q.Question[0].Name == "fail.example." {
			code = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(answer(q, code))
	})
	backup := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q, dns.RcodeSuccess)) })
	f := &forwarder{upstreams: []upstreamEndpoint{
		{Address: primary, Transport: "udp", Priority: "primary"},
		{Address: backup, Transport: "tcp", Priority: "backup"},
	}, timeout: time.Second}
	healthy := f.resolve(question(), "udp")
	if healthy.address != primary || healthy.attempts != 1 {
		t.Fatalf("backup used unnecessarily: %+v", healthy)
	}
	q := new(dns.Msg).SetQuestion("fail.example.", dns.TypeA)
	failed := f.resolve(q, "udp")
	if failed.address != backup || failed.attempts != 2 {
		t.Fatalf("backup did not recover the query: %+v", failed)
	}
}

func TestUpstreamHealthReportsPartialConnectivityAndTimeout(t *testing.T) {
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if _, tcp := w.RemoteAddr().(*net.TCPAddr); tcp {
			_ = w.WriteMsg(answer(q, dns.RcodeSuccess))
		}
	})
	row := checkUpstream(context.Background(), upstreamEndpoint{Address: server, Transport: "auto"},
		upstreamHealth{}, 60*time.Millisecond)
	if row.State != "degraded" || row.Error != "timeout" || row.Timeouts != 1 || row.LatencyMS == nil {
		t.Fatalf("unexpected health probe result: %+v", row)
	}
}

func TestSingleLabelForwardingKeepsShortNamesOffDefaultUpstreams(t *testing.T) {
	defaultServer := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(answer(q, dns.RcodeSuccess))
	})
	shortServer := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		code := dns.RcodeSuccess
		if q.Question[0].Name == "unavailable." {
			code = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(answer(q, code))
	})
	f := resolver(defaultServer)
	f.singleLabel = []upstreamEndpoint{{Address: shortServer, Transport: "udp_tcp"}}
	for _, tc := range []struct {
		name string
		kind uint16
		want string
	}{
		{"printer.", dns.TypeA, shortServer},
		{"printer.", dns.TypeAAAA, shortServer},
		{"printer.corp.example.", dns.TypeA, defaultServer},
		{"com.", dns.TypeNS, defaultServer},
		{".", dns.TypeNS, defaultServer},
		{"unavailable.", dns.TypeA, ""},
	} {
		q := new(dns.Msg).SetQuestion(tc.name, tc.kind)
		if got := f.resolve(q, "udp"); got.address != tc.want {
			t.Fatalf("%s (%d) went through %q, expected %q", tc.name, tc.kind, got.address, tc.want)
		}
	}
}
