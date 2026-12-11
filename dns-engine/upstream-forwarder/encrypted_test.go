package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func encryptedAnswer(wire []byte) ([]byte, error) {
	query := new(dns.Msg)
	if err := query.Unpack(wire); err != nil {
		return nil, err
	}
	return answer(query, dns.RcodeSuccess).Pack()
}

func TestEncryptedUpstreams(t *testing.T) {
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/resolver" || r.Method != http.MethodPost || r.Header.Get("Content-Type") != dnsMediaType || r.ProtoMajor != 2 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil || len(wire) < 2 || binary.BigEndian.Uint16(wire) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err := encryptedAnswer(wire)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", dnsMediaType)
		_, _ = w.Write(reply)
	}))
	web.EnableHTTP2 = true
	web.StartTLS()
	defer web.Close()
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	dot := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		_ = w.WriteMsg(answer(query, dns.RcodeSuccess))
	})}
	ready := make(chan struct{})
	dot.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = dot.ActivateAndServe() }()
	<-ready
	defer dot.Shutdown()

	quicListener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: web.TLS.Certificates, NextProtos: []string{"doq"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer quicListener.Close()
	serverCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		connection, err := quicListener.Accept(serverCtx)
		if err != nil {
			return
		}
		stream, err := connection.AcceptStream(serverCtx)
		if err != nil {
			return
		}
		wire, err := io.ReadAll(stream)
		if err != nil || len(wire) < 4 || int(binary.BigEndian.Uint16(wire)) != len(wire)-2 ||
			binary.BigEndian.Uint16(wire[2:]) != 0 {
			stream.CancelWrite(2)
			return
		}
		reply, err := encryptedAnswer(wire[2:])
		if err != nil {
			stream.CancelWrite(2)
			return
		}
		_, _ = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
		_ = stream.Close()
	}()

	for _, e := range []upstreamEndpoint{
		{Transport: "dot", Address: listener.Addr().String()},
		{Transport: "doh", Address: web.Listener.Addr().String(), DoHPath: "/resolver"},
		{Transport: "doq", Address: quicListener.Addr().String()},
	} {
		t.Run(e.Transport, func(t *testing.T) {
			if err := e.configureTLS("127.0.0.1", roots); err != nil {
				t.Fatal(err)
			}
			q := question()
			f := &forwarder{upstreams: []upstreamEndpoint{e}, timeout: time.Second}
			reply := f.resolve(q, "udp")
			if reply.message == nil || reply.message.Id != q.Id || reply.address != e.Address {
				t.Fatalf("invalid encrypted response: %+v", reply)
			}
			e.TLSName = "wrong.example"
			if err := e.configureTLS("127.0.0.1", roots); err != nil {
				t.Fatal(err)
			}
			f.upstreams = []upstreamEndpoint{e}
			if rejected := f.resolve(q, "udp"); rejected.message != nil || rejected.attempts != 1 {
				t.Fatalf("invalid certificate accepted or retried over plaintext: %+v", rejected)
			}
			health := checkUpstream(context.Background(), e, upstreamHealth{}, time.Second)
			if health.State != "unavailable" || health.TLSErrors != 1 || health.Error != "tls" {
				t.Fatalf("TLS failure was not attributed to the upstream: %+v", health)
			}
		})
	}

	plain := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q, dns.RcodeSuccess)) })
	badTLS := upstreamEndpoint{Transport: "dot", Address: listener.Addr().String(), TLSName: "wrong.example"}
	if err := badTLS.configureTLS("127.0.0.1", roots); err != nil {
		t.Fatal(err)
	}
	mixed := &forwarder{upstreams: []upstreamEndpoint{badTLS, {Transport: "udp", Address: plain}}, timeout: time.Second}
	if reply := mixed.resolve(question(), "tcp"); reply.message == nil || reply.address != plain || reply.attempts != 2 {
		t.Fatalf("mixed upstreams failed: %+v", reply)
	}
}
