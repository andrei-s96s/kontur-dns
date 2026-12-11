package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

const dnsMediaType = "application/dns-message"

var tlsDNSName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)

type upstreamEndpoint struct {
	Address   string `json:"address"`
	Transport string `json:"transport"`
	TLSName   string `json:"tls_name"`
	DoHPath   string `json:"doh_path"`
	Priority  string `json:"priority"`

	tlsConfig *tls.Config
	http      *http.Client
	url       string
}

func (e *upstreamEndpoint) configureTLS(host string, roots *x509.CertPool) error {
	name := e.TLSName
	if name == "" {
		name = host
	}
	if net.ParseIP(name) == nil && !tlsDNSName.MatchString(name) {
		return errors.New("invalid upstream TLS name")
	}
	e.tlsConfig = &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12}
	switch e.Transport {
	case "doq":
		e.tlsConfig.MinVersion = tls.VersionTLS13
		e.tlsConfig.NextProtos = []string{"doq"}
	case "doh":
		path := e.DoHPath
		if path == "" {
			path = "/dns-query"
		}
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\r\n") {
			return errors.New("invalid DoH path")
		}
		_, port, _ := net.SplitHostPort(e.Address)
		e.url = (&url.URL{Scheme: "https", Host: net.JoinHostPort(name, port), Path: path}).String()
		address := e.Address
		dialer := &net.Dialer{}
		e.http = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:     e.tlsConfig,
				ForceAttemptHTTP2:   true,
				IdleConnTimeout:     30 * time.Second,
				MaxIdleConnsPerHost: 4,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, network, address)
				},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return nil
}

func (e upstreamEndpoint) queryEncrypted(ctx context.Context, query *dns.Msg) result {
	started := time.Now()
	request := query.Copy()
	response, err := e.exchangeEncrypted(ctx, request)
	if err != nil || !usableResponse(response) {
		return result{}
	}
	response.Id = query.Id
	return result{message: response, address: e.Address, latency: time.Since(started)}
}

func (e upstreamEndpoint) exchangeEncrypted(ctx context.Context, request *dns.Msg) (*dns.Msg, error) {
	var response *dns.Msg
	var err error
	if e.Transport == "dot" {
		request.Id = dns.Id()
		response, err = exchangeClient(ctx, request, e.Address, &dns.Client{Net: "tcp-tls", TLSConfig: e.tlsConfig})
	} else {
		request.Id = 0
		response, err = e.exchangeWire(ctx, request)
	}
	if err == nil && !validResponse(request, response) {
		return nil, errors.New("upstream response does not match the question")
	}
	return response, err
}

func (e upstreamEndpoint) exchangeWire(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	body, err := query.Pack()
	if err != nil {
		return nil, err
	}
	if len(body) > dns.MaxMsgSize {
		return nil, errors.New("oversized DNS query")
	}
	if e.Transport == "doh" {
		body, err = e.exchangeHTTPS(ctx, body)
	} else {
		body, err = e.exchangeQUIC(ctx, body)
	}
	if err != nil {
		return nil, err
	}
	response := new(dns.Msg)
	return response, response.Unpack(body)
}

func (e upstreamEndpoint) exchangeHTTPS(ctx context.Context, body []byte) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", dnsMediaType)
	request.Header.Set("Accept", dnsMediaType)
	response, err := e.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	media, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || media != dnsMediaType {
		return nil, errors.New("unexpected DoH status or media type")
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, dns.MaxMsgSize+1))
	if len(wire) > dns.MaxMsgSize {
		return nil, errors.New("oversized DoH response")
	}
	return wire, err
}

func (e upstreamEndpoint) exchangeQUIC(ctx context.Context, body []byte) ([]byte, error) {
	connection, err := quic.DialAddr(ctx, e.Address, e.tlsConfig, nil)
	if err != nil {
		return nil, err
	}
	defer connection.CloseWithError(0, "")
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(3)
		stream.CancelWrite(3)
	})
	defer stop()
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(body)))
	if _, err := stream.Write(append(frame, body...)); err != nil {
		return nil, err
	}
	if err := stream.Close(); err != nil {
		return nil, err
	}
	reply, err := io.ReadAll(io.LimitReader(stream, dns.MaxMsgSize+3))
	if err != nil {
		return nil, err
	}
	if len(reply) < 2 || int(binary.BigEndian.Uint16(reply)) != len(reply)-2 {
		return nil, errors.New("invalid DoQ response framing")
	}
	return reply[2:], nil
}
