package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

const ingressStatusDir = "/var/lib/dns-status"

var certificateRevision = regexp.MustCompile("^[0-9a-f]{32}$")
var errClientLimited = errors.New("DNS client rate limit exceeded")

type clientIngress struct {
	address     netip.Addr
	network     netip.Prefix
	slots       chan struct{}
	certificate atomic.Pointer[tls.Certificate]
	dotEnabled  atomic.Bool
	limits      atomic.Pointer[clientLimits]
	rejected    atomic.Uint64
}

type ingressSettings struct {
	DoT bool `json:"dot"`
	DoH bool `json:"doh"`
}

type appliedIngressSettings struct {
	Revision string
	Settings struct {
		Transports ingressSettings     `json:"client_transports"`
		Limits     clientLimitSettings `json:"client_limits"`
	}
}

type ingressListener struct {
	listener net.Listener
	http     *http.Server
}

func (l *ingressListener) close() {
	if l == nil {
		return
	}
	l.listener.Close()
	if l.http != nil {
		l.http.Close()
	}
}

func proxyHeader(source netip.AddrPort, destination netip.AddrPort) []byte {
	header := []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c")
	src, dst := source.Addr().As4(), destination.Addr().As4()
	header = append(header, src[:]...)
	header = append(header, dst[:]...)
	header = binary.BigEndian.AppendUint16(header, source.Port())
	return binary.BigEndian.AppendUint16(header, destination.Port())
}

func (i *clientIngress) client(remote string) (netip.AddrPort, bool) {
	address, err := netip.ParseAddrPort(remote)
	if err != nil || !address.Addr().Is4() {
		return address, false
	}
	return address, i.network.Contains(address.Addr())
}

func (i *clientIngress) resolve(ctx context.Context, message *dns.Msg, source netip.AddrPort, port uint16, udp bool) (*dns.Msg, error) {
	if message.Response || message.Opcode != dns.OpcodeQuery || len(message.Question) != 1 ||
		message.IsTsig() != nil || (port != 53 && message.Question[0].Qclass != dns.ClassINET) {
		return nil, errors.New("invalid DNS query")
	}
	if !i.limits.Load().allow(source.Addr(), time.Now()) {
		i.rejected.Add(1)
		return nil, errClientLimited
	}
	select {
	case i.slots <- struct{}{}:
		defer func() { <-i.slots }()
	default:
		return nil, errors.New("too many DNS requests")
	}
	var answer *dns.Msg
	var err error
	if udp {
		answer, err = i.udpExchange(ctx, message, source)
	} else {
		answer, err = i.tcpExchange(ctx, message, source, port)
	}
	if err != nil {
		return nil, err
	}
	if !validResponse(message, answer) {
		return nil, errors.New("invalid DNS response")
	}
	return answer, nil
}

func (i *clientIngress) tcpExchange(ctx context.Context, message *dns.Msg, source netip.AddrPort, port uint16) (*dns.Msg, error) {
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}, Timeout: 2 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp4", "127.0.0.1:5354")
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err = raw.Write(proxyHeader(source, netip.AddrPortFrom(i.address, port))); err != nil {
		return nil, err
	}
	conn := &dns.Conn{Conn: raw}
	if err = conn.WriteMsg(message); err != nil {
		return nil, err
	}
	return conn.ReadMsg()
}

func dnsFailureCode(err error) int {
	if errors.Is(err, errClientLimited) {
		return dns.RcodeRefused
	}
	return dns.RcodeServerFailure
}

func (i *clientIngress) serveDoH(w http.ResponseWriter, r *http.Request) {
	i.serveDoHFrom(w, r, r.RemoteAddr)
}

func (i *clientIngress) serveDoHFrom(w http.ResponseWriter, r *http.Request, address string) {
	remote, allowed := i.client(address)
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.Path != "/dns-query" {
		http.NotFound(w, r)
		return
	}
	var packet []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		params := r.URL.Query()
		if len(params["dns"]) != 1 || len(params["dns"][0]) > 87380 {
			http.Error(w, "invalid DNS parameter", http.StatusBadRequest)
			return
		}
		packet, err = base64.RawURLEncoding.DecodeString(params["dns"][0])
	case http.MethodPost:
		media, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if parseErr != nil || media != "application/dns-message" {
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
			return
		}
		packet, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 65535))
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	message := new(dns.Msg)
	if err != nil || len(packet) > 65535 || message.Unpack(packet) != nil {
		http.Error(w, "invalid DNS message", http.StatusBadRequest)
		return
	}
	answer, err := i.resolve(r.Context(), message, remote, 8443, false)
	if err != nil {
		if errors.Is(err, errClientLimited) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "DNS client rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		http.Error(w, "DNS request failed", http.StatusBadGateway)
		return
	}
	data, err := answer.Pack()
	if err != nil {
		http.Error(w, "DNS response failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

func (i *clientIngress) serveTCP(listener net.Listener, port uint16) {
	connections := make(chan struct{}, 128)
	for {
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		client, allowed := i.client(raw.RemoteAddr().String())
		if !allowed {
			raw.Close()
			continue
		}
		select {
		case connections <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		go func() {
			defer func() { <-connections; raw.Close() }()
			conn := &dns.Conn{Conn: raw}
			for port == 53 || i.dotEnabled.Load() {
				raw.SetDeadline(time.Now().Add(10 * time.Second))
				message, err := conn.ReadMsg()
				if err != nil || (port == 853 && !i.dotEnabled.Load()) || message.Response {
					return
				}
				answer, err := i.resolve(context.Background(), message, client, port, false)
				if err != nil {
					answer = new(dns.Msg).SetRcode(message, dnsFailureCode(err))
				}
				if conn.WriteMsg(answer) != nil {
					return
				}
			}
		}()
	}
}

func (i *clientIngress) start(port uint16) (*ingressListener, error) {
	listener, err := net.Listen("tcp4", net.JoinHostPort(i.address.String(), strconv.Itoa(int(port))))
	if err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert := i.certificate.Load()
		if cert == nil {
			return nil, errors.New("TLS certificate unavailable")
		}
		return cert, nil
	}}
	r := &ingressListener{listener: listener}
	if port == 853 {
		go i.serveTCP(tls.NewListener(listener, config), port)
	} else {
		r.http = &http.Server{Handler: http.HandlerFunc(i.serveDoH), TLSConfig: config, ReadTimeout: 8 * time.Second,
			WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 128 * 1024}
		go r.http.ServeTLS(listener, "", "")
	}
	return r, nil
}

func (i *clientIngress) startDoHProxy(path string) (*ingressListener, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0666); err != nil {
		listener.Close()
		return nil, err
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.serveDoHFrom(w, r, r.Header.Get("X-Kontur-DNS-Client"))
	}), ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 15 * time.Second, MaxHeaderBytes: 128 * 1024}
	go server.Serve(listener)
	return &ingressListener{listener: listener, http: server}, nil
}

func ingressJSON(path string, target any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}

func ingressCertificate() (*tls.Certificate, error) {
	var status struct {
		Active string `json:"active_revision"`
	}
	err := ingressJSON("/var/lib/dns-tls-status/status.json", &status)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	cert, key := "/run/kontur-ingress/panel.crt", "/run/kontur-ingress/panel.key"
	if status.Active != "" && status.Active != "bootstrap" {
		if !certificateRevision.MatchString(status.Active) {
			return nil, errors.New("invalid certificate revision")
		}
		path := filepath.Join("/var/lib/dns-tls/versions", status.Active)
		cert, key = filepath.Join(path, "certificate.pem"), filepath.Join(path, "private.key")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	if pair.Leaf == nil || time.Now().After(pair.Leaf.NotAfter) || time.Now().Before(pair.Leaf.NotBefore) {
		return nil, errors.New("TLS certificate is outside its validity period")
	}
	return &pair, nil
}

func runClientIngress() error {
	address, err := netip.ParseAddr(os.Getenv("DNS_SECURITY_DNS_LAN_IP"))
	if err != nil || !address.Is4() || !address.IsPrivate() {
		return errors.New("encrypted DNS requires a private LAN IPv4 address")
	}
	network, err := netip.ParsePrefix(os.Getenv("DNS_SECURITY_DNS_LAN_NETWORK"))
	allIPv4 := network == netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	if err != nil || !network.Contains(address) || (!allIPv4 && (!network.Masked().Addr().IsPrivate() || network.Bits() < 8)) {
		return errors.New("invalid encrypted DNS client network")
	}
	i := clientIngress{address: address, network: network, slots: make(chan struct{}, 128)}
	unified := os.Getenv("DNS_SECURITY_UNIFIED_INGRESS") == "1"
	dohOnHTTPSPort := os.Getenv("DNS_SECURITY_DOH_ON_443") == "1"
	dohProxyPath := os.Getenv("DNS_SECURITY_DOH_PROXY_SOCKET")
	var dohProxy *ingressListener
	defer func() { dohProxy.close() }()
	appliedPath := filepath.Join(ingressStatusDir, "applied.json")
	var applied appliedIngressSettings
	ingressJSON(appliedPath, &applied)
	if unified {
		i.configureLimits(applied.Settings.Limits)
		tcp, udp, err := i.startPlain()
		if err != nil {
			return fmt.Errorf("start shared LAN DNS ingress: %w", err)
		}
		defer tcp.Close()
		defer udp.Close()
	}
	listeners := map[uint16]*ingressListener{}
	defer func() {
		for _, listener := range listeners {
			listener.close()
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		var next appliedIngressSettings
		if err := ingressJSON(appliedPath, &next); err == nil {
			applied = next
		}
		settings := applied.Settings.Transports
		if unified {
			i.configureLimits(applied.Settings.Limits)
		}
		i.dotEnabled.Store(settings.DoT)
		var cert *tls.Certificate
		var certErr error
		if settings.DoT || settings.DoH {
			cert, certErr = ingressCertificate()
		}
		i.certificate.Store(cert)
		if settings.DoH && dohProxyPath != "" {
			if dohProxy == nil {
				dohProxy, err = i.startDoHProxy(dohProxyPath)
				if err != nil {
					fmt.Fprintf(os.Stderr, "start DoH proxy socket: %v\n", err)
				}
			}
		} else {
			dohProxy.close()
			dohProxy = nil
		}
		states := map[string]string{}
		for _, mode := range []struct {
			name    string
			port    uint16
			enabled bool
		}{{"dot", 853, settings.DoT}, {"doh", 8443, settings.DoH}, {"doh_443", 443, settings.DoH && dohOnHTTPSPort}} {
			switch {
			case !mode.enabled:
				listeners[mode.port].close()
				delete(listeners, mode.port)
				states[mode.name] = "disabled"
			case certErr != nil:
				states[mode.name] = "certificate_unavailable"
			default:
				if listeners[mode.port] == nil {
					listeners[mode.port], err = i.start(mode.port)
				} else {
					err = nil
				}
				if err != nil {
					states[mode.name] = "bind_failed"
				} else {
					states[mode.name] = "listening"
				}
			}
		}
		data, _ := json.Marshal(map[string]any{"revision": applied.Revision, "updated_at": time.Now().Unix(),
			"dot": states["dot"], "doh": states["doh"], "unified": unified, "rate_limited": i.rejected.Load()})
		temp := filepath.Join(ingressStatusDir, "client-transports.tmp")
		if err = os.WriteFile(temp, data, 0644); err != nil {
			return fmt.Errorf("write encrypted DNS status: %w", err)
		}
		if err = os.Rename(temp, filepath.Join(ingressStatusDir, "client-transports.json")); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
