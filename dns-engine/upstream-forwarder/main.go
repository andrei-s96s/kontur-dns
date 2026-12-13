// upstream-forwarder races recursive DNS upstreams for PowerDNS Recursor.
// It has no cache or policy engine: Recursor remains responsible for both.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

const maxInflight = 1024

type config struct {
	Servers        []string           `json:"servers"`
	Transports     map[string]string  `json:"transports"`
	Upstreams      []upstreamEndpoint `json:"upstreams"`
	HealthFile     string             `json:"health_file"`
	SingleLabel    string             `json:"single_label_forwarder"`
	TimeoutMS      int                `json:"timeout_ms"`
	Telemetry      string             `json:"telemetry"`
	TelemetryToken string             `json:"telemetry_token"`
}

type result struct {
	message  *dns.Msg
	address  string
	latency  time.Duration
	attempts int
}

type telemetry struct {
	Type             string  `json:"type"`
	Token            string  `json:"token"`
	ClientPort       int     `json:"client_port"`
	ID               uint16  `json:"id"`
	QName            string  `json:"qname"`
	QType            uint16  `json:"qtype"`
	QClass           uint16  `json:"qclass"`
	Transport        string  `json:"transport"`
	Winner           string  `json:"winner"`
	LatencyMS        float64 `json:"latency_ms"`
	DurationMS       float64 `json:"duration_ms"`
	Rcode            int     `json:"rcode"`
	StartedAtUnixUS  int64   `json:"started_at_unix_us"`
	Timestamp        int64   `json:"timestamp"`
	AttemptedQueries int     `json:"attempted_queries"`
}

type forwarder struct {
	servers     []string
	transports  map[string]string
	upstreams   []upstreamEndpoint
	singleLabel []upstreamEndpoint
	timeout     time.Duration
	slots       chan struct{}
	events      chan telemetry
	token       string
}

func validResponse(query, response *dns.Msg) bool {
	if response == nil || !response.Response || response.Opcode != query.Opcode || response.Id != query.Id || len(response.Question) != 1 {
		return false
	}
	q, r := query.Question[0], response.Question[0]
	return strings.EqualFold(q.Name, r.Name) && q.Qtype == r.Qtype && q.Qclass == r.Qclass
}

func usableResponse(response *dns.Msg) bool {
	return response != nil && !response.Truncated &&
		(response.Rcode == dns.RcodeSuccess || response.Rcode == dns.RcodeNameError)
}

// exchange closes pending sockets when a winner cancels the shared context.
func exchange(ctx context.Context, query *dns.Msg, address, transport string) (*dns.Msg, error) {
	client := &dns.Client{Net: transport, UDPSize: dns.MaxMsgSize}
	return exchangeClient(ctx, query, address, client)
}

func exchangeClient(ctx context.Context, query *dns.Msg, address string, client *dns.Client) (*dns.Msg, error) {
	conn, err := client.DialContext(ctx, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	response, _, err := client.ExchangeWithConnContext(ctx, query, conn)
	if err != nil {
		return nil, err
	}
	if !validResponse(query, response) {
		return nil, errors.New("upstream response does not match the question")
	}
	return response, nil
}

func queryServer(ctx context.Context, query *dns.Msg, address, transport string, tcpOnTruncation bool, extraAttempts *atomic.Int32) result {
	started := time.Now()
	copy := query.Copy()
	copy.Id = dns.Id()
	response, err := exchange(ctx, copy, address, transport)
	if err == nil && response.Truncated && transport == "udp" && tcpOnTruncation {
		extraAttempts.Add(1)
		response, err = exchange(ctx, copy, address, "tcp")
	}
	if err != nil || !usableResponse(response) {
		return result{}
	}
	response.Id = query.Id
	return result{message: response, address: address, latency: time.Since(started)}
}

func (f *forwarder) resolve(query *dns.Msg, transport string) result {
	ctx, cancel := context.WithTimeout(context.Background(), f.timeout)
	defer cancel()
	if len(f.singleLabel) > 0 && len(query.Question) == 1 {
		question := query.Question[0]
		if (question.Qtype == dns.TypeA || question.Qtype == dns.TypeAAAA) && dns.CountLabel(question.Name) == 1 {
			return resolveGroup(ctx, query, transport, f.singleLabel, f.timeout)
		}
	}
	upstreams := f.upstreams
	if len(upstreams) == 0 {
		for _, address := range f.servers {
			upstreams = append(upstreams, upstreamEndpoint{Address: address, Transport: f.transports[address]})
		}
	}
	var primary, backup []upstreamEndpoint
	for _, endpoint := range upstreams {
		if endpoint.Priority == "backup" {
			backup = append(backup, endpoint)
		} else {
			primary = append(primary, endpoint)
		}
	}
	if len(backup) == 0 {
		return resolveGroup(ctx, query, transport, upstreams, f.timeout)
	}
	primaryCtx, stopPrimary := context.WithTimeout(ctx, f.timeout/2)
	first := resolveGroup(primaryCtx, query, transport, primary, f.timeout/2)
	stopPrimary()
	if first.message != nil {
		return first
	}
	remaining := f.timeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining = time.Until(deadline)
	}
	second := resolveGroup(ctx, query, transport, backup, remaining)
	second.attempts += first.attempts
	return second
}

func resolveGroup(ctx context.Context, query *dns.Msg, transport string, upstreams []upstreamEndpoint, budget time.Duration) result {
	results := make(chan result, 2*len(upstreams))
	var extraAttempts atomic.Int32
	baseAttempts, remaining := 0, 0
	launch := func(address, network string, tcpOnTruncation bool) {
		baseAttempts++
		remaining++
		go func() { results <- queryServer(ctx, query, address, network, tcpOnTruncation, &extraAttempts) }()
	}
	var legacyFallback []string
	for _, endpoint := range upstreams {
		server := endpoint.Address
		switch endpoint.Transport {
		case "udp", "tcp":
			launch(server, endpoint.Transport, false)
		case "dot", "doh", "doq":
			baseAttempts++
			remaining++
			go func() { results <- endpoint.queryEncrypted(ctx, query) }()
		case "udp_tcp_parallel":
			launch(server, "udp", false)
			launch(server, "tcp", false)
		case "udp_tcp":
			baseAttempts++
			remaining++
			go func(address string) {
				udpCtx, stopUDP := context.WithTimeout(ctx, budget/2)
				response := queryServer(udpCtx, query, address, "udp", false, &extraAttempts)
				stopUDP()
				if response.message == nil && ctx.Err() == nil {
					extraAttempts.Add(1)
					response = queryServer(ctx, query, address, "tcp", false, &extraAttempts)
				}
				results <- response
			}(server)
		default:
			launch(server, transport, true)
			if transport == "udp" {
				legacyFallback = append(legacyFallback, server)
			}
		}
	}
	var fallback <-chan time.Time
	if len(legacyFallback) > 0 {
		timer := time.NewTimer(budget / 2)
		defer timer.Stop()
		fallback = timer.C
	}
	for remaining > 0 || fallback != nil {
		select {
		case response := <-results:
			remaining--
			if response.message != nil {
				response.attempts = baseAttempts + int(extraAttempts.Load())
				return response
			}
		case <-fallback:
			fallback = nil
			for _, address := range legacyFallback {
				launch(address, "tcp", false)
			}
		case <-ctx.Done():
			return result{attempts: baseAttempts + int(extraAttempts.Load())}
		}
	}
	return result{attempts: baseAttempts + int(extraAttempts.Load())}
}

func (f *forwarder) ServeDNS(writer dns.ResponseWriter, query *dns.Msg) {
	started := time.Now()
	if len(query.Question) != 1 || query.Opcode != dns.OpcodeQuery || query.IsTsig() != nil {
		_ = writer.WriteMsg(new(dns.Msg).SetRcode(query, dns.RcodeNotImplemented))
		return
	}
	select {
	case f.slots <- struct{}{}:
		defer func() { <-f.slots }()
	default:
		_ = writer.WriteMsg(new(dns.Msg).SetRcode(query, dns.RcodeServerFailure))
		return
	}
	transport := "udp"
	if _, tcp := writer.RemoteAddr().(*net.TCPAddr); tcp {
		transport = "tcp"
	}
	winning := f.resolve(query, transport)
	response := winning.message
	if response == nil {
		response = new(dns.Msg).SetRcode(query, dns.RcodeServerFailure)
		response.RecursionAvailable = true
	}
	if f.events != nil {
		_, port, _ := net.SplitHostPort(writer.RemoteAddr().String())
		clientPort, _ := strconv.Atoi(port)
		host, _, _ := net.SplitHostPort(winning.address)
		question := query.Question[0]
		event := telemetry{Type: "upstream_result", Token: f.token, ClientPort: clientPort,
			ID: query.Id, QName: question.Name, QType: question.Qtype, QClass: question.Qclass,
			Transport: strings.ToUpper(transport), Winner: host,
			LatencyMS:  float64(winning.latency.Microseconds()) / 1000,
			DurationMS: float64(time.Since(started).Microseconds()) / 1000,
			Rcode:      response.Rcode, StartedAtUnixUS: started.UnixMicro(), Timestamp: time.Now().UnixMilli(),
			AttemptedQueries: winning.attempts}
		// Telemetry backpressure never delays DNS or prevents an answer.
		select {
		case f.events <- event:
		default:
		}
	}
	if transport == "udp" {
		limit := uint16(dns.MinMsgSize)
		if edns := query.IsEdns0(); edns != nil && edns.UDPSize() > limit {
			limit = edns.UDPSize()
		}
		response.Truncate(int(limit))
	}
	_ = writer.WriteMsg(response)
}

func emitTelemetry(address string, events <-chan telemetry) {
	conn, err := net.Dial("udp4", address)
	if err != nil {
		return
	}
	defer conn.Close()
	for event := range events {
		payload, err := json.Marshal(event)
		if err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Millisecond))
			_, _ = conn.Write(payload)
		}
	}
}

func readConfig(path string) (config, error) {
	var cfg config
	payload, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err = json.Unmarshal(payload, &cfg); err != nil {
		return cfg, err
	}
	if len(cfg.Upstreams) == 0 {
		for _, address := range cfg.Servers {
			cfg.Upstreams = append(cfg.Upstreams, upstreamEndpoint{Address: address, Transport: cfg.Transports[address]})
		}
	}
	if len(cfg.Upstreams) < 1 || len(cfg.Upstreams) > 8 {
		return cfg, errors.New("configure between one and eight upstreams")
	}
	primaries := 0
	for index := range cfg.Upstreams {
		endpoint := &cfg.Upstreams[index]
		address := endpoint.Address
		switch endpoint.Priority {
		case "", "primary":
			primaries++
		case "backup":
		default:
			return cfg, errors.New("unsupported upstream priority")
		}
		host, err := endpointHost(address)
		if err != nil {
			return cfg, err
		}
		switch endpoint.Transport {
		case "", "auto", "udp", "tcp", "udp_tcp", "udp_tcp_parallel":
		case "dot", "doh", "doq":
			if err := endpoint.configureTLS(host, nil); err != nil {
				return cfg, err
			}
		default:
			return cfg, errors.New("unsupported upstream transport")
		}
	}
	if primaries == 0 {
		return cfg, errors.New("configure at least one primary upstream")
	}
	if cfg.SingleLabel != "" {
		if _, err := endpointHost(cfg.SingleLabel); err != nil {
			return cfg, err
		}
	}
	if cfg.TimeoutMS == 0 {
		cfg.TimeoutMS = 1200
	}
	if cfg.TimeoutMS < 100 || cfg.TimeoutMS > 1200 {
		return cfg, errors.New("upstream deadline must be 100..1200 milliseconds")
	}
	if cfg.Telemetry != "" {
		host, _, err := net.SplitHostPort(cfg.Telemetry)
		if err != nil || host != "127.0.0.1" {
			return cfg, errors.New("telemetry must use IPv4 loopback")
		}
	}
	return cfg, nil
}

func endpointHost(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	number, portErr := strconv.Atoi(port)
	if err != nil || net.ParseIP(host) == nil || portErr != nil || number < 1 || number > 65535 {
		return "", errors.New("upstreams must be IP addresses with a valid port")
	}
	return host, nil
}

func run(path, listen string) error {
	cfg, err := readConfig(path)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host != "127.0.0.1" {
		return errors.New("forwarder must listen on IPv4 loopback")
	}
	tcpListener, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
	}
	defer tcpListener.Close()
	endpoint := tcpListener.Addr().String()
	udpListener, err := net.ListenPacket("udp4", endpoint)
	if err != nil {
		return err
	}
	defer udpListener.Close()
	for _, upstream := range cfg.Upstreams {
		if upstream.Address == endpoint {
			return errors.New("upstream points to the forwarding helper")
		}
	}
	handler := &forwarder{upstreams: cfg.Upstreams, timeout: time.Duration(cfg.TimeoutMS) * time.Millisecond,
		slots: make(chan struct{}, maxInflight), token: cfg.TelemetryToken}
	if cfg.SingleLabel != "" {
		if cfg.SingleLabel == endpoint {
			return errors.New("single-label upstream points to the forwarding helper")
		}
		handler.singleLabel = []upstreamEndpoint{{Address: cfg.SingleLabel, Transport: "udp_tcp"}}
	}
	if cfg.Telemetry != "" {
		handler.events = make(chan telemetry, 2048)
		go emitTelemetry(cfg.Telemetry, handler.events)
	}
	udp := &dns.Server{PacketConn: udpListener, Handler: handler, UDPSize: dns.MaxMsgSize}
	tcp := &dns.Server{Listener: tcpListener, Handler: handler, ReadTimeout: 2 * time.Second,
		WriteTimeout: 2 * time.Second, IdleTimeout: func() time.Duration { return 10 * time.Second }}
	started := make(chan struct{}, 2)
	udp.NotifyStartedFunc = func() { started <- struct{}{} }
	tcp.NotifyStartedFunc = func() { started <- struct{}{} }
	failures := make(chan error, 2)
	go func() { failures <- udp.ActivateAndServe() }()
	go func() { failures <- tcp.ActivateAndServe() }()
	for range 2 {
		select {
		case <-started:
		case err := <-failures:
			return err
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{"listen": endpoint}); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if cfg.HealthFile != "" {
		go monitorUpstreams(ctx, cfg.Upstreams, cfg.HealthFile, handler.timeout)
	}
	select {
	case <-ctx.Done():
	case err = <-failures:
	}
	shutdownCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	_ = udp.ShutdownContext(shutdownCtx)
	_ = tcp.ShutdownContext(shutdownCtx)
	return err
}

func main() {
	probe := flag.String("probe", "", "Query the local Recursor for diagnostics")
	probeDNSSEC := flag.Bool("probe-dnssec", false, "Request DNSSEC validation status for the diagnostic query")
	qtype := flag.String("qtype", "A", "Diagnostic query type")
	transport := flag.String("transport", "udp", "Diagnostic query transport")
	path := flag.String("config", "", "Private upstream JSON configuration")
	ingress := flag.Bool("client-ingress", false, "Run the LAN DoT and DoH listeners")
	listen := flag.String("listen", "127.0.0.1:0", "Loopback UDP/TCP listen address")
	flag.Parse()
	if *ingress {
		if err := runClientIngress(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *probe != "" {
		if err := localProbe(*probe, *qtype, *transport, *probeDNSSEC); err != nil {
			log.Print(err)
			os.Exit(1)
		}
		return
	}
	if err := run(*path, *listen); err != nil {
		log.Print(fmt.Sprintf("upstream forwarder: %v", err))
		os.Exit(1)
	}
}
