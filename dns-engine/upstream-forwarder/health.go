package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

type upstreamHealth struct {
	Address   string   `json:"address"`
	Transport string   `json:"transport"`
	TLSName   string   `json:"tls_name"`
	DoHPath   string   `json:"doh_path"`
	State     string   `json:"state"`
	Error     string   `json:"error,omitempty"`
	LatencyMS *float64 `json:"latency_ms"`
	Timeouts  int      `json:"timeouts"`
	TLSErrors int      `json:"tls_errors"`
	CheckedAt int64    `json:"checked_at"`
}

func probeError(err error) string {
	if err == nil {
		return "dns_response"
	}
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var quicErr *quic.TransportError
	if errors.As(err, &cert) || errors.As(err, &record) || errors.As(err, &alert) ||
		(errors.As(err, &quicErr) && quicErr.ErrorCode >= 0x100 && quicErr.ErrorCode <= 0x1ff) {
		return "tls"
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timeout"
	}
	return "transport"
}

func checkUpstream(ctx context.Context, endpoint upstreamEndpoint, row upstreamHealth, timeout time.Duration) upstreamHealth {
	row.Address, row.Transport, row.TLSName, row.DoHPath = endpoint.Address, endpoint.Transport, endpoint.TLSName, endpoint.DoHPath
	row.State, row.Error, row.LatencyMS = "unavailable", "", nil
	transports := []string{endpoint.Transport}
	switch endpoint.Transport {
	case "", "auto", "udp_tcp", "udp_tcp_parallel":
		transports = []string{"udp", "tcp"}
	}
	successes := 0
	for _, protocol := range transports {
		probeCtx, cancel := context.WithTimeout(ctx, timeout)
		started := time.Now()
		query := new(dns.Msg).SetQuestion(".", dns.TypeNS)
		var response *dns.Msg
		var err error
		if protocol == "dot" || protocol == "doh" || protocol == "doq" {
			response, err = endpoint.exchangeEncrypted(probeCtx, query)
		} else {
			response, err = exchange(probeCtx, query, endpoint.Address, protocol)
		}
		if err != nil && errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			err = context.DeadlineExceeded
		}
		cancel()
		if err == nil && usableResponse(response) {
			latency := float64(time.Since(started).Microseconds()) / 1000
			if row.LatencyMS == nil || latency < *row.LatencyMS {
				row.LatencyMS = &latency
			}
			successes++
			continue
		}
		row.Error = probeError(err)
		switch row.Error {
		case "tls":
			row.TLSErrors++
		case "timeout":
			row.Timeouts++
		}
	}
	if successes == len(transports) {
		row.State = "healthy"
	} else if successes > 0 {
		row.State = "degraded"
	}
	row.CheckedAt = time.Now().Unix()
	return row
}

func monitorUpstreams(ctx context.Context, upstreams []upstreamEndpoint, path string, timeout time.Duration) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	rows := make([]upstreamHealth, len(upstreams))
	for {
		results := make(chan struct {
			index int
			row   upstreamHealth
		}, len(rows))
		for index, endpoint := range upstreams {
			go func(previous upstreamHealth) {
				results <- struct {
					index int
					row   upstreamHealth
				}{index, checkUpstream(ctx, endpoint, previous, timeout)}
			}(rows[index])
		}
		for range rows {
			result := <-results
			rows[result.index] = result.row
		}
		if ctx.Err() != nil {
			return
		}
		writeHealth(path, rows)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func writeHealth(path string, rows []upstreamHealth) {
	file, err := os.CreateTemp(filepath.Dir(path), ".upstream-health-*")
	if err != nil {
		return
	}
	defer os.Remove(file.Name())
	encodeErr := json.NewEncoder(file).Encode(rows)
	if err := file.Close(); encodeErr == nil && err == nil {
		_ = os.Rename(file.Name(), path)
	}
}
