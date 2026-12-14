package main

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

func (i *clientIngress) startPlain() (*net.TCPListener, *net.UDPConn, error) {
	address := netip.AddrPortFrom(i.address, 53)
	tcp, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(address))
	if err != nil {
		return nil, nil, err
	}
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
	if err != nil {
		tcp.Close()
		return nil, nil, err
	}
	go i.serveTCP(tcp, 53)
	go i.serveUDP(udp)
	return tcp, udp, nil
}

func (i *clientIngress) serveUDP(listener *net.UDPConn) {
	workers := make(chan struct{}, 128)
	buffer := make([]byte, dns.MaxMsgSize)
	for {
		n, remote, err := listener.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		if !i.network.Contains(remote.Addr()) {
			continue
		}
		select {
		case workers <- struct{}{}:
		default:
			continue
		}
		packet := append([]byte(nil), buffer[:n]...)
		go func() {
			defer func() { <-workers }()
			message := new(dns.Msg)
			if message.Unpack(packet) != nil || message.Response {
				return
			}
			answer, err := i.resolve(context.Background(), message, remote, 53, true)
			if err != nil {
				answer = new(dns.Msg).SetRcode(message, dnsFailureCode(err))
			}
			wire, err := answer.Pack()
			if err == nil {
				listener.WriteToUDPAddrPort(wire, remote)
			}
		}()
	}
}

func (i *clientIngress) udpExchange(ctx context.Context, message *dns.Msg, source netip.AddrPort) (*dns.Msg, error) {
	dialer := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}, Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp4", "127.0.0.1:5354")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	data, err := message.Pack()
	if err != nil {
		return nil, err
	}
	header := proxyHeader(source, netip.AddrPortFrom(i.address, 53))
	header[13] = 0x12 // PROXY v2 IPv4 datagram
	if _, err := conn.Write(append(header, data...)); err != nil {
		return nil, err
	}
	response := make([]byte, dns.MaxMsgSize)
	n, err := conn.Read(response)
	if err != nil {
		return nil, err
	}
	answer := new(dns.Msg)
	return answer, answer.Unpack(response[:n])
}
