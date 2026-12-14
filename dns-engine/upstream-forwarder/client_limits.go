package main

import (
	"net/netip"
	"sync"
	"time"
)

type clientLimitSettings struct {
	PerIP     int `json:"per_ip"`
	PerSubnet int `json:"per_subnet"`
	Prefix    int `json:"subnet_prefix"`
}

type requestBucket struct {
	tokens float64
	at     time.Time
}

type clientLimits struct {
	settings clientLimitSettings
	mu       sync.Mutex
	ips      map[netip.Addr]requestBucket
	subnets  map[netip.Prefix]requestBucket
	sweep    time.Time
}

func newClientLimits(settings clientLimitSettings) *clientLimits {
	return &clientLimits{settings: settings, ips: make(map[netip.Addr]requestBucket), subnets: make(map[netip.Prefix]requestBucket)}
}

func (i *clientIngress) configureLimits(settings clientLimitSettings) {
	if settings.Prefix == 0 {
		settings.Prefix = 24
	}
	if current := i.limits.Load(); current == nil || current.settings != settings {
		i.limits.Store(newClientLimits(settings))
	}
}

func available(now time.Time, previous requestBucket, rate int) requestBucket {
	if previous.at.IsZero() {
		return requestBucket{float64(rate), now}
	}
	return requestBucket{min(float64(rate), previous.tokens+now.Sub(previous.at).Seconds()*float64(rate)), now}
}

func (l *clientLimits) allow(address netip.Addr, now time.Time) bool {
	if l == nil || (l.settings.PerIP == 0 && l.settings.PerSubnet == 0) {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.sweep) {
		for key, bucket := range l.ips {
			if now.Sub(bucket.at) >= time.Minute {
				delete(l.ips, key)
			}
		}
		for key, bucket := range l.subnets {
			if now.Sub(bucket.at) >= time.Minute {
				delete(l.subnets, key)
			}
		}
		l.sweep = now.Add(30 * time.Second)
	}
	prefix := netip.PrefixFrom(address, l.settings.Prefix).Masked()
	ip, ipExists := l.ips[address]
	subnet, subnetExists := l.subnets[prefix]
	if (l.settings.PerIP > 0 && !ipExists && len(l.ips) >= 65536) ||
		(l.settings.PerSubnet > 0 && !subnetExists && len(l.subnets) >= 65536) {
		return false
	}
	ip = available(now, ip, l.settings.PerIP)
	subnet = available(now, subnet, l.settings.PerSubnet)
	if (l.settings.PerIP > 0 && ip.tokens < 1) || (l.settings.PerSubnet > 0 && subnet.tokens < 1) {
		return false
	}
	if l.settings.PerIP > 0 {
		ip.tokens--
		l.ips[address] = ip
	}
	if l.settings.PerSubnet > 0 {
		subnet.tokens--
		l.subnets[prefix] = subnet
	}
	return true
}
