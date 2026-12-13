#!/usr/bin/env python3
"""Check a DNS image in an isolated container with mock upstreams.

Run without host networking or production volumes; see docs/UPSTREAM_MODES.md.
"""
import importlib.util
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, '/etc/dns-security')
spec = importlib.util.spec_from_file_location('recursor_runner', '/etc/dns-security/run-recursor.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
os.environ.pop('DNS_SECURITY_DNS_LAN_IP', None)
os.environ.pop('DNS_SECURITY_DNS_LAN_NETWORK', None)

calls = []
lock = threading.Lock()

def pack_name(name):
    return b''.join(bytes([len(label)]) + label.encode() for label in name.rstrip('.').split('.')) + b'\0'

def question(payload):
    offset = 12
    labels = []
    while payload[offset]:
        size = payload[offset]
        labels.append(payload[offset+1:offset+1+size].decode())
        offset += size + 1
    offset += 1
    kind, qclass = struct.unpack('!HH', payload[offset:offset+4])
    return '.'.join(labels) + '.', kind, qclass

def reply(payload, role, protocol):
    name, kind, qclass = question(payload)
    with lock:
        calls.append((role, name, kind, protocol))
    if role == 'error' or name.startswith('allfail.'):
        code = 2
        answer = b''
    else:
        time.sleep(.04 if role == 'good' else 0)
        code = 3 if name.startswith('negative.') else 0
        if code or kind not in (1, 12, 28):
            answer = b''
        else:
            value = socket.inet_aton('192.0.2.25') if kind == 1 else socket.inet_pton(socket.AF_INET6, '2001:db8::25') if kind == 28 else pack_name('printer.corp.test.')
            answer = pack_name(name) + struct.pack('!HHIH', kind, qclass, 60, len(value)) + value
    ident, flags = struct.unpack('!HH', payload[:4])
    return struct.pack('!HHHHHH', ident, 0x8080 | (flags & 0x0100) | code, 1, int(bool(answer)), 0, 0) + pack_name(name) + struct.pack('!HH', kind, qclass) + answer

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        payload, conn = self.request
        if self.server.role == 'tcp_only':
            return
        conn.sendto(reply(payload, self.server.role, 'UDP'), self.client_address)
class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        size = self.request.recv(2)
        if len(size) != 2:
            return
        remaining = struct.unpack('!H', size)[0]
        payload = b''
        while len(payload) < remaining:
            part = self.request.recv(remaining - len(payload))
            if not part:
                return
            payload += part
        result = reply(payload, self.server.role, 'TCP')
        self.request.sendall(struct.pack('!H', len(result)) + result)
class UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
class TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True

def start_mock(ip, role):
    tcp = TCPServer((ip, 0), TCP)
    udp = UDPServer(tcp.server_address, UDP)
    for server in (tcp, udp):
        server.role = role
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return tcp, udp

def send(name, kind=1, protocol='UDP'):
    packet = struct.pack('!HHHHHH', 32012, 0x0100, 1, 0, 0, 0) + pack_name(name) + struct.pack('!HH', kind, 1)
    family = socket.SOCK_DGRAM if protocol == 'UDP' else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, family) as conn:
        conn.settimeout(5)
        if protocol == 'UDP':
            conn.bind(('127.0.0.1', 32013))
        conn.connect(('127.0.0.1', 5354))
        if protocol == 'UDP':
            conn.send(packet)
            answer = conn.recv(65535)
        else:
            conn.sendall(struct.pack('!H', len(packet)) + packet)
            expected = struct.unpack('!H', conn.recv(2))[0]
            answer = b''
            while len(answer) < expected:
                answer += conn.recv(expected - len(answer))
    ident, flags, qd, an, ns, ar = struct.unpack('!HHHHHH', answer[:12])
    assert ident == 32012
    return flags & 15, an

def event_for(name, cache=False):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        rows = runner_journal.snapshot()['events']
        matches = [row for row in rows if row['name'] == name]
        if matches and ((matches[0].get('cache_hit') if cache else (matches[0].get('upstream_servers') or name.startswith('allfail.') or matches[0].get('cache_hit')))):
            return matches[0]
        time.sleep(.03)
    print('Missing event:', name, 'available logger slots:', runner_journal.slots._value, flush=True)
    raise AssertionError('No protobuf event for ' + name)

mocks = []
runner_journal = None
process = helper = directory = None
try:
    error = start_mock('127.0.0.2', 'error'); mocks.extend(error)
    good = start_mock('127.0.0.3', 'good'); mocks.extend(good)
    ptr = start_mock('127.0.0.4', 'ptr'); mocks.extend(ptr)
    tcp_only = start_mock('127.0.0.5', 'tcp_only'); mocks.extend(tcp_only)
    settings = {'upstreams': [{'address':'127.0.0.2','port':error[0].server_address[1]}, {'address':'127.0.0.3','port':good[0].server_address[1]}],
        'upstream_mode':'parallel', 'forwarding':[{'zone':'1.168.192.in-addr.arpa','servers':[{'address':'127.0.0.4','port':ptr[0].server_address[1]}], 'recursive':True, 'unsigned_zone':True}],
        'blacklist':[], 'allowlist':[], 'feeds':[], 'categories':[], 'rules':[], 'local_records':[],
        'cache':{'packet_enabled':True,'packet_entries':10000,'record_entries':10000}, 'log_queries':True}
    runner_journal = runner.QueryJournal()
    directory, args, process, helper = runner.activate({'revision':'isolated-smoke', 'settings':settings}, journal=runner_journal)
    generated = json.loads((Path(directory.name) / 'recursor.yml').read_text())
    assert generated['recursor']['forward_zones_recurse'][-1]['forwarders'] == [helper.forwarder_address]
    assert generated['recursor']['forward_zones_recurse'][0]['forwarders'] == [f'127.0.0.4:{ptr[0].server_address[1]}']
    assert generated.get('dnssec', {}).get('validation') != 'off'
    for i in range(8):
        send('startup-%d.smoke.example.' % i)
    time.sleep(.4)
    diagnostic = json.loads(runner.command([str(runner.BASE / 'upstream-forwarder'), '--probe',
        'diagnostic.smoke.example.', '--qtype', 'A', '--transport', 'udp']))
    assert diagnostic['rcode'] == 'NOERROR' and diagnostic['answers'][0]['content'] == '192.0.2.25', diagnostic
    assert diagnostic['query']['node'] == 'local' and diagnostic['resolver'] == '127.0.0.1:5354', diagnostic
    validation = json.loads(runner.command([str(runner.BASE / 'upstream-forwarder'), '--probe',
        'validation.smoke.example.', '--qtype', 'A', '--transport', 'udp', '--probe-dnssec']))
    assert validation['query']['dnssec'] and validation['rcode'] == 'SERVFAIL' and validation['extended_errors'], validation
    print('PASS DNS Client local wire probe and parsed answer', flush=True)
    for protocol in ('UDP', 'TCP'):
        name = protocol.lower() + '.race.smoke.example.'
        assert send(name, protocol=protocol) == (0, 1)
        event = event_for(name)
        assert event['upstream_servers'] == ['127.0.0.3'], event
        assert event['outgoing_queries'] == 2, event
        assert event['transport'] == protocol, event
        print('PASS first error -> later success, actual protobuf winner/count', protocol, json.dumps({key:event[key] for key in ('name','rcode','upstream_servers','outgoing_queries','transport')}), flush=True)
    name = 'negative.smoke.example.'
    assert send(name) == (3, 0)
    event = event_for(name)
    assert event['upstream_servers'] == ['127.0.0.3'], event
    print('PASS NXDOMAIN is accepted', flush=True)
    name = 'allfail.smoke.example.'
    assert send(name) == (2, 0)
    event = event_for(name)
    assert event['upstream_servers'] == [], event
    print('PASS all upstreams failed -> SERVFAIL without fake winner', flush=True)
    name = '10.1.168.192.in-addr.arpa.'
    assert send(name, kind=12) == (0, 1)
    event = event_for(name)
    assert event['upstream_servers'] == ['127.0.0.4'], event
    assert event['outgoing_queries'] == 1, event
    assert not any(role in ('error','good') and query == name for role,query,kind,proto in calls)
    print('PASS PTR zone bypasses helper and records direct server', flush=True)
    name = 'cache.smoke.example.'
    assert send(name) == (0,1)
    event_for(name)
    assert send(name) == (0,1)
    event = event_for(name, cache=True)
    assert event['cache_hit'] and event['outgoing_queries'] in (None, 0) and event['upstream_servers'] == [], event
    print('PASS packet cache retains no false upstream on cache hit', flush=True)
    runner.terminate(process); process = None
    runner.terminate(helper); helper = None
    directory.cleanup(); directory = None
    original_upstreams = settings['upstreams']
    settings['upstreams'] = [{'address':'127.0.0.5','port':tcp_only[0].server_address[1]}]
    directory, args, process, helper = runner.activate({'revision':'isolated-tcp-fallback', 'settings':settings}, journal=runner_journal)
    name = 'tcp-fallback.smoke.example.'
    assert send(name) == (0, 1)
    event = event_for(name)
    assert event['upstream_servers'] == ['127.0.0.5'] and event['outgoing_queries'] == 2, event
    print('PASS real Recursor resolves UDP blackhole through TCP fallback', flush=True)
    runner.terminate(process); process = None
    runner.terminate(helper); helper = None
    directory.cleanup(); directory = None
    settings['upstreams'] = original_upstreams
    settings['upstream_mode'] = 'balanced'
    directory, args, process, helper = runner.activate({'revision':'isolated-balanced', 'settings':settings}, journal=runner_journal)
    assert helper is not None
    generated = json.loads((Path(directory.name) / 'recursor.yml').read_text())
    assert generated['recursor']['forward_zones_recurse'][-1]['forwarders'] == [f'127.0.0.2:{error[0].server_address[1]}', f'127.0.0.3:{good[0].server_address[1]}']
    print('PASS balanced mode uses native configured forwarders', flush=True)
    runner.terminate(process); process = None
    runner.terminate(helper); helper = None
    directory.cleanup(); directory = None
    settings['upstreams'] = []
    settings['upstream_mode'] = 'parallel'
    directory, args, process, helper = runner.activate({'revision':'isolated-recursive', 'settings':settings}, journal=runner_journal)
    assert helper is None
    generated = json.loads((Path(directory.name) / 'recursor.yml').read_text())
    assert not any(rule['zone'] == '.' for rule in generated['recursor']['forward_zones_recurse'])
    assert send('11.1.168.192.in-addr.arpa.', kind=12) == (0,1)
    print('PASS independent recursion does not start helper; PTR zones remain usable', flush=True)
finally:
    runner.terminate(process)
    runner.terminate(helper)
    if directory: directory.cleanup()
    if runner_journal: runner_journal.close()
    for server in mocks:
        server.shutdown(); server.server_close()
