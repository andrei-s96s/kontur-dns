#!/usr/bin/env python3
"""Bounded isolated checks of cache, upstream modes and upstream failure."""
import importlib.util
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
import argparse
from concurrent.futures import ThreadPoolExecutor
from math import ceil
from pathlib import Path

sys.path.insert(0, '/etc/dns-security')
spec = importlib.util.spec_from_file_location('recursor_runner', '/etc/dns-security/run-recursor.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
os.environ.pop('DNS_SECURITY_DNS_LAN_IP', None)
os.environ.pop('DNS_SECURITY_DNS_LAN_NETWORK', None)


from dns_probe import name_wire, query

# The local upstreams are deliberately unsigned fixtures. Keep this override
# inside the isolated check: deployed Recursor retains its DNSSEC defaults.
production_stage = runner.stage
def fixture_stage(directory, *args, **kwargs):
    command = production_stage(directory, *args, **kwargs)
    path = Path(directory) / 'recursor.yml'
    config = json.loads(path.read_text())
    config.setdefault('dnssec', {})['validation'] = 'off'
    config['recursor']['hint_file'] = 'no-refresh'
    path.write_text(json.dumps(config))
    runner.command([*command, '--config=check'], timeout=20)
    return command
runner.stage = fixture_stage

primary_down = threading.Event()

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        payload, connection = self.request
        if self.server.primary and primary_down.is_set(): return
        time.sleep(.004 if self.server.primary else .016)
        # Only A fixture names have records. Housekeeping/NS/DS queries must
        # receive NODATA rather than an A record for an unrelated RR type.
        offset=12
        while payload[offset]: offset += payload[offset]+1
        end=offset+5
        ident, flags=struct.unpack('!HH',payload[:4])
        qtype=struct.unpack('!H',payload[end-4:end-2])[0]
        records=b'\xc0\x0c'+struct.pack('!HHIH',1,1,60,4)+socket.inet_aton('192.0.2.25') if qtype==1 else b''
        answer=struct.pack('!6H',ident,0x8080 | (flags & 0x100),1,int(bool(records)),0,0)+payload[12:end]+records
        connection.sendto(answer,self.client_address)

class Server(socketserver.ThreadingUDPServer): daemon_threads=True

def mock(ip,primary):
    server=Server((ip,0),UDP);server.primary=primary
    threading.Thread(target=server.serve_forever,daemon=True).start()
    return server

def percentile(values, quantile):
    ordered=sorted(values)
    return round(ordered[max(0,ceil(len(ordered)*quantile)-1)],3) if ordered else None

def memory_kib(process):
    if process is None: return 0
    try:
        return int(next(line.split()[1] for line in Path(f'/proc/{process.pid}/status').read_text().splitlines() if line.startswith('VmRSS:')))
    except (OSError,StopIteration): return None

def measure(mode,phase,protocol,rate,seconds,port=5354):
    count=round(rate*seconds)
    started=time.monotonic()
    def ask(index,scheduled):
        name='hot.bench.example.' if phase=='warm' else f'{mode}-{phase}-{protocol.lower()}-{index}.bench.example.'
        dispatch_ms=(time.monotonic()-scheduled)*1000
        try:
            result=query('127.0.0.1',port,name,tcp=protocol=='TCP',timeout=4)
            return {'rcode':result['rcode'],'wire_ms':result['dns_exchange_ms'],'socket_setup_ms':result['socket_setup_ms'],
                    'dispatch_ms':dispatch_ms,'total_ms':(time.monotonic()-scheduled)*1000,'ok':result['rcode']==0 and result['answers']==1}
        except (OSError,ValueError) as failure:
            return {'ok':False,'error':str(failure),'dispatch_ms':dispatch_ms,'total_ms':(time.monotonic()-scheduled)*1000}
    with ThreadPoolExecutor(max_workers=64) as pool:
        pending=[]
        for index in range(count):
            scheduled=started+index/rate
            remaining=scheduled-time.monotonic()
            if remaining>0:time.sleep(remaining)
            pending.append(pool.submit(ask,index,scheduled))
        results=[future.result() for future in pending]
    duration=time.monotonic()-started
    wire=[row['wire_ms'] for row in results if 'wire_ms' in row]
    socket_setup=[row['socket_setup_ms'] for row in results if 'socket_setup_ms' in row]
    total=[row['total_ms'] for row in results]
    return {'mode':mode,'phase':phase,'protocol':protocol,'requested_qps':rate,'requests':count,
            'successful':sum(row['ok'] for row in results),'failures':sum(not row['ok'] for row in results),
            'elapsed_seconds':round(duration,3),'completed_qps':round(count/duration,2),
            'wire_p50_ms':percentile(wire,.5),'wire_p95_ms':percentile(wire,.95),'wire_p99_ms':percentile(wire,.99),
            'wire_max_ms':max(wire,default=None),'scheduled_p95_ms':percentile(total,.95),
            'socket_setup_p95_ms':percentile(socket_setup,.95),'socket_setup_max_ms':max(socket_setup,default=None),
            'dispatch_p95_ms':percentile([row['dispatch_ms'] for row in results],.95),
            'failure_samples':[row for row in results if not row['ok']][:5]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qps',type=int,default=100)
    parser.add_argument('--seconds',type=int,default=2)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--mode',choices=('balanced','parallel'))
    parser.add_argument('--protocol',choices=('UDP','TCP'))
    parser.add_argument('--phase',choices=('cold','warm','outage'))
    parser.add_argument('--target',choices=('recursor','helper'),default='recursor')
    args=parser.parse_args()
    if not 1<=args.qps<=1000 or not 1<=args.seconds<=30 or args.qps*args.seconds>20000:parser.error('bounded checks require qps1..1000, seconds1..30, at most20000 requests per phase')
    if args.target=='helper' and args.mode!='parallel':parser.error('helper target requires --mode parallel')
    fast=mock('127.0.0.2',True);slow=mock('127.0.0.3',False)
    process=helper=directory=None
    report={'scope':'Isolated PowerDNS+Go helper with unsigned local mock upstreams. DNSSEC, root-hint refresh and query logging disabled only in this fixture. One data-plane readiness query precedes load; cold names are unique. Wire latency measures send to receive; socket setup and scheduled total are reported separately. Latency samples cover received responses; failures remain counted. Not a public recursion or hardware capacity claim.', 'results':[],'memory_kib':{}}
    settings={'upstreams':[{'address':'127.0.0.2','port':fast.server_address[1]},{'address':'127.0.0.3','port':slow.server_address[1]}],
              'forwarding':[],'blacklist':[],'allowlist':[],'feeds':[],'categories':[],'rules':[],'local_records':[],
              'cache':{'packet_enabled':True,'packet_entries':10000,'record_entries':10000},'log_queries':False}
    try:
        for mode in ([args.mode] if args.mode else ('balanced','parallel')):
            settings['upstream_mode']=mode
            primary_down.clear()
            directory,_,process,helper=runner.activate({'revision':'isolated-benchmark','settings':settings})
            ready=query('127.0.0.1',5354,'ready.bench.example.',timeout=4)
            if ready['rcode']!=0 or ready['answers']!=1:
                raise RuntimeError('isolated DNS fixture did not become ready')
            for protocol in ([args.protocol] if args.protocol else ('UDP','TCP')):
                primary_down.clear()
                for phase in ([args.phase] if args.phase else ('cold','warm','outage')):
                    if phase=='warm':
                        for _ in range(4):query('127.0.0.1',5354,'hot.bench.example.',tcp=protocol=='TCP')
                    if phase=='outage':primary_down.set()
                    port=int(helper.forwarder_address.rsplit(':',1)[1]) if args.target=='helper' else 5354
                    result=measure(mode,phase,protocol,args.qps,args.seconds,port)
                    result['target']=args.target
                    report['results'].append(result)
                    print('MEASURE',json.dumps(result),flush=True)
                primary_down.clear()
            report['memory_kib'][mode]={'recursor':memory_kib(process),'forwarder':memory_kib(helper)}
            report.setdefault('recursor_stats',{})[mode]=runner.command([*runner.CONTROL,'get-all'])
            report['udp_counters']=Path('/proc/net/snmp').read_text()
            runner.terminate(process);process=None;runner.terminate(helper);helper=None
            directory.cleanup();directory=None
        report['passed']=all(row['failures']==0 for row in report['results'])
        if args.output:args.output.write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report,indent=2),flush=True)
        return 0 if report['passed'] else 1
    finally:
        runner.terminate(process);runner.terminate(helper)
        if directory:directory.cleanup()
        for server in (fast,slow):server.shutdown();server.server_close()

if __name__=='__main__':sys.exit(main())
