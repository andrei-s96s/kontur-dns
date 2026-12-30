"""Offline staging and durable-spool regressions; no resolver or network starts."""
from collections import deque
import ctypes
import ctypes.util
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
import unittest
from unittest.mock import patch

from query_journal import MAX_PENDING_EVENTS, QueryJournal

BASE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("runner_review", BASE / "run-recursor.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.settings = {"upstreams": [], "forwarding": [], "blacklist": [], "allowlist": [],
                         "feeds": [], "categories": [], "rules": [], "local_records": [],
                         "cache": {"packet_enabled": True, "packet_entries": 10000, "record_entries": 10000}}

    def analytics_journal(self):
        journal = object.__new__(QueryJournal)
        journal.enabled = journal.analytics_enabled = True
        journal.lock = Lock()
        journal.events = deque(maxlen=100)
        journal.pending = deque(maxlen=MAX_PENDING_EVENTS)
        journal.pending_by_request = {}
        journal.dropped_events = 0
        journal.forwarder_address = None
        journal.revision = "test"
        return journal

    def test_analytics_between_status_updates(self):
        journal = self.analytics_journal()
        with patch.object(runner, "SPOOL", self.root):
            for tick in range(8):
                for i in range(500):
                    journal.record({"time": tick * 500 + i})
                runner.publish_analytics(journal, full_batches_only=tick < 7)
        self.assertEqual(journal.dropped_events, 0)
        self.assertFalse(journal.pending)
        self.assertEqual(sorted(row["time"] for f in self.root.glob("*.json")
                                for row in json.loads(f.read_text())), list(range(4000)))

    def test_analytics_grace_and_partial_flush(self):
        journal = self.analytics_journal()
        journal.forwarder_address = ("127.0.0.1", 1234)
        with patch.object(runner, "SPOOL", self.root), patch("query_journal.monotonic", return_value=1) as clock:
            for i in range(300):
                journal.record({"time": i, "outgoing_queries": 1})
            runner.publish_analytics(journal)
            self.assertEqual(len(journal.pending), 300)
            clock.return_value = 1.6
            runner.publish_analytics(journal, full_batches_only=True)
            self.assertEqual(len(journal.pending), 44)
            runner.publish_analytics(journal)
            self.assertFalse(journal.pending)
            self.assertEqual(sorted(len(json.loads(f.read_text())) for f in self.root.glob("*.json")), [44, 256])

    def test_analytics_saturated_spool(self):
        journal = self.analytics_journal()
        with patch.object(runner, "SPOOL", self.root), patch.dict(
            "os.environ", {"DNS_SECURITY_ANALYTICS_SPOOL_BATCHES": "1"},
        ):
            for i in range(256):
                journal.record({"time": i})
            runner.publish_analytics(journal, full_batches_only=True)
            for i in range(MAX_PENDING_EVENTS + 1):
                journal.record({"time": 256 + i})
            runner.publish_analytics(journal, full_batches_only=True)
            self.assertEqual(len(journal.pending), MAX_PENDING_EVENTS)
            self.assertEqual(journal.dropped_events, 1)
            next(self.root.glob("*.json")).unlink()
            runner.publish_analytics(journal, full_batches_only=True)
            self.assertEqual(len(journal.pending), MAX_PENDING_EVENTS - 256)
            self.assertEqual(json.loads(next(self.root.glob("*.json")).read_text())[0]["time"], 257)
            self.assertEqual(journal.dropped_events, 1)

    def stage(self, **options):
        with patch.multiple(runner, BASE=BASE, FEEDS=self.root / "feeds.json", GEO_PREFIXES=self.root / "geo.json"), \
                patch.dict("os.environ", {}, clear=True), patch.object(runner, "command"):
            runner.stage(self.root, self.settings, **options)
        return json.loads((self.root / "recursor.yml").read_text())

    def test_dga_keeps_distinct_precise_thresholds(self):
        self.settings["dga"] = {"enabled": True, "review_threshold": .851, "block_threshold": .854}
        self.stage()
        script = (self.root / "policy.lua").read_text()
        self.assertIn("local dga_review_threshold = 0.851\n", script)
        self.assertIn("local dga_block_threshold = 0.854\n", script)

    def test_serve_stale_defaults_off_and_uses_thirty_second_extensions(self):
        self.assertEqual(self.stage()["recordcache"]["serve_stale_extensions"], 0)
        self.settings["cache"]["serve_stale_seconds"] = 90
        self.assertEqual(self.stage()["recordcache"]["serve_stale_extensions"], 3)

    def run_lua(self, checks):
        library = ctypes.util.find_library("lua5.4")
        if library is None:
            self.skipTest("Lua 5.4 shared library is unavailable")
        lua = ctypes.CDLL(library)
        lua.luaL_newstate.restype = ctypes.c_void_p
        lua.luaL_openlibs.argtypes = [ctypes.c_void_p]
        lua.luaL_loadstring.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lua.lua_pcallk.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_void_p]
        lua.lua_tolstring.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_size_t)]
        lua.lua_tolstring.restype = ctypes.c_char_p
        lua.lua_close.argtypes = [ctypes.c_void_p]
        state = lua.luaL_newstate()
        prefix = '''
pdns = {A=1, AAAA=28, CNAME=5, ANY=255, NOERROR=0, NXDOMAIN=3, REFUSED=5}
function newCA(address) return address end
function newNMG(masks)
  return {masks=masks or {}, addMasks=function(self, values) self.masks=values end,
    match=function(self,address)
      for _,mask in ipairs(self.masks) do
        if mask=='8.8.8.0/24' and address=='8.8.8.8' then return true end
        if mask=='127.0.0.2/32' and address=='127.0.0.2' then return true end
        if mask=='127.0.0.0/8' and address:match('^127%.') then return true end
        if mask=='192.168.0.0/16' and address:match('^192%.168%.') then return true end
      end
      return false
    end}
end
function question(name, address)
  return {qname={toString=function() return name end}, remoteaddr=address or '127.0.0.1',
    qtype=1, tags={}, records={{type=1,getContent=function() return '8.8.8.8' end}},
    addPolicyTag=function(self,tag) table.insert(self.tags,tag) end,
    getPolicyTags=function(self) return self.tags end,
    getRecords=function(self) return self.records end,
    setRecords=function(self,records) self.records=records end,
    addAnswer=function(self,kind,address,ttl) self.answer=address end}
end
'''
        source = prefix + (self.root / "policy.lua").read_text() + checks
        try:
            lua.luaL_openlibs(state)
            status = lua.luaL_loadstring(state, source.encode())
            if status == 0:
                status = lua.lua_pcallk(state, 0, 0, 0, 0, None)
            if status:
                self.fail(lua.lua_tolstring(state, -1, None).decode())
        finally:
            lua.lua_close(state)

    def test_lua_geo_obeys_global_disable_and_refused_response(self):
        (self.root / "geo.json").write_text(json.dumps({"countries": {"US": {"ipv4": ["8.8.8.0/24"], "ipv6": []}}}))
        self.settings.update(geo_blocking={"enabled": True, "countries": ["US"]}, blocking_enabled=False)
        self.stage()
        self.run_lua("local dq=question('geo.example.'); assert(postresolve(dq)==false); assert(dq.rcode==nil)")
        self.settings.update(blocking_enabled=True, blocking_response="refused", allowlist=["safe.example"])
        self.stage()
        self.run_lua('''
local dq=question('geo.example.'); assert(postresolve(dq)==true); assert(dq.rcode==pdns.REFUSED); assert(#dq.records==0)
local safe=question('safe.example.'); assert(preresolve(safe)==false); assert(postresolve(safe)==false)
''')

    def test_exception_expires_without_reloading_policy(self):
        self.settings.update(blacklist=["blocked.example"], blocking_enabled=True,
                             temporary_allowlist=[{"domain": "ok.blocked.example", "expires_at": 1000}])
        self.stage()
        self.run_lua('''
os.time=function() return 999 end
local q=question('sub.ok.blocked.example.')
assert(preresolve(q)==false and q.variable==true)
assert(preresolve(question('other.blocked.example.'))==true)
os.time=function() return 1000 end
assert(preresolve(question('sub.ok.blocked.example.'))==true)
''')

    def test_lua_rules_cache_variation_categories_and_dga(self):
        self.settings.update(blacklist=["blocked.example"], allowlist=["safe.blocked.example"],
            categories=[{"name": "malware", "domains": ["classified.example"], "block": True}],
            dga={"enabled": True, "review_threshold": .84, "block_threshold": .90},
            rules=[{"name": "scoped", "enabled": True, "target_type": "domain", "target": "scoped.example", "source_networks": ["127.0.0.2/32"], "qtype": "", "action": "block"}],
            cache={**self.settings["cache"], "packet_exclusions": ["uncached.example"]})
        self.stage()
        self.run_lua('''
assert(preresolve(question('blocked.example.'))==true)
assert(preresolve(question('safe.blocked.example.'))==false)
assert(preresolve(question('classified.example.'))==true)
local normal=question('scoped.example.'); assert(preresolve(normal)==false); assert(normal.variable==true)
local scoped=question('scoped.example.','127.0.0.2'); assert(preresolve(scoped)==true); assert(scoped.variable==true)
local uncached=question('sub.uncached.example.'); assert(preresolve(uncached)==false); assert(uncached.variable==true)
local review=question('vzpfmchgclgmmoyq2n7.example.'); assert(preresolve(review)==false)
local tagged=false; for _,tag in ipairs(review.tags) do if tag=='dns-security:dga-review' then tagged=true end end; assert(tagged)
''')

    def test_shared_list_rows_keep_suffix_feed_and_category_tags(self):
        self.settings.update(blacklist=["manual.example"],
            feeds=[{"name": "one", "enabled": True, "url": "https://feed.test/one"},
                   {"name": "two", "enabled": True, "url": "https://feed.test/two"}],
            categories=[{"name": "group", "domains": ["classified.example", "other.example"], "block": True}])
        (self.root / "feeds.json").write_text(json.dumps({"sources": {
            "https://feed.test/one": ["repeat.example", "other.example"],
            "https://feed.test/two": ["repeat.example"],
        }}))
        self.stage()
        self.run_lua("""
local q = question('sub.repeat.example.')
assert(preresolve(q) == true)
assert(q.tags[1] == 'dns-security:feed:one' and q.tags[2] == 'dns-security:feed:two')
local category = question('classified.example.')
assert(preresolve(category) == true and category.tags[1] == 'dns-security:category:group')
local manual = question('manual.example.')
assert(preresolve(manual) == true and manual.tags[1] == 'dns-security:blocklist')
""")

    def test_client_groups_partition_cache_and_scope_profile_rules(self):
        self.settings.update(
            client_groups=[
                {"name": "Сотрудники", "networks": ["127.0.0.0/8"], "profile_id": "staff"},
                {"name": "Гости", "networks": ["127.0.0.2/32"], "profile_id": "guest"},
            ],
            rules=[{"name": "Запрет для гостей", "enabled": True, "target_type": "domain", "target": "scoped.example",
                    "source_networks": [], "qtype": "", "action": "block", "profile_id": "guest"}],
        )
        self.stage()
        self.run_lua('''
local staff=question('scoped.example.')
staff.tag, staff.tags=gettag(staff.remoteaddr)
local guest=question('scoped.example.','127.0.0.2')
guest.tag, guest.tags=gettag(guest.remoteaddr)
assert(staff.tag==1 and guest.tag==2 and gettag('192.0.2.3')==0)
assert(preresolve(staff)==false and preresolve(guest)==true)
assert(guest.tags[1]=='dns-security:client-group:Гости')
assert(guest.tags[2]=='dns-security:rule:block:Запрет для гостей')
''')

    def test_rebinding_applies_even_when_domain_rules_allow_the_query(self):
        self.settings.update(rebinding={"enabled": True, "trusted_zones": ["office.test"]}, blocking_enabled=False)
        self.stage()
        self.run_lua('''
local function answer(name, owner, address)
  local dq = question(name)
  dq.tags = {"dns-security:allowlist"}
  dq.records = {{type=pdns.A, place=1, name={toString=function() return owner end},
                   getCA=function() return address end}}
  return dq
end
local public = answer("public.example.", "internal.office.test.", "192.168.1.2")
assert(postresolve(public) and public.rcode==pdns.REFUSED and #public.records==0)
assert(public.tags[2]=="dns-security:rebinding-block")
assert(not postresolve(answer("internal.office.test.", "internal.office.test.", "192.168.1.2")))
assert(postresolve(answer("internal.office.test.", "public.example.", "192.168.1.2")))
assert(not postresolve(answer("public.example.", "public.example.", "8.8.8.8")))
''')

    def test_alias_targets_are_blocked_without_geo_and_monitor_remains_terminal(self):
        self.settings.update(blacklist=['blocked.example'], blocking_response='refused',
            rules=[{'name':'observe','enabled':True,'target_type':'domain','target':'observe.example','source_networks':[],'qtype':'','action':'monitor'}])
        self.stage()
        self.run_lua('''
local dq=question('alias.example.'); dq.records={{type=pdns.CNAME,getContent=function() return 'blocked.example.' end}}
assert(postresolve(dq)==true); assert(dq.rcode==pdns.REFUSED); assert(#dq.records==0)
local observed=question('observe.example.'); assert(preresolve(observed)==false)
observed.records={{type=pdns.CNAME,getContent=function() return 'blocked.example.' end}}
assert(postresolve(observed)==false)
''')

    def test_recursive_balanced_parallel_and_ptr_routes(self):
        self.settings["forwarding"] = [{"zone": "1.168.192.in-addr.arpa", "servers": [{"address": "192.0.2.54", "port": 5353}], "recursive": True, "unsigned_zone": True}]
        recursive = self.stage()
        self.assertEqual([row["zone"] for row in recursive["recursor"]["forward_zones_recurse"]], ["1.168.192.in-addr.arpa"])
        self.settings["upstreams"] = [{"address": "192.0.2.53", "port": 53}]
        balanced = self.stage()
        self.assertEqual(balanced["recursor"]["forward_zones_recurse"][-1]["forwarders"], ["192.0.2.53:53"])
        self.settings["upstream_mode"] = "parallel"
        parallel = self.stage(forwarder_address="127.0.0.1:55000")
        routes = parallel["recursor"]["forward_zones_recurse"]
        self.assertEqual(routes[-1]["forwarders"], ["127.0.0.1:55000"])
        self.assertEqual(routes[0]["forwarders"], ["192.0.2.54:5353"])
        self.assertNotEqual(parallel.get("dnssec", {}).get("validation"), "off")
        self.assertEqual(parallel["dnssec"]["negative_trustanchors"][0]["name"], "1.168.192.in-addr.arpa")

    def test_authoritative_zone_keeps_soa_ptr_and_escaped_txt(self):
        zone = {"name": "2.0.192.in-addr.arpa", "ttl": 300, "serial": 12, "records": [
            {"owner": "25", "kind": "PTR", "content": "printer.corp.example", "ttl": 60},
            {"owner": "text", "kind": "TXT", "content": 'hello "world" \\ value', "ttl": 60}]}
        entry = runner.write_authoritative_zone(self.root, zone, "127.0.0.1")
        text = Path(entry["file"]).read_text()
        self.assertIn("hostmaster.2.0.192.in-addr.arpa. ( 12 ", text)
        self.assertIn("25 60 IN PTR printer.corp.example.", text)
        self.assertIn('text 60 IN TXT "hello \\"world\\" \\\\ value"', text)

    def test_spool_write_failure_does_not_consume_journal_events(self):
        journal = object.__new__(QueryJournal)
        journal.lock = Lock()
        journal.enabled = False
        row = {"name": "example.test", "revision": "test"}
        journal.pending = deque([(0, row)], maxlen=2048)
        journal.pending_by_request = {b"r": row}
        with patch.object(runner, "SPOOL", self.root / "spool"), patch.object(runner, "write_json", side_effect=OSError("disk full")):
            runner.publish_analytics(journal)
        self.assertEqual(journal.peek_pending(256), [row])
        self.assertIs(journal.pending_by_request[b"r"], row)
        with patch.object(runner, "SPOOL", self.root / "spool"), patch.object(runner, "write_json") as write:
            runner.publish_analytics(journal)
            write.assert_called_once()
            self.assertEqual(write.call_args.args[1], [row])
        self.assertEqual(journal.peek_pending(256), [])
        self.assertEqual(journal.pending_by_request, {})

    def test_ack_removes_only_persisted_events_and_honors_telemetry_grace(self):
        journal = object.__new__(QueryJournal)
        journal.lock = Lock()
        journal.enabled = True
        first, second = {"name": "first"}, {"name": "second"}
        journal.pending = deque([(0, first), (999999999999, second)], maxlen=2048)
        journal.pending_by_request = {b"a": first, b"b": second}
        self.assertEqual(journal.peek_pending(256), [first])
        journal.ack_pending([first])
        self.assertEqual(journal.peek_pending(256), [])
        self.assertEqual(list(journal.pending), [(999999999999, second)])
        self.assertEqual(journal.pending_by_request, {b"b": second})


if __name__ == "__main__":
    unittest.main()
