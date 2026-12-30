"""Draft policy checks are side-effect free; diagnostics only query the local node."""
from contextlib import ExitStack
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import ValidationError
from dns_security_api import dns_client, dns_settings, main, policy_preview, users
from dns_security_policy import Action


class PreviewTests(unittest.TestCase):
    def test_temporary_exceptions_expire_in_order(self):
        items = [{"domain": "Blocked.Example.", "expires_at": 100}, {"domain": "a.blocked.example", "expires_at": 200}]
        settings = dns_settings.Settings(blacklist=["blocked.example"], temporary_allowlist=items)
        query = policy_preview.Query(name="a.blocked.example")
        with patch.object(policy_preview, "time", return_value=50), patch.object(users, "principal_from_cookie"), \
                patch.object(policy_preview.access_control, "require_permission"), patch.object(dns_settings, "applied_snapshot", return_value=None), \
                patch.object(policy_preview.feeds, "read_json", return_value={}):
            result = policy_preview.preview_draft(policy_preview.Preview(settings=settings, query=query), "")
            self.assertEqual(result["decision"]["expires_at"], 200)
            self.assertEqual(result["after_expiry"]["action"], "block")
        self.assertEqual(settings.active_allowlist(100), ("a.blocked.example",))
        self.assertEqual(settings.active_allowlist(200), ())
        with self.assertRaises(ValidationError):
            dns_settings.Settings(temporary_allowlist=[*items, items[0]])

    def test_rule_ids_survive_read_edit_reorder_and_policy_lookup(self):
        legacy = [{'name':'Allow','target_type':'domain','target':'safe.example.org','action':'allow'},
                  {'name':'Block','target_type':'domain','target':'example.org','action':'block'}]
        first = dns_settings.Settings(rules=legacy)
        again = dns_settings.Settings(rules=legacy)
        self.assertEqual([row.id for row in first.rules], [row.id for row in again.rules])
        self.assertNotEqual(first.rules[0].id, first.rules[1].id)
        saved = first.model_dump(mode='json')
        saved['rules'].reverse()
        saved['rules'][0]['name'] = 'Renamed block'
        edited = dns_settings.Settings.model_validate(saved)
        self.assertEqual(edited.rules[0].id, first.rules[1].id)
        self.assertEqual(edited.rules[1].id, first.rules[0].id)
        with self.assertRaises(ValidationError):
            dns_settings.Settings(rules=[{**legacy[0], 'id':str(first.rules[0].id)},
                                         {**legacy[1], 'id':str(first.rules[0].id)}])
        engine = main.policy((), (), (), (), (('Allow', Action.ALLOW, ('.safe.example.org',), (), (), first.rules[0].id),))
        self.assertEqual(engine.lookup(domain='safe.example.org', client_ip='192.0.2.1', qtype='A').final_rule_id, first.rules[0].id)

    def test_monitor_is_terminal_and_shadow_warning_requires_full_coverage(self):
        settings = dns_settings.Settings(rules=[
            {'name':'Observe','target_type':'domain','target':'example.org','action':'monitor'},
            {'name':'Block narrower','target_type':'domain','target':'ads.example.org','action':'block'},
            {'name':'Other','target_type':'domain','target':'different.org','action':'block'}])
        result = policy_preview.preview(settings, policy_preview.Query(name='ads.example.org', client_ip='192.0.2.1'), {})
        self.assertEqual(result['decision']['action'], 'monitor')
        self.assertEqual(result['decision']['rule_index'], 0)
        self.assertEqual([(x['rule_index'],x['by_rule_index']) for x in result['warnings']], [(1,0)])
        self.assertTrue(result['limitations'])

    def test_network_and_qtype_partial_overlap_is_not_shadowing(self):
        settings = dns_settings.Settings(rules=[
            {'name':'A clients','target_type':'any','source_networks':['192.0.2.0/25'],'qtype':'A','action':'block'},
            {'name':'AAAA clients','target_type':'any','source_networks':['192.0.2.0/24'],'qtype':'AAAA','action':'allow'}])
        result = policy_preview.preview(settings, policy_preview.Query(name='example.org', qtype='AAAA', client_ip='192.0.2.200'), {})
        self.assertEqual(result['warnings'], [])
        self.assertEqual(result['decision']['rule_index'], 1)

    def test_empty_external_category_does_not_match_everything_and_global_disable_works(self):
        settings = dns_settings.Settings(blocking_enabled=False, categories=[{'name':'Empty','domains':[], 'subscription':{'url':'https://example.org/categories.txt','enabled':True,'refresh_hours':24}}], rules=[
            {'name':'Empty group','target_type':'category','target':'Empty','action':'allow'},
            {'name':'Disabled block','target_type':'any','action':'block'}])
        result = policy_preview.preview(settings, policy_preview.Query(name='_ldap._tcp.example.org'), {})
        self.assertEqual(result['decision']['rule_name'], 'Default Allow')
        self.assertEqual(result['warnings'], [])


    def test_endpoint_compares_applied_revision_with_draft_using_the_same_list(self):
        applied = dns_settings.Snapshot(
            revision='fixture', settings=dns_settings.Settings(
                allowlist=['safe.example.org'],
                blacklist=['example.org'],
            ),
        )
        request = policy_preview.Preview(
            settings=dns_settings.Settings(blacklist=['example.org'], blocking_response='refused'),
            query=policy_preview.Query(name='child.safe.example.org', qtype='AAAA', client_ip='2001:db8::1'),
        )
        with (
            patch.object(users, 'principal_from_cookie', return_value={'role': 'administrator'}),
            patch.object(dns_settings, 'applied_snapshot', return_value=applied),
            patch.object(policy_preview.feeds, 'read_json', return_value={}),
        ):
            result = policy_preview.preview_draft(request)
        self.assertEqual(result['current_revision'], 'fixture')
        self.assertTrue(result['changed'])
        self.assertEqual((result['current']['source'], result['current']['matched_targets']),
                         ('exception', ['safe.example.org']))
        self.assertEqual((result['decision']['action'], result['decision']['rcode']), ('block', 'REFUSED'))

    def test_local_record_is_exact_and_log_continue_does_not_override_block(self):
        settings = dns_settings.Settings(
            local_records=[{'name': 'example.org', 'address': '192.0.2.2', 'ttl': 60}],
            rules=[{'name': 'Log', 'target_type': 'any', 'action': 'log_continue'}],
            blacklist=['example.org'],
        )
        local = policy_preview.preview(settings, policy_preview.Query(name='example.org', qtype='AAAA'), {})['decision']
        child = policy_preview.preview(settings, policy_preview.Query(name='child.example.org'), {})['decision']
        self.assertEqual(local['source'], 'local')
        self.assertEqual((child['source'], child['logged_rules']), ('blocklist', ['Log']))


class DiagnosticTests(unittest.TestCase):
    def test_diagnostic_schema_rejects_arbitrary_destination(self):
        with self.assertRaises(ValidationError):
            dns_client.Lookup(name='example.org', node='192.0.2.1')
        with self.assertRaises(ValidationError):
            dns_client.Lookup(name='example.org', server='192.0.2.1')
        self.assertEqual(dns_client.Lookup(name='Пример.РФ.').name, 'xn--e1afmkfd.xn--p1ai')
        self.assertEqual(dns_client.Lookup(name='.', qtype='SOA').name, '.')

    def test_local_response_is_correlated_and_lookup_does_not_stage_settings(self):
        with TemporaryDirectory() as temporary, ExitStack() as patches:
            root = Path(temporary)
            patches.enter_context(patch.multiple(dns_settings, STATE=root, STATUS=root))
            patches.enter_context(patch.object(dns_settings, 'read_status', return_value={'state':'running'}))
            patches.enter_context(patch.object(users, 'principal_from_cookie', return_value={'role':'administrator'}))
            def publish(path, body):
                self.assertEqual(path.name, 'dns-probe.json')
                (root/'dns-probe.json').write_text(json.dumps({'id':body.id,'result':{'rcode':'NOERROR','answers':[]}}))
            patches.enter_context(patch.object(dns_settings, 'publish', side_effect=publish))
            result = dns_client.lookup(dns_client.Lookup(name='example.org'), 'fixture')
            self.assertEqual(result['rcode'], 'NOERROR')
            self.assertFalse((root/'settings.json').exists())

    def test_busy_and_offline_do_not_queue_another_request(self):
        with patch.object(users, 'principal_from_cookie', return_value={'role':'administrator'}), patch.object(dns_settings, 'read_status', return_value={'state':'offline'}):
            with self.assertRaises(HTTPException) as failure:
                dns_client.lookup(dns_client.Lookup(name='example.org'), 'fixture')
            self.assertEqual(failure.exception.status_code, 503)


if __name__ == '__main__':
    unittest.main()
