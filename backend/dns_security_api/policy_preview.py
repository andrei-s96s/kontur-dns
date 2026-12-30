"""Read-only preview of draft domain/client rules and proved shadowing."""
from time import time
from functools import cache
from ipaddress import ip_address, ip_network

from fastapi import APIRouter, Cookie
from pydantic import BaseModel, ConfigDict, Field, field_validator

from dns_security_policy import Action, PolicyEngine, Rule
from . import access_control, dns_settings, feeds, users
from .dns_client import Lookup

router = APIRouter(prefix='/api/v1/dns/rules', tags=['Policy preview'])


class Query(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(min_length=1, max_length=253)
    qtype: str = Field(default='A', min_length=1, max_length=16)
    client_ip: str = Field(default='127.0.0.1', max_length=45)

    @field_validator('name')
    @classmethod
    def name_valid(cls, value):
        name = Lookup(name=value).name
        if name == '.':
            raise ValueError('Rule preview requires a domain name')
        return name

    @field_validator('client_ip')
    @classmethod
    def client_valid(cls, value):
        if '%' in value:
            raise ValueError('Client address must not include a zone identifier')
        return str(ip_address(value))

    @field_validator('qtype')
    @classmethod
    def type_valid(cls, value):
        value = value.upper()
        if value not in {'A','AAAA','CNAME','MX','NS','PTR','SOA','SRV','TXT','HTTPS','SVCB','ANY'}:
            raise ValueError('Unsupported query type')
        return value


class Preview(BaseModel):
    model_config = ConfigDict(extra='forbid')
    settings: dns_settings.Settings
    query: Query


def suffixes(name):
    labels = name.split('.')
    return tuple('.'.join(labels[index:]) for index in range(len(labels)))


def preview(settings, query, imported, *, check_shadowing=True, now=None):
    address = ip_address(query.client_ip)
    client_group = dns_settings.matching_client_group(settings, address)
    query_suffixes = suffixes(query.name)
    groups = {}
    for group in settings.categories:
        domains = set(group.domains)
        if group.subscription and group.subscription.enabled:
            domains.update(imported.get(group.subscription.url, ()))
        groups[group.name] = domains

    @cache
    def targets(kind, target):
        if kind == 'any':
            return None
        return {target} if kind == 'domain' else groups[target]

    def effective(rule):
        return rule.enabled and (rule.action != 'block' or settings.blocking_enabled)

    @cache
    def covers_targets(left_kind, left_target, right_kind, right_target):
        left = targets(left_kind, left_target)
        right = targets(right_kind, right_target)
        return left is None or bool(right and all(
            any(suffix in left for suffix in suffixes(child)) for child in right
        ))

    def covers(earlier, later):
        if earlier.profile_id and earlier.profile_id != later.profile_id:
            return False
        if earlier.qtype and earlier.qtype != later.qtype:
            return False
        if earlier.source_networks:
            networks = [ip_network(value) for value in earlier.source_networks]
            later_networks = [ip_network(value) for value in later.source_networks]
            if not later_networks or not all(
                any(value.version == net.version and value.subnet_of(net) for net in networks)
                for value in later_networks
            ):
                return False
        return covers_targets(earlier.target_type, earlier.target, later.target_type, later.target)

    warnings = []
    if check_shadowing:
        for index, rule in enumerate(settings.rules):
            if not effective(rule):
                continue
            for previous, earlier in enumerate(settings.rules[:index]):
                if effective(earlier) and earlier.action != 'log_continue' and covers(earlier, rule):
                    warnings.append({'kind': 'shadowed', 'rule_index': index, 'by_rule_index': previous,
                                     'by_rule_name': earlier.name,
                                     'message': f'Правило {index + 1} полностью перекрыто правилом {previous + 1} «{earlier.name}».'})
                    break

    categories = [name for name, domains in groups.items() if any(domain in domains for domain in query_suffixes)]
    rules, sources = [], {}

    def append(name, action, source, matches=(), **fields):
        item = Rule(name, action, len(rules), **fields)
        sources[item.rule_id] = {'source': source, 'matched_targets': matches}
        rules.append(item)
        return item

    if query.name == 'blocked.lab.test':
        append('Служебная страница блокировки', Action.ALLOW, 'service', [query.name])
    if any(record.name == query.name for record in settings.local_records):
        append('Локальные записи', Action.ALLOW, 'local', [query.name])
    indexes = {}
    for index, rule in enumerate(settings.rules):
        if not effective(rule) or (rule.profile_id and (not client_group or rule.profile_id != client_group.profile_id)):
            continue
        domains = targets(rule.target_type, rule.target)
        matches = [domain for domain in query_suffixes if domains is not None and domain in domains]
        if domains is not None and not matches:
            continue
        item = append(rule.name, Action(rule.action), 'rule', matches,
                      source_networks=tuple(rule.source_networks), qtypes=(rule.qtype,) if rule.qtype else (),
                      rule_id=rule.id)
        indexes[item.rule_id] = index

    now = time() if now is None else now
    exceptions = set(settings.active_allowlist(now))
    if matches := [domain for domain in query_suffixes if domain in exceptions]:
        append('Исключения блокировки', Action.ALLOW, 'exception', matches)
    if settings.blocking_enabled:
        blocked = set(settings.blacklist)
        feed_names = []
        for feed in settings.feeds:
            if feed.enabled:
                matches = [domain for domain in query_suffixes if domain in imported.get(feed.url, ())]
                if matches:
                    feed_names.append(feed.name)
                    blocked.update(matches)
        if matches := [domain for domain in query_suffixes if domain in blocked]:
            item = append('Списки блокировки', Action.BLOCK, 'blocklist', matches)
            sources[item.rule_id]['feed_names'] = feed_names
        for group in settings.categories:
            if group.block and group.name in categories:
                matches = [domain for domain in query_suffixes if domain in groups[group.name]]
                append(group.name, Action.BLOCK, 'category', matches)

    decision = PolicyEngine(rules).lookup(domain=query.name, client_ip=query.client_ip, qtype=query.qtype)
    rule_index = indexes.get(decision.final_rule_id)
    result = {
        'action': decision.action.value,
        'rule_name': decision.final_rule_name,
        'rule_id': str(decision.final_rule_id) if rule_index is not None else None,
        'rule_index': rule_index,
        'client_group': client_group.name if client_group else None,
        'categories': categories,
        'rcode': settings.blocking_response.upper() if decision.action == Action.BLOCK else None,
        'logged_rules': [match.rule_name for match in decision.matched_rules if match.action == Action.LOG_CONTINUE],
        **sources.get(decision.final_rule_id, {'source': 'default', 'matched_targets': []}),
    }
    if result['source'] == 'exception' and not set(settings.allowlist).intersection(query_suffixes):
        result['expires_at'] = max(item.expires_at for item in settings.temporary_allowlist
                                   if item.domain in query_suffixes and item.expires_at > now)
    return {'decision': result, 'warnings': warnings,
            'limitations': ['Это предварительная проверка правил, без реального DNS-запроса.',
                            'DGA, геоблокировка IP-ответов, CNAME-цепочки и DNSSEC здесь не оцениваются.',
                            'Внешние списки используются из последней загруженной версии; черновик не сохраняется.']}


@router.post('/preview')
def preview_draft(request: Preview, dns_console_session: str = Cookie(default='')):
    access_control.require_permission(users.principal_from_cookie(dns_console_session), 'dns_read')
    imported = {url: set(domains) for url, domains in feeds.read_json(feeds.DOMAINS_FILE).get('sources', {}).items()}
    applied = dns_settings.applied_snapshot()
    now = time()
    result = preview(request.settings, request.query, imported, now=now)
    if deadline := result['decision'].get('expires_at'):
        result['after_expiry'] = preview(request.settings, request.query, imported, now=deadline,
                                         check_shadowing=False)['decision']
    current = preview(applied.settings, request.query, imported, check_shadowing=False, now=now)['decision'] if applied else None
    fields = ('expires_at', 'action', 'rule_id', 'rule_name', 'source', 'matched_targets', 'feed_names', 'rcode',
              'client_group', 'categories', 'logged_rules')
    return {**result, 'query': request.query, 'current': current, 'current_revision': applied.revision if applied else None,
            'changed': any(current.get(key) != result['decision'].get(key) for key in fields) if current else None}
