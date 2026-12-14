"""Read-only preview of draft domain/client rules and proved shadowing."""
from ipaddress import ip_address, ip_network
from typing import Literal

from fastapi import APIRouter, Cookie
from pydantic import BaseModel, ConfigDict, Field, field_validator

from dns_security_policy import Action, PolicyEngine, Rule
from dns_security_policy.normalize import normalize_domain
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


def suffix_covers(parent, child):
    return child == parent or child.endswith('.' + parent)


def preview(settings, query, imported):
    address = ip_address(query.client_ip)
    matches = [(network.prefixlen, group) for group in settings.client_groups
               for value in group.networks if address in (network := ip_network(value))]
    client_group = max(matches, key=lambda match: match[0])[1] if matches else None
    groups = {}
    for group in settings.categories:
        domains = set(group.domains)
        if group.subscription and group.subscription.enabled:
            domains.update(imported.get(group.subscription.url, []))
        groups[group.name] = domains
    def targets(rule):
        return None if rule.target_type == 'any' else {rule.target} if rule.target_type == 'domain' else groups.get(rule.target, set())
    def effective(rule):
        return rule.enabled and (rule.action != 'block' or settings.blocking_enabled)
    def covers(earlier, later):
        if earlier.profile_id and earlier.profile_id != later.profile_id:
            return False
        if earlier.qtype and earlier.qtype != later.qtype:
            return False
        if earlier.source_networks:
            if not later.source_networks:
                return False
            networks = [ip_network(value) for value in earlier.source_networks]
            if not all(any(ip_network(value).version == net.version and ip_network(value).subnet_of(net) for net in networks) for value in later.source_networks):
                return False
        left, right = targets(earlier), targets(later)
        return left is None or (right is not None and bool(right) and all(any(suffix_covers(parent, child) for parent in left) for child in right))
    warnings = []
    for index, rule in enumerate(settings.rules):
        if not effective(rule):
            continue
        for previous, earlier in enumerate(settings.rules[:index]):
            if effective(earlier) and earlier.action != 'log_continue' and covers(earlier, rule):
                warnings.append({'kind':'shadowed','rule_index':index,'by_rule_index':previous,
                                 'message':f'Правило {index + 1} полностью перекрыто правилом {previous + 1} «{earlier.name}».'})
                break
    categories = [name for name, domains in groups.items() if any(suffix_covers(domain, query.name) for domain in domains)]
    rules, indexes = [Rule('Служебная страница блокировки', Action.ALLOW, 0, domains=('blocked.lab.test',))], {}
    for name in {record.name for record in settings.local_records}:
        rules.append(Rule('Локальные записи', Action.ALLOW, len(rules), domains=(name,)))
    for index, rule in enumerate(settings.rules):
        if not effective(rule) or (rule.profile_id and (not client_group or rule.profile_id != client_group.profile_id)):
            continue
        domains = targets(rule)
        if domains is not None and not domains:
            continue
        item = Rule(rule.name, Action(rule.action), len(rules), domains=tuple('.'+name for name in domains) if domains is not None else (),
                    source_networks=tuple(rule.source_networks), qtypes=(rule.qtype,) if rule.qtype else (), rule_id=rule.id)
        indexes[item.rule_id] = index
        rules.append(item)
    if settings.allowlist:
        rules.append(Rule('Исключения блокировки', Action.ALLOW, len(rules), domains=tuple('.'+name for name in settings.allowlist)))
    blocked = set(settings.blacklist)
    for feed in settings.feeds:
        if feed.enabled:
            blocked.update(imported.get(feed.url, []))
    if blocked and settings.blocking_enabled:
        rules.append(Rule('Списки блокировки', Action.BLOCK, len(rules), domains=tuple('.'+name for name in blocked)))
    if settings.blocking_enabled:
        for group in settings.categories:
            if group.block and groups[group.name]:
                rules.append(Rule(group.name, Action.BLOCK, len(rules), domains=tuple('.'+name for name in groups[group.name])))
    decision = PolicyEngine(rules).lookup(domain=query.name, client_ip=query.client_ip, qtype=query.qtype)
    return {'decision':{'action':decision.action.value,'rule_name':decision.final_rule_name,
                        'client_group':client_group.name if client_group else None,
                        'rule_index':indexes.get(decision.final_rule_id),'reason':'Проверка черновика правил сверху вниз; первая завершающая политика.',
                        'categories':categories}, 'warnings':warnings,
            'limitations':['Это предварительная проверка правил, без реального DNS-запроса.',
                           'DGA, геоблокировка IP-ответов, CNAME-цепочки и DNSSEC здесь не оцениваются.',
                           'Внешние списки используются из последней загруженной версии; черновик не сохраняется.']}


@router.post('/preview')
def preview_draft(request: Preview, dns_console_session: str = Cookie(default='')):
    access_control.require_permission(users.principal_from_cookie(dns_console_session), 'dns_read')
    imported = feeds.read_json(feeds.DOMAINS_FILE).get('sources', {})
    return preview(request.settings, request.query, imported)
