"""Validated directory sign-in and asynchronous, bounded Syslog export."""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime
import hashlib
import hmac
import http.client
from ipaddress import ip_address, ip_network
import json
import logging
from pathlib import Path
import re
import socket
import ssl
from threading import Lock, RLock
from time import monotonic
from typing import Any, Literal
from uuid import UUID, uuid4, uuid5
from urllib.parse import urlsplit

from fastapi import APIRouter, Cookie, HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator
from starlette.concurrency import run_in_threadpool

from . import access_control, dns_settings, journals, storage

router = APIRouter(prefix="/api/v1/integrations", tags=["Integrations"])
LOCK = RLock()
WEBHOOK_DELIVERY_LOCK = Lock()
WEBHOOK_PRIVATE_NETWORKS = tuple(ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
MAX_QUEUE_BYTES = 20 * 1024 * 1024
MAX_QUEUE_FILES = 128
MAX_EVENT_BYTES = 8192
MAX_SEEN = 2048
RESET_FILES = ("siem-cursor.json", "webhook-cursor.json", "integration-status.json", "alerts.json")
RESET_DIRECTORIES = ("siem-spool", "webhook-spool")
VAULT_CONTEXT = "integrations.ldap.bind_password"
WEBHOOK_VAULT_CONTEXT = "integrations.webhook.secret"
LOG = logging.getLogger(__name__)
_capture_failure = {"capture_failures": 0, "capture_failed_events": 0, "capture_error": None}


class GroupMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")
    group_dn: str = Field(min_length=1, max_length=1024)
    role: str = Field(min_length=1, max_length=64)

    @field_validator("group_dn")
    @classmethod
    def clean_dn(cls, value: str) -> str:
        value = value.strip()
        if not value or not value.isprintable():
            raise ValueError("group DN must be printable")
        return value


class LdapSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    host: str = Field(default="", max_length=253)
    backup_hosts: list[str] = Field(default_factory=list, max_length=2)
    tls: Literal["ldaps", "starttls", "ldap"] = "ldaps"
    port: int = Field(default_factory=lambda data: 389 if data.get("tls") == "ldap" else 636,
                      ge=1, le=65535)
    directory_type: Literal["active_directory", "ldap"] = "active_directory"
    base_dn: str = Field(default="", max_length=1024)
    bind_dn: str = Field(default="", max_length=1024)
    bind_password: SecretStr | None = Field(default=None, max_length=1024)
    clear_bind_password: bool = False
    search_filter: str = Field(default="(sAMAccountName={username})", max_length=2048)
    username_attribute: str = Field(default="sAMAccountName", pattern=r"^[a-zA-Z][a-zA-Z0-9-]{0,63}$")
    ca_pem: str = Field(default="", max_length=100_000)
    nested_groups: bool = False
    groups: list[GroupMapping] = Field(default_factory=list, max_length=64)

    @field_validator("host")
    @classmethod
    def valid_host(cls, value: str) -> str:
        value = value.strip().lower()
        if value and (not re.fullmatch(r"[a-z0-9][a-z0-9.:-]*", value) or ".." in value):
            raise ValueError("enter a hostname or IP without a URL")
        return value

    @field_validator("base_dn", "bind_dn", "search_filter", "ca_pem")
    @classmethod
    def no_null(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("NUL is not allowed")
        return value.strip()

    @model_validator(mode="after")
    def coherent(self):
        self.backup_hosts = [self.valid_host(host) for host in self.backup_hosts]
        if any(not host or len(host) > 253 for host in self.backup_hosts) or (
                len(set([self.host, *self.backup_hosts])) != 1 + len(self.backup_hosts)):
            raise ValueError("invalid or duplicate directory controller")
        if self.search_filter.count("{username}") != 1:
            raise ValueError("search filter must contain exactly one {username}")
        if self.nested_groups and self.directory_type != "active_directory":
            raise ValueError("nested groups require Active Directory")
        if len({row.group_dn.casefold() for row in self.groups}) != len(self.groups):
            raise ValueError("group DNs must be unique")
        if self.enabled and not (self.host and self.base_dn and self.bind_dn and self.groups):
            raise ValueError("enabled directory requires host, base DN, service DN and group mappings")
        if self.ca_pem:
            try:
                ssl.create_default_context(cadata=self.ca_pem)
            except (ssl.SSLError, ValueError) as error:
                raise ValueError("invalid CA certificate") from error
        if self.clear_bind_password and self.bind_password and self.bind_password.get_secret_value():
            raise ValueError("cannot set and clear a password together")
        return self


class SiemSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    host: str = Field(default="", max_length=253)
    port: int = Field(default=6514, ge=1, le=65535)
    transport: Literal["tls", "tcp", "udp"] = "tls"
    ca_pem: str = Field(default="", max_length=100_000)
    dns_events: bool = True
    audit_events: bool = True
    alert_events: bool = True

    @field_validator("host")
    @classmethod
    def valid_host(cls, value: str) -> str:
        return LdapSettings.valid_host(value)

    @model_validator(mode="after")
    def coherent(self):
        if self.enabled and not self.host:
            raise ValueError("enabled export requires a destination")
        if self.ca_pem:
            try:
                ssl.create_default_context(cadata=self.ca_pem)
            except (ssl.SSLError, ValueError) as error:
                raise ValueError("invalid CA certificate") from error
        return self


class WebhookSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    url: str = Field(default="", max_length=2048)
    secret: SecretStr | None = Field(default=None, min_length=16, max_length=256)
    clear_secret: bool = False
    ca_pem: str = Field(default="", max_length=100_000)
    allow_private_networks: bool = False
    audit_events: bool = True
    alert_events: bool = True

    @model_validator(mode="after")
    def valid_webhook(self):
        if self.enabled and not self.url:
            raise ValueError("enabled webhook requires an HTTPS URL")
        if self.url:
            parsed = urlsplit(self.url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None
                    or parsed.fragment or parsed.query or not 1 <= (parsed.port or 443) <= 65535
                    or len(parsed.path) > 1024 or any(ord(char) < 33 for char in self.url)):
                raise ValueError("webhook requires an HTTPS URL without credentials, query or fragment")
            try:
                host = parsed.hostname.encode("idna").decode("ascii")
            except UnicodeError as error:
                raise ValueError("invalid webhook hostname") from error
            if len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9.:-]+", host):
                raise ValueError("invalid webhook hostname")
        if self.ca_pem:
            try:
                ssl.create_default_context(cadata=self.ca_pem)
            except (ssl.SSLError, ValueError) as error:
                raise ValueError("invalid CA certificate") from error
        if self.clear_secret and self.secret:
            raise ValueError("cannot set and clear webhook secret together")
        return self


class IntegrationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: str = Field(min_length=1, max_length=64)
    ldap: LdapSettings
    siem: SiemSettings
    webhook: WebhookSettings | None = None


def _path(name: str) -> Path:
    return storage.STATE / name


def _read(path: Path, default):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


def _write(name: str, value: Any):
    storage.write_private(_path(name), json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def read_config() -> dict:
    data = _read(_path("integrations.json"), {"revision": "initial", "directory_revision": "initial", "ldap": {},
        "siem": {}, "webhook": {}, "enabled_since": None, "webhook_enabled_since": None})
    from .cluster_access import overlay
    directory = overlay()
    if directory is not None:
        data.update(ldap=directory["ldap"], directory_revision=directory["directory_revision"])
    raw_ldap = data["ldap"]
    ldap = _stored_ldap(raw_ldap).model_dump(mode="json", exclude={"bind_password", "clear_bind_password"})
    if raw_ldap.get("bind_password_encrypted"):
        ldap["bind_password_encrypted"] = raw_ldap["bind_password_encrypted"]
    raw_webhook = data.get("webhook", {})
    webhook = WebhookSettings.model_validate({key: value for key, value in raw_webhook.items()
        if key != "secret_encrypted"}).model_dump(mode="json", exclude={"secret", "clear_secret"})
    if raw_webhook.get("secret_encrypted"):
        webhook["secret_encrypted"] = raw_webhook["secret_encrypted"]
    return {**data, "directory_revision": data.get("directory_revision", "initial"), "ldap": ldap,
            "siem": SiemSettings.model_validate(data["siem"]).model_dump(mode="json"), "webhook": webhook,
            "webhook_enabled_since": data.get("webhook_enabled_since")}


def public_config(config: dict | None = None) -> dict:
    data = config or read_config()
    ldap = {key: value for key, value in data["ldap"].items() if key not in {"bind_password", "bind_password_encrypted", "clear_bind_password"}}
    ldap["password_set"] = bool(data["ldap"].get("bind_password_encrypted"))
    webhook = {key: value for key, value in data.get("webhook", {}).items()
               if key not in {"secret", "secret_encrypted", "clear_secret"}}
    webhook["secret_set"] = bool(data.get("webhook", {}).get("secret_encrypted"))
    return {"revision": data["revision"], "ldap": ldap, "siem": data["siem"], "webhook": webhook}


def _principal(cookie: str, permission: str):
    from . import users
    return access_control.require_permission(users.principal_from_cookie(cookie), permission)


def _prepared_ldap(ldap: LdapSettings, previous: dict | None = None, role_ids: set[str] | None = None) -> dict:
    from .security_vault import encrypt_secret
    data = ldap.model_dump(mode="json", exclude={"bind_password", "clear_bind_password"})
    old = previous or {}
    for mapping in ldap.groups:
        if mapping.role not in (role_ids if role_ids is not None else access_control.role_catalog()):
            raise HTTPException(status_code=422, detail="ldap_unknown_role")
    password = ldap.bind_password.get_secret_value() if ldap.bind_password else ""
    if password:
        data["bind_password_encrypted"] = encrypt_secret(password, VAULT_CONTEXT)
    elif not ldap.clear_bind_password:
        if old.get("bind_password_encrypted"):
            data["bind_password_encrypted"] = old["bind_password_encrypted"]
    if ldap.enabled and not data.get("bind_password_encrypted"):
        raise HTTPException(status_code=422, detail="ldap_password_required")
    return data


def _prepared_webhook(webhook: WebhookSettings, previous: dict | None = None) -> dict:
    from .security_vault import encrypt_secret
    data = webhook.model_dump(mode="json", exclude={"secret", "clear_secret"})
    old = previous or {}
    secret = webhook.secret.get_secret_value() if webhook.secret else ""
    if secret:
        data["secret_encrypted"] = encrypt_secret(secret, WEBHOOK_VAULT_CONTEXT)
    elif not webhook.clear_secret and old.get("secret_encrypted") and webhook.url == old.get("url"):
        data["secret_encrypted"] = old["secret_encrypted"]
    if webhook.enabled and not data.get("secret_encrypted"):
        raise HTTPException(status_code=422, detail="webhook_secret_required")
    return data


def _ldap_input_changed(request: LdapSettings, previous: dict) -> bool:
    public = request.model_dump(mode="json", exclude={"bind_password", "clear_bind_password"})
    old = {key: value for key, value in previous.items() if key != "bind_password_encrypted"}
    return (public != old or bool(request.bind_password and request.bind_password.get_secret_value())
            or bool(request.clear_bind_password and previous.get("bind_password_encrypted")))


def _authorize_ldap_change(actor: dict, request: LdapSettings, previous: dict) -> None:
    from . import users
    if not _ldap_input_changed(request, previous):
        return
    mappings = [*previous.get("groups", []), *request.model_dump(mode="json")["groups"]]
    if (any(users._is_privileged_role(mapping["role"]) for mapping in mappings)
            and not access_control.has_permission(actor, "roles_manage")):
        raise HTTPException(status_code=403, detail="roles_manage_required_for_privileged_ldap")


def _authorize_ldap_secret_reuse(actor: dict, request: LdapSettings, previous: dict) -> None:
    explicit_password = bool(request.bind_password and request.bind_password.get_secret_value())
    target_changed = any(getattr(request, field) != previous.get(field) for field in ("host", "backup_hosts", "port", "tls", "ca_pem"))
    if (previous.get("bind_password_encrypted") and not explicit_password and not request.clear_bind_password
            and target_changed and not access_control.has_permission(actor, "roles_manage")):
        raise HTTPException(status_code=403, detail="roles_manage_required_for_ldap_secret_reuse")


def _stored_ldap(raw: dict) -> LdapSettings:
    return LdapSettings.model_validate({key: value for key, value in raw.items() if key != "bind_password_encrypted"})


class DirectoryUnavailable(RuntimeError):
    pass


def _close_directory(connection) -> None:
    try:
        connection.unbind()
    except Exception:
        pass
    finally:
        # ldap3 may leave its current socket set after a failed open/bind.
        candidate = getattr(connection, "socket", None)
        if candidate is not None:
            try:
                candidate.close()
            except OSError:
                pass


def _ldap_connection(settings: LdapSettings, user: str, password: str):
    from ldap3 import Connection, NONE, Server, Tls
    from ldap3.core.exceptions import LDAPStartTLSError
    if not user or not password:
        raise DirectoryUnavailable("ldap_credentials_required")
    tls_error = None

    class VerifiedTls(Tls):
        def wrap_socket(self, connection, do_handshake=False):
            nonlocal tls_error
            # ldap3 2.9 verifies host names after detaching the raw socket;
            # a mismatch can leave its temporary SSLSocket unreachable for close.
            # Verify names during the stdlib handshake, which cleans up failures.
            context = ssl.create_default_context(cadata=settings.ca_pem or None)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                connection.socket = context.wrap_socket(connection.socket, server_hostname=settings.host,
                                                        do_handshake_on_connect=do_handshake)
            except ssl.SSLCertVerificationError as error:
                # ldap3 can aggregate failures across addresses and lose the
                # original SSL exception type before returning to the caller.
                tls_error = "ldap_certificate_failed"
                if error.verify_code == 10:  # OpenSSL X509_V_ERR_CERT_HAS_EXPIRED
                    tls_error = "ldap_certificate_expired"
                raise
            except ssl.SSLError:
                tls_error = "ldap_tls_failed"
                raise

    tls = None
    if settings.tls != "ldap":
        tls = VerifiedTls(validate=ssl.CERT_REQUIRED, ca_certs_data=settings.ca_pem or None,
                          valid_names=[settings.host], sni=settings.host)
    server = Server(settings.host, port=settings.port, use_ssl=settings.tls == "ldaps", tls=tls,
                    get_info=NONE, connect_timeout=4)
    connection = Connection(server, user=user, password=password, receive_timeout=5,
                            auto_referrals=False, raise_exceptions=False)
    original_open_socket = connection.strategy._open_socket
    def open_socket(*args, **kwargs):
        try:
            return original_open_socket(*args, **kwargs)
        except BaseException:
            # ldap3 tries multiple DNS addresses and otherwise overwrites the
            # failed socket without closing it before trying the next address.
            candidate = getattr(connection, "socket", None)
            if candidate is not None:
                candidate.close()
                connection.socket = None
            raise
    connection.strategy._open_socket = open_socket
    try:
        connection.open()
        if connection.closed:
            raise DirectoryUnavailable("ldap_connection_failed")
        if settings.tls == "starttls" and not connection.start_tls():
            raise DirectoryUnavailable("ldap_starttls_failed")
    except Exception as error:
        _close_directory(connection)
        if tls_error:
            raise DirectoryUnavailable(tls_error) from error
        if isinstance(error, LDAPStartTLSError):
            raise DirectoryUnavailable("ldap_starttls_failed") from error
        raise
    return connection


def _service_connection(raw: dict):
    from .security_vault import decrypt_secret
    settings = _stored_ldap(raw)
    if not (settings.host and settings.base_dn and settings.bind_dn and raw.get("bind_password_encrypted")):
        raise DirectoryUnavailable("ldap_configuration_incomplete")
    password = decrypt_secret(raw["bind_password_encrypted"], VAULT_CONTEXT)
    for index, host in enumerate([settings.host, *settings.backup_hosts]):
        target = settings.model_copy(update={"host": host})
        connection = None
        try:
            connection = _ldap_connection(target, settings.bind_dn, password)
            if not connection.bind():
                raise DirectoryUnavailable("ldap_service_bind_failed")
            return target, connection
        except Exception as error:
            if connection is not None:
                _close_directory(connection)
            # Never repeat rejected credentials against other controllers.
            if str(error) == "ldap_service_bind_failed" or index == len(settings.backup_hosts):
                raise


def _directory_provider(raw: dict) -> str:
    return hashlib.sha256(f"{raw['host']}:{raw['port']}/{raw['base_dn'].casefold()}".encode()).hexdigest()[:16]


def directory_enabled(directory_id: str | None = None, directory_revision: str | None = None) -> bool:
    config = read_config()
    raw = config["ldap"]
    return bool(raw.get("enabled")
        and (directory_id is None or directory_id.startswith(_directory_provider(raw) + ":"))
        and (directory_revision is None or directory_revision == config.get("directory_revision", "initial")))


def verify_directory_password(principal: dict, password: str) -> bool:
    candidate = authenticate_directory(principal.get("username", ""), password)
    expected = principal.get("directory_id") or str(principal.get("id", "")).removeprefix("ldap:")
    return bool(candidate and candidate["directory_id"] == expected and candidate["role"] == principal.get("role"))


def _ad_primary_group_filter(entry, primary_group_id: str) -> str | None:
    if not primary_group_id.isascii() or not primary_group_id.isdecimal():
        return None
    rid = int(primary_group_id)
    if not 0 < rid <= 0xFFFFFFFF:
        return None
    raw_attributes = {name.casefold(): values for name, values in entry.entry_raw_attributes.items()}
    sids = raw_attributes.get("objectsid", [])
    if len(sids) != 1:
        return None
    sid = sids[0]
    if len(sid) < 12 or sid[0] != 1 or len(sid) != 8 + 4 * sid[1]:
        return None
    group_sid = sid[:-4] + rid.to_bytes(4, "little")
    escaped_sid = "".join(f"\\{byte:02x}" for byte in group_sid)
    return f"(&(objectClass=group)(objectSid={escaped_sid}))"


def _directory_entry(settings, service, username):
    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars

    login = username.strip()
    template = settings.search_filter
    if (settings.directory_type == "active_directory" and template == "(sAMAccountName={username})"
            and settings.username_attribute.casefold() == "samaccountname" and "@" in login):
        template = "(userPrincipalName={username})"
    search = template.replace("{username}", escape_filter_chars(login))
    attributes = list(dict.fromkeys([settings.username_attribute, "memberOf", "displayName", "mail", "telephoneNumber",
                                      "title", "physicalDeliveryOfficeName", "objectGUID", "entryUUID"]))
    if settings.directory_type == "active_directory":
        attributes.extend(["objectSid", "primaryGroupID"])
    service.search(settings.base_dn, search, search_scope=SUBTREE, attributes=attributes,
                   size_limit=2, time_limit=4)
    if service.result.get("result") not in (0, 4) or len(service.entries) != 1:
        return None
    return service.entries[0]


def _directory_attribute(values, key, default=""):
    value = values.get(key.casefold(), default)
    return str(value[0] if isinstance(value, list) and value else value or default)


def _directory_mapping(settings, service, entry, username, deadline):
    from ldap3 import BASE
    from ldap3.utils.conv import escape_filter_chars

    values = {key.casefold(): value for key, value in entry.entry_attributes_as_dict.items()}
    def one(key, default=""):
        return _directory_attribute(values, key, default)

    direct_groups = {str(group).casefold() for group in values.get("memberof", [])}
    primary_group_filter = (
        _ad_primary_group_filter(entry, one("primaryGroupID"))
        if settings.directory_type == "active_directory" else None
    )
    for mapping in settings.groups:
        if monotonic() >= deadline:
            raise DirectoryUnavailable("ldap_authentication_timeout")
        matches = mapping.group_dn.casefold() in direct_groups
        if not matches and primary_group_filter:
            service.search(mapping.group_dn, primary_group_filter, search_scope=BASE,
                           attributes=["objectClass"], size_limit=1, time_limit=4)
            matches = service.result.get("result") == 0 and len(service.entries) == 1
        if not matches and settings.nested_groups:
            service.search(mapping.group_dn,
                "(member:1.2.840.113556.1.4.1941:=" + escape_filter_chars(entry.entry_dn) + ")",
                search_scope=BASE, attributes=["distinguishedName"], size_limit=1, time_limit=4)
            matches = service.result.get("result") == 0 and len(service.entries) == 1
        if not matches and settings.directory_type == "ldap":
            # OpenLDAP does not require a memberOf overlay. Support the
            # standard groupOfNames, groupOfUniqueNames and posixGroup forms.
            dn = escape_filter_chars(entry.entry_dn)
            account = escape_filter_chars(one(settings.username_attribute, username.strip()))
            service.search(mapping.group_dn, f"(|(member={dn})(uniqueMember={dn})(memberUid={account}))",
                search_scope=BASE, attributes=["objectClass"], size_limit=1, time_limit=4)
            matches = service.result.get("result") == 0 and len(service.entries) == 1
        if matches and mapping.role in access_control.role_catalog():
            return mapping
    return None


def authenticate_directory(username: str, password: str) -> dict | None:
    config = read_config()
    raw = config["ldap"]
    if not raw.get("enabled") or not username.strip() or not password or username.casefold() == "admin":
        return None
    if len(username) > 128 or len(password) > 1024 or any(ord(char) < 32 or ord(char) == 127 for char in username):
        return None
    service = user_connection = None
    deadline = monotonic() + 12
    try:
        settings, service = _service_connection(raw)
        entry = _directory_entry(settings, service, username)
        if entry is None:
            return None
        user_connection = _ldap_connection(settings, entry.entry_dn, password)
        if not user_connection.bind():
            return None
        mapping = _directory_mapping(settings, service, entry, username, deadline)
        if mapping is None:
            return None
        values = {key.casefold(): value for key, value in entry.entry_attributes_as_dict.items()}

        def one(key, default=""):
            return _directory_attribute(values, key, default)

        stable = one("entryUUID") or one("objectGUID") or entry.entry_dn.casefold()
        provider = _directory_provider(raw)
        return {"directory_id": provider + ":" + hashlib.sha256(stable.encode()).hexdigest(),
                "directory_revision": config.get("directory_revision", "initial"),
                "username": one(settings.username_attribute, username.strip()), "role": mapping.role,
                "full_name": one("displayName")[:120], "email": one("mail")[:254],
                "phone": one("telephoneNumber")[:64], "position": one("title")[:100],
                "office": one("physicalDeliveryOfficeName")[:80]}
    except DirectoryUnavailable:
        raise
    except Exception as error:
        raise DirectoryUnavailable("ldap_connection_failed") from error
    finally:
        if user_connection is not None:
            _close_directory(user_connection)
        if service is not None:
            _close_directory(service)


def _destination(settings: dict) -> str:
    # Event subscriptions do not change the receiver of already queued messages.
    return hashlib.sha256(json.dumps({key: settings.get(key) for key in ("host", "port", "transport", "ca_pem")}, sort_keys=True).encode()).hexdigest()


def _event(kind: str, identity: str, value: dict) -> dict:
    if kind == "dns":
        keys = ("time", "client", "name", "qtype", "rcode", "latency_ms", "cache_hit", "transport", "outgoing_queries", "revision")
        payload = {key: value.get(key) for key in keys}
        payload["upstream_servers"] = [str(item)[:128] for item in value.get("upstream_servers", [])[:8]]
        payload["tags"] = [str(item)[:128] for item in value.get("tags", [])[:16]]
    elif kind == "audit":
        payload = {key: value.get(key) for key in ("time", "action", "actor", "status")}
    else:
        payload = {key: value.get(key) for key in ("time", "title", "state", "severity", "message")}
    for key, item in list(payload.items()):
        if isinstance(item, str):
            payload[key] = item[:512]
    return {"event_id": identity, "kind": kind, **payload}


def syslog_message(event: dict) -> bytes:
    hostname = re.sub(r"[^A-Za-z0-9_.-]", "_", socket.gethostname())[:64] or "kontur-dns"
    timestamp = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    msgid = {"dns": "DNS", "audit": "AUDIT", "alert": "ALERT"}.get(event.get("kind"), "TEST")
    safe = dict(event)
    encoded = json.dumps(safe, ensure_ascii=True, separators=(",", ":")).encode()
    if len(encoded) > MAX_EVENT_BYTES - 256:
        safe = {key: value for key, value in safe.items() if key not in {"tags", "upstream_servers"}}
        safe["truncated"] = True
        encoded = json.dumps(safe, ensure_ascii=True, separators=(",", ":")).encode()
    if len(encoded) > MAX_EVENT_BYTES - 256:
        safe = {"event_id": str(event.get("event_id", ""))[:64], "kind": event.get("kind"), "truncated": True}
        encoded = json.dumps(safe, separators=(",", ":")).encode()
    return f"<134>1 {timestamp} {hostname} kontur-dns - {msgid} - ".encode() + encoded


def send_messages(settings: SiemSettings, events: list[dict]) -> None:
    if not settings.host:
        raise ValueError("destination_required")
    deadline = monotonic() + 8
    if settings.transport == "udp":
        addresses = socket.getaddrinfo(settings.host, settings.port, type=socket.SOCK_DGRAM)
        family, socktype, protocol, _, address = addresses[0]
        with socket.socket(family, socktype, protocol) as connection:
            connection.settimeout(3)
            for event in events:
                if monotonic() >= deadline:
                    raise TimeoutError("siem_batch_timeout")
                connection.sendto(syslog_message(event), address)
        return
    connection = socket.create_connection((settings.host, settings.port), timeout=4)
    try:
        if settings.transport == "tls":
            context = ssl.create_default_context(cadata=settings.ca_pem or None)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            connection = context.wrap_socket(connection, server_hostname=settings.host)
        connection.settimeout(4)
        for event in events:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("siem_batch_timeout")
            connection.settimeout(min(4, remaining))
            message = syslog_message(event)
            connection.sendall(str(len(message)).encode() + b" " + message)
    finally:
        connection.close()


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Verify the requested hostname while connecting to a checked DNS result."""
    def __init__(self, host: str, port: int, address: str, context: ssl.SSLContext):
        super().__init__(host, port, timeout=4, context=context)
        self._address = address

    def connect(self):
        raw = socket.create_connection((self._address, self.port), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _webhook_address(host: str, port: int, allow_private: bool) -> str:
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    if not addresses or len(addresses) > 32:
        raise ValueError("webhook_address_unavailable")
    checked = []
    for _, _, _, _, address in addresses:
        ip = ip_address(address[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        private_allowed = allow_private and any(ip in network for network in WEBHOOK_PRIVATE_NETWORKS)
        if ip.is_multicast or ip.is_reserved or not (ip.is_global or private_allowed):
            raise ValueError("webhook_destination_disallowed")
        checked.append(address[0])
    return checked[0]


def send_webhook(settings: WebhookSettings, event: dict, secret: str) -> None:
    parsed = urlsplit(settings.url)
    if not settings.url or not secret:
        raise ValueError("webhook_destination_required")
    host = parsed.hostname.encode("idna").decode("ascii")
    port = parsed.port or 443
    address = _webhook_address(host, port, settings.allow_private_networks)
    payload = json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_EVENT_BYTES:
        raise ValueError("webhook_event_too_large")
    timestamp = str(int(datetime.now(UTC).timestamp()))
    signature = hmac.new(secret.encode("utf-8"), timestamp.encode() + b"." + payload, hashlib.sha256).hexdigest()
    context = ssl.create_default_context(cadata=settings.ca_pem or None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = _PinnedHTTPS(host, port, address, context)
    try:
        connection.request("POST", parsed.path or "/", body=payload, headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Kontur-Timestamp": timestamp,
            "X-Kontur-Signature": "sha256=" + signature,
            "X-Kontur-Event-ID": str(event.get("event_id", ""))[:128],
        })
        response = connection.getresponse()
        if not 200 <= response.status < 300:
            raise RuntimeError("webhook_receiver_rejected")
    finally:
        connection.close()


def _cursor() -> dict:
    data = _read(_path("siem-cursor.json"), {"seen": [], "sent": 0, "dropped": 0})
    data.setdefault("seen_by_kind", {})
    return data


def record_capture_failure(events: int, error: Exception) -> None:
    """Expose optional export degradation without blocking ClickHouse ingestion."""
    with LOCK:
        _capture_failure["capture_failures"] += 1
        _capture_failure["capture_failed_events"] += events
        _capture_failure["capture_error"] = type(error).__name__
        _capture_failure["capture_error_at"] = datetime.now(UTC).isoformat()
        try:
            previous = _read(_path("integration-status.json"), {})
            previous["capture"] = dict(_capture_failure)
            _write("integration-status.json", previous)
        except (OSError, ValueError):
            pass


def backup_reset_state() -> None:
    """Reset process-only status after the restore transaction commits its files."""
    with LOCK:
        _capture_failure.clear()
        _capture_failure.update({"capture_failures": 0, "capture_failed_events": 0, "capture_error": None})


def enqueue(kind: str, identity: str, events: list[dict], config: dict | None = None) -> bool:
    """Persist before marking consumed; retry leaves stable IDs for deduplication."""
    with LOCK:
        config = config or read_config()
        settings = config["siem"]
        if not settings.get("enabled") or not settings.get(kind + "_events", True):
            return False
        cursor = _cursor()
        seen_id = kind + ":" + identity
        seen = cursor["seen_by_kind"].setdefault(kind, [])
        if seen_id in seen or seen_id in cursor.get("seen", []):
            return True
        directory = _path("siem-spool")
        directory.mkdir(mode=0o700, exist_ok=True)
        paths = list(directory.glob("*.json"))
        queued_bytes = sum(path.stat().st_size for path in paths)
        payload = {"destination": _destination(settings), "events": events}
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        filename = hashlib.sha256(seen_id.encode()).hexdigest() + ".json"
        # A retry after a cursor-write failure uses the same durable batch.
        if (directory / filename).exists():
            cursor["seen_by_kind"][kind] = (seen + [seen_id])[-MAX_SEEN:]
            _write("siem-cursor.json", cursor)
            return True
        if len(paths) >= MAX_QUEUE_FILES or queued_bytes + len(encoded.encode()) > MAX_QUEUE_BYTES:
            if kind == "alert":
                raise BufferError("alert_destination_full")
            cursor["dropped"] += len(events)
            cursor["seen_by_kind"][kind] = (seen + [seen_id])[-MAX_SEEN:]
            cursor["last_drop_reason"] = "queue_full"
            cursor["last_drop_at"] = datetime.now(UTC).isoformat()
            _write("siem-cursor.json", cursor)
            return True
        storage.write_private(directory / filename, encoded)
        cursor["seen_by_kind"][kind] = (seen + [seen_id])[-MAX_SEEN:]
        _write("siem-cursor.json", cursor)
        return True


def _webhook_destination(settings: dict) -> str:
    keys = ("url", "ca_pem", "allow_private_networks", "secret_encrypted")
    return hashlib.sha256(json.dumps({key: settings.get(key) for key in keys}, sort_keys=True).encode()).hexdigest()


def _webhook_cursor() -> dict:
    cursor = _read(_path("webhook-cursor.json"), {"sent": 0, "dropped": 0})
    legacy = cursor.pop("seen", [])
    cursor.setdefault("seen_by_kind", {
        kind: [identity for identity in legacy if identity.startswith(kind + ":")]
        for kind in ("audit", "alert")
    })
    return cursor


def enqueue_webhook(kind: str, identity: str, event: dict, config: dict | None = None) -> bool:
    """Save before acknowledging an audit/alert source; receiver deduplicates event_id."""
    if kind not in {"audit", "alert"}:
        raise ValueError("webhook_event_type_not_supported")
    with LOCK:
        config = config or read_config()
        settings = config.get("webhook", {})
        if not settings.get("enabled") or not settings.get(kind + "_events", True):
            return False
        if not _eligible(event, config.get("webhook_enabled_since") or ""):
            return False
        seen_id = kind + ":" + identity
        cursor = _webhook_cursor()
        seen = cursor["seen_by_kind"].get(kind, [])
        if seen_id in seen:
            return True
        cursor["seen_by_kind"][kind] = (seen + [seen_id])[-MAX_SEEN:]
        directory = _path("webhook-spool")
        directory.mkdir(mode=0o700, exist_ok=True)
        filename = hashlib.sha256(seen_id.encode()).hexdigest() + ".json"
        path = directory / filename
        if path.exists():
            _write("webhook-cursor.json", cursor)
            return True
        body = {"destination": _webhook_destination(settings), "event": event}
        encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        paths = list(directory.glob("*.json"))
        queued_bytes = sum(item.stat().st_size for item in paths)
        if len(paths) >= MAX_QUEUE_FILES or queued_bytes + len(encoded.encode()) > MAX_QUEUE_BYTES:
            if kind == "alert":
                raise BufferError("alert_destination_full")
            cursor["dropped"] += 1
            cursor["last_drop_reason"] = "queue_full"
            cursor["last_drop_at"] = datetime.now(UTC).isoformat()
            _write("webhook-cursor.json", cursor)
            return True
        storage.write_private(path, encoded)
        _write("webhook-cursor.json", cursor)
        return True


def _eligible(event: dict, since: str) -> bool:
    try:
        stamp = datetime.fromisoformat(event.get("time", "").replace("Z", "+00:00"))
        start = datetime.fromisoformat(since.replace("Z", "+00:00")) if since else datetime.min.replace(tzinfo=UTC)
        return stamp.tzinfo is not None and stamp >= start
    except (TypeError, ValueError):
        return False


def capture_dns_batch(batch: Path, events: list[dict]) -> bool:
    config = read_config()
    if not config["siem"].get("enabled") or not config["siem"].get("dns_events"):
        return True
    since = config.get("enabled_since") or ""
    namespace = uuid5(UUID(int=0), batch.name)
    selected = [_event("dns", str(uuid5(namespace, str(index))), event) for index, event in enumerate(events)
                if _eligible(event, since)]
    if selected:
        return enqueue("dns", batch.name, selected, config)
    return True


def capture_sources():
    config = read_config()
    if not config["siem"].get("enabled"):
        return
    if config["siem"].get("dns_events"):
        for batch in sorted((dns_settings.STATUS / "analytics-spool").glob("*.json"))[:64]:
            try:
                capture_dns_batch(batch, json.loads(batch.read_bytes()))
            except FileNotFoundError:
                continue
    if config["siem"].get("audit_events"):
        for event in reversed(journals.read_audit()):
            if not _eligible(event, config.get("enabled_since") or ""):
                continue
            identity = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
            enqueue("audit", identity, [_event("audit", identity, event)], config)


def deliver_one() -> bool:
    with LOCK:
        config = read_config()
        if not config["siem"].get("enabled"):
            return False
        paths = sorted(_path("siem-spool").glob("*.json"), key=lambda item: item.stat().st_mtime_ns)
        if not paths:
            return False
        path = paths[0]
        item = json.loads(path.read_bytes())
        settings = SiemSettings.model_validate(config["siem"])
        destination = _destination(config["siem"])
        if item["destination"] != destination:
            cursor = _cursor()
            cursor["dropped"] += len(item["events"])
            cursor["last_drop_reason"] = "destination_changed"
            cursor["last_drop_at"] = datetime.now(UTC).isoformat()
            _write("siem-cursor.json", cursor)
            path.unlink()
            return True
    # A slow receiver holds neither the configuration lock nor a DNS request.
    send_messages(settings, item["events"])
    with LOCK:
        cursor = _cursor()
        cursor["sent"] += len(item["events"])
        _write("siem-cursor.json", cursor)
        path.unlink(missing_ok=True)
        previous = _read(_path("integration-status.json"), {})
        previous["siem"] = {**previous.get("siem", {}), "last_sent_at": datetime.now(UTC).isoformat(), "error": None}
        _write("integration-status.json", previous)
    return True


def cycle() -> bool:
    from . import full_backup
    if not full_backup.begin_mutation():
        return False
    try:
        try:
            capture_sources()
            return deliver_one()
        except Exception as error:
            if isinstance(error, HTTPException) and error.status_code == 503:
                return False
            try:
                with LOCK:
                    previous = _read(_path("integration-status.json"), {})
                    previous["siem"] = {**previous.get("siem", {}), "last_error_at": datetime.now(UTC).isoformat(), "error": type(error).__name__}
                    _write("integration-status.json", previous)
            except OSError:
                pass
            raise
    finally:
        full_backup.end_mutation()


def webhook_cycle() -> bool:
    if not WEBHOOK_DELIVERY_LOCK.acquire(blocking=False):
        return False
    try:
        return _deliver_webhook()
    finally:
        WEBHOOK_DELIVERY_LOCK.release()


def _deliver_webhook() -> bool:
    from . import full_backup
    from .security_vault import decrypt_secret
    if not full_backup.begin_mutation():
        return False
    try:
        config = read_config()
        raw = config["webhook"]
        if not raw.get("enabled"):
            return False
        if raw.get("audit_events"):
            for event in reversed(journals.read_audit()):
                identity = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
                enqueue_webhook("audit", identity, _event("audit", identity, event), config)
        with LOCK:
            paths = sorted(_path("webhook-spool").glob("*.json"), key=lambda path: path.stat().st_mtime_ns)
            if not paths:
                return False
            path = paths[0]
            item = json.loads(path.read_bytes())
            if item["destination"] != _webhook_destination(raw):
                cursor = _webhook_cursor()
                cursor["dropped"] += 1
                cursor["last_drop_reason"] = "destination_changed"
                _write("webhook-cursor.json", cursor)
                path.unlink()
                return True
        settings = WebhookSettings.model_validate({key: value for key, value in raw.items() if key != "secret_encrypted"})
        secret = decrypt_secret(raw["secret_encrypted"], WEBHOOK_VAULT_CONTEXT)
        send_webhook(settings, item["event"], secret)
        with LOCK:
            cursor = _webhook_cursor()
            cursor["sent"] += 1
            cursor["last_sent_at"] = datetime.now(UTC).isoformat()
            cursor["error"] = None
            _write("webhook-cursor.json", cursor)
            path.unlink(missing_ok=True)
        return True
    except Exception as error:
        with LOCK:
            cursor = _webhook_cursor()
            cursor["error"] = type(error).__name__
            _write("webhook-cursor.json", cursor)
        raise
    finally:
        full_backup.end_mutation()


async def run(worker=cycle, label="SIEM"):
    from . import cluster
    while True:
        if cluster.replica():
            await asyncio.sleep(10)
            continue
        try:
            if await run_in_threadpool(worker):
                await asyncio.sleep(0)
                continue
        except asyncio.CancelledError:
            raise
        except Exception as error:
            if isinstance(error, HTTPException) and error.status_code == 503:
                await asyncio.sleep(2)
                continue
            LOG.warning("%s export deferred (%s)", label, type(error).__name__)
            await asyncio.sleep(10)
            continue
        await asyncio.sleep(2)


@router.get("")
def get_config(dns_console_session: str = Cookie(default="")):
    _principal(dns_console_session, "security_policy_manage")
    return {**public_config(), "roles": [{"id": key, "name": value["name"]} for key, value in access_control.role_catalog().items()]}


@router.put("")
def put_config(request: IntegrationInput, dns_console_session: str = Cookie(default="")):
    from . import users
    _principal(dns_console_session, "security_policy_manage")
    with users.security_transaction():
        actor = _principal(dns_console_session, "security_policy_manage")
        old = read_config()
        if old["revision"] != request.expected_revision:
            raise HTTPException(status_code=409, detail="integration_revision_changed")
        _authorize_ldap_change(actor, request.ldap, old["ldap"])
        _authorize_ldap_secret_reuse(actor, request.ldap, old["ldap"])
        ldap = _prepared_ldap(request.ldap, old["ldap"])
        siem = request.siem.model_dump(mode="json")
        enabled_since = old.get("enabled_since") if old["siem"].get("enabled") and siem.get("enabled") and _destination(siem) == _destination(old["siem"]) else datetime.now(UTC).isoformat()
        directory_revision = old.get("directory_revision", "initial") if ldap == old["ldap"] else uuid4().hex
        data = {"revision": uuid4().hex, "directory_revision": directory_revision, "ldap": ldap, "siem": siem, "enabled_since": enabled_since}
        webhook = _prepared_webhook(request.webhook, old["webhook"]) if request.webhook else old["webhook"]
        webhook_since = old["webhook_enabled_since"]
        if webhook.get("enabled") and (not old["webhook"].get("enabled")
                or _webhook_destination(webhook) != _webhook_destination(old["webhook"])):
            webhook_since = datetime.now(UTC).isoformat()
        data.update(webhook=webhook, webhook_enabled_since=webhook_since)
        _write("integrations.json", data)
    return public_config(data)


@router.get("/status")
def integration_status(dns_console_session: str = Cookie(default="")):
    _principal(dns_console_session, "security_policy_manage")
    with LOCK:
        cursor = _cursor()
        paths = list(_path("siem-spool").glob("*.json"))
        previous = _read(_path("integration-status.json"), {})
        webhook = _webhook_cursor()
        return {**previous, "webhook": {
                    "queued": sum(1 for _ in _path("webhook-spool").glob("*.json")),
                    **{key: webhook.get(key) for key in ("sent", "dropped", "last_drop_reason", "last_sent_at", "error")},
                }, "capture": {**previous.get("capture", {}), **(_capture_failure if _capture_failure["capture_failures"] else {})}, "queue_batches": len(paths),
                "queue_bytes": sum(path.stat().st_size for path in paths),
                "sent": cursor.get("sent", 0), "dropped": cursor.get("dropped", 0),
                "last_drop_reason": cursor.get("last_drop_reason"), "last_drop_at": cursor.get("last_drop_at")}


def _directory_draft(request: LdapSettings, cookie: str):
    from . import users
    with users.security_transaction():
        actor = _principal(cookie, "security_policy_manage")
        old = read_config()["ldap"]
        _authorize_ldap_secret_reuse(actor, request, old)
        return _prepared_ldap(request, old)


class DirectoryInspection(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    ldap: LdapSettings
    action: Literal["groups", "role"]
    query: str = Field(min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f]+$")


def _find_directory_groups(settings, connection, query):
    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars

    term = escape_filter_chars(query)
    classes = ("(objectClass=group)" if settings.directory_type == "active_directory" else
               "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))")
    connection.search(settings.base_dn, f"(&{classes}(cn=*{term}*))", search_scope=SUBTREE,
                      attributes=["cn"], size_limit=21, time_limit=4)
    if connection.result.get("result") not in (0, 4):
        raise DirectoryUnavailable("ldap_search_failed")
    return {"groups": [item.entry_dn for item in connection.entries[:20]],
            "more": len(connection.entries) > 20 or connection.result.get("result") == 4}


@router.post("/ldap/inspect")
def inspect_directory(request: DirectoryInspection, dns_console_session: str = Cookie(default="")):
    raw = _directory_draft(request.ldap, dns_console_session)
    connection = None
    try:
        settings, connection = _service_connection(raw)
        if request.action == "groups":
            return _find_directory_groups(settings, connection, request.query)
        entry = _directory_entry(settings, connection, request.query)
        if entry is None:
            raise HTTPException(status_code=422, detail="ldap_user_not_unique")
        mapping = _directory_mapping(settings, connection, entry, request.query, monotonic() + 12)
        return {"role": mapping.role if mapping else None, "group_dn": mapping.group_dn if mapping else None}
    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=503, detail="ldap_search_failed") from error
    finally:
        if connection is not None:
            _close_directory(connection)


@router.post("/ldap/test")
def test_ldap(request: LdapSettings, dns_console_session: str = Cookie(default=""), controller: int | None = None):
    connection = None
    try:
        raw = _directory_draft(request, dns_console_session)
        if controller is not None:
            hosts = [request.host, *request.backup_hosts]
            if not 0 <= controller < len(hosts):
                raise HTTPException(status_code=422, detail="ldap_invalid_controller")
            raw.update(host=hosts[controller], backup_hosts=[])
        settings, connection = _service_connection(raw)
        from ldap3 import BASE
        connection.search(settings.base_dn, "(objectClass=*)", search_scope=BASE, attributes=["objectClass"], size_limit=1, time_limit=4)
        if connection.result.get("result") != 0 or len(connection.entries) != 1:
            raise DirectoryUnavailable("ldap_base_unavailable")
        return {"status": "ok", "tls": settings.tls, "host": settings.host, "base_found": True}
    except HTTPException:
        raise
    except DirectoryUnavailable as error:
        detail = str(error)
        if detail in {"ldap_configuration_incomplete", "ldap_certificate_failed",
                      "ldap_certificate_expired", "ldap_tls_failed", "ldap_starttls_failed",
                      "ldap_service_bind_failed", "ldap_base_unavailable"}:
            raise HTTPException(status_code=503, detail=detail) from error
        raise HTTPException(status_code=503, detail="ldap_connection_failed") from error
    except Exception as error:
        raise HTTPException(status_code=503, detail="ldap_connection_failed") from error
    finally:
        if connection is not None:
            _close_directory(connection)


@router.post("/siem/test")
def test_siem(request: SiemSettings, dns_console_session: str = Cookie(default="")):
    _principal(dns_console_session, "security_policy_manage")
    try:
        send_messages(request, [{"event_id": str(uuid4()), "kind": "test", "time": datetime.now(UTC).isoformat(), "message": "Контур DNS: проверка экспорта"}])
    except Exception as error:
        raise HTTPException(status_code=503, detail="siem_connection_failed") from error
    return {"status": "sent", "transport": request.transport, "receiver_confirmed": False}


def export_portable_config() -> dict:
    from . import alerts
    from .security_vault import decrypt_secret
    config = read_config()
    ldap = {key: value for key, value in config["ldap"].items() if key != "bind_password_encrypted"}
    ldap["bind_password"] = decrypt_secret(config["ldap"]["bind_password_encrypted"], VAULT_CONTEXT) if config["ldap"].get("bind_password_encrypted") else None
    webhook = {key: value for key, value in config["webhook"].items() if key != "secret_encrypted"}
    if config["webhook"].get("secret_encrypted"):
        webhook["secret"] = decrypt_secret(config["webhook"]["secret_encrypted"], WEBHOOK_VAULT_CONTEXT)
    return {"version": 1, "integrations": {"ldap": ldap, "siem": config["siem"], "webhook": webhook},
            "alerts": alerts.read_settings().model_dump(mode="json")}


def prepare_backup_restore(raw: dict, role_ids: set[str] | None = None) -> dict[str, dict]:
    from . import alerts
    if not isinstance(raw, dict) or set(raw) != {"version", "integrations", "alerts"} or raw.get("version") != 1:
        raise ValueError("invalid integration backup")
    incoming = raw["integrations"]
    if not isinstance(incoming, dict) or set(incoming) not in ({"ldap", "siem"}, {"ldap", "siem", "webhook"}):
        raise ValueError("invalid integration settings")
    ldap = LdapSettings.model_validate(incoming["ldap"])
    siem = SiemSettings.model_validate(incoming["siem"])
    webhook = _prepared_webhook(WebhookSettings.model_validate(incoming.get("webhook", {})))
    return {"integrations.json": {"revision": uuid4().hex, "directory_revision": uuid4().hex, "ldap": _prepared_ldap(ldap, role_ids=role_ids),
                "siem": siem.model_dump(mode="json"), "enabled_since": datetime.now(UTC).isoformat(),
                "webhook": webhook, "webhook_enabled_since": datetime.now(UTC).isoformat()},
            "alert-settings.json": alerts.AlertSettings.model_validate(raw["alerts"]).model_dump(mode="json")}
