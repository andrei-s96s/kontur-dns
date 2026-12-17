"""Read-only account overlay. Local users and local MFA secrets remain on disk."""
import hashlib
import http.client
import json
from uuid import UUID, uuid5

from fastapi import HTTPException

from . import access_control, account_security, dns_backups, full_backup, integrations, users


def overlay():
    from . import cluster, state_db
    if not cluster.path().exists():
        return None
    data = json.loads(cluster.path().read_bytes())
    if data["role"] != "replica":
        return None
    try:
        return state_db.directory(data)
    except RuntimeError:
        # The old revision may have been pruned while reading cluster.json.
        latest = json.loads(cluster.path().read_bytes())
        if latest.get("directory_ref") == data.get("directory_ref"):
            raise
        return state_db.directory(latest) if latest["role"] == "replica" else None


def snapshot(master):
    with full_backup._configuration_locks():
        rows = users._read_users()
        factors = account_security._load()["accounts"]
        remap = {}
        if not users.bootstrap_disabled() and not any(r["username"].casefold() == "admin" for r in rows):
            # Stable salt and account ID per cluster, without transmitting a bootstrap password.
            account = uuid5(UUID(master), "bootstrap").hex
            salt, password = users._hash_password(users.auth.PASSWORD_FILE.read_text().strip(),
                                                  bytes.fromhex(account))
            rows.append({"id": account, "username": "admin", "role": "administrator", "active": True,
                         "password_salt": salt, "password_hash": password, "token_version": int(password[:12], 16),
                         "created_at": None, "updated_at": None, "last_login": None, **users._bootstrap_profile()})
            remap["bootstrap-admin"] = account
        for row in rows:
            row["last_login"] = row["updated_at"] = None
        config = integrations.read_config()
        ldap = {k: v for k, v in config["ldap"].items() if k != "bind_password_encrypted"}
        if config["ldap"].get("bind_password_encrypted"):
            from .security_vault import decrypt_secret
            ldap["bind_password"] = decrypt_secret(config["ldap"]["bind_password_encrypted"], integrations.VAULT_CONTEXT)
        return {"users": rows, "access": full_backup._access_export(), "ldap": ldap,
                "directory_revision": config["directory_revision"], "remap": remap,
                "factors": {remap.get(uid, uid): {"enabled": bool(row.get("enabled")),
                            "generation": row.get("generation", 0)} for uid, row in factors.items()}}


def revision(packet):
    return hashlib.sha256(dns_backups.canonical(packet)).hexdigest()


def prepare(packet):
    access = packet["access"]
    roles = {name: access_control.RoleInput.model_validate(row).model_dump()
             for name, row in access["roles"].items()}
    if set(roles) & set(access_control.SYSTEM_ROLES) or any(
            not access_control.ROLE_ID.fullmatch(name) for name in roles):
        raise ValueError()
    catalog = {**access_control.SYSTEM_ROLES, **roles}
    policy = access_control.SecurityPolicy.model_validate(access["security_policy"]).model_dump()
    return {"users": full_backup._checked_users(packet["users"], catalog),
            "access": {"roles": roles, "security_policy": policy},
            "ldap": integrations._prepared_ldap(integrations.LdapSettings.model_validate(packet["ldap"]),
                                                role_ids=set(catalog)),
            "directory_revision": packet["directory_revision"], "factors": packet["factors"]}


def verify(master, body):
    uid = body["account"]
    if uid == uuid5(UUID(master), "bootstrap").hex:
        uid = "bootstrap-admin"
    if users.current_identity(uid) is None:
        raise ValueError()
    account_security.verify_factor(uid, body["code"])
    return {"accepted": True}


def login_budget(username, *, complete=False):
    from . import cluster
    if overlay() is None:
        return True
    try:
        result = cluster.call(cluster.load(), "login-complete" if complete else "login-reserve",
                              {"username": username})
    except (OSError, http.client.HTTPException):
        # If the primary is offline the local budget still applies.
        return True
    except ValueError:
        return False
    return complete or result.get("allowed") is True


def remote_factor(uid, code):
    from . import cluster
    try:
        result = cluster.call(cluster.load(), "factor", {"account": uid, "code": code})
    except (OSError, ValueError, http.client.HTTPException):
        raise HTTPException(401, "cluster_factor_unavailable_or_invalid") from None
    if not result.get("accepted"):
        raise HTTPException(401, "invalid_factor")
