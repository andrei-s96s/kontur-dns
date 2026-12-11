from __future__ import annotations


def normalize_domain(value: str) -> str:
    """Return a canonical ASCII DNS name without its root dot."""
    domain = value.strip().rstrip(".").lower()
    if not domain:
        raise ValueError("domain must not be empty")
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError(f"invalid IDNA domain: {value!r}") from error


def domain_matches(pattern: str, domain: str) -> bool:
    """Match an exact name or a suffix pattern on a DNS-label boundary.

    `example.org` is exact; `*.example.org` means subdomains only; and
    `.example.org` means the apex and all its subdomains.
    """
    wildcard = pattern.strip().startswith("*.")
    suffix_mode = pattern.strip().startswith(".")
    raw_pattern = pattern.strip()[2:] if wildcard else pattern.strip()[1:] if suffix_mode else pattern
    normalized_pattern = normalize_domain(raw_pattern)
    if wildcard:
        suffix = normalized_pattern
        return domain.endswith("." + suffix)
    if suffix_mode:
        suffix = normalized_pattern
        return domain == suffix or domain.endswith("." + suffix)
    return domain == normalized_pattern
