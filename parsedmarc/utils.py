# -*- coding: utf-8 -*-

"""Utility functions that might be useful for other projects"""

from __future__ import annotations

import atexit
import base64
import contextlib
import csv
import hashlib
import io
import json
import logging
import mailbox
import os
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, TypedDict, cast
from urllib.parse import SplitResult, urlsplit

import mailparser
from expiringdict import ExpiringDict
from mailsuite.utils import check_message_limits

from importlib.resources import files


import dns.exception
import dns.inet
import dns.message
import dns.nameserver
import dns.query
import dns.resolver
import dns.reversename
import httpx
import maxminddb
import publicsuffixlist
from dateutil.parser import parse as parse_date

import parsedmarc.resources.ipinfo
import parsedmarc.resources.maps
from parsedmarc.constants import (
    DEFAULT_DNS_MAX_RETRIES,
    DEFAULT_DNS_TIMEOUT,
    USER_AGENT,
)
from parsedmarc.log import logger

if TYPE_CHECKING:
    # dnspython 2.9+ installs httpx2 through its [doh] extra; 2.7 and 2.8
    # install httpx, so httpx2 may be absent
    import httpx2  # pyright: ignore[reportMissingImports]

# Errors considered transient and retryable by query_dns. LifetimeTimeout is
# dnspython's deadline expiry; NoNameservers typically wraps a SERVFAIL from
# upstream; OSError covers socket-level failures during TCP fallback.
_RETRYABLE_DNS_ERRORS = (
    dns.resolver.LifetimeTimeout,
    dns.resolver.NoNameservers,
    OSError,
)

# The process-wide HTTP client used for DNS over HTTPS queries, and the PID
# it was created under. See _get_doh_session().
_DOH_SESSION: httpx.Client | httpx2.Client | None = None
_DOH_SESSION_PID: int | None = None

null_file = subprocess.DEVNULL
mailparser_logger = logging.getLogger("mailparser")
mailparser_logger.setLevel(logging.CRITICAL)
psl = publicsuffixlist.PublicSuffixList()
psl_overrides: list[str] = []


def load_psl_overrides(
    *,
    always_use_local_file: bool = False,
    local_file_path: str | None = None,
    url: str | None = None,
    offline: bool = False,
) -> list[str]:
    """
    Loads the PSL overrides list from a URL or local file.

    Clears and repopulates the module-level ``psl_overrides`` list in place,
    then returns it. The URL is tried first; on failure (or when
    ``offline``/``always_use_local_file`` is set) the local path is used,
    defaulting to the bundled ``psl_overrides.txt``.

    Args:
        always_use_local_file (bool): Always use a local overrides file
        local_file_path (str): Path to a local overrides file
        url (str): URL to a PSL overrides file
        offline (bool): Do not make online requests

    Returns:
        list[str]: the module-level ``psl_overrides`` list
    """
    if url is None:
        url = (
            "https://raw.githubusercontent.com/domainaware"
            "/parsedmarc/master/parsedmarc/"
            "resources/maps/psl_overrides.txt"
        )

    psl_overrides.clear()

    def _load_text(text: str) -> None:
        for line in text.splitlines():
            s = line.strip()
            if s:
                psl_overrides.append(s)

    if not (offline or always_use_local_file):
        try:
            logger.debug(
                f"Trying to fetch PSL overrides from {redact_url_credentials(url)}..."
            )
            headers = {"User-Agent": USER_AGENT}
            response = httpx.get(
                url, headers=headers, timeout=60, follow_redirects=True
            )
            response.raise_for_status()
            _load_text(response.text)
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            logger.warning(f"Failed to fetch PSL overrides: {_describe_http_error(e)}")

    if len(psl_overrides) == 0:
        path = local_file_path or str(
            files(parsedmarc.resources.maps).joinpath("psl_overrides.txt")
        )
        logger.info(f"Loading PSL overrides from {path}")
        with open(path, encoding="utf-8") as f:
            _load_text(f.read())

    return psl_overrides


# Bootstrap with the bundled file at import time — no network call.
load_psl_overrides(offline=True)


class EmailParserError(RuntimeError):
    """Raised when an error parsing the email occurs"""


class DownloadError(RuntimeError):
    """Raised when an error occurs when downloading a file"""


class ReverseDNSService(TypedDict):
    name: str
    type: str | None


ReverseDNSMap = dict[str, ReverseDNSService]


class IPAddressInfo(TypedDict):
    ip_address: str
    reverse_dns: str | None
    country: str | None
    base_domain: str | None
    name: str | None
    type: str | None
    asn: int | None
    as_name: str | None
    as_domain: str | None


def decode_base64(data: str) -> bytes:
    """
    Decodes a base64 string, with padding being optional

    Args:
        data (str): A base64 encoded string

    Returns:
        bytes: The decoded bytes

    """
    data_bytes = bytes(data, encoding="ascii")
    missing_padding = len(data_bytes) % 4
    if missing_padding != 0:
        data_bytes += b"=" * (4 - missing_padding)
    return base64.b64decode(data_bytes)


def get_base_domain(domain: str) -> str | None:
    """
    Gets the base domain name for the given domain

    .. note::
        Results are based on a list of public domain suffixes at
        https://publicsuffix.org/list/public_suffix_list.dat and overrides included in
        parsedmarc.resources.maps.psl_overrides.txt

    Args:
        domain (str): A domain or subdomain

    Returns:
        str: The base domain of the given domain, or ``None`` if one
        cannot be determined

    """
    domain = domain.lower()
    publicsuffix = psl.privatesuffix(domain)
    for override in psl_overrides:
        if domain.endswith(override):
            return override.strip(".").strip("-")
    return publicsuffix


def _doh_client_class() -> type[httpx.Client] | type[httpx2.Client]:
    """
    Returns the HTTP client class ``dns.query.https()`` accepts as a
    ``session``.

    dnspython 2.9 moved DNS over HTTPS from httpx to httpx2, and
    ``dns.query.https()`` rejects a session of the other library's class
    (``ValueError: session parameter must be an httpx2.Client``), so an
    ``httpx.Client`` broke every DoH query under dnspython 2.9
    (https://github.com/domainaware/parsedmarc/issues/935). The class is
    taken from the module dnspython itself imported, so it matches its
    ``isinstance`` check even when httpx2 is installed beside dnspython 2.8.

    Returns:
        type: ``httpx2.Client`` under dnspython 2.9+, ``httpx.Client`` before
    """
    return (
        getattr(dns.query, "httpx2", None) or getattr(dns.query, "httpx", httpx)
    ).Client


def _get_doh_session() -> httpx.Client | httpx2.Client:
    """
    Returns the shared HTTP client used for DNS over HTTPS queries: an
    ``httpx2.Client`` under dnspython 2.9+, an ``httpx.Client`` before (see
    ``_doh_client_class()``).

    The client is created on first use and reused afterwards, so DoH queries
    share TLS connections instead of renegotiating one per lookup. It is
    deliberately never closed: like the module's other shared state, it lives
    for the life of the process.

    The client is rebuilt when the current PID differs from the one it was
    created under, because a ``fork()``-based worker pool (``n_procs``) would
    otherwise inherit — and concurrently use — the parent's sockets.

    The client defaults (identical in httpx and httpx2) are what make this
    work behind a corporate proxy: ``trust_env=True`` honors ``HTTP_PROXY``/
    ``HTTPS_PROXY``/``NO_PROXY`` and ``SSL_CERT_FILE``/``SSL_CERT_DIR``, and
    ``verify=True`` keeps certificate verification on. Neither is overridden
    here.

    Returns:
        httpx.Client | httpx2.Client: The shared DoH client for this process
    """
    global _DOH_SESSION, _DOH_SESSION_PID
    pid = os.getpid()
    if _DOH_SESSION is None or _DOH_SESSION_PID != pid:
        _DOH_SESSION = _doh_client_class()(http1=True, http2=True)
        _DOH_SESSION_PID = pid
    return _DOH_SESSION


class _SessionDoHNameserver(dns.nameserver.DoHNameserver):
    """
    A DNS over HTTPS nameserver that queries through a shared HTTP client
    (httpx2 on dnspython 2.9+, httpx before).

    dnspython's stock ``DoHNameserver`` calls ``dns.query.https()`` without a
    ``session``, which makes that function build a client with its own
    custom transport — and httpx and httpx2 only read proxy environment
    variables when no transport is supplied (``allow_env_proxies =
    trust_env and transport is None``). Stock DoH therefore ignores
    ``HTTPS_PROXY`` entirely — and a proxy is the only way out of the
    networks this exists for
    (https://github.com/domainaware/parsedmarc/issues/880).

    Passing our own session instead gets environment proxies, environment CA
    configuration (``SSL_CERT_FILE``), and connection reuse across queries.
    ``bootstrap_address`` is deliberately not passed: with a session, the DoH
    server's hostname is resolved by the HTTP client — locally through the
    OS resolver, or by the proxy itself via ``CONNECT`` when one is
    configured — so no UDP/53 access is required.
    """

    def query(
        self,
        request: dns.message.QueryMessage,
        timeout: float,
        source: str | None,
        source_port: int,
        max_size: bool = False,
        one_rr_per_rrset: bool = False,
        ignore_trailing: bool = False,
    ) -> dns.message.Message:
        return dns.query.https(
            request,
            self.url,
            timeout=timeout,
            source=source,
            source_port=source_port,
            one_rr_per_rrset=one_rr_per_rrset,
            ignore_trailing=ignore_trailing,
            verify=self.verify,
            post=(not self.want_get),
            http_version=self.http_version,
            session=_get_doh_session(),
        )


def _nameserver_port(entry: str, parts: SplitResult, kind: str) -> int | None:
    """
    Returns the port of a parsed DNS over HTTPS or TLS nameserver URL.

    ``urlsplit()`` only validates the port when it is read, and its
    ``ValueError`` quotes the text it rejected. A password containing an
    unencoded ``/``, ``?`` or ``#`` ends the authority early (RFC 3986
    section 3.2), which makes the start of the password that text
    (``https://doh:p4ss/w0rd@host`` gives ``Port could not be cast to
    integer value as 'p4ss'``). dnspython 2.9.1 reads the same port in
    ``DoHNameserver.answer_port()`` and lets that error escape
    ``Resolver.resolve()``. So the port is read here, and a bad one is
    reported with the entry's credentials masked and the original error
    suppressed.

    Args:
        entry (str): The configured nameserver
        parts (SplitResult): ``urlsplit(entry)``
        kind (str): The transport name for the message, e.g.
            ``"DNS over TLS"``

    Returns:
        int | None: The port, or ``None`` when the URL has none

    Raises:
        ValueError: The port is not an integer from 0 to 65535
    """
    try:
        return parts.port
    except ValueError:
        pass
    raise ValueError(
        f"Invalid {kind} nameserver {_redact_one_url_credentials(entry)}: the "
        "port is not an integer from 0 to 65535 (percent-encode any /, ? or # "
        "in a password)"
    )


def _parse_dot_nameserver(entry: str) -> dns.nameserver.DoTNameserver:
    """
    Parses a ``tls://ip[:port][#hostname]`` nameserver entry.

    The optional ``#hostname`` suffix names the TLS certificate identity to
    use for SNI and verification, matching systemd-resolved's syntax.

    Args:
        entry (str): A ``tls://`` nameserver entry

    Returns:
        dns.nameserver.DoTNameserver: The parsed nameserver

    Raises:
        ValueError: The entry has no host, an unusable port, a host that
            is not a literal IP address, or extra URL components
    """
    parts = urlsplit(entry)
    port = _nameserver_port(entry, parts, "DNS over TLS")
    # The entry may carry userinfo, which is rejected below, so the
    # messages quote it with its credentials masked
    shown = _redact_one_url_credentials(entry)
    if parts.username or parts.path or parts.query:
        # Catch tls://9.9.9.9/dns.quad9.net — a plausible slash-for-#
        # typo that would otherwise "work" with no certificate identity
        # and fail only at query time with an opaque TLS error
        raise ValueError(
            f"Invalid DNS over TLS nameserver {shown}: only "
            "tls://ip[:port][#hostname] is supported — the TLS certificate "
            "identity is given after #, not /"
        )
    address = parts.hostname
    if not address:
        raise ValueError(f"Invalid DNS over TLS nameserver {shown}: missing IP address")
    if not dns.inet.is_address(address):
        raise ValueError(
            f"Invalid DNS over TLS nameserver {shown}: {address} is not an IP "
            "address. Use tls://ip[:port][#hostname], where the optional "
            "#hostname is the TLS certificate identity of the server"
        )
    hostname = parts.fragment or None
    if port is None:
        return dns.nameserver.DoTNameserver(address, hostname=hostname)
    return dns.nameserver.DoTNameserver(address, port, hostname)


def _nameservers_to_resolver_input(
    nameservers: list[str],
) -> list[str | dns.nameserver.Nameserver]:
    """
    Converts configured nameserver strings into values that
    ``dns.resolver.Resolver.nameservers`` accepts.

    ``https://`` entries become DNS over HTTPS nameservers that share this
    process's HTTP client (httpx2 on dnspython 2.9+, httpx before), so proxy
    and CA environment variables apply, and ``tls://ip[:port][#hostname]``
    entries become DNS over TLS nameservers. Everything else — plain
    IPv4/IPv6 addresses — is passed through untouched, leaving dnspython to
    enrich and validate it exactly as before.

    Args:
        nameservers (list[str]): The configured nameservers

    Returns:
        list: A list of strings and/or ``dns.nameserver.Nameserver`` objects,
        in the configured order

    Raises:
        ValueError: A ``tls://`` entry is malformed, or an ``https://``
            entry has an unusable port
    """
    resolver_input: list[str | dns.nameserver.Nameserver] = []
    for entry in nameservers:
        try:
            # urlsplit lowercases the scheme, so HTTPS:// and TLS:// work too
            parts = urlsplit(entry)
        except ValueError:
            # e.g. an unbalanced IPv6 bracket; let dnspython reject it with
            # its own message about what a nameserver may be
            resolver_input.append(entry)
            continue
        if parts.scheme == "https":
            # Validated now because dnspython reads the port only after a
            # query fails, and its error then quotes the rejected text
            _nameserver_port(entry, parts, "DNS over HTTPS")
            resolver_input.append(_SessionDoHNameserver(entry))
        elif parts.scheme == "tls":
            resolver_input.append(_parse_dot_nameserver(entry))
        else:
            resolver_input.append(entry)
    return resolver_input


def query_dns(
    domain: str,
    record_type: str,
    *,
    cache: ExpiringDict | None = None,
    nameservers: list[str] | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    retries: int = DEFAULT_DNS_MAX_RETRIES,
    _attempt: int = 0,
) -> list[str]:
    """
    Queries DNS

    Args:
        domain (str): The domain or subdomain to query about
        record_type (str): The record type to query for
        cache (ExpiringDict): Cache storage
        nameservers (list): A list of one or more nameservers to use
            (Cloudflare's public DNS resolvers by default). Pass
            ``parsedmarc.constants.RECOMMENDED_DNS_NAMESERVERS`` for a
            cross-provider mix that fails over when one provider's path is
            slow or broken. Each entry is an IP address (DNS over UDP/TCP
            port 53), an ``https://`` URL (DNS over HTTPS, honoring the
            ``HTTP_PROXY``/``HTTPS_PROXY``/``NO_PROXY`` and ``SSL_CERT_FILE``
            environment variables), or ``tls://ip[:port][#hostname]`` (DNS
            over TLS, port 853 by default, with the optional ``#hostname``
            naming the server's TLS certificate identity).
        timeout (float): Overall DNS lifetime budget in seconds per
            configured nameserver. Per-query UDP attempts are capped at
            ``min(1.0, timeout)`` so dnspython retries within the lifetime on
            transient UDP packet loss (mirroring ``dig``'s default
            ``+tries=3`` behavior); with multiple nameservers configured this
            same cap also makes a slow or broken nameserver fall through to
            the next quickly.
        retries (int): Number of times to retry the whole query after a
            timeout or other transient error (``LifetimeTimeout``,
            ``NoNameservers``, ``OSError``). Failover between configured
            nameservers happens within each attempt.

    Returns:
        list: A list of answers

    Raises:
        ValueError: A nameserver is malformed. The message masks the
            nameserver's URL credentials.
    """
    domain = str(domain).lower()
    record_type = record_type.upper()
    cache_key = f"{domain}_{record_type}"
    if cache:
        cached_records = cache.get(cache_key, None)
        if isinstance(cached_records, list):
            return cast(list[str], cached_records)

    resolver = dns.resolver.Resolver()
    timeout = float(timeout)
    if nameservers is None:
        nameservers = [
            "1.1.1.1",
            "1.0.0.1",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
        ]
    rejection = None
    try:
        resolver.nameservers = _nameservers_to_resolver_input(nameservers)
    except ValueError as e:
        # dnspython's own rejection quotes the entry as configured
        # ("nameserver https://user:pw@[x is not ..."), credentials and all
        rejection = _mask_nameserver_secrets(str(e), nameservers)
    if rejection is not None:
        # Raised outside the except block so that the unmasked error is not
        # kept as __context__
        raise ValueError(rejection)
    # Cap per-query UDP timeout at 1s so dnspython retries within the
    # lifetime window on transient packet loss — otherwise with a single
    # nameserver and timeout == lifetime, one dropped UDP datagram consumes
    # the whole budget and raises LifetimeTimeout without a retry (dig's
    # default +tries=3 masks this case). With multiple nameservers the same
    # cap lets a slow/broken one fall through.
    resolver.timeout = min(1.0, timeout)
    if len(resolver.nameservers) > 1:
        resolver.lifetime = timeout * len(resolver.nameservers)
    else:
        resolver.lifetime = timeout
    try:
        answers = resolver.resolve(domain, record_type, lifetime=resolver.lifetime)
    except _RETRYABLE_DNS_ERRORS as e:
        _attempt += 1
        if _attempt > retries:
            raise e
        return query_dns(
            domain,
            record_type,
            cache=cache,
            nameservers=nameservers,
            timeout=timeout,
            retries=retries,
            _attempt=_attempt,
        )
    records = list(
        map(
            lambda r: r.to_text().replace('"', "").rstrip("."),
            answers,
        )
    )
    if cache:
        cache[cache_key] = records

    return records


def get_reverse_dns(
    ip_address,
    *,
    cache: ExpiringDict | None = None,
    nameservers: list[str] | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    retries: int = DEFAULT_DNS_MAX_RETRIES,
) -> str | None:
    """
    Resolves an IP address to a hostname using a reverse DNS query

    Args:
        ip_address (str): The IP address to resolve
        cache (ExpiringDict): Cache storage
        nameservers (list): A list of one or more nameservers to use
            (Cloudflare's public DNS resolvers by default)
        timeout (float): Sets the DNS query timeout in seconds
        retries (int): Number of times to retry on timeout or other transient
            errors

    Returns:
        str: The reverse DNS hostname (if any)
    """
    hostname = None
    try:
        address = dns.reversename.from_address(ip_address)
        hostname = query_dns(
            str(address),
            "PTR",
            cache=cache,
            nameservers=nameservers,
            timeout=timeout,
            retries=retries,
        )[0]

    except dns.exception.DNSException as e:
        # LifetimeTimeout and NoNameservers quote each nameserver URL
        message = _mask_nameserver_secrets(str(e), nameservers)
        logger.debug(f"get_reverse_dns({ip_address}) exception: {message}")

    return hostname


def timestamp_to_datetime(timestamp: int) -> datetime:
    """
    Converts a UNIX/DMARC timestamp to a Python ``datetime`` object

    Args:
        timestamp (int): The timestamp

    Returns:
        datetime: The converted timestamp as a Python ``datetime`` object
    """
    return datetime.fromtimestamp(int(timestamp))


def timestamp_to_human(timestamp: int) -> str:
    """
    Converts a UNIX/DMARC timestamp to a human-readable string

    Args:
        timestamp: The timestamp

    Returns:
        str: The converted timestamp in ``YYYY-MM-DD HH:MM:SS`` format
    """
    return timestamp_to_datetime(timestamp).strftime("%Y-%m-%d %H:%M:%S")


def _strip_comments(value: str) -> str:
    """Removes RFC 5322 comments from a header value.

    A comment is parenthesized text that may nest and may contain quoted-pairs
    such as ``\\)`` (RFC 5322 section 3.2.2), so it cannot be matched by a
    regular expression at all. This single pass tracks the nesting depth
    instead; an unclosed comment runs to the end of the value.
    """
    out: list[str] = []
    depth = 0
    escaped = False
    for char in value:
        if depth:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        elif char == "(":
            depth = 1
        else:
            out.append(char)
    return "".join(out)


# Longer than any RFC 5322 date once its comments, which have no length
# limit, are removed. dateutil's time grows with the length of a digit run,
# so a longer string is refused unparsed.
MAX_TIMESTAMP_LENGTH = 128


def human_timestamp_to_datetime(
    human_timestamp: str, *, to_utc: bool = False, assume_utc: bool = False
) -> datetime:
    """
    Converts a human-readable timestamp into a Python ``datetime`` object

    Args:
        human_timestamp (str): A timestamp string
        to_utc (bool): Convert the timestamp to UTC
        assume_utc (bool): Treat a timestamp that carries no UTC offset as
            UTC wall-clock time instead of local time. Pass this when the
            string is known to be UTC (e.g. an ``arrival_date_utc`` value);
            otherwise naive results are interpreted as local time by
            ``datetime.astimezone()`` / ``datetime.timestamp()``.

    Returns:
        datetime: The converted timestamp

    Raises:
        ValueError: The string is longer than ``MAX_TIMESTAMP_LENGTH``
            characters once comments and surrounding whitespace are
            removed, or is not a date
    """

    human_timestamp = human_timestamp.replace("-0000", "")
    human_timestamp = _strip_comments(human_timestamp).strip()
    if len(human_timestamp) > MAX_TIMESTAMP_LENGTH:
        raise ValueError(f"Timestamp is longer than {MAX_TIMESTAMP_LENGTH} characters")

    dt = parse_date(human_timestamp)
    if assume_utc and dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc) if to_utc else dt


def human_timestamp_to_unix_timestamp(
    human_timestamp: str, *, assume_utc: bool = False
) -> int:
    """
    Converts a human-readable timestamp into a UNIX timestamp

    Args:
        human_timestamp (str): A timestamp in ``YYYY-MM-DD HH:MM:SS`` format
        assume_utc (bool): Treat a timestamp that carries no UTC offset as
            UTC wall-clock time instead of local time

    Returns:
        int: The converted timestamp
    """
    human_timestamp = human_timestamp.replace("T", " ")
    return int(
        human_timestamp_to_datetime(human_timestamp, assume_utc=assume_utc).timestamp()
    )


_IP_DB_PATH: str | None = None

# The last database path logged by _get_ip_database_path(), so the
# selection is logged when it changes rather than on every lookup.
_LAST_LOGGED_IP_DB_PATH: str | None = None

# The directory _ip_db_cache_dir() chose, keyed by the candidate path it
# checked, so a rejected candidate is warned about once per process and
# the temporary directory that replaces it is reused rather than recreated.
_IP_DB_CACHE_DIR: tuple[str, str] | None = None


def _ip_db_cache_dir_candidate() -> str:
    """Returns the per-user directory the IP database download is cached
    in: ``%LOCALAPPDATA%\\parsedmarc\\cache`` on Windows, otherwise
    ``$XDG_CACHE_HOME/parsedmarc`` when ``XDG_CACHE_HOME`` is set to an
    absolute path (the XDG Base Directory specification says a relative one
    is invalid and must be ignored), else ``~/.cache/parsedmarc``."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser(
            os.path.join("~", "AppData", "Local")
        )
        return os.path.join(base, "parsedmarc", "cache")
    xdg_cache_home = os.environ.get("XDG_CACHE_HOME")
    if xdg_cache_home and os.path.isabs(xdg_cache_home):
        return os.path.join(xdg_cache_home, "parsedmarc")
    return os.path.join(os.path.expanduser("~"), ".cache", "parsedmarc")


def _ip_db_cache_dir_problem(path: str, *, create: bool = True) -> str | None:
    """Creates ``path`` (mode 0700) if it does not exist and ``create`` is
    true, and returns why it is unsafe to cache the IP database in, or
    ``None`` if it is safe: it must be an absolute path, a directory and not
    a symlink, writable, and on POSIX owned by the current user and not
    writable by its group or by others. An existing directory's mode is
    never changed, since it may belong to someone else.

    A relative path is refused before anything is created: it is what
    ``os.path.expanduser()`` returns, unchanged, when ``HOME`` is unset and
    the user has no passwd entry, and it would put the cache under the
    current directory. With ``create`` false, a missing directory is
    reported as a problem rather than created.
    """
    if not os.path.isabs(path):
        return "it is not an absolute path"
    try:
        if create:
            # mode applies only to directories this call creates.
            os.makedirs(path, mode=0o700, exist_ok=True)
        st = os.lstat(path)
    except OSError as e:
        if create:
            return f"it cannot be created ({e.__class__.__name__}: {e.strerror or e})"
        return f"it cannot be read ({e.__class__.__name__}: {e.strerror or e})"
    if not stat.S_ISDIR(st.st_mode):
        # makedirs() or os.path.isabs() accepted it, so this is a symlink
        # (lstat() does not follow it), another kind of file, or a
        # directory replaced since.
        return "it is not a directory (a symlink, or another kind of file)"
    if hasattr(os, "geteuid"):
        if st.st_uid != os.geteuid():
            return "it is owned by another user"
        if st.st_mode & 0o022:
            return "it is writable by its group or by others"
    if not os.access(path, os.W_OK):
        return "it is not writable"
    return None


def _ip_db_cache_dir() -> str:
    """Returns the directory to cache the downloaded IP database in: the
    per-user directory from :func:`_ip_db_cache_dir_candidate` when
    :func:`_ip_db_cache_dir_problem` finds nothing wrong with it, otherwise
    a new private temporary directory (mode 0700, unpredictable name) that
    lasts only for this process, so the database is downloaded again on
    every run. The choice is remembered for the process."""
    global _IP_DB_CACHE_DIR
    candidate = _ip_db_cache_dir_candidate()
    if _IP_DB_CACHE_DIR is not None and _IP_DB_CACHE_DIR[0] == candidate:
        return _IP_DB_CACHE_DIR[1]
    chosen = candidate
    problem = _ip_db_cache_dir_problem(candidate)
    if problem is not None:
        chosen = tempfile.mkdtemp(prefix="parsedmarc-")
        atexit.register(shutil.rmtree, chosen, ignore_errors=True)
        logger.warning(
            f"Not using {candidate} for the IP database cache: {problem}; "
            f"using a temporary directory for this run, so the IP database "
            f"will be downloaded again on every run"
        )
    _IP_DB_CACHE_DIR = (candidate, chosen)
    return chosen


def _existing_ip_db_cache_dir() -> str | None:
    """Returns the directory to look for a cached IP database in when no
    download will happen, or ``None`` if there is none to look in.

    This is the directory :func:`_ip_db_cache_dir` already chose in this
    process for the current candidate, else the per-user candidate if it
    exists and :func:`_ip_db_cache_dir_problem` finds nothing wrong with
    it. Nothing is created and nothing is warned about: with no download,
    an unusable candidate only means there is no cached copy to use."""
    candidate = _ip_db_cache_dir_candidate()
    if _IP_DB_CACHE_DIR is not None and _IP_DB_CACHE_DIR[0] == candidate:
        return _IP_DB_CACHE_DIR[1]
    problem = _ip_db_cache_dir_problem(candidate, create=False)
    if problem is not None:
        logger.debug(f"Not looking for a cached IP database in {candidate}: {problem}")
        return None
    return candidate


def _cached_ip_db_problem(st: os.stat_result) -> str | None:
    """Returns why the cached IP database whose ``os.lstat()`` result is
    ``st`` must not be used, or ``None`` if it may: it must be a regular
    file (not a symlink) and, on POSIX, owned by the current user."""
    if stat.S_ISLNK(st.st_mode):
        return "it is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return "it is not a regular file"
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        return "it is owned by another user"
    return None


def load_ip_db(
    *,
    always_use_local_file: bool = False,
    local_file_path: str | None = None,
    url: str | None = None,
    offline: bool = False,
) -> None:
    """
    Downloads the IP-to-country MMDB database from a URL and caches it
    locally. An existing ``local_file_path`` is used as-is, with no
    download. On download failure (or when offline), a previously cached
    download is used if available, falling back to the bundled copy.

    The download is cached as ``ipinfo_lite.mmdb`` in a per-user directory
    chosen by :func:`_ip_db_cache_dir` (``$XDG_CACHE_HOME/parsedmarc`` or
    ``~/.cache/parsedmarc``; ``%LOCALAPPDATA%\\parsedmarc\\cache`` on
    Windows), which must be a real directory, not a symlink, writable, and
    on POSIX owned by the current user and not group- or world-writable;
    otherwise a private temporary directory is used for this process only.
    With ``offline`` or ``always_use_local_file`` nothing is downloaded, so
    no directory is created: a cached copy is looked for only in the
    directory an earlier download in this process used, else in the
    per-user directory if it already exists and passes the same checks.
    The download is written to a new file created exclusively in that
    directory, opened with ``maxminddb`` to check that it is a valid MMDB,
    and only then renamed over the cached copy. A cached copy is used only
    if it is a regular file (not a symlink) and, on POSIX, owned by the
    current user.

    Args:
        always_use_local_file: Always use a local/bundled database file
        local_file_path: Path to a local MMDB file
        url: URL to the MMDB database file
        offline: Do not make online requests
    """
    global _IP_DB_PATH

    if url is None:
        url = (
            "https://github.com/domainaware/parsedmarc/raw/"
            "refs/heads/master/parsedmarc/resources/ipinfo/"
            "ipinfo_lite.mmdb"
        )

    if local_file_path is not None and os.path.isfile(local_file_path):
        _IP_DB_PATH = local_file_path
        logger.info(f"Using local IP database at {local_file_path}")
        return

    download = not (offline or always_use_local_file)
    if download:
        try:
            cache_dir: str | None = _ip_db_cache_dir()
        except OSError as e:
            # Only the temporary-directory fallback can raise.
            logger.warning(f"Failed to create a temporary IP database cache: {e}")
            cache_dir = None
    else:
        # No download, so nothing to cache: look for an earlier download
        # without creating a directory or warning about one.
        cache_dir = _existing_ip_db_cache_dir()
    if cache_dir is None:
        _IP_DB_PATH = str(
            files(parsedmarc.resources.ipinfo).joinpath("ipinfo_lite.mmdb")
        )
        logger.info("Using bundled IP database")
        return
    cached_path = os.path.join(cache_dir, "ipinfo_lite.mmdb")

    if download:
        tmp_path: str | None = None
        try:
            logger.debug(
                f"Trying to fetch IP database from {redact_url_credentials(url)}..."
            )
            headers = {"User-Agent": USER_AGENT}
            response = httpx.get(
                url, headers=headers, timeout=60, follow_redirects=True
            )
            response.raise_for_status()
            # mkstemp() creates a new file with O_CREAT | O_EXCL, so it never
            # opens (or follows a symlink to) a file that already exists.
            fd, tmp_path = tempfile.mkstemp(
                dir=cache_dir, prefix="ipinfo_lite.", suffix=".tmp"
            )
            with os.fdopen(fd, "wb") as f:
                f.write(response.content)
            try:
                reader = maxminddb.open_database(tmp_path)
                reader.close()
            except Exception:
                # maxminddb raises InvalidDatabaseError (a RuntimeError) for
                # a file that is not an MMDB; anything else it raises means
                # the same here, so the body never becomes the cached copy.
                logger.warning("Downloaded IP database is not a valid MMDB file")
            else:
                # An atomic rename: a symlink at cached_path is replaced as a
                # directory entry, not followed.
                os.replace(tmp_path, cached_path)
                tmp_path = None
                _IP_DB_PATH = cached_path
                logger.info("IP database updated successfully")
                return
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            logger.warning(f"Failed to fetch IP database: {_describe_http_error(e)}")
        except Exception as e:
            logger.warning(f"Failed to save IP database: {e}")
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    os.remove(tmp_path)

    # Fall back to a previously cached copy if available
    try:
        cached_st: os.stat_result | None = os.lstat(cached_path)
    except OSError:
        cached_st = None  # No cached copy
    if cached_st is not None:
        problem = _cached_ip_db_problem(cached_st)
        if problem is None:
            _IP_DB_PATH = cached_path
            logger.info("Using cached IP database")
            return
        logger.warning(f"Ignoring the cached IP database at {cached_path}: {problem}")

    # Final fallback: bundled copy
    _IP_DB_PATH = str(files(parsedmarc.resources.ipinfo).joinpath("ipinfo_lite.mmdb"))
    logger.info("Using bundled IP database")


class _IPDatabaseRecord(TypedDict):
    country: str | None
    asn: int | None
    as_name: str | None
    as_domain: str | None


class InvalidIPinfoAPIKey(Exception):
    """Raised when the IPinfo API rejects the configured token."""


# IPinfo Lite REST API. When ``_IPINFO_API_TOKEN`` is set,
# ``get_ip_address_db_record()`` queries the API first and falls back to the
# bundled/cached MMDB on any non-2xx response or network error. A 401/403
# propagates as ``InvalidIPinfoAPIKey`` so the CLI exits fatally.
#
# The IPinfo Lite API is documented as having no daily or monthly request
# limit ("unlimited access"), so there is no rate-limit or quota handling
# here — adding it would be inventing behavior the service doesn't document.
# Authentication uses the documented ``?token=`` query parameter.
_IPINFO_API_URL = "https://api.ipinfo.io/lite"
_IPINFO_API_TOKEN: str | None = None
_IPINFO_API_TIMEOUT: float = 5.0


def configure_ipinfo_api(
    token: str | None,
    *,
    probe: bool = True,
) -> None:
    """Configure the IPinfo Lite REST API as the primary source for IP lookups.

    When a token is configured, ``get_ip_address_db_record()`` hits the API
    first for every lookup and falls back to the MMDB on network errors or
    non-2xx responses. An invalid token raises ``InvalidIPinfoAPIKey`` — the
    CLI catches that and exits fatally.

    Args:
        token: IPinfo API token. ``None`` or empty disables the API.
        probe: If ``True``, verify the token by looking up ``1.1.1.1``. A
            401/403 raises ``InvalidIPinfoAPIKey``; other errors are logged
            and the token is still accepted so per-request fallback can take
            over.
    """
    global _IPINFO_API_TOKEN
    _IPINFO_API_TOKEN = token or None

    if not _IPINFO_API_TOKEN or not probe:
        return

    # _ipinfo_api_lookup() raises InvalidIPinfoAPIKey on 401/403 (which
    # must propagate) and returns None on any other failure — network
    # errors, non-2xx responses, malformed bodies.
    if _ipinfo_api_lookup("1.1.1.1") is None:
        logger.warning("IPinfo API probe failed (will fall back per-request)")
    else:
        logger.info("IPinfo API configured")


def _get_ip_worker_state() -> tuple[str | None, ...]:
    """Snapshot the IP-lookup configuration a pool worker must reproduce.

    ``_IPINFO_API_TOKEN`` and ``_IP_DB_PATH`` are process globals set only
    by the parent (via :func:`configure_ipinfo_api` and :func:`load_ip_db`).
    Under the ``spawn`` and ``forkserver`` start methods a child process
    "will only inherit those resources necessary to run the process
    object's ``run()`` method"
    (https://docs.python.org/3/library/multiprocessing.html), so a worker
    without this snapshot would silently skip the IPinfo API and fall back
    to the bundled MMDB instead of the database the parent selected.
    ``parsedmarc.parallel.parallel_map`` captures this snapshot in the
    parent and hands it to its pool initializer, which restores it with
    :func:`_set_ip_worker_state`.

    A ``None`` element means "not configured in the parent": the worker
    behaves exactly as the parent would for that element (no IPinfo API;
    MMDB selected on demand at lookup time).
    """
    if _IP2LOCATION_API_ENABLED:
        return (
            _IPINFO_API_TOKEN,
            _IP_DB_PATH,
            _IP2LOCATION_API_KEY or "",
        )
    return _IPINFO_API_TOKEN, _IP_DB_PATH


def _set_ip_worker_state(
    token: str | None, db_path: str | None, ip2location_key: str | None = None
) -> None:
    """Restore a snapshot taken by :func:`_get_ip_worker_state`.

    ``_LAST_LOGGED_IP_DB_PATH`` is deliberately not restored: it only
    deduplicates the database-selection log line within one process, and
    each worker should log its own (restored) selection once.
    """
    global _IPINFO_API_TOKEN, _IP_DB_PATH
    _IPINFO_API_TOKEN = token
    _IP_DB_PATH = db_path
    configure_ip2location_api(ip2location_key is not None, ip2location_key)


def _ipinfo_api_lookup(ip_address: str) -> _IPDatabaseRecord | None:
    """Look up an IP via the IPinfo Lite REST API.

    Returns the normalized record on success, or ``None`` when no token is
    configured, on network error, on a malformed response body, or on any
    non-2xx response other than 401/403. 401/403 raises
    ``InvalidIPinfoAPIKey``.
    """
    if not _IPINFO_API_TOKEN:
        return None

    url = f"{_IPINFO_API_URL}/{ip_address}"
    params = {"token": _IPINFO_API_TOKEN}
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        response = httpx.get(
            url,
            headers=headers,
            params=params,
            timeout=_IPINFO_API_TIMEOUT,
            follow_redirects=True,
        )
    except httpx.HTTPError as e:
        logger.debug(f"IPinfo API request for {ip_address} failed: {e}")
        return None

    if response.status_code in (401, 403):
        raise InvalidIPinfoAPIKey(
            f"IPinfo API rejected the configured token (HTTP {response.status_code})"
        )
    if not response.is_success:
        logger.debug(
            f"IPinfo API returned HTTP {response.status_code} for {ip_address}"
        )
        return None

    try:
        payload = response.json()
    except ValueError:
        logger.debug(f"IPinfo API returned non-JSON for {ip_address}")
        return None
    if not isinstance(payload, dict):
        return None

    return _normalize_ip_record(payload)


_IP2LOCATION_API_URL = "https://api.ip2location.io/"
_IP2LOCATION_API_ENABLED = False
_IP2LOCATION_API_KEY: str | None = None
_IP2LOCATION_RATE_LIMITED = False


def configure_ip2location_api(enabled: bool, api_key: str | None = None) -> None:
    """Enable or disable the IP2Location.io API for online IP lookups.

    The API works without a key (limited to 1,000 queries per day) or with an
    optional key. When enabled it is queried before the IPinfo API.
    """
    global _IP2LOCATION_API_ENABLED, _IP2LOCATION_API_KEY, _IP2LOCATION_RATE_LIMITED
    _IP2LOCATION_API_ENABLED = bool(enabled)
    _IP2LOCATION_API_KEY = (api_key or "").strip() or None
    if not enabled:
        _IP2LOCATION_API_KEY = None
    _IP2LOCATION_RATE_LIMITED = False


def _ip2location_api_lookup(ip_address: str) -> _IPDatabaseRecord | None:
    """Look up country and ASN through IP2Location.io, or return None."""
    global _IP2LOCATION_RATE_LIMITED
    if not _IP2LOCATION_API_ENABLED or _IP2LOCATION_RATE_LIMITED:
        return None

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if _IP2LOCATION_API_KEY:
        headers["Authorization"] = f"Bearer {_IP2LOCATION_API_KEY}"
    try:
        response = httpx.get(
            _IP2LOCATION_API_URL,
            headers=headers,
            params={"ip": ip_address},
            timeout=_IPINFO_API_TIMEOUT,
            follow_redirects=False,
        )
    except httpx.HTTPError as e:
        logger.debug(
            f"IP2Location.io API request for {ip_address} failed: {type(e).__name__}"
        )
        return None

    if response.status_code in (401, 403):
        _IP2LOCATION_RATE_LIMITED = True
        logger.warning(
            "IP2Location.io API rejected the request "
            f"(HTTP {response.status_code}); using the remaining IP "
            "lookup sources"
        )
        return None
    if response.status_code == 429:
        _IP2LOCATION_RATE_LIMITED = True
        logger.warning(
            "IP2Location.io API quota reached; using the remaining IP "
            "lookup sources until the configuration is reloaded or the "
            "process is restarted"
        )
        return None
    if not response.is_success:
        logger.debug(
            f"IP2Location.io API returned HTTP {response.status_code} for {ip_address}"
        )
        return None

    try:
        payload = response.json()
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("error"):
        return None
    country = payload.get("country_code")
    if not isinstance(country, str) or not country or country == "-":
        country = None
    asn = payload.get("asn")
    if not isinstance(asn, (str, int)) or isinstance(asn, bool):
        asn = None
    as_name = payload.get("as")
    if not isinstance(as_name, str) or as_name == "-":
        as_name = None
    if country is None and asn in (None, "", "-"):
        return None
    return _normalize_ip_record(
        {
            "country_code": country,
            "asn": asn,
            "as_name": as_name,
        }
    )


def _normalize_ip_record(record: dict) -> _IPDatabaseRecord:
    """Normalize an IPinfo / MaxMind record to the internal shape.

    Shared between the API path and the MMDB path so both schemas produce the
    same output: country as ISO code, ASN as plain int, as_name string,
    as_domain lowercased.
    """
    country: str | None = None
    asn: int | None = None
    as_name: str | None = None
    as_domain: str | None = None

    code = record.get("country_code")
    if code is None:
        nested = record.get("country")
        if isinstance(nested, dict):
            code = nested.get("iso_code")
    if isinstance(code, str):
        country = code

    raw_asn = record.get("asn")
    if isinstance(raw_asn, int):
        asn = raw_asn
    elif isinstance(raw_asn, str) and raw_asn:
        digits = raw_asn.removeprefix("AS").removeprefix("as")
        if digits.isdigit():
            asn = int(digits)
    if asn is None:
        mm_asn = record.get("autonomous_system_number")
        if isinstance(mm_asn, int):
            asn = mm_asn

    name = record.get("as_name") or record.get("autonomous_system_organization")
    if isinstance(name, str) and name:
        as_name = name
    domain = record.get("as_domain")
    if isinstance(domain, str) and domain:
        as_domain = domain.lower()

    return {
        "country": country,
        "asn": asn,
        "as_name": as_name,
        "as_domain": as_domain,
    }


def _get_ip_database_path(db_path: str | None) -> str:
    # Last-resort fallbacks for unusual installs where the bundled database
    # is missing. Country-only databases (GeoLite2 / DBIP) lack the ASN
    # fields source attribution depends on, so an incidental system GeoIP
    # file must never shadow the parsedmarc-managed database
    # (https://github.com/domainaware/parsedmarc/issues/810). To use
    # MaxMind or DBIP data deliberately, set the ip_db_path option.
    db_paths = [
        "ipinfo_lite.mmdb",
        "GeoLite2-Country.mmdb",
        "/usr/local/share/GeoIP/GeoLite2-Country.mmdb",
        "/usr/share/GeoIP/GeoLite2-Country.mmdb",
        "/var/lib/GeoIP/GeoLite2-Country.mmdb",
        "/var/local/lib/GeoIP/GeoLite2-Country.mmdb",
        "/usr/local/var/GeoIP/GeoLite2-Country.mmdb",
        "%SystemDrive%\\ProgramData\\MaxMind\\GeoIPUpdate\\GeoIP\\"
        "GeoLite2-Country.mmdb",
        "C:\\GeoIP\\GeoLite2-Country.mmdb",
        "dbip-country-lite.mmdb",
        "dbip-country.mmdb",
    ]

    if db_path is not None and not os.path.isfile(db_path):
        logger.warning(
            f"No file exists at {db_path}. Falling back to an "
            "included copy of the IPinfo IP to Country "
            "Lite database."
        )
        db_path = None

    # The database parsedmarc manages takes precedence: the one selected by
    # load_ip_db() (downloaded, cached, or bundled), or the bundled copy
    # directly for library callers that never call load_ip_db().
    if db_path is None and _IP_DB_PATH is not None:
        db_path = _IP_DB_PATH

    if db_path is None:
        bundled_path = str(
            files(parsedmarc.resources.ipinfo).joinpath("ipinfo_lite.mmdb")
        )
        if os.path.isfile(bundled_path):
            db_path = bundled_path
        else:
            for system_path in db_paths:
                if os.path.exists(system_path):
                    db_path = system_path
                    break
            else:
                # Nothing found anywhere; use the bundled path so the
                # os.stat() below raises a FileNotFoundError naming the
                # expected install location.
                db_path = bundled_path

    global _LAST_LOGGED_IP_DB_PATH
    if db_path != _LAST_LOGGED_IP_DB_PATH:
        # Log per selected path, not per lookup — this function runs on
        # every uncached IP lookup and would flood --debug output.
        logger.debug(f"Using IP database at {db_path}")
        _LAST_LOGGED_IP_DB_PATH = db_path

    db_age = datetime.now() - datetime.fromtimestamp(os.stat(db_path).st_mtime)
    if db_age > timedelta(days=30):
        logger.warning("IP database is more than a month old")

    return db_path


def get_ip_address_db_record(
    ip_address: str, *, db_path: str | None = None
) -> _IPDatabaseRecord:
    """Look up an IP and return country + ASN fields.

    If the IPinfo Lite API is configured via ``configure_ipinfo_api()``, the
    API is queried first; any non-fatal failure (a network error, or a
    non-2xx response other than 401/403) falls through to the MMDB. An
    invalid API token raises ``InvalidIPinfoAPIKey`` and is not caught here.

    IPinfo Lite carries ``country_code``, ``asn``, ``as_name``, and
    ``as_domain`` on every record. MaxMind/DBIP country-only databases carry
    only country, so ``asn`` / ``as_name`` / ``as_domain`` come back None
    for those users.
    """
    api_record = _ip2location_api_lookup(ip_address)
    if api_record is not None:
        return api_record

    api_record = _ipinfo_api_lookup(ip_address)
    if api_record is not None:
        return api_record

    resolved_path = _get_ip_database_path(db_path)
    db_reader = maxminddb.open_database(resolved_path)
    record = db_reader.get(ip_address)
    if not isinstance(record, dict):
        return {
            "country": None,
            "asn": None,
            "as_name": None,
            "as_domain": None,
        }
    return _normalize_ip_record(record)


def get_ip_address_country(
    ip_address: str, *, db_path: str | None = None
) -> str | None:
    """
    Returns the ISO code for the country associated
    with the given IPv4 or IPv6 address.

    Args:
        ip_address (str): The IP address to query for
        db_path (str): Path to a MMDB file from IPinfo, MaxMind, or DBIP

    Returns:
        str: An ISO country code associated with the given IP address,
        or ``None`` if the country is unknown
    """
    return get_ip_address_db_record(ip_address, db_path=db_path)["country"]


def load_reverse_dns_map(
    reverse_dns_map: ReverseDNSMap,
    *,
    always_use_local_file: bool = False,
    local_file_path: str | None = None,
    url: str | None = None,
    offline: bool = False,
    psl_overrides_path: str | None = None,
    psl_overrides_url: str | None = None,
) -> None:
    """
    Loads the reverse DNS map from a URL or local file.

    Clears and repopulates the given map dict in place. The URL is tried
    first; on failure (or when ``offline``/``always_use_local_file`` is set)
    the local path is used, defaulting to the bundled CSV.

    ``psl_overrides.txt`` is reloaded at the same time using the same
    ``offline`` / ``always_use_local_file`` flags (with separate path/URL
    kwargs), so map entries that depend on a recent overrides entry fold
    correctly.

    Args:
        reverse_dns_map (dict): The map dict to populate (modified in place)
        always_use_local_file (bool): Always use a local map file
        local_file_path (str): Path to a local map file
        url (str): URL to a reverse DNS map
        offline (bool): Do not make online requests
        psl_overrides_path (str): Path to a local PSL overrides file
        psl_overrides_url (str): URL to a PSL overrides file
    """
    # Reload PSL overrides first so any map entry that depends on a folded
    # base domain resolves correctly against the current overrides list.
    load_psl_overrides(
        always_use_local_file=always_use_local_file,
        local_file_path=psl_overrides_path,
        url=psl_overrides_url,
        offline=offline,
    )

    if url is None:
        url = (
            "https://raw.githubusercontent.com/domainaware"
            "/parsedmarc/master/parsedmarc/"
            "resources/maps/base_reverse_dns_map.csv"
        )

    reverse_dns_map.clear()

    def load_csv(_csv_file):
        reader = csv.DictReader(_csv_file)
        for row in reader:
            key = row["base_reverse_dns"].lower().strip()
            reverse_dns_map[key] = {
                "name": row["name"].strip(),
                "type": row["type"].strip(),
            }

    csv_file = io.StringIO()

    if not (offline or always_use_local_file):
        try:
            logger.debug(
                f"Trying to fetch reverse DNS map from {redact_url_credentials(url)}..."
            )
            headers = {"User-Agent": USER_AGENT}
            response = httpx.get(
                url, headers=headers, timeout=60, follow_redirects=True
            )
            response.raise_for_status()
            csv_file.write(response.text)
            csv_file.seek(0)
            load_csv(csv_file)
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            logger.warning(
                f"Failed to fetch reverse DNS map: {_describe_http_error(e)}"
            )
        except Exception:
            logger.warning("Not a valid CSV file")
            csv_file.seek(0)
            logging.debug("Response body:")
            logger.debug(csv_file.read())

    if len(reverse_dns_map) == 0:
        logger.info("Loading included reverse DNS map...")
        path = str(
            files(parsedmarc.resources.maps).joinpath("base_reverse_dns_map.csv")
        )
        if local_file_path is not None:
            path = local_file_path
        with open(path) as csv_file:
            load_csv(csv_file)


def get_service_from_reverse_dns_base_domain(
    base_domain,
    *,
    always_use_local_file: bool = False,
    local_file_path: str | None = None,
    url: str | None = None,
    offline: bool = False,
    reverse_dns_map: ReverseDNSMap | None = None,
    psl_overrides_path: str | None = None,
    psl_overrides_url: str | None = None,
) -> ReverseDNSService:
    """
    Returns the service name of a given base domain name from reverse DNS.

    Args:
        base_domain (str): The base domain of the reverse DNS lookup
        always_use_local_file (bool): Always use a local map file
        local_file_path (str): Path to a local map file
        url (str): URL to a reverse DNS map
        offline (bool): Do not make online requests
        reverse_dns_map (dict): A reverse DNS map
        psl_overrides_path (str): Path to a local PSL overrides file
        psl_overrides_url (str): URL to a PSL overrides file

    Returns:
        dict: A dictionary containing name and type.
        If the service is unknown, the name will be
        the supplied ``base_domain`` and the type will be None
    """

    base_domain = base_domain.lower().strip()
    reverse_dns_map_value: ReverseDNSMap
    if reverse_dns_map is None:
        reverse_dns_map_value = {}
    else:
        reverse_dns_map_value = reverse_dns_map

    if len(reverse_dns_map_value) == 0:
        load_reverse_dns_map(
            reverse_dns_map_value,
            always_use_local_file=always_use_local_file,
            local_file_path=local_file_path,
            url=url,
            offline=offline,
            psl_overrides_path=psl_overrides_path,
            psl_overrides_url=psl_overrides_url,
        )

    service: ReverseDNSService
    try:
        service = reverse_dns_map_value[base_domain]
    except KeyError:
        service = {"name": base_domain, "type": None}

    return service


def get_ip_address_info(
    ip_address,
    *,
    ip_db_path: str | None = None,
    reverse_dns_map_path: str | None = None,
    always_use_local_files: bool = False,
    reverse_dns_map_url: str | None = None,
    cache: ExpiringDict | None = None,
    reverse_dns_map: ReverseDNSMap | None = None,
    offline: bool = False,
    nameservers: list[str] | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    retries: int = DEFAULT_DNS_MAX_RETRIES,
    psl_overrides_path: str | None = None,
    psl_overrides_url: str | None = None,
) -> IPAddressInfo:
    """
    Returns reverse DNS, country, ASN, and service information for the
    given IP address

    Args:
        ip_address (str): The IP address to check
        ip_db_path (str): Path to a MMDB file from IPinfo, MaxMind, or DBIP
        reverse_dns_map_path (str): Path to a reverse DNS map file
        always_use_local_files (bool): Do not download files
        reverse_dns_map_url (str): URL to the reverse DNS map file
        cache (ExpiringDict): Cache storage
        reverse_dns_map (dict): A reverse DNS map
        offline (bool): Do not make online queries for geolocation or DNS
        nameservers (list): A list of one or more nameservers to use
            (Cloudflare's public DNS resolvers by default)
        timeout (float): Sets the DNS timeout in seconds
        retries (int): Number of times to retry on timeout or other transient
            errors
        psl_overrides_path (str): Path to a local PSL overrides file
        psl_overrides_url (str): URL to a PSL overrides file

    Returns:
        dict: ``ip_address``, ``reverse_dns``, ``country``, ``base_domain``,
        ``name``, ``type``, ``asn``, ``as_name``, ``as_domain``

    """
    ip_address = ip_address.lower()
    if cache is not None:
        cached_info = cache.get(ip_address, None)
        if (
            cached_info
            and isinstance(cached_info, dict)
            and "ip_address" in cached_info
        ):
            logger.debug(f"IP address {ip_address} was found in cache")
            return cast(IPAddressInfo, cached_info)
    info: IPAddressInfo = {
        "ip_address": ip_address,
        "reverse_dns": None,
        "country": None,
        "base_domain": None,
        "name": None,
        "type": None,
        "asn": None,
        "as_name": None,
        "as_domain": None,
    }
    if offline:
        reverse_dns = None
    else:
        reverse_dns = get_reverse_dns(
            ip_address,
            nameservers=nameservers,
            timeout=timeout,
            retries=retries,
        )
    db_record = get_ip_address_db_record(ip_address, db_path=ip_db_path)
    info["country"] = db_record["country"]
    info["asn"] = db_record["asn"]
    info["as_name"] = db_record["as_name"]
    info["as_domain"] = db_record["as_domain"]
    info["reverse_dns"] = reverse_dns

    if reverse_dns is not None:
        base_domain = get_base_domain(reverse_dns)
        if base_domain is not None:
            service = get_service_from_reverse_dns_base_domain(
                base_domain,
                offline=offline,
                local_file_path=reverse_dns_map_path,
                url=reverse_dns_map_url,
                always_use_local_file=always_use_local_files,
                reverse_dns_map=reverse_dns_map,
                psl_overrides_path=psl_overrides_path,
                psl_overrides_url=psl_overrides_url,
            )
            info["base_domain"] = base_domain
            info["type"] = service["type"]
            info["name"] = service["name"]
    else:
        logger.debug(f"IP address {ip_address} reverse_dns not found")
        # Fall back to ASN data for source attribution. ``reverse_dns`` and
        # ``base_domain`` are left null so consumers can still tell an
        # ASN-derived row apart from one resolved via a real PTR.
        map_value: ReverseDNSMap = (
            reverse_dns_map if reverse_dns_map is not None else {}
        )
        if len(map_value) == 0:
            load_reverse_dns_map(
                map_value,
                always_use_local_file=always_use_local_files,
                local_file_path=reverse_dns_map_path,
                url=reverse_dns_map_url,
                offline=offline,
                psl_overrides_path=psl_overrides_path,
                psl_overrides_url=psl_overrides_url,
            )
        if info["as_domain"] and info["as_domain"] in map_value:
            service = map_value[info["as_domain"]]
            info["name"] = service["name"]
            info["type"] = service["type"]
        elif info["as_name"]:
            # ASN-domain not in the map: surface the raw AS name with no
            # classification. Better than leaving the row unattributed.
            info["name"] = info["as_name"]

    # Don't cache weak-fallback attributions — rows where we had no PTR AND
    # the ASN domain wasn't in the map, so ``name`` is just the raw ``as_name``
    # from the MMDB. ``get_reverse_dns()`` swallows every ``DNSException`` as
    # ``None``, so a transient PTR lookup failure (timeout, SERVFAIL, OSError)
    # is indistinguishable from a real no-PTR case at this point. Caching the
    # weak result would poison the 4-hour cache with a misattribution even
    # after the PTR becomes resolvable again. Re-running on the next lookup
    # is cheap and either produces a proper PTR-backed match or the same
    # (still-best-effort) ASN attribution.
    weak_fallback = (
        info["reverse_dns"] is None
        and info["type"] is None
        and info["name"] is not None
        and info["name"] == info["as_name"]
    )
    if cache is not None and not weak_fallback:
        cache[ip_address] = info
        logger.debug(f"IP address {ip_address} added to cache")

    return info


def parse_email_address(original_address: str) -> dict[str, str | None]:
    if original_address[0] == "":
        display_name = None
    else:
        display_name = original_address[0]
    address = original_address[1]
    address_parts = address.split("@")
    local = None
    domain = None
    if len(address_parts) > 1:
        local = address_parts[0].lower()
        domain = address_parts[-1].lower()

    return {
        "display_name": display_name,
        "address": address,
        "local": local,
        "domain": domain,
    }


def sanitize_for_log(value: str) -> str:
    """Escapes the non-printable characters of a sender-controlled string
    so it is safe to put in a log line or an error message.

    Every character for which ``str.isprintable()`` is false (CR, LF, tab,
    ESC, U+2028, NUL, and so on) is replaced by its ``unicode_escape``
    form, e.g. ``\\r\\n``. A sender can plant such characters in a
    header through an RFC 2047 encoded-word (``=?utf-8?q?a=0D=0Ab?=``
    decodes to a raw CR LF), and an unescaped CR/LF would let it forge
    extra log lines. The characters are escaped rather than stripped so
    the log still shows that they were present. The ASCII space, letters
    in any script, and most emoji are printable and pass through
    unchanged; non-ASCII spaces (NBSP, U+3000) and format characters such
    as the zero-width joiner are not, and are escaped.

    Args:
        value (str): The string to escape

    Returns:
        str: ``value`` with non-printable characters escaped
    """
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
        for ch in value
    )


def redact_url_credentials(value: str | list[str]) -> str | list[str]:
    """Masks the credentials in a URL or host string so it is safe to log.

    A configured URL such as ``https://user:secret@host:9200`` carries a
    password; writing it to the log (CWE-532) leaks it to the console and
    to ``log_file``. When the userinfo contains a ``:``, only the part
    after the first ``:`` is replaced (``https://user:***@host:9200``);
    when it has no ``:`` the whole userinfo is replaced
    (``https://***@host``), since a bare token is itself the secret.

    The authority is located with string methods only, so scheme-less
    values such as ``user:secret@localhost:9200`` (which ``urlsplit()``
    would misparse as scheme ``user``) are handled too.

    A password containing an unencoded ``/``, ``?``, or ``#`` is not
    allowed by RFC 3986 (the authority ends at that character, so clients
    misparse such a URL too), and it leaves the authority with no ``@``.
    When the authority has no ``@`` but one appears later in the value,
    everything from the start of the authority through the *last* ``@``
    is replaced (``https://admin:p4ss/w0rd@host:3100`` becomes
    ``https://***@host:3100``). The last ``@`` is used because the
    password may itself contain ``@``. This over-masks a URL that has no
    userinfo but has an ``@`` in its path or query:
    ``https://host/path@file`` becomes ``https://***@file``, and
    ``https://host/?redirect=https://u:p@evil`` becomes
    ``https://***@evil``. That is acceptable because the result is only
    for the log. When the authority does contain an ``@``, only its
    userinfo is masked, so credentials in a later query-string value
    (``https://a:b@host/?redirect=https://u:p@evil``) are not detected,
    and neither is the rest of a password containing both ``@`` and one
    of ``/?#`` (``https://user:p@ss/word@host`` keeps ``ss/word``).

    The value must be a single URL (or host) per string: split a
    comma-separated list first, or pass a ``list``. The authority is the
    first one found, so later entries in a comma-joined string are not
    masked.

    Never raises; input that does not contain userinfo, and input that is
    not a ``str`` or ``list``, is returned unchanged.

    Args:
        value (str | list[str]): A URL or host string, or a list of them

    Returns:
        str | list[str]: ``value`` with credentials masked. A ``list`` is
        returned as a new list; the input list is not modified.
    """
    if isinstance(value, list):
        return [
            _redact_one_url_credentials(item) if isinstance(item, str) else item
            for item in value
        ]
    if not isinstance(value, str):
        return value
    return _redact_one_url_credentials(value)


def _find_url_userinfo(value: str) -> tuple[int, int, bool] | None:
    """Locates the userinfo of one URL or host string.

    This is the lookup :func:`redact_url_credentials` masks and
    :func:`_url_secrets` extracts the secret from, shared so that the two
    cannot disagree about where the credentials are. It uses string
    methods only, so it is linear in the length of ``value`` and never
    raises.

    Args:
        value (str): A URL or host string

    Returns:
        tuple[int, int, bool] | None: ``None`` when no ``@`` follows the
        start of the authority. Otherwise ``(start, end, in_authority)``,
        where ``value[start:end]`` is the userinfo and ``value[end]`` is the
        ``@`` after it. ``in_authority`` is ``True`` when that ``@`` is the
        last one inside the authority, and ``False`` when the authority has
        no ``@`` (a ``/``, ``?`` or ``#`` in the password ends it early, as
        in ``https://admin:p4ss/w0rd@host``) and the ``@`` is the last one
        in the whole value; the password may itself contain ``@``.
    """
    # A "://" counts as the scheme separator only when nothing before it
    # could end an authority: in "user:secret@host/x?r=http://y" the "://"
    # is inside the query, and the authority starts at offset 0.
    scheme_end = value.find("://")
    if scheme_end != -1 and not any(c in value[:scheme_end] for c in "/?#@"):
        start = scheme_end + 3
    elif value.startswith("//"):
        start = 2
    else:
        start = 0
    end = len(value)
    for delimiter in "/?#":
        position = value.find(delimiter, start)
        if position != -1:
            end = min(end, position)
    at = value.rfind("@", start, end)
    if at != -1:
        return start, at, True
    at = value.rfind("@", start)
    if at != -1:
        return start, at, False
    return None


def _redact_one_url_credentials(value: str) -> str:
    """Masks the userinfo of one URL or host string; see
    :func:`redact_url_credentials`."""
    found = _find_url_userinfo(value)
    if found is None:
        return value
    start, at, in_authority = found
    if not in_authority:
        # Which "/", "?" or "#" ended the authority is unknown, so mask
        # everything through the "@" rather than guess where the user
        # name stops.
        return f"{value[:start]}***{value[at:]}"
    user, colon, _ = value[start:at].partition(":")
    masked = f"{user}:***" if colon else "***"
    return f"{value[:start]}{masked}{value[at:]}"


def _url_secrets(value: str) -> list[str]:
    """Returns the secret text in one URL or host string's userinfo.

    The secret is the userinfo after its first ``:``, or the whole userinfo
    when it has no ``:`` (a bare token is itself the secret), located by
    :func:`_find_url_userinfo`. When the secret contains an unencoded
    ``/``, ``?`` or ``#``, its text before the first of them is returned
    too: ``urlsplit()`` (and so dnspython) and httpx read that part as the
    port and quote it in their errors (``Port could not be cast to integer
    value as 'p4ss'``). Empty strings are never returned, so the result is
    safe to use as ``str.replace()`` targets. Never raises.

    Args:
        value (str): A URL or host string

    Returns:
        list[str]: The secret and, if it differs and is not empty, its
        prefix before the first ``/``, ``?`` or ``#``, longest first; an
        empty list when ``value`` has no userinfo or an empty secret.
    """
    found = _find_url_userinfo(value)
    if found is None:
        return []
    start, at, _ = found
    user, colon, password = value[start:at].partition(":")
    secret = password if colon else user
    prefix_end = len(secret)
    for delimiter in "/?#":
        position = secret.find(delimiter)
        if position != -1:
            prefix_end = min(prefix_end, position)
    return [text for text in dict.fromkeys((secret, secret[:prefix_end])) if text]


def _mask_nameserver_secrets(text: str, nameservers: list[str] | None) -> str:
    """Masks the credentials of the configured nameserver URLs in free text.

    A DNS query error (dnspython's ``LifetimeTimeout``, a DNS over HTTPS
    status error) quotes each failing nameserver URL, sometimes several
    times in different forms, and ``redact_url_credentials()`` masks only
    one URL per string. So each configured entry is replaced by its masked
    form, and each secret :func:`_url_secrets` finds in it (the password,
    and its start when a ``/``, ``?`` or ``#`` in it gets read as the port)
    is replaced by ``***`` wherever it still appears. A short secret masks
    every occurrence of that text, including ones that are not the
    password; the result is only for error messages and logs. Never
    raises.

    Args:
        text (str): The text to mask, typically ``str()`` of an exception
        nameservers (list[str] | None): The configured nameservers

    Returns:
        str: ``text`` with the nameservers' credentials masked
    """
    for entry in nameservers or []:
        text = text.replace(entry, _redact_one_url_credentials(entry))
        for secret in _url_secrets(entry):
            text = text.replace(secret, "***")
    return text


def _describe_http_error(e: httpx.HTTPError | httpx.InvalidURL) -> str:
    """Describes an httpx error for the log without leaking URL credentials.

    ``str(HTTPStatusError)`` embeds the server's reason phrase before the
    URL, so a phrase containing ``/``, ``?``, ``#`` or ``@`` defeats
    string-based redaction of the message. A status error is therefore
    rebuilt from its structured parts. Transport errors (httpx 0.28) do not
    embed the request URL, so their message is used as is. ``InvalidURL``
    (not an ``HTTPError``) is raised while httpx parses the URL, and its
    message quotes the component it rejected -- part of a password
    containing ``/``, ``?`` or ``#`` ends up as the "port" -- so it is
    replaced by a fixed message.
    """
    if isinstance(e, httpx.InvalidURL):
        return "invalid URL (details withheld because they may include credentials)"
    if isinstance(e, httpx.HTTPStatusError):
        url = redact_url_credentials(str(e.request.url))
        return f"HTTP {e.response.status_code} for url '{url}'"
    return f"{type(e).__name__}: {e}"


def get_filename_safe_string(string: str | None) -> str:
    """
    Converts a string to a string that is safe to use as a filename

    The returned string is a single path component, never a path: it
    contains no path separator (``/`` or ``\\``), no drive separator
    (``:``), and no NUL byte, so it cannot be absolute, drive-relative, or
    escape the directory it is joined to. It never ends in ``.`` or a
    space (Windows drops both when creating a file, which would make two
    distinct subjects collide on one name), and it is never ``.`` or ``..``
    (both consist only of stripped characters and collapse to ``""``). It
    is at most 100 characters *and* at most 100 bytes when UTF-8 encoded:
    filesystems limit a name component to 255 bytes (143 on eCryptfs), not
    characters, so 84 CJK characters or 63 emoji plus ``.eml`` already
    exceed the limit, and 100 bytes leaves room for a ``" (N)"``
    de-duplication suffix and an extension under every real limit. A
    multi-byte character is never split, and lone surrogates are dropped.
    It can be empty -- when the input is empty, consists only of stripped
    characters, or is truncated to a run of dots and spaces -- so callers
    that need a non-empty name must supply their own fallback (e.g.
    ``get_filename_safe_string(subject) or "sample"``). Windows reserved
    device names such as ``CON`` are not rewritten.

    Args:
        string (str | None): A string to make safe for a filename.
            ``None`` is treated as the literal string ``"None"``.

    Returns:
        str: A string safe for a filename
    """
    invalid_filename_chars = ["\\", "/", ":", '"', "*", "?", "|", "\n", "\r", "\x00"]
    if string is None:
        string = "None"
    for char in invalid_filename_chars:
        string = string.replace(char, "")

    # Truncate before stripping trailing dots and spaces, so that a name cut
    # off just after one cannot end in it. Bound both characters and UTF-8
    # bytes (GHSA-j53g-34vj-g25q); decoding with errors="ignore" drops a
    # multi-byte sequence cut in half, and encoding with errors="ignore"
    # drops lone surrogates, which cannot be encoded at all.
    string = string[:100]
    string = string.encode("utf-8", errors="ignore")[:100].decode(
        "utf-8", errors="ignore"
    )
    string = string.rstrip(". ")

    return string


def is_mbox(path: str) -> bool:
    """
    Checks if the file at the given path is an mbox mailbox file

    Args:
        path (str): Path to the file to check

    Returns:
        bool: A flag that indicates if the file is an mbox mailbox file
    """
    _is_mbox = False
    try:
        mbox = mailbox.mbox(path)
        if len(mbox.keys()) > 0:
            _is_mbox = True
    except Exception as e:
        logger.debug(f"Error checking for MBOX file: {e.__str__()}")

    return _is_mbox


def is_outlook_msg(content) -> bool:
    """
    Checks if the given content is an Outlook msg OLE/MSG file

    Args:
        content: Content to check

    Returns:
        bool: A flag that indicates if the file is an Outlook MSG file
    """
    return isinstance(content, bytes) and content.startswith(
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    )


def convert_outlook_msg(msg_bytes: bytes) -> bytes:
    """
    Uses the ``msgconvert`` Perl utility to convert an Outlook MSG file to
    standard RFC 822 format

    Args:
        msg_bytes (bytes): the content of the .msg file

    Returns:
        An RFC 822 bytes payload

    Raises:
        ValueError: The supplied bytes are not an Outlook MSG file
        EmailParserError: The ``msgconvert`` utility is not installed
    """
    if not is_outlook_msg(msg_bytes):
        raise ValueError("The supplied bytes are not an Outlook MSG file")
    orig_dir = os.getcwd()
    tmp_dir = tempfile.mkdtemp()
    os.chdir(tmp_dir)
    with open("sample.msg", "wb") as msg_file:
        msg_file.write(msg_bytes)
    try:
        subprocess.check_call(
            ["msgconvert", "sample.msg"], stdout=null_file, stderr=null_file
        )
        eml_path = "sample.eml"
        with open(eml_path, "rb") as eml_file:
            rfc822 = eml_file.read()
    except FileNotFoundError:
        raise EmailParserError(
            "Failed to convert Outlook MSG: msgconvert utility not found"
        )
    finally:
        os.chdir(orig_dir)
        shutil.rmtree(tmp_dir)

    return rfc822


def parse_email(data: bytes | str, *, strip_attachment_payloads: bool = False) -> dict:
    """
    A simplified email parser

    Args:
        data: The RFC 822 message string, or MSG binary
        strip_attachment_payloads (bool): Remove attachment payloads

    Returns:
        dict: Parsed email data

    Raises:
        mailsuite.utils.MessageLimitExceeded: The message's structure exceeds
            the limits of ``mailsuite.utils.check_message_limits``
    """

    if isinstance(data, bytes):
        if is_outlook_msg(data):
            data = convert_outlook_msg(data)
        data = data.decode("utf-8", errors="replace")
    check_message_limits(data)
    parsed_email = mailparser.parse_from_string(data)
    headers = json.loads(parsed_email.headers_json).copy()
    parsed_email = json.loads(parsed_email.mail_json).copy()
    parsed_email["headers"] = headers

    if "received" in parsed_email:
        for received in parsed_email["received"]:
            if "date_utc" in received:
                if received["date_utc"] is None:
                    del received["date_utc"]
                else:
                    received["date_utc"] = received["date_utc"].replace("T", " ")

    if "from" not in parsed_email:
        # mailparser omits "from" from mail_json when the From header is
        # present but unparseable (e.g. an empty "From:"); headers_json may
        # still carry a "From" entry, which can be an empty list — treat
        # that the same as a missing header.
        parsed_email["from"] = parsed_email["headers"].get("From") or None

    if parsed_email["from"] is not None:
        parsed_email["from"] = parse_email_address(parsed_email["from"][0])

    if "date" in parsed_email:
        parsed_email["date"] = parsed_email["date"].replace("T", " ")
    else:
        parsed_email["date"] = None
    # mailparser's mail_json names these headers with hyphens
    # ("reply-to", "delivered-to"), not underscores. Reading the
    # underscored key always missed, so every Reply-To address was
    # silently dropped. Convert under the underscored name consumers
    # expect and drop the raw hyphenated key so the body carries a
    # single representation, matching how "to"/"cc"/"bcc" are handled.
    if "reply-to" in parsed_email:
        parsed_email["reply_to"] = list(
            map(parse_email_address, parsed_email.pop("reply-to"))
        )
    else:
        parsed_email["reply_to"] = []

    if "to" in parsed_email:
        parsed_email["to"] = list(map(parse_email_address, parsed_email["to"]))
    else:
        parsed_email["to"] = []

    if "cc" in parsed_email:
        parsed_email["cc"] = list(map(parse_email_address, parsed_email["cc"]))
    else:
        parsed_email["cc"] = []

    if "bcc" in parsed_email:
        parsed_email["bcc"] = list(map(parse_email_address, parsed_email["bcc"]))
    else:
        parsed_email["bcc"] = []

    if "delivered-to" in parsed_email:
        parsed_email["delivered_to"] = list(
            map(parse_email_address, parsed_email.pop("delivered-to"))
        )

    if "attachments" not in parsed_email:
        parsed_email["attachments"] = []
    else:
        for attachment in parsed_email["attachments"]:
            if "payload" in attachment:
                payload = attachment["payload"]
                try:
                    if "content_transfer_encoding" in attachment:
                        if attachment["content_transfer_encoding"] == "base64":
                            payload = decode_base64(payload)
                        else:
                            payload = str.encode(payload)
                    attachment["sha256"] = hashlib.sha256(payload).hexdigest()
                except Exception as e:
                    logger.debug(f"Unable to decode attachment: {e.__str__()}")
        if strip_attachment_payloads:
            for attachment in parsed_email["attachments"]:
                if "payload" in attachment:
                    del attachment["payload"]

    if "subject" not in parsed_email:
        parsed_email["subject"] = None

    parsed_email["filename_safe_subject"] = get_filename_safe_string(
        parsed_email["subject"]
    )

    if "body" not in parsed_email:
        parsed_email["body"] = None

    return parsed_email
