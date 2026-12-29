"""Bounded, read-only inspection of public web pages."""

from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
import http.client
import ipaddress
import re
import socket
import ssl
from threading import BoundedSemaphore
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

from .base import common_result


MAX_REDIRECTS = 5
MAX_RESPONSE_SIZE = 2 * 1024 * 1024
TOTAL_TIMEOUT_SECONDS = 10
READ_CHUNK_SIZE = 64 * 1024
SCOPE_NOTE = (
    "This check lists where the page loads things from; it cannot see where "
    "the site's server later sends data."
)
SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
)
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
METADATA_HOSTNAMES = {
    "metadata",
    "metadata.google.internal",
    "metadata.google",
    "metadata.azure.internal",
    "metadata.aws.internal",
    "instance-data.ec2.internal",
}
METADATA_ADDRESSES = {
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("168.63.129.16"),
    ipaddress.ip_address("fd20:ce::254"),
    ipaddress.ip_address("fd00:ec2::254"),
}
OBFUSCATED_SCRIPT_PATTERN = re.compile(
    r"\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\("
    r"|\bString\s*\.\s*fromCharCode\s*\("
    r"|\bnew\s+Function\s*\("
    r"|\batob\s*\([^)]{24,}\)",
    re.IGNORECASE,
)
DNS_WORKERS = 4
_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=DNS_WORKERS, thread_name_prefix="url-dns")
_DNS_SLOTS = BoundedSemaphore(DNS_WORKERS)


class URLValidationError(ValueError):
    def __init__(self, message, metadata=None, blocked=False):
        super().__init__(message)
        self.metadata = metadata or {}
        self.blocked = blocked


class URLFetchError(Exception):
    def __init__(self, message):
        super().__init__(message)
        self.metadata = {}


def _release_dns_slot(future):
    if future.done():
        _DNS_SLOTS.release()


def _resolve_hostname(hostname, port, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not _DNS_SLOTS.acquire(blocking=False):
        raise TimeoutError("The website check exceeded its 10-second time limit.")
    try:
        future = _DNS_EXECUTOR.submit(
            socket.getaddrinfo,
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except RuntimeError:
        _DNS_SLOTS.release()
        raise
    future.add_done_callback(_release_dns_slot)
    try:
        return future.result(timeout=remaining)
    except FutureTimeoutError as exc:
        future.cancel()
        raise TimeoutError("The website check exceeded its 10-second time limit.") from exc


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, address, timeout):
        self._address = address
        super().__init__(host, port=port, timeout=timeout)

    def connect(self):
        self.sock = socket.create_connection(
            (self._address, self.port),
            self.timeout,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, timeout):
        self._address = address
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )

    def connect(self):
        sock = socket.create_connection(
            (self._address, self.port),
            self.timeout,
        )
        try:
            self.sock = self._context.wrap_socket(
                sock,
                server_hostname=self.host,
            )
        except OSError:
            sock.close()
            raise


def _apply_remaining_timeout(connection, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("The website check exceeded its 10-second time limit.")
    if connection.sock is None:
        raise OSError("The connection did not establish a socket.")
    connection.sock.settimeout(remaining)


def _result(findings, metadata, risk_level="No warning signs found"):
    return common_result(
        file_type="Website",
        metadata=metadata,
        findings=findings,
        risk_level=risk_level,
    )


def _fetch_error_result(metadata, message):
    metadata.update({
        "fetch_status": "error",
        "fetch_error": message,
    })
    return _result([], metadata, "Unable to assess")


def _blocked_address_reason(address):
    if address in METADATA_ADDRESSES:
        return "cloud metadata"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_private:
        return "private"
    if not address.is_global:
        return "non-public or reserved"
    return None


def _validated_url(url, deadline):
    if not isinstance(url, str) or not url or any(ord(char) < 32 for char in url):
        raise URLValidationError("Enter a valid URL with an http or https scheme.")
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.casefold()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("The URL contains an invalid host or port.") from exc

    if scheme not in {"http", "https"}:
        raise URLValidationError("Only http and https URLs are allowed.")
    if not hostname:
        raise URLValidationError("The URL must include a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError("URLs containing credentials are not allowed.")

    hostname = hostname.rstrip(".").casefold()
    if (
        hostname in METADATA_HOSTNAMES
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
    ):
        raise URLValidationError(
            "Blocked: this address points to your own computer or network",
            blocked=True,
        )

    try:
        literal = ipaddress.ip_address(hostname)
        resolve_hostname = str(literal)
        addresses = [resolve_hostname]
    except ValueError:
        try:
            resolve_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise URLValidationError("The URL hostname is invalid.") from exc
        try:
            records = _resolve_hostname(
                resolve_hostname,
                port if port is not None else (443 if scheme == "https" else 80),
                deadline,
            )
        except socket.gaierror as exc:
            raise URLFetchError("The URL hostname could not be resolved.") from exc
        addresses = []
        for record in records:
            address = record[4][0].split("%", 1)[0]
            if address not in addresses:
                addresses.append(address)

    if not addresses:
        raise URLFetchError("The URL hostname did not resolve to an address.")
    for address_text in addresses:
        try:
            address = ipaddress.ip_address(address_text)
        except ValueError as exc:
            raise URLValidationError("The URL resolved to an invalid IP address.") from exc
        blocked_reason = _blocked_address_reason(address)
        if blocked_reason:
            raise URLValidationError(
                "Blocked: this address points to your own computer or network",
                blocked=True,
            )

    display_host = f"[{resolve_hostname}]" if ":" in resolve_hostname else resolve_hostname
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    default_port = 443 if scheme == "https" else 80
    netloc = display_host if effective_port == default_port else f"{display_host}:{effective_port}"
    normalized = urlunsplit((
        scheme,
        netloc,
        parsed.path or "/",
        parsed.query,
        "",
    ))
    return urlsplit(normalized), addresses


def _request_once(parsed, addresses, deadline):
    hostname = parsed.hostname
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    host_header = f"[{hostname}]" if ":" in hostname else hostname
    if port != (443 if parsed.scheme == "https" else 80):
        host_header = f"{host_header}:{port}"
    target = parsed.path or "/"
    if parsed.query:
        target += f"?{parsed.query}"
    headers = {
        "Host": host_header,
        "User-Agent": "MetadataAnalyzer/1.0",
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Encoding": "identity",
    }

    last_error = None
    certificate_error = None
    for address in addresses:
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise TimeoutError("The website check exceeded its 10-second time limit.")
        if parsed.scheme == "https":
            connection = _PinnedHTTPSConnection(hostname, port, address, timeout)
        else:
            connection = _PinnedHTTPConnection(hostname, port, address, timeout)
        try:
            connection.connect()
            _apply_remaining_timeout(connection, deadline)
            connection.putrequest(
                "GET",
                target,
                skip_host=True,
                skip_accept_encoding=True,
            )
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.endheaders()
            _apply_remaining_timeout(connection, deadline)
            return connection.getresponse(), connection
        except ssl.SSLCertVerificationError as exc:
            connection.close()
            certificate_error = exc
            continue
        except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
            connection.close()
            last_error = exc
    if certificate_error is not None:
        raise certificate_error
    if last_error is not None:
        raise last_error
    raise OSError("No validated address was available for the connection.")


def _read_response(response, connection, deadline):
    content_length = response.getheader("Content-Length")
    if content_length is not None:
        try:
            content_length = int(content_length)
            if content_length < 0:
                content_length = None
            elif content_length > MAX_RESPONSE_SIZE:
                return b"", True
        except ValueError:
            content_length = None

    body = bytearray()
    while len(body) < MAX_RESPONSE_SIZE:
        if getattr(response, "isclosed", lambda: False)():
            return bytes(body), False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("The website check exceeded its 10-second time limit.")
        response_socket = connection.sock
        if response_socket is None:
            response_file = getattr(response, "fp", None)
            raw_stream = getattr(response_file, "raw", None)
            response_socket = getattr(raw_stream, "_sock", None)
        if response_socket is None:
            raise OSError("The response socket is unavailable for timeout enforcement.")
        response_socket.settimeout(remaining)
        read_limit = content_length if content_length is not None else MAX_RESPONSE_SIZE
        if len(body) >= read_limit:
            return bytes(body), content_length is None
        chunk_size = min(READ_CHUNK_SIZE, read_limit - len(body))
        chunk = response.read1(chunk_size)
        if not chunk:
            return bytes(body), False
        body.extend(chunk)
    return bytes(body), content_length is None


def _close_response(response, connection):
    response.close()
    connection.close()


def _fetch_url(url):
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    requested_url = url
    current_url = url
    redirects = 0
    set_cookie_headers = []

    while True:
        try:
            parsed, addresses = _validated_url(current_url, deadline)
        except (URLValidationError, URLFetchError) as exc:
            exc.metadata.update({
                "requested_url": requested_url,
                "final_url": current_url,
                "redirect_count": redirects,
            })
            raise

        current_url = parsed.geturl()
        response, connection = _request_once(parsed, addresses, deadline)
        try:
            response_headers = response.getheaders()
            set_cookie_headers.extend(
                (name, value)
                for name, value in response_headers
                if name.casefold() == "set-cookie"
            )
            location = response.getheader("Location")
            if response.status in REDIRECT_STATUSES and location:
                if redirects >= MAX_REDIRECTS:
                    return {
                        "requested_url": requested_url,
                        "final_url": current_url,
                        "redirect_count": redirects,
                        "status_code": response.status,
                        "https": parsed.scheme == "https",
                        "certificate_valid": True if parsed.scheme == "https" else None,
                        "headers": response_headers,
                        "set_cookie_headers": set_cookie_headers,
                        "body": b"",
                        "response_too_large": False,
                        "redirect_limit_reached": True,
                    }
                current_url = urljoin(current_url, location)
                redirects += 1
                continue

            body, response_too_large = _read_response(response, connection, deadline)
            return {
                "requested_url": requested_url,
                "final_url": current_url,
                "redirect_count": redirects,
                "status_code": response.status,
                "https": parsed.scheme == "https",
                "certificate_valid": True if parsed.scheme == "https" else None,
                "headers": response_headers,
                "set_cookie_headers": set_cookie_headers,
                "body": body,
                "response_too_large": response_too_large,
                "redirect_limit_reached": False,
            }
        finally:
            _close_response(response, connection)


def _parse_cookies(headers):
    cookies = []
    for name, value in headers:
        if name.casefold() != "set-cookie":
            continue
        parts = value.split(";")
        cookie_name = parts[0].partition("=")[0].strip()
        if not cookie_name:
            continue
        attributes = {}
        for part in parts[1:]:
            key, separator, attribute_value = part.strip().partition("=")
            attributes[key.casefold()] = attribute_value.strip() if separator else True
        cookies.append({
            "name": cookie_name,
            "secure": "secure" in attributes,
            "httponly": "httponly" in attributes,
            "samesite": attributes.get("samesite"),
        })
    return cookies


def _is_hidden_iframe(attributes):
    if "hidden" in attributes or attributes.get("aria-hidden", "").casefold() == "true":
        return True
    style = re.sub(r"\s+", "", attributes.get("style", "")).casefold()
    if "display:none" in style or "visibility:hidden" in style:
        return True
    return attributes.get("width") == "0" or attributes.get("height") == "0"


class _PageParser(HTMLParser):
    def __init__(self, page_url, page_hostname, is_https):
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.page_hostname = page_hostname
        self.is_https = is_https
        self.base_url = page_url
        self._base_seen = False
        self.title = []
        self.description = None
        self.canonical = None
        self.robots = None
        self.open_graph = {}
        self.resources = {}
        self.findings = []
        self._in_title = False
        self._in_script = False
        self._script_has_src = False
        self._script_content = []

    def _add_resource(self, kind, url):
        absolute = urljoin(self.base_url, url.strip())
        parsed = urlsplit(absolute)
        if not parsed.hostname:
            return
        host = parsed.hostname.casefold().rstrip(".")
        if host == self.page_hostname:
            return
        entry = self.resources.setdefault(host, set())
        entry.add(kind)

    def handle_starttag(self, tag, attrs):
        attributes = {
            key.casefold(): value or ""
            for key, value in attrs
            if key
        }
        tag = tag.casefold()
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            name = attributes.get("name", "").casefold()
            property_name = attributes.get("property", "").casefold()
            content = attributes.get("content", "")
            if name == "description" and self.description is None:
                self.description = content
            elif name == "robots" and self.robots is None:
                self.robots = content
            if property_name.startswith("og:"):
                self.open_graph[property_name] = content
        elif tag == "base":
            href = attributes.get("href", "")
            if href and not self._base_seen:
                self.base_url = urljoin(self.page_url, href)
                self._base_seen = True
        elif tag == "link":
            rel_values = attributes.get("rel", "").casefold().split()
            href = attributes.get("href", "")
            if "canonical" in rel_values and self.canonical is None:
                self.canonical = urljoin(self.base_url, href)
            if "stylesheet" in rel_values:
                self._add_resource("stylesheet", href)
        elif tag == "script":
            source = attributes.get("src", "")
            if source:
                self._add_resource("script", source)
            self._in_script = True
            self._script_has_src = bool(source)
            self._script_content = []
        elif tag == "img":
            if attributes.get("src"):
                self._add_resource("image", attributes["src"])
            if attributes.get("srcset"):
                for candidate in attributes["srcset"].split(","):
                    source = candidate.strip().split()
                    if source:
                        self._add_resource("image", source[0])
        elif tag == "source" and attributes.get("srcset"):
            for candidate in attributes["srcset"].split(","):
                source = candidate.strip().split()
                if source:
                    self._add_resource("image", source[0])
        elif tag == "video" and attributes.get("poster"):
            self._add_resource("image", attributes["poster"])
        elif tag == "input" and attributes.get("type", "").casefold() == "image":
            self._add_resource("image", attributes.get("src", ""))
        elif tag == "iframe":
            if attributes.get("src"):
                self._add_resource("iframe", attributes["src"])
            if _is_hidden_iframe(attributes):
                self.findings.append({
                    "severity": "Medium",
                    "explanation": "The page contains a hidden iframe.",
                })
        elif tag == "form":
            action = attributes.get("action", "")
            method = attributes.get("method", "get").casefold()
            absolute_action = urljoin(self.base_url, action)
            action_parts = urlsplit(absolute_action)
            self._add_resource("form_action", action)
            if method == "post":
                if action_parts.hostname and action_parts.hostname.casefold() != self.page_hostname:
                    self.findings.append({
                        "severity": "High",
                        "explanation": "A form posts data to a different domain.",
                    })
                if action_parts.scheme.casefold() == "http":
                    self.findings.append({
                        "severity": "High",
                        "explanation": "A form posts data over plain HTTP.",
                    })
        elif tag == "input" and attributes.get("type", "").casefold() == "password":
            if not self.is_https:
                self.findings.append({
                    "severity": "High",
                    "explanation": "The page collects a password without HTTPS.",
                })

    def handle_endtag(self, tag):
        tag = tag.casefold()
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_script:
            if not self._script_has_src and OBFUSCATED_SCRIPT_PATTERN.search(
                "".join(self._script_content)
            ):
                self.findings.append({
                    "severity": "High",
                    "explanation": "The page contains an obfuscated inline script.",
                })
            self._in_script = False
            self._script_has_src = False
            self._script_content = []

    def handle_data(self, data):
        if self._in_title:
            self.title.append(data)
        if self._in_script and not self._script_has_src:
            self._script_content.append(data)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)


def analyze_url(url):
    requested_scheme = url.split(":", 1)[0].casefold() if isinstance(url, str) else ""
    metadata = {
        "requested_url": url,
        "scope_note": SCOPE_NOTE,
        "https": requested_scheme == "https",
        "certificate_valid": None,
    }
    try:
        fetched = _fetch_url(url)
    except URLValidationError as exc:
        metadata.update(exc.metadata)
        final_url = exc.metadata.get("final_url", url)
        if isinstance(final_url, str):
            metadata["https"] = final_url.split(":", 1)[0].casefold() == "https"
        metadata["fetch_status"] = "blocked" if exc.blocked else "error"
        findings = [{
            "severity": "Low",
            "explanation": str(exc),
        }]
        return _result(findings, metadata, "Unable to assess")
    except URLFetchError as exc:
        metadata.update(exc.metadata)
        return _fetch_error_result(metadata, str(exc))
    except ssl.SSLCertVerificationError:
        metadata.update({
            "https": True,
            "certificate_valid": False,
            "fetch_status": "error",
            "fetch_error": "HTTPS certificate verification failed.",
        })
        return _result([{
            "severity": "High",
            "explanation": "The HTTPS certificate could not be verified; the page was not fetched.",
        }], metadata, "Unable to assess")
    except TimeoutError:
        return _fetch_error_result(
            metadata,
            "The website check exceeded its 10-second time limit.",
        )
    except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
        return _fetch_error_result(
            metadata,
            f"The website could not be fetched ({exc.__class__.__name__}).",
        )

    metadata.update({
        "requested_url": fetched["requested_url"],
        "final_url": fetched["final_url"],
        "redirect_count": fetched["redirect_count"],
        "status_code": fetched["status_code"],
        "fetch_status": "success",
        "https": fetched["https"],
        "certificate_valid": fetched["certificate_valid"],
        "cookies": _parse_cookies(fetched["set_cookie_headers"]),
    })

    headers = {
        name.casefold(): value
        for name, value in fetched["headers"]
    }
    missing_headers = [
        header for header in SECURITY_HEADERS
        if header.casefold() not in headers
    ]
    metadata["missing_security_headers"] = missing_headers
    findings = [{
        "severity": "Low",
        "explanation": f"The response is missing the {header} security header.",
    } for header in missing_headers]

    if fetched["redirect_limit_reached"]:
        findings.append({
            "severity": "Low",
            "explanation": f"The page exceeded the limit of {MAX_REDIRECTS} redirects.",
        })
        return _result(findings, metadata, "Unable to assess")
    if fetched["response_too_large"]:
        findings.append({
            "severity": "Low",
            "explanation": (
                "The response exceeded or reached the 2 MiB size limit; "
                "only a bounded portion was read."
            ),
        })
        return _result(findings, metadata, "Unable to assess")

    content_encoding = headers.get("content-encoding", "").casefold()
    if content_encoding not in {"", "identity"}:
        findings.append({
            "severity": "Low",
            "explanation": "The response used an unsupported content encoding and was not parsed.",
        })
        return _result(findings, metadata, "Unable to assess")

    page_hostname = urlsplit(fetched["final_url"]).hostname.casefold().rstrip(".")
    parser = _PageParser(
        fetched["final_url"],
        page_hostname,
        fetched["https"],
    )
    content_type = headers.get("content-type", "")
    charset_match = re.search(r"charset\s*=\s*[\"']?([^;\"'\s]+)", content_type, re.I)
    encoding = charset_match.group(1) if charset_match else "utf-8"
    try:
        page_text = fetched["body"].decode(encoding, "replace")
    except LookupError:
        page_text = fetched["body"].decode("utf-8", "replace")
    parser.feed(page_text)
    parser.close()
    robots = parser.robots or headers.get("x-robots-tag")

    metadata.update({
        "title": "".join(parser.title).strip() or None,
        "description": parser.description,
        "canonical": parser.canonical,
        "robots": robots,
        "open_graph": parser.open_graph,
        "external_domains": [
            {
                "domain": domain,
                "uses": sorted(uses),
                "third_party": domain != page_hostname,
            }
            for domain, uses in sorted(parser.resources.items())
        ],
        "third_party_definition": "A hostname different from the page's final hostname.",
    })
    findings.extend(parser.findings)
    return _result(findings, metadata)
