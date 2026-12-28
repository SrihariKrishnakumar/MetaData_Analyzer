from collections import deque
import ipaddress
import socket
import ssl
import time
from io import BytesIO
from urllib.parse import urlsplit

import pytest

from app.analyzers import url as url_analyzer


PUBLIC_ADDRESS = "93.184.216.34"
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
]


class MockResponse:
    def __init__(self, status=200, headers=None, body=b""):
        self.status = status
        self.headers = headers or []
        self.body = body

    def getheader(self, name):
        matching = [
            value for key, value in self.headers
            if key.casefold() == name.casefold()
        ]
        return matching[-1] if matching else None

    def getheaders(self):
        return list(self.headers)

    def read1(self, size):
        chunk, self.body = self.body[:size], self.body[size:]
        return chunk

    def close(self):
        pass


class MockConnection:
    class Socket:
        def settimeout(self, _timeout):
            pass

    sock = Socket()

    def close(self):
        pass


def install_resolver(monkeypatch, addresses=None):
    resolved_hosts = []
    addresses = addresses or {}

    def getaddrinfo(host, port, type):
        resolved_hosts.append(host)
        results = []
        for address in addresses.get(host, [PUBLIC_ADDRESS]):
            family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
            results.append((family, type, 6, "", (address, port)))
        return results

    monkeypatch.setattr(url_analyzer.socket, "getaddrinfo", getaddrinfo)
    return resolved_hosts


def install_responses(monkeypatch, responses):
    pending = deque(responses)
    requested_urls = []

    def request_once(parsed, addresses, _deadline):
        requested_urls.append(parsed.geturl())
        assert addresses
        return pending.popleft(), MockConnection()

    monkeypatch.setattr(url_analyzer, "_request_once", request_once)
    return requested_urls


def explanations(result):
    return [finding["explanation"] for finding in result["findings"]]


def complete_security_headers():
    return [(header, "test-value") for header in SECURITY_HEADERS]


def test_reports_page_metadata_headers_cookies_and_security_findings(monkeypatch):
    html = b"""<!doctype html>
    <title>Example page</title>
    <meta name="description" content="A sample page">
    <meta name="robots" content="noindex">
    <meta property="og:title" content="Social title">
    <link rel="canonical" href="https://site.example/page">
    <link rel="stylesheet" href="https://styles.example.net/site.css">
    <script src="https://scripts.example.net/app.js"></script>
    <script>eval(atob("THIS_IS_A_LONG_HARMLESS_TEST_STRING"))</script>
    <img src="https://images.example.net/picture.png">
    <iframe src="https://frames.example.net/frame" hidden></iframe>
    <form method="post" action="http://collector.example.org/send">
      <input type="password">
    </form>
    """
    headers = [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Set-Cookie", "session=secret; Secure; HttpOnly; SameSite=Lax"),
        ("Set-Cookie", "preference=value; SameSite=Strict"),
    ]
    install_resolver(monkeypatch)
    install_responses(monkeypatch, [MockResponse(headers=headers, body=html)])

    result = url_analyzer.analyze_url("http://site.example/")
    metadata = result["metadata"]
    findings = explanations(result)

    assert metadata["title"] == "Example page"
    assert metadata["description"] == "A sample page"
    assert metadata["canonical"] == "https://site.example/page"
    assert metadata["robots"] == "noindex"
    assert metadata["open_graph"] == {"og:title": "Social title"}
    assert metadata["https"] is False
    assert metadata["certificate_valid"] is None
    assert metadata["missing_security_headers"] == SECURITY_HEADERS
    assert metadata["cookies"] == [
        {"name": "session", "secure": True, "httponly": True, "samesite": "Lax"},
        {"name": "preference", "secure": False, "httponly": False, "samesite": "Strict"},
    ]
    assert "secret" not in str(metadata["cookies"])

    domains = {entry["domain"]: entry for entry in metadata["external_domains"]}
    assert domains["scripts.example.net"]["uses"] == ["script"]
    assert domains["images.example.net"]["uses"] == ["image"]
    assert domains["frames.example.net"]["uses"] == ["iframe"]
    assert domains["styles.example.net"]["uses"] == ["stylesheet"]
    assert domains["collector.example.org"]["uses"] == ["form_action"]
    assert all(entry["third_party"] for entry in domains.values())

    assert len(metadata["missing_security_headers"]) == 5
    assert all(
        any(f"missing the {header} security header" in finding for finding in findings)
        for header in SECURITY_HEADERS
    )
    assert any("different domain" in item for item in findings)
    assert any("plain HTTP" in item for item in findings)
    assert any("password without HTTPS" in item for item in findings)
    assert any("hidden iframe" in item for item in findings)
    assert any("obfuscated inline script" in item for item in findings)
    assert "cannot see where the site's server later sends data" in metadata["scope_note"]


def test_resolves_relative_resources_against_the_base_element(monkeypatch):
    html = b"""<base href="https://assets.example.net/root/">
    <script src="scripts/app.js"></script>
    <link rel="stylesheet" href="css/site.css">
    <img src="images/main.png">
    <picture><source srcset="images/alternate.png 2x"></picture>
    """
    install_resolver(monkeypatch)
    install_responses(monkeypatch, [
        MockResponse(
            headers=[
                ("Content-Type", "text/html"),
                *complete_security_headers(),
            ],
            body=html,
        ),
    ])

    result = url_analyzer.analyze_url("https://site.example/")

    assert result["risk_level"] == "No warning signs found"
    assert result["metadata"]["external_domains"] == [{
        "domain": "assets.example.net",
        "uses": ["image", "script", "stylesheet"],
        "third_party": True,
    }]


@pytest.mark.parametrize(
    "address",
    [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.1.5",
        "100.100.100.200",
        "fc00::1",
        "::1",
        "fe80::1",
    ],
)
def test_refuses_blocked_resolved_addresses(monkeypatch, address):
    install_resolver(monkeypatch, {"blocked.example": [address]})

    def fail_if_requested(*_args, **_kwargs):
        raise AssertionError("A request was sent to a blocked address.")

    monkeypatch.setattr(url_analyzer, "_request_once", fail_if_requested)
    result = url_analyzer.analyze_url("http://blocked.example/")

    assert result["risk_level"] == "Unable to assess"
    assert explanations(result)[0] == (
        "Blocked: this address points to your own computer or network"
    )
    assert result["metadata"]["scope_note"]


def test_refuses_metadata_hostname_without_resolving(monkeypatch):
    def fail_if_resolved(*_args, **_kwargs):
        raise AssertionError("A blocked metadata hostname was resolved.")

    monkeypatch.setattr(url_analyzer.socket, "getaddrinfo", fail_if_resolved)
    result = url_analyzer.analyze_url("http://metadata.google.internal/")

    assert result["risk_level"] == "Unable to assess"
    assert explanations(result)[0] == (
        "Blocked: this address points to your own computer or network"
    )


def test_rejects_non_http_scheme_before_resolving(monkeypatch):
    def fail_if_resolved(*_args, **_kwargs):
        raise AssertionError("A non-HTTP URL was resolved.")

    monkeypatch.setattr(url_analyzer.socket, "getaddrinfo", fail_if_resolved)
    result = url_analyzer.analyze_url("file:///etc/passwd")

    assert result["risk_level"] == "Unable to assess"
    assert "Only http and https" in explanations(result)[0]


def test_rejects_url_credentials_before_resolving(monkeypatch):
    def fail_if_resolved(*_args, **_kwargs):
        raise AssertionError("A credential-bearing URL was resolved.")

    monkeypatch.setattr(url_analyzer.socket, "getaddrinfo", fail_if_resolved)
    result = url_analyzer.analyze_url("https://user:password@site.example/")

    assert result["risk_level"] == "Unable to assess"
    assert "credentials are not allowed" in explanations(result)[0]


def test_dns_resolution_is_bounded_by_the_total_deadline(monkeypatch):
    monkeypatch.setattr(url_analyzer, "TOTAL_TIMEOUT_SECONDS", 0.01)

    def slow_resolver(*_args, **_kwargs):
        time.sleep(0.05)
        return []

    monkeypatch.setattr(url_analyzer.socket, "getaddrinfo", slow_resolver)
    result = url_analyzer.analyze_url("http://slow.example/")

    assert result["risk_level"] == "Unable to assess"
    assert result["metadata"]["fetch_status"] == "error"
    assert "10-second time limit" in result["metadata"]["fetch_error"]


def test_refuses_hostname_with_mixed_public_and_private_addresses(monkeypatch):
    install_resolver(
        monkeypatch,
        {"mixed.example": [PUBLIC_ADDRESS, "192.168.1.1"]},
    )

    def fail_if_requested(*_args, **_kwargs):
        raise AssertionError("A request was sent to a mixed public/private hostname.")

    monkeypatch.setattr(url_analyzer, "_request_once", fail_if_requested)
    result = url_analyzer.analyze_url("http://mixed.example/")

    assert result["risk_level"] == "Unable to assess"
    assert explanations(result)[0] == (
        "Blocked: this address points to your own computer or network"
    )


def test_validates_redirect_destination_before_requesting_it(monkeypatch):
    resolved = install_resolver(
        monkeypatch,
        {"public.example": [PUBLIC_ADDRESS], "private.example": ["10.0.0.5"]},
    )
    requests = install_responses(monkeypatch, [
        MockResponse(status=302, headers=[("Location", "http://private.example/")]),
    ])

    result = url_analyzer.analyze_url("http://public.example/")

    assert len(requests) == 1
    assert resolved == ["public.example", "private.example"]
    assert "private.example" in result["metadata"]["final_url"]
    assert explanations(result)[0] == (
        "Blocked: this address points to your own computer or network"
    )
    assert result["risk_level"] == "Unable to assess"


def test_follows_no_more_than_five_redirects(monkeypatch):
    install_resolver(monkeypatch)
    responses = [
        MockResponse(status=302, headers=[("Location", f"/step/{index + 1}")])
        for index in range(6)
    ]
    requests = install_responses(monkeypatch, responses)

    result = url_analyzer.analyze_url("http://site.example/")

    assert len(requests) == 6
    assert result["metadata"]["redirect_count"] == 5
    assert any("limit of 5 redirects" in item for item in explanations(result))


def test_redirects_to_public_url_are_resolved_and_checked_again(monkeypatch):
    resolved = install_resolver(monkeypatch)
    requests = install_responses(monkeypatch, [
        MockResponse(status=302, headers=[
            ("Location", "https://cdn.example/page"),
            ("Set-Cookie", "redirect-id=hidden; HttpOnly"),
        ]),
        MockResponse(
            headers=[
                ("Content-Type", "text/html"),
                ("Set-Cookie", "page-id=visible; Secure; SameSite=Lax"),
                *complete_security_headers(),
            ],
            body=b"<title>Final</title>",
        ),
    ])

    result = url_analyzer.analyze_url("http://site.example/")

    assert len(requests) == 2
    assert resolved == ["site.example", "cdn.example"]
    assert result["metadata"]["redirect_count"] == 1
    assert result["metadata"]["https"] is True
    assert result["metadata"]["certificate_valid"] is True
    assert result["metadata"]["title"] == "Final"
    assert result["metadata"]["cookies"] == [
        {"name": "redirect-id", "secure": False, "httponly": True, "samesite": None},
        {"name": "page-id", "secure": True, "httponly": False, "samesite": "Lax"},
    ]


def test_reports_invalid_certificate(monkeypatch):
    install_resolver(monkeypatch)

    def invalid_certificate(*_args, **_kwargs):
        raise ssl.SSLCertVerificationError("certificate verify failed")

    monkeypatch.setattr(url_analyzer, "_request_once", invalid_certificate)
    result = url_analyzer.analyze_url("https://site.example/")

    assert result["metadata"]["https"] is True
    assert result["metadata"]["certificate_valid"] is False
    assert result["risk_level"] == "Unable to assess"
    assert any("certificate could not be verified" in item for item in explanations(result))


def test_missing_security_headers_are_low_advice_not_suspicious(monkeypatch):
    install_resolver(monkeypatch)
    install_responses(monkeypatch, [
        MockResponse(
            headers=[("Content-Type", "text/html; charset=utf-8")],
            body=b"<title>Clean page</title>",
        ),
    ])

    result = url_analyzer.analyze_url("https://site.example/")

    assert result["risk_level"] == "No warning signs found"
    assert len(result["findings"]) == len(SECURITY_HEADERS)
    assert {finding["severity"] for finding in result["findings"]} == {"Low"}


def test_verified_fetch_failure_is_not_reported_as_suspicious(monkeypatch):
    install_resolver(monkeypatch)

    def cannot_connect(*_args, **_kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr(url_analyzer, "_request_once", cannot_connect)
    result = url_analyzer.analyze_url("https://site.example/")

    assert result["risk_level"] == "Unable to assess"
    assert result["findings"] == []
    assert result["metadata"]["fetch_status"] == "error"
    assert "OSError" in result["metadata"]["fetch_error"]


def test_dns_failure_is_reported_as_unable_to_assess(monkeypatch):
    def dns_failure(*_args, **_kwargs):
        raise socket.gaierror("name lookup failed")

    monkeypatch.setattr(url_analyzer.socket, "getaddrinfo", dns_failure)
    result = url_analyzer.analyze_url("https://missing.example/")

    assert result["risk_level"] == "Unable to assess"
    assert result["metadata"]["fetch_status"] == "error"
    assert "could not be resolved" in result["metadata"]["fetch_error"]


def test_pinned_tls_uses_hostname_for_sni_and_keeps_verification(monkeypatch):
    real_context = ssl.create_default_context()
    seen = {}

    class FakeContext:
        check_hostname = real_context.check_hostname
        verify_mode = real_context.verify_mode

        def wrap_socket(self, sock, server_hostname):
            seen["server_hostname"] = server_hostname
            return sock

    class FakeSocket:
        def close(self):
            pass

    monkeypatch.setattr(url_analyzer.ssl, "create_default_context", FakeContext)
    monkeypatch.setattr(
        url_analyzer.socket,
        "create_connection",
        lambda address, _timeout: seen.update({"address": address}) or FakeSocket(),
    )

    connection = url_analyzer._PinnedHTTPSConnection(
        "origin.example",
        443,
        PUBLIC_ADDRESS,
        5,
    )
    connection.connect()

    assert seen["address"] == (PUBLIC_ADDRESS, 443)
    assert seen["server_hostname"] == "origin.example"
    assert connection.host == "origin.example"
    assert connection._context.check_hostname is True
    assert connection._context.verify_mode == ssl.CERT_REQUIRED


def test_retries_other_validated_addresses_after_certificate_failure(monkeypatch):
    addresses = ["93.184.216.34", "1.1.1.1"]
    attempted = []
    sent_headers = {}

    class FakeTLSConnection:
        def __init__(self, host, _port, address, _timeout):
            assert host == "origin.example"
            self.address = address
            self.sock = MockConnection.Socket()

        def connect(self):
            attempted.append(self.address)
            if self.address == addresses[0]:
                raise ssl.SSLCertVerificationError("temporary chain failure")

        def putrequest(self, method, _target, **_kwargs):
            assert method == "GET"

        def putheader(self, name, value):
            sent_headers[name] = value

        def endheaders(self):
            pass

        def getresponse(self):
            return MockResponse(
                headers=[
                    ("Content-Type", "text/html"),
                    *complete_security_headers(),
                ],
                body=b"<title>Fetched</title>",
            )

        def close(self):
            pass

    monkeypatch.setattr(url_analyzer, "_PinnedHTTPSConnection", FakeTLSConnection)
    response, connection = url_analyzer._request_once(
        urlsplit("https://origin.example/"),
        addresses,
        time.monotonic() + 5,
    )

    assert attempted == addresses
    assert sent_headers["Host"] == "origin.example"
    assert response.status == 200
    connection.close()


def test_trailing_dot_is_removed_from_host_and_request_header(monkeypatch):
    resolved = install_resolver(monkeypatch, {"site.example": [PUBLIC_ADDRESS]})
    requests = install_responses(monkeypatch, [
        MockResponse(
            headers=[
                ("Content-Type", "text/html"),
                *complete_security_headers(),
            ],
        ),
    ])

    result = url_analyzer.analyze_url("https://site.example./")

    assert resolved == ["site.example"]
    assert requests == ["https://site.example/"]
    assert result["metadata"]["final_url"] == "https://site.example/"


def test_stops_reading_response_larger_than_two_megabytes(monkeypatch):
    install_resolver(monkeypatch)
    response = MockResponse(headers=[("Content-Length", str(2 * 1024 * 1024 + 1))])
    install_responses(monkeypatch, [response])

    def fail_if_body_is_read(_size):
        raise AssertionError("Response body was read despite an oversized Content-Length.")

    response.read1 = fail_if_body_is_read
    result = url_analyzer.analyze_url("http://site.example/")

    assert any("2 MiB size limit" in item for item in explanations(result))


def test_closed_http_connection_can_finish_reading_detached_response():
    class ResponseSocket:
        def settimeout(self, _timeout):
            pass

    class ResponseFile:
        class RawStream:
            _sock = ResponseSocket()

        raw = RawStream()

    class DetachedResponse:
        fp = ResponseFile()

        def __init__(self):
            self.finished = False

        def getheader(self, _name):
            return None

        def isclosed(self):
            return self.finished

        def read1(self, _size):
            if self.finished:
                return b""
            self.finished = True
            return b"body"

    class DetachedConnection:
        sock = None

    body, too_large = url_analyzer._read_response(
        DetachedResponse(),
        DetachedConnection(),
        time.monotonic() + 1,
    )

    assert body == b"body"
    assert too_large is False


def test_streaming_response_never_reads_past_two_megabytes(monkeypatch):
    install_resolver(monkeypatch)
    response = MockResponse(body=b"x" * (2 * 1024 * 1024 + 1))
    install_responses(monkeypatch, [response])

    result = url_analyzer.analyze_url("http://site.example/")

    assert len(response.body) == 1
    assert any("2 MiB size limit" in item for item in explanations(result))


def test_outbound_requests_never_send_cookies_or_credentials(monkeypatch):
    install_resolver(monkeypatch)
    response = MockResponse(headers=[
        ("Content-Type", "text/html"),
        *complete_security_headers(),
    ])
    sent_headers = {}

    class CapturingSocket:
        def settimeout(self, _timeout):
            pass

    class CapturingConnection:

        def __init__(self, *_args, **_kwargs):
            self.sock = CapturingSocket()

        def connect(self):
            pass

        def putrequest(self, method, target, **_kwargs):
            assert method == "GET"

        def putheader(self, name, value):
            sent_headers[name] = value

        def endheaders(self):
            pass

        def getresponse(self):
            return response

        def close(self):
            pass

    monkeypatch.setattr(url_analyzer, "_PinnedHTTPConnection", CapturingConnection)
    result = url_analyzer.analyze_url("http://site.example/")

    assert result["metadata"]["status_code"] == 200
    assert "cookie" not in {key.casefold() for key in sent_headers}
    assert "authorization" not in {key.casefold() for key in sent_headers}
    assert "proxy-authorization" not in {key.casefold() for key in sent_headers}


def test_pinned_http_connection_uses_validated_address_and_parses_response(monkeypatch):
    install_resolver(monkeypatch)

    class WireSocket:
        def __init__(self):
            self.input = BytesIO(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: 21\r\n"
                b"Content-Type: text/html\r\n"
                b"Strict-Transport-Security: max-age=1\r\n"
                b"Content-Security-Policy: default-src 'self'\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
                b"X-Frame-Options: DENY\r\n"
                b"Referrer-Policy: no-referrer\r\n"
                b"\r\n"
                b"<title>Parsed</title>"
            )
            self.output = bytearray()

        def settimeout(self, _timeout):
            pass

        def sendall(self, data):
            self.output.extend(data)

        def makefile(self, _mode):
            return self.input

        def close(self):
            pass

    wire_socket = WireSocket()
    connect_calls = []

    def connect(address, timeout):
        connect_calls.append((address, timeout))
        return wire_socket

    monkeypatch.setattr(url_analyzer.socket, "create_connection", connect)
    result = url_analyzer.analyze_url("http://site.example/path")

    assert connect_calls[0][0] == (PUBLIC_ADDRESS, 80)
    assert result["metadata"]["title"] == "Parsed"
    request = bytes(wire_socket.output).lower()
    assert b"cookie:" not in request
    assert b"authorization:" not in request
    assert b"proxy-authorization:" not in request
