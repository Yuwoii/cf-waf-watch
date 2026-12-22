import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cf_waf_watch import transport
from cf_waf_watch.transport import ResponseTooLarge, TransportError, post_json


@pytest.fixture
def server():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            self.server.seen.append((self.path, dict(self.headers), body))
            status, headers, reply = self.server.replies[self.path]
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(reply)

        do_GET = do_POST

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.seen, httpd.replies = [], {}
    httpd.url = f"http://127.0.0.1:{httpd.server_port}"
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    yield httpd
    httpd.shutdown()
    thread.join()
    httpd.server_close()


def test_sends_json_and_returns_the_response(server):
    server.replies["/ok"] = (200, {"X-Example": "1", "Content-Length": "2"}, b"hi")
    response = post_json(server.url + "/ok", {"Authorization": "Bearer example"}, {"a": 1}, 5)
    assert (response.status, response.body, response.headers["x-example"]) == (200, b"hi", "1")
    _, headers, body = server.seen[0]
    assert json.loads(body) == {"a": 1}
    assert headers["Authorization"] == "Bearer example"
    assert headers["Content-Type"] == "application/json"
    assert headers["User-Agent"].startswith("cf-waf-watch/")


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirects_are_returned_not_followed(server, status):
    server.replies["/from"] = (status, {"Location": "/to", "Content-Length": "0"}, b"")
    server.replies["/to"] = (200, {"Content-Length": "0"}, b"")
    assert post_json(server.url + "/from", {"Authorization": "x"}, {}, 5).status == status
    assert [path for path, _, _ in server.seen] == ["/from"]


def test_a_malformed_redirect_is_an_ordinary_response(server):
    server.replies["/from"] = (302, {"Location": "https://[broken", "Content-Length": "0"}, b"")
    assert post_json(server.url + "/from", {}, {}, 5).status == 302


@pytest.mark.parametrize("status", [400, 404, 429, 500, 503])
def test_error_statuses_are_responses(server, status):
    server.replies["/e"] = (status, {"Retry-After": "3", "Content-Length": "4"}, b"body")
    response = post_json(server.url + "/e", {}, {}, 5)
    assert (response.status, response.body, response.headers["retry-after"]) == (status, b"body", "3")


@pytest.mark.parametrize("status", [200, 500])
def test_a_body_cut_short_is_an_error(server, status):
    server.replies["/short-secret"] = (status, {"Content-Length": "100"}, b"only this")
    with pytest.raises(TransportError) as caught:
        post_json(server.url + "/short-secret", {}, {}, 5)
    assert "secret" not in str(caught.value)


def test_a_refused_connection_names_only_the_exception():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(TransportError) as caught:
        post_json(f"http://127.0.0.1:{port}/secret", {}, {}, 5)
    assert str(caught.value) == "connection failed (ConnectionRefusedError)"


def test_body_limit(server, monkeypatch):
    monkeypatch.setattr(transport, "MAX_BODY", 10)
    server.replies["/fits"] = (200, {"Content-Length": "10"}, b"x" * 10)
    server.replies["/large"] = (200, {}, b"x" * 11)
    assert len(post_json(server.url + "/fits", {}, {}, 5).body) == 10
    with pytest.raises(ResponseTooLarge):
        post_json(server.url + "/large", {}, {}, 5)
