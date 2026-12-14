import contextlib
import http.server
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

from fetch import VERSION
from policy import require

LOOP = "127.0.0.1"
XRAY = os.getenv("XRAY", str(Path(__file__).resolve().parent / ".bin" / "xray"))


def configs(policy, direct, remote, relay, socks):
    uid = str(uuid.uuid4())

    def sink(tag, port):
        return {
            "tag": tag,
            "protocol": "freedom",
            "settings": {
                "redirect": f"{LOOP}:{port}",
                "finalRules": [
                    {
                        "action": "allow",
                        "network": "tcp",
                        "ip": ["127.0.0.1/32"],
                        "port": port,
                    },
                    {"action": "block", "network": "tcp,udp"},
                ],
            },
        }

    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": LOOP,
                "port": relay,
                "protocol": "vless",
                "settings": {"clients": [{"id": uid}], "decryption": "none"},
            }
        ],
        "outbounds": [sink("local-origin", remote)],
    }
    client = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": LOOP,
                "port": socks,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "routing": policy.routing(),
        "outbounds": [
            {
                "tag": "tunnel",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": LOOP,
                            "port": relay,
                            "users": [{"id": uid, "encryption": "none"}],
                        }
                    ]
                },
            },
            sink("direct", direct),
        ],
    }
    return server, client


@contextlib.contextmanager
def process(folder, name, config, port):
    path = folder / f"{name}.json"
    path.write_text(json.dumps(config))
    subprocess.run(
        [XRAY, "run", "-test", "-c", path],
        stdout=subprocess.DEVNULL,
        check=True,
        timeout=5,
    )
    with subprocess.Popen([XRAY, "run", "-c", path], stdout=subprocess.DEVNULL) as p:
        try:
            for _ in range(120):
                if p.poll() is not None:
                    raise RuntimeError(f"{name} exited")
                try:
                    with socket.create_connection((LOOP, port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.025)
            else:
                raise TimeoutError(name)
            yield
        finally:
            p.terminate()
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill()


class Origin(http.server.ThreadingHTTPServer):
    def get_request(self):
        conn, peer = super().get_request()
        conn.settimeout(4)
        return self.ctx.wrap_socket(
            conn, server_side=True, do_handshake_on_connect=False
        ), peer


class Request(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        host = self.headers.get("Host")
        nonce = self.headers.get("X-Probe")
        if host not in self.server.hosts or not nonce:
            self.send_error(404)
            return
        self.server.arrivals[nonce] = host
        denied = host == "pay.checkout.test" and self.server.path_name == "tunnel"
        body = ("challenge" if denied else "ok/" + nonce).encode()
        self.send_response(403 if denied else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextlib.contextmanager
def listener(name, ctx, hosts):
    with Origin((LOOP, 0), Request) as server:
        server.ctx = ctx
        server.hosts = hosts
        server.path_name = name
        server.arrivals = {}
        worker = threading.Thread(
            target=server.serve_forever, args=(0.03,), daemon=True
        )
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def pair(folder, hosts):
    cert = folder / "test.pem"
    key = folder / "test.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-x509",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=loopback.test",
            "-addext",
            "subjectAltName=" + ",".join("DNS:" + s for s in sorted(hosts)),
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
        stderr=subprocess.PIPE,
        timeout=10,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    return cert, ctx


def request(socks, cert, host, listeners):
    nonce = secrets.token_hex(16)
    p = subprocess.run(
        [
            "curl",
            "-q",
            "--silent",
            "--max-time",
            "4",
            "--noproxy",
            "",
            "--proxy",
            f"socks5h://{LOOP}:{socks}",
            "--cacert",
            cert,
            "--tlsv1.3",
            "-H",
            f"X-Probe: {nonce}",
            "-w",
            "\n%{http_code}",
            f"https://{host}/check",
        ],
        capture_output=True,
        timeout=6,
    )
    require(p.returncode == 0, f"transport error {p.returncode} for {host}")
    body, code = p.stdout.rsplit(b"\n", 1)
    hits = [s.path_name for s in listeners if s.arrivals.pop(nonce, None) == host]
    require(len(hits) == 1, "missing or duplicate arrival")
    return hits[0], int(code), body == ("ok/" + nonce).encode()


def probe_cases(policy, observations):
    cases = list(policy.cases)
    tracked = {(service, host) for service, _, host in cases}
    for row in observations:
        service, host = row["service"], row["host"]
        if (service, host) not in tracked:
            require(len(cases) < 128, "too many test names")
            tracked.add((service, host))
            cases.append((service, "discovered", host))
    return cases


def collect(policy, ticket="", observations=()):
    require(
        policy.cells == {("desktop", "loopback")},
        "local runner cannot attest remote cells",
    )
    cases = probe_cases(policy, observations)
    hosts = {case[2] for case in cases}
    require(all(h.endswith(".test") for h in hosts), "reserved names only")
    version = subprocess.check_output([XRAY, "version"], text=True).split()[1]
    require(version == VERSION, f"expected Xray {VERSION}")
    result = []
    with contextlib.ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cert, ctx = pair(folder, hosts)
        direct, remote = [
            stack.enter_context(listener(name, ctx, hosts))
            for name in ("direct", "tunnel")
        ]
        with socket.socket() as a, socket.socket() as b:
            a.bind((LOOP, 0))
            b.bind((LOOP, 0))
            relay, socks = a.getsockname()[1], b.getsockname()[1]
        server, client = configs(
            policy, direct.server_port, remote.server_port, relay, socks
        )
        stack.enter_context(process(folder, "server", server, relay))
        stack.enter_context(process(folder, "client", client, socks))
        for _ in range(policy.runs):
            run = uuid.uuid4().hex
            for service, step, host in cases:
                via, status, ok = request(socks, cert, host, [direct, remote])
                result.append(
                    dict(
                        run=run,
                        platform="desktop",
                        network="loopback",
                        service=service,
                        step=step,
                        host=host,
                        status=status,
                        via=via,
                        ok=ok,
                        cnames=[],
                        ticket=ticket,
                        revision=policy.revision,
                        ts=int(time.time()),
                    )
                )
    return result
