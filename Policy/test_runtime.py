"""Focused macOS test. Uses the installed signed core and loopback-only test destinations."""
import contextlib
import http.server
import json
import os
import plistlib
from pathlib import Path
import select
import signal
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest

POLICY = Path(__file__).resolve().parent
SCRIPT = POLICY / "clash_policy.rb"
RUBY = ["/usr/bin/ruby", "--disable-gems"]
FIXTURE = """
require ARGV.shift
work = ARGV.shift
cfg = ClashPolicy.config(File.join(work,'config.yaml'))
plan = ClashPolicy::Plan.new(work,cfg,nil,nil,true)
ClashPolicy.serve(plan,*ClashPolicy.ports(ARGV.each_slice(2).to_h),snapshot: ClashPolicy.snapshot_pipe)
"""
# SIGKILL this parent in the test. Its pipe writer has no other owners.
PARENT = """
import subprocess, sys
proc = subprocess.Popen(sys.argv[1:],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
print(proc.stdout.readline().decode().strip(),flush=True)
proc.wait()
"""


class Direct(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"DIRECT")

    def log_message(self, *args):
        pass


class Upstream(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        version, size = self.rfile.read(2)
        assert version == 5 and 0 in self.rfile.read(size)
        self.wfile.write(b"\x05\x00")
        version, command, _, address = self.rfile.read(4)
        assert (version, command) == (5, 1)
        length = {1: 4, 4: 16}.get(address)
        self.rfile.read(length if length else self.rfile.read(1)[0])
        self.rfile.read(2)
        self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
        if self.rfile.readline():
            self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nYG")


@contextlib.contextmanager
def server(handler):
    instance = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    instance.daemon_threads = True
    threading.Thread(target=instance.serve_forever, daemon=True).start()
    try:
        yield instance.server_address[1]
    finally:
        instance.shutdown()
        instance.server_close()


def free_ports(count):
    with contextlib.ExitStack() as stack:
        held = [stack.enter_context(socket.socket()) for _ in range(count)]
        for s in held:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in held]


def proxy_request(executable, scheme, port, host, dest):
    return subprocess.run([str(executable), "-q", "--noproxy", "", "--max-time", "3", "-fs",
                           "-x", f"{scheme}://127.0.0.1:{port}", f"http://{host}:{dest}/"],
                          capture_output=True, timeout=5)


def notice(proc):
    if not select.select([proc.stdout], [], [], 18)[0]:
        raise AssertionError("startup timeout")
    line = proc.stdout.readline()
    if not line:
        raise AssertionError("missing startup event")
    return json.loads(line)


class RuntimeTest(unittest.TestCase):
    def test_routes_and_parent_eof(self):
        with tempfile.TemporaryDirectory() as tmp, server(Direct) as dest, server(Upstream) as upstream:
            work = Path(tmp)
            # No production AI app or browser is started. Mach-O paths genuinely
            # originate inside mock relocated bundles, including nested helpers.
            test_client = work / "client"
            # System curl is a platform binary. A small real libcurl client
            # keeps its own Mach-O path after relocation into each test bundle.
            source = work / "probe.c"
            source.write_text("""
#include <curl/curl.h>
int main(int argc,char **argv) {
    CURL *c = curl_easy_init();
    if (!c || argc < 4) return 2;
    curl_easy_setopt(c,CURLOPT_URL,argv[argc-1]);
    curl_easy_setopt(c,CURLOPT_PROXY,argv[argc-2]);
    curl_easy_setopt(c,CURLOPT_NOPROXY,"");
    curl_easy_setopt(c,CURLOPT_TIMEOUT,3L);
    return curl_easy_perform(c);
}
""")
            subprocess.run(["/usr/bin/clang", str(source), "-lcurl", "-o", str(test_client)], check=True)
            cache = work / "offline.yaml"
            cache.write_text("payload:\n  - cache.invalid\n")
            (work / "config.yaml").write_text(json.dumps({
                "proxies": [{"type": "socks5", "name": "old-node"}],
                "rule-providers": {"test": {"type": "http", "behavior": "domain",
                                            "path": "offline.yaml", "url": "http://unused.invalid/synthetic"}},
                "rules": ["RULE-SET,test,old-node", "DOMAIN,blocked.invalid,REJECT",
                          "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT"],
            }))
            socks, http, mixed = free_ports(3)
            argv = RUBY + ["-e", FIXTURE, str(SCRIPT), tmp, "--socks-port", str(socks),
                           "--http-port", str(http), "--mixed-port", str(mixed), "--upstream-port", str(upstream)]
            parent = subprocess.Popen([sys.executable, "-c", PARENT, *argv], stdout=subprocess.PIPE)
            try:
                self.assertEqual(notice(parent)["event"], "ready")
                curl = "/usr/bin/curl"
                for scheme, port in [("socks5h", socks), ("http", http), ("socks5h", mixed), ("http", mixed)]:
                    self.assertEqual(proxy_request(curl, scheme, port, "127.0.0.1", dest).stdout, b"DIRECT")
                    self.assertEqual(proxy_request(curl, scheme, port, "cache.invalid", dest).stdout, b"YG")
                for bundle in ("ChatGPT", "Gemini", "Antigravity"):
                    helper = work / "relocated" / (bundle + ".app") / "Contents/Frameworks/Helper.app/Contents/MacOS/Helper"
                    helper.parent.mkdir(parents=True)
                    shutil.copyfile(test_client, helper)
                    helper.chmod(0o700)
                    self.assertEqual(proxy_request(helper, "http", http, "127.0.0.1", dest).stdout, b"YG", bundle)
                self.assertEqual(proxy_request(curl, "http", mixed, "gemini.google.com", dest).stdout, b"YG")
                for host in ("www.google.com", "blocked.invalid"):
                    self.assertNotEqual(proxy_request(curl, "http", http, host, dest).returncode, 0, host)
            finally:
                parent.kill()
                parent.wait()
                parent.stdout.close()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                with contextlib.ExitStack() as stack:
                    clients = [stack.enter_context(socket.socket()) for _ in range(3)]
                    if all(s.connect_ex(("127.0.0.1", p)) for s, p in zip(clients, [socks, http, mixed])):
                        break
                time.sleep(0.04)
            else:
                self.fail("ports survived SIGKILL of the parent")

    def test_unread_snapshot_does_not_block_ready_or_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = [f"DOMAIN,host-{i}.invalid,DIRECT" for i in range(8192)]
            (Path(tmp) / "config.yaml").write_text(json.dumps({"rules": rules}))
            socks, http, upstream = free_ports(3)
            args = RUBY + ["-e", FIXTURE, str(SCRIPT), tmp, "--socks-port", str(socks),
                           "--http-port", str(http), "--upstream-port", str(upstream)]
            env = dict(os.environ, YG_RULE_SNAPSHOT="1")
            with subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as proc:
                try:
                    ready = notice(proc)
                    self.assertEqual(ready["event"], "ready")
                    self.assertEqual(ready["ruleCount"], len(rules))
                    self.assertEqual(set(ready), {"event", "source", "ruleCount", "providerCount", "actions"})
                    # Leave the payload larger than the pipe unread, including
                    # during shutdown. Wait for the first byte to prove opt-in.
                    self.assertTrue(select.select([proc.stderr], [], [], 4)[0])
                    self.assertEqual(os.read(proc.stderr.fileno(), 1), b"[")
                finally:
                    proc.stdin.close()
                    proc.wait(timeout=3)
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout.read(), b"")

    def test_live_discovery_and_owned_ports(self):
        socks, http, mixed, upstream = free_ports(4)
        # Only discover/start/read routing metadata. Never send test traffic to the live rules.
        args = RUBY + [str(SCRIPT), "serve", "--socks-port", str(socks), "--http-port", str(http),
                       "--mixed-port", str(mixed), "--upstream-port", str(upstream)]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                data = notice(proc)
                self.assertEqual(set(data), {"event", "source", "ruleCount", "providerCount", "actions"})
                self.assertEqual(data.get("event"), "ready")
                self.assertGreater(data["ruleCount"], 0)
                self.assertEqual(sum(data["actions"].values()), data["ruleCount"])
            finally:
                proc.stdin.close()
                proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)

    def test_private_auth_and_sibling_shutdown(self):
        socks, http, mixed, upstream = free_ports(4)
        args = RUBY + [str(SCRIPT), "serve", "--socks-port", str(socks), "--http-port", str(http),
                       "--mixed-port", str(mixed), "--upstream-port", str(upstream)]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                self.assertEqual(notice(proc)["event"], "ready")
                children = subprocess.check_output(["/usr/bin/pgrep", "-P", str(proc.pid)], text=True).splitlines()
                self.assertEqual(len(children), 2)
                core = None
                for child in children:
                    ports = subprocess.check_output(["/usr/sbin/lsof","-a","-nP","-p",child,"-iTCP",
                                                     "-sTCP:LISTEN","-Fn"], text=True).splitlines()
                    addresses = [x for x in ports if x.startswith("n")]
                    if len(addresses) == 1:
                        self.assertTrue(addresses[0].startswith("n127.0.0.1:"))
                        private_port = int(addresses[0].split(":")[1])
                        core = int(child)
                self.assertIsNotNone(core)
                with socket.create_connection(("127.0.0.1", private_port), timeout=2) as client:
                    client.sendall(bytes([5,1,0]))
                    self.assertNotEqual(client.recv(2),bytes([5,0]))
                os.kill(core,signal.SIGKILL)
                self.assertEqual(notice(proc), {"event":"error","code":"core_exited"})
                self.assertNotEqual(proc.wait(timeout=4),0)
                for port in (socks,http,mixed,private_port):
                    with socket.socket() as client:
                        self.assertNotEqual(client.connect_ex(("127.0.0.1",port)),0)
            finally:
                proc.stdin.close()
                proc.wait(timeout=4)

    def test_swift_start_returns_on_ready(self):
        # Keep the supervisor pipe open across ready. A read that waits for a
        # full buffer or EOF deadlocks start() even though all ports are live.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            contents = root / "Probe.app/Contents"
            mac = contents / "MacOS"
            resources = contents / "Resources"
            mac.mkdir(parents=True)
            resources.mkdir()
            (contents / "Info.plist").write_bytes(plistlib.dumps({
                "CFBundleExecutable": "Probe", "CFBundleIdentifier": "local.yg.policy.probe",
                "CFBundlePackageType": "APPL",
            }))
            shutil.copy(SCRIPT, resources)
            shutil.copy(POLICY.parent / "ProxyEngine/ai-policy.json", resources)
            shutil.copy(os.environ["YG_POLICY_FRONT"], mac / "yg-tunnel")
            harness = root / "Probe.swift"
            harness.write_text("""
import Foundation
struct YGSettings {
    var mode = "rule", useClashRules = true, aiAppsViaVPN = true
    var socksPort: Int, httpPort: Int, mixedPort: Int?
}
@main struct Probe {
    @MainActor static func main() async throws {
        let ports = CommandLine.arguments.dropFirst().compactMap(Int.init)
        let policy = ClashPolicy()
        let settings = YGSettings(socksPort: ports[0], httpPort: ports[1], mixedPort: ports[2])
        guard try await ClashPolicy.discover().ruleCount > 0 else { exit(1) }
        try await policy.start(upstreamPort: ports[3], settings: settings)
        guard let loaded = policy.ruleSnapshot, loaded.aiEnabled == true,
              loaded.ruleCount == policy.info?.ruleCount else { exit(2) }
        let rows = try await loaded.rules.value
        guard rows.count == loaded.ruleCount, rows.first?.id == 1,
              rows.last?.id == rows.count, policy.ruleSnapshot == loaded else { exit(3) }
        policy.stop()
        guard policy.ruleSnapshot == nil else { exit(4) }
        let preview = try await ClashPolicy.preview()
        let previewRows = try await preview.rules.value
        guard preview.aiEnabled == nil, preview.id != loaded.id,
              previewRows.count == preview.ruleCount, !previewRows.isEmpty else { exit(5) }
        print("stopped")
    }
}
""")
            binary = mac / "Probe"
            subprocess.run(["/usr/bin/swiftc", "-swift-version", "5", str(harness),
                            str(POLICY.parent / "App/ClashPolicy.swift"), "-o", str(binary)], check=True)
            ports = free_ports(4)
            result = subprocess.run([str(binary), *map(str,ports)], capture_output=True, timeout=15)
            self.assertEqual((result.returncode,result.stdout.strip()),(0,b"stopped"))
            for port in ports[:3]:
                with socket.socket() as client:
                    self.assertNotEqual(client.connect_ex(("127.0.0.1",port)),0)


if __name__ == "__main__":
    unittest.main()
