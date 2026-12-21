"""End-to-end check of the packaged relay, using only IPv4 loopback."""
import json
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time


def endpoint():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    sock.bind(("127.0.0.1", 0))
    return sock


def check(tool, scratch):
    env = {"HOME": scratch, "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    for args, code in [([], 2), (["relay-bridge"], 1)]:
        result = subprocess.run([tool, *args], input=b"{private-input\n", env=env,
                                cwd=scratch, capture_output=True, timeout=5)
        assert result.returncode == code
        assert b"private-input" not in result.stdout + result.stderr

    with endpoint() as upstream, endpoint() as client, endpoint() as reservation:
        port = reservation.getsockname()[1]
        reservation.close()
        config = dict(mode="udp-pin", listenPort=port,
                      remoteEndpoint="127.0.0.1:" + str(upstream.getsockname()[1]))
        proc = subprocess.Popen([tool, "relay-bridge"], cwd=scratch, env=env,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def send(command):
            proc.stdin.write(json.dumps(command).encode() + b"\n")
            proc.stdin.flush()

        try:
            send(config)
            assert select.select([proc.stdout], [], [], 5)[0], "missing ready event"
            ready = json.loads(proc.stdout.readline())
            host, local = ready["endpoint"].rsplit(":", 1)
            assert ready["type"] == "ready" and host == "127.0.0.1"
            client.connect((host, int(local)))
            for cycle in range(4):
                if cycle:
                    send({"type": "redial"})
                    # Redial is asynchronous and has no acknowledgement on stdout.
                    time.sleep(0.12)
                for index in range(12):
                    data = bytes([1]) + bytes(147) if not index else f"{cycle}/{index}".encode()
                    client.send(data)
                    body, addr = upstream.recvfrom(65535)
                    assert addr == ("127.0.0.1", port) and body == data
                    upstream.sendto(b"ack" + body, addr)
                    assert client.recv(65535) == b"ack" + body
            send({"type": "stop"})
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        for released in [port, int(local)]:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind(("127.0.0.1", released))
    print("PASS · signed helper, 48 UDP round trips, 3 redial requests, fixed port and clean stop")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as scratch:
        check(Path(sys.argv[1]).resolve(), scratch)
