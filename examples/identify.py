"""Run the README's three file commands against its temporary Unix broker."""

import json
import os
import socket
import subprocess
import time
from pathlib import Path


def run(user, png=None):
    invocation = user + ("-png" if png else "-missing")
    request = {
        "operation": "run",
        "invocation": invocation,
        "traceParent": f"00-{os.urandom(16).hex()}-{os.urandom(8).hex()}-01",
        "attestation": {
            "agent": "demo",
            "subjects": [f"drn:fauxlack:user:demo:u{user}"],
            "invocation": invocation,
        },
        "word": "file",
        "argv": [{"asset": 0} if png else {"text": "chat-asset:1"}],
        "streams": {"stdin": False},
        "sendsRemaining": 0,
    }
    descriptors = []
    if png:
        request["assets"] = [{
            "id": 1, "origin": "chat", "sent": False,
            "bytes": os.fstat(png.fileno()).st_size,
            "encoding": "identity", "contentType": "application/octet-stream",
        }]
        descriptors.append(png.fileno())

    # A run carries the referenced files in row order, then its stdout socket.
    envelope = {"apiVersion": "dekopon.dev/broker/v1alpha2", "request": request}
    body = json.dumps(envelope).encode()
    frame = len(body).to_bytes(4, "big") + body
    reader, writer = socket.socketpair()
    with reader, writer, socket.socket(socket.AF_UNIX) as client:
        reader.settimeout(5)
        client.settimeout(35)
        client.connect("broker.sock")
        sent = socket.send_fds(client, [frame], descriptors + [writer.fileno()])
        if sent < len(frame):
            client.sendall(frame[sent:])
        writer.close()
        with client.makefile("rb") as reply:
            size = int.from_bytes(reply.read(4), "big")
            if not 0 < size <= 65536:
                raise ValueError(f"Unexpected broker reply size: {size}")
            response = json.loads(reply.read(size))["response"]
        if response["type"] != "ran":
            raise SystemExit(response)
        with reader.makefile("rb") as stdout:
            return response["outcome"], stdout.read(4096)


def exercise():
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/pixel.png"
    with fixture.open("rb") as png:
        allowed, output = run("reader", png)
        assert allowed["type"] == "invoked", allowed
        assert allowed["capability"] == "file.identify", allowed
        assert allowed["input"] == {"data": "chat-asset:1"}, allowed
        assert allowed["result"]["outcome"] == "Succeeded", allowed
        result = json.loads(output)
        assert (result["status"], result["mime"]) == ("identified", "image/png"), result
        print("reader:", result["status"], result["mime"])

        denied, output = run("visitor", png)
        assert denied["type"] == "rendered" and denied["status"] == 127, denied
        assert not output and not denied["stdout"], denied
        assert "nothing in file is granted in this chat" in denied["stderr"], denied
        print("visitor:", denied["status"], denied["stderr"].strip())

    missing, output = run("reader")
    assert missing["type"] == "invoked", missing
    assert missing["input"] == allowed["input"], missing
    failure = missing["result"]
    assert not output and failure["outcome"] == "Failed", missing
    assert failure["error"] == "asset-call-rejected", missing
    assert failure["detail"]["code"] == "unknown-reference", missing
    print("reader without input:", failure["error"], failure["detail"]["code"])


if __name__ == "__main__":
    with open("broker.log", "x") as log:
        broker = subprocess.Popen(["dekopon-brokerd", "--config", "broker.yaml"], stdout=log)
        try:
            deadline = time.monotonic() + 30
            while not Path("broker.sock").is_socket():
                if broker.poll() is not None or time.monotonic() >= deadline:
                    raise SystemExit("Broker did not start.\n" + Path("broker.log").read_text())
                time.sleep(0.05)
            exercise()
        finally:
            broker.terminate()
            try:
                broker.wait(timeout=10)
            except subprocess.TimeoutExpired:
                broker.kill()
                broker.wait()
                raise
