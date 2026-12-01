# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://www.opensource.org/licenses/mit-license.php .
#
# QA ONLY. Not part of yewd, not packaged, not installed: a test tool for a regtest node on
# the loopback interface. It keeps transactions from a node on purpose; never put it in front
# of a node that holds value.
#
# Decision record Y-W13 §5.12 and §5.13 (seventh and eighth review rounds), the end-to-end
# exercises "a signed payment kept from the node is replaced; exactly one is mined": yewd is
# started with this proxy as its backend (-backendrpcport=<listen port>), in front of a
# regtest node. While <dir>/hold exists every submittransfer is kept from the node (its
# transaction saved as <dir>/held-<n>.hex, the caller told the answer was lost); a transaction
# once kept stays kept (an engine's resubmission too). At most HELD_MAX transactions are
# remembered and saved: a further one is still kept from the node, and not saved.
# usage: yugen_hold_proxy.py <listen port> <node port> <dir>
import http.client, http.server, json, os, sys

LISTEN, NODE, DIR = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
HELD_MAX = 64
held = []

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", "0")))
        try:
            req = json.loads(body)
        except Exception:
            req = {}
        if isinstance(req, dict) and req.get("method") == "submittransfer":
            tx = (req.get("params") or [{}])[0].get("tx", "")
            if os.path.exists(os.path.join(DIR, "hold")) or tx in held:
                if tx not in held and len(held) < HELD_MAX:
                    held.append(tx)
                    with open(os.path.join(DIR, "held-%d.hex" % len(held)), "w") as f:
                        f.write(tx)
                out = json.dumps({"result": None, "error": {"code": -28, "message": "held by the test proxy"}, "id": req.get("id")}).encode()
                self.send_response(500)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
        c = http.client.HTTPConnection("127.0.0.1", NODE, timeout=900)
        hs = {k: v for k, v in self.headers.items() if k.lower() in ("authorization", "content-type")}
        c.request("POST", "/", body, hs)
        r = c.getresponse()
        out = r.read()
        self.send_response(r.status)
        self.send_header("content-type", r.getheader("content-type") or "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
        c.close()

http.server.ThreadingHTTPServer(("127.0.0.1", LISTEN), H).serve_forever()
