"""Receive only synthetic, authenticated notifications in the isolated alert qualification."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
from time import time


class Receiver(BaseHTTPRequestHandler):
    lost_reply = False

    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path == "/v1/traces":
            cert = self.connection.getpeercert()
            if ((('commonName', 'collector'),) not in cert.get('subject', ())
                    or not self.headers.get("Authorization", "").startswith("Bearer ")):
                self.send_error(403)
                return
            try:
                size = int(self.headers["Content-Length"])
                if not 0 < size <= 65536 or len(self.rfile.read(size)) != size:
                    raise ValueError()
            except (TypeError, ValueError):
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path != "/alerts":
            self.send_error(404)
            return
        if ("DNS", "alertmanager-client.sova.internal") not in self.connection.getpeercert().get("subjectAltName", ()):
            self.send_error(403)
            return
        try:
            size = int(self.headers["content-length"])
            if not 0 < size <= 8192:
                raise ValueError()
            body = json.loads(self.rfile.read(size))
            item, = body["alerts"]
            labels = item["labels"]
            status = item["status"]
            assert body["truncatedAlerts"] == 0 and status in ("firing", "resolved")
            assert labels["sova_tenant_id"] == "tenant-qualification"
            row = {"status": status, "environment": labels["sova_environment_id"], "alert": labels["alertname"],
                   "resource": labels["sova_resource_id"], "observed_at": time()}
        except (AssertionError, KeyError, TypeError, ValueError):
            self.send_error(400)
            return
        failed = not type(self).lost_reply and status == "firing" and row["alert"] in (
            "SovaSampledHealthErrors", "SovaSampledAttachmentErrors",
        )
        type(self).lost_reply |= failed
        with Path("/proof/notifications.jsonl").open("a") as log:
            log.write(json.dumps(row | {"http_status": 503 if failed else 204}) + "\n")
        self.send_response(503 if failed else 204)
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 9443), Receiver)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/tls/receiver.pem", "/tls/receiver.key")
    context.load_verify_locations("/tls/ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
