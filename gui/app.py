
import json
import socket
import struct
import secrets
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "127.0.0.1"
PORT = 8000

DNS_HOST = "127.0.0.1"
DNS_PORT = 5300

BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent
STATS_FILE = PROJECT_DIR / "build" / "cache_status.json"

DNS_TYPES = {
    "A": 1,
    "AAAA": 28
}


def encode_domain(domain):
    domain = domain.strip().rstrip(".")

    if not domain:
        raise ValueError("Domain is required")

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid domain")

    labels = domain.split(".")

    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("Invalid domain name")

    result = b""

    for label in labels:
        result += bytes([len(label)]) + label.encode("ascii")

    result += b"\x00"

    if len(result) > 255:
        raise ValueError("Domain is too long")

    return result


def make_query(domain, record_type):
    transaction_id = secrets.randbelow(65536)

    header = struct.pack(
        "!HHHHHH",
        transaction_id, 0x0100, 1, 0, 0, 0
    )

    question = (
        encode_domain(domain)
        + struct.pack("!HH", DNS_TYPES[record_type], 1)
    )

    return transaction_id, header + question


def decode_name(packet, offset):
    labels = []
    position = offset
    jumped = False
    end_position = None
    steps = 0

    while position < len(packet) and steps < 128:
        steps += 1
        length = packet[position]

        if (length & 0xC0) == 0xC0:
            if position + 1 >= len(packet):
                raise ValueError("Invalid DNS pointer")

            pointer = (
                ((length & 0x3F) << 8)
                | packet[position + 1]
            )

            if pointer >= len(packet):
                raise ValueError("Invalid DNS pointer")

            if not jumped:
                end_position = position + 2

            jumped = True
            position = pointer
            continue

        if length == 0:
            if not jumped:
                end_position = position + 1
            break

        if length & 0xC0:
            raise ValueError("Invalid DNS label")

        position += 1

        if position + length > len(packet):
            raise ValueError("Incomplete DNS name")

        labels.append(
            packet[position:position + length].decode(
                "ascii", errors="replace"
            )
        )

        position += length

    else:
        raise ValueError("Invalid DNS name")

    if end_position is None:
        raise ValueError("Could not decode DNS name")

    return ".".join(labels) if labels else ".", end_position


def parse_response(packet, expected_id):
    if len(packet) < 12:
        raise ValueError("Invalid DNS response")

    transaction_id, flags, qd, an, ns, ar = struct.unpack_from(
        "!HHHHHH", packet, 0
    )

    if transaction_id != expected_id:
        raise ValueError("DNS transaction ID mismatch")

    if not flags & 0x8000:
        raise ValueError("Not a DNS response")

    if flags & 0x0200:
        raise ValueError("Truncated DNS response")

    rcode = flags & 0x000F

    if rcode != 0:
        messages = {
            1: "Format error",
            2: "DNS server failure",
            3: "Domain does not exist (NXDOMAIN)",
            4: "Not implemented",
            5: "Query refused"
        }

        raise ValueError(
            messages.get(rcode, f"DNS error: {rcode}")
        )

    offset = 12

    for _ in range(qd):
        _, offset = decode_name(packet, offset)

        if offset + 4 > len(packet):
            raise ValueError("Invalid question section")

        offset += 4

    records = []

    for _ in range(an):
        name, offset = decode_name(packet, offset)

        if offset + 10 > len(packet):
            raise ValueError("Invalid resource record")

        rtype, rclass, ttl, rdlength = struct.unpack_from(
            "!HHIH", packet, offset
        )

        offset += 10

        if offset + rdlength > len(packet):
            raise ValueError("Invalid record data")

        data = packet[offset:offset + rdlength]

        value = None
        type_name = f"TYPE {rtype}"

        if rtype == 1 and rdlength == 4:
            value = socket.inet_ntop(socket.AF_INET, data)
            type_name = "A"

        elif rtype == 28 and rdlength == 16:
            value = socket.inet_ntop(socket.AF_INET6, data)
            type_name = "AAAA"

        elif rtype == 5:
            value, _ = decode_name(packet, offset)
            type_name = "CNAME"

        if value is not None:
            records.append({
                "name": name,
                "type": type_name,
                "value": value,
                "ttl": ttl
            })

        offset += rdlength

    return records


def resolve_domain(domain, record_type):
    transaction_id, query = make_query(domain, record_type)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(query, (DNS_HOST, DNS_PORT))
        response, _ = sock.recvfrom(4096)

    return parse_response(response, transaction_id)


def read_cache_stats():
    if not STATS_FILE.is_file():
        return {
            "available": False,
            "message": "Waiting for C resolver..."
        }

    try:
        stats = json.loads(STATS_FILE.read_text(encoding="utf-8"))
        stats["available"] = True
        return stats

    except (OSError, json.JSONDecodeError):
        return {
            "available": False,
            "message": "Cache statistics are being updated."
        }


class Handler(BaseHTTPRequestHandler):

    def send_content(self, content, content_type):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, data, status=200):
        content = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):

        if self.path == "/health":
            self.send_json({"status": "web-server-running"})
            return

        if self.path == "/api/stats":
            stats = read_cache_stats()

            status = 200 if stats.get("available") else 503
            self.send_json(stats, status)
            return

        routes = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/style.css": ("style.css", "text/css; charset=utf-8"),
            "/script.js": ("script.js", "application/javascript; charset=utf-8")
        }

        route = routes.get(self.path)

        if route is None:
            self.send_error(404, "Not Found")
            return

        filename, content_type = route
        file_path = BASE_DIR / filename

        if not file_path.is_file():
            self.send_error(404, f"Missing file: {filename}")
            return

        self.send_content(file_path.read_bytes(), content_type)

    def do_POST(self):

        if self.path != "/api/lookup":
            self.send_error(404, "Not Found")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))

            if length <= 0 or length > 4096:
                raise ValueError("Invalid request size")

            body = json.loads(self.rfile.read(length))

            if not isinstance(body, dict):
                raise ValueError("Invalid request body")

            domain = str(body.get("domain", "")).strip()
            record_type = str(body.get("type", "A")).upper()

            if record_type not in DNS_TYPES:
                raise ValueError("Unsupported DNS record type")

            records = resolve_domain(domain, record_type)

            self.send_json({
                "success": True,
                "domain": domain,
                "type": record_type,
                "records": records,
                "message": (
                    "DNS response received successfully."
                    if records else
                    "The DNS response contains no supported records."
                )
            })

        except (ValueError, OSError, socket.timeout) as error:
            self.send_json({
                "success": False,
                "error": str(error)
            }, 400)

        except Exception:
            self.send_json({
                "success": False,
                "error": "Unexpected server error"
            }, 500)

    def log_message(self, format, *args):
        print("[WEB]", format % args)


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), Handler)

    print("====================================")
    print("       DNSCORE WEB DASHBOARD")
    print("====================================")
    print("Web UI: http://127.0.0.1:8000")
    print("DNS Backend: 127.0.0.1:5300")
    print("Statistics API: http://127.0.0.1:8000/api/stats")
    print("Server is running...\n")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nWeb server stopped.")
    finally:
        server.server_close()
