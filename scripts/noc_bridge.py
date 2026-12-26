"""Private read-only TLS endpoint and separate annotation outbox worker."""
import argparse
import http.client
import os
import stat
import ssl
from urllib.parse import urlsplit
import fcntl
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
import time
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'roles/monitoring/library'))
from noc_snapshot import LIMIT, validate


def token(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
        raise ValueError('expected a private token file')
    value = path.read_text().strip()
    if not re.fullmatch(r'[!-~]{24,512}', value):
        raise ValueError('invalid token')
    return value


def connect(url, ca):
    parts = urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.path not in ('', '/') or parts.query or parts.fragment:
        raise ValueError('expected HTTPS origin')
    return http.client.HTTPSConnection(parts.hostname, parts.port, timeout=10, context=ssl.create_default_context(cafile=ca))



class Snapshot(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != '/api/v1/discovery/node-exporters':
            return self.send_error(404)
        settings = self.server.settings
        try:
            if not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + token(settings.token_file)):
                return self.send_error(401)
            with settings.snapshot.open('rb') as src:
                stamp = int(os.fstat(src.fileno()).st_mtime)
                data = src.read(LIMIT + 1)
            if len(data) > LIMIT or not -5 <= time.time() - stamp <= settings.ttl:
                raise ValueError()
            data = validate(json.loads(data))
        except (ValueError, TypeError, OSError):
            return self.send_error(503)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('X-Snapshot-Unix', str(stamp))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)


def server(args):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    listener = ThreadingHTTPServer((args.bind, args.port), Snapshot)
    listener.settings = args
    listener.socket = ctx.wrap_socket(listener.socket, server_side=True)
    return listener


def drain(args):
    if not args.outbox.exists():
        return
    with open(args.outbox / '.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for path in sorted(args.outbox.glob('*.json')):
            row = json.loads(path.read_bytes())
            text = ' '.join(row[k] for k in ('operation', 'server_id', 'outcome'))
            if not re.fullmatch('[a-f0-9]{32} [a-f0-9]{32} [A-Z_]{2,64}', text):
                raise ValueError()
            payload = json.dumps(dict(time=int(row['time']), tags=['ansible'], text=text))
            client = connect(args.origin, args.ca)
            try:
                client.request('POST', '/api/annotations', payload, {
                    'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token(args.token_file)})
                if client.getresponse().status not in (200, 201):
                    raise ValueError()
            finally:
                client.close()
            path.unlink()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest='mode')
    serve = commands.add_parser('serve')
    serve.add_argument('--snapshot', type=Path, required=True)
    serve.add_argument('--bind', default='127.0.0.1')
    serve.add_argument('--port', type=int, default=9443)
    serve.add_argument('--ttl', type=int, default=180)
    serve.add_argument('--cert', required=True)
    serve.add_argument('--key', required=True)
    worker = commands.add_parser('annotations')
    worker.add_argument('--origin', required=True)
    worker.add_argument('--ca')
    worker.add_argument('--outbox', type=Path, default=Path('reports/operations/outbox'))
    for sub in (serve, worker):
        sub.add_argument('--token-file', required=True, type=Path)
    options = parser.parse_args()
    try:
        token(options.token_file)
        if options.mode == 'serve':
            with server(options) as service:
                service.serve_forever()
        else:
            drain(options)
    except (OSError, KeyError, TypeError, ValueError, http.client.HTTPException):
        parser.exit(1, 'NOC_RETRY: verify configuration and connectivity\n')
