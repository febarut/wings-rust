"""Issue and reload certificates using local Pebble and the two test-only builds."""
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
import yaml
from compare_daemons import port, wait_for


class EmptyPanel(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.end_headers()
        self.wfile.write(b'{"data":[],"meta":{"current_page":1,"last_page":1,"total":0,"per_page":50}}')

    def do_POST(self):
        self.send_response(204)
        self.end_headers()


def stop(process):
    process.terminate()
    try:
        process.wait(8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def probe(binary, config, ca, issuer, log):
    process = subprocess.Popen([binary,"--config",config,"--auto-tls","--tls-hostname","wings.test"],
                               env=dict(os.environ,SSL_CERT_FILE=str(issuer)),stdout=log,stderr=subprocess.STDOUT)
    context = ssl.create_default_context(cafile=str(ca))
    certificate = None

    def check():
        nonlocal certificate
        if process.poll() is not None:
            raise RuntimeError("test daemon stopped")
        try:
            with socket.create_connection(("127.0.0.1",5001),timeout=3) as stream:
                with context.wrap_socket(stream,server_hostname="wings.test") as tls:
                    certificate = tls.getpeercert(binary_form=True)
                    tls.sendall(b"GET /api/servers HTTP/1.1\r\nHost: wings.test\r\nConnection: close\r\n\r\n")
                    return tls.recv(512).startswith(b"HTTP/1.1 401")
        except OSError:
            return False

    try:
        wait_for(check,45)
        return certificate
    finally:
        stop(process)


def run(work, pebble, binary, root, remote, fallback):
    cfg = json.loads((pebble/"test/config/pebble-config.json").read_text())
    cfg["pebble"].update(listenAddress="127.0.0.1:14000",managementListenAddress="127.0.0.1:15000")
    (root/"pebble.json").write_text(json.dumps(cfg))
    issuer = pebble/"test/certs/pebble.minica.pem"
    ca = root/"ca.pem"
    system = {key:str(root/key) for key in ("root_directory","log_directory","tmp_directory","data",
                                           "archive_directory","backup_directory")}
    system.update(timezone="UTC",enable_log_rotate=False,check_permissions_on_boot=False,
                  user=dict(rootless=dict(enabled=True,container_uid=os.getuid(),container_gid=os.getgid())),
                  sftp=dict(bind_address="127.0.0.1",bind_port=port()),
                  machine_id=dict(enabled=True,directory=str(root/"machine")))
    config = root/"config.yml"
    config.write_text(yaml.safe_dump(dict(uuid=str(uuid.uuid4()),token_id="local",token=secrets.token_hex(32),
                                          system=system,remote=remote,api=dict(host="127.0.0.1",port=5001),
                                          docker=dict(network=dict(name="none",network_mode="none")))))
    with (root/"log").open("wb") as log, socket.socket() as blocker:
        if fallback:
            blocker.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            blocker.bind(("127.0.0.1",5002))
        authority = subprocess.Popen([work/"pebble","-dnsserver","127.0.0.1:8053","-config",root/"pebble.json"],cwd=pebble,
                                     env=dict(os.environ,PEBBLE_VA_NOSLEEP="1",PEBBLE_WFE_NONCEREJECT="0"),
                                     stdout=log,stderr=subprocess.STDOUT)
        try:
            def get_root():
                if authority.poll() is not None:
                    raise RuntimeError("Pebble stopped")
                response = requests.get("https://127.0.0.1:15000/roots/0",verify=str(issuer),timeout=3)
                ca.write_bytes(response.content)
                return response.ok
            wait_for(get_root)
            first = probe(binary,config,ca,issuer,log)
        finally:
            stop(authority)
        assert first and first==probe(binary,config,ca,issuer,log)
        print(binary.name,"ALPN only" if fallback else "HTTP port available","issued and reused")


if __name__ == "__main__":
    work, pebble = map(lambda arg: Path(arg).resolve(),sys.argv[1:])
    dns = subprocess.Popen([work/"dns","-dnsserver","127.0.0.1:8053","-defaultIPv6=",
                            "-management","127.0.0.1:8055","-http01=","-https01=","-tlsalpn01=","-doh="],
                           stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
    try:
        with ThreadingHTTPServer(("127.0.0.1",0),EmptyPanel) as panel:
            threading.Thread(target=panel.serve_forever,daemon=True).start()
            for binary in (work/"go-test",work/"rust-test-bin"):
                for fallback in (False,True):
                    with tempfile.TemporaryDirectory() as directory:
                        try:
                            run(work,pebble,binary,Path(directory),f"http://127.0.0.1:{panel.server_port}",fallback)
                        except Exception:
                            lines = (Path(directory)/"log").read_text(errors="replace").splitlines()
                            print("\n".join(line for line in lines if "missing certificate" not in line)[-2400:])
                            raise
            panel.shutdown()
    finally:
        stop(dns)
