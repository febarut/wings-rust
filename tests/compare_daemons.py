"""Run against two local Wings binaries with Docker, Alpine 3.21, sshpass and OpenSSH.
Usage: python3 tests/compare_daemons.py /path/to/wings-go /path/to/wings-rust [--tls]
The TLS variant uses OpenSSL to generate a temporary certificate with an IP SAN.
Requires Go (go tool pprof), Python requests, PyYAML and websocket-client. Uses temporary mounts and loopback only.
"""
import base64
import hmac
import io
import tarfile
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import requests
import websocket
import yaml


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(check, timeout=20):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if check():
                return
        except requests.ConnectionError:
            pass
        time.sleep(.15)
    raise TimeoutError(check)


def token(secret, claims):
    def encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")
    claims.update(iat=int(time.time()), exp=int(time.time()) + 300, jti=str(uuid.uuid4()))
    body = encode(b'{"alg":"HS256","typ":"JWT"}') + b"." + encode(json.dumps(claims).encode())
    return (body + b"." + encode(hmac.digest(secret.encode(), body, "sha256"))).decode()


def run(binary, peer, root, sid, user, backup, tls, storage=None):
    secret = secrets.token_hex(32)
    api, sftp, profiler = port(), port(), port()
    calls = []
    cloud = str(uuid.uuid4())
    parts = {}
    release_download = threading.Event()
    server = dict(uuid=sid, settings=dict(
        uuid=sid, meta=dict(name="compare", description="test"), suspended=False,
        invocation="/bin/sh", skip_egg_scripts=False, environment={"MODE":"test"}, labels={},
        allocations={"default":{"ip":"127.0.0.1","port":25565},"mappings":{}},
        build=dict(memory_limit=128, swap=0, io_weight=500, cpu_limit=100, disk_space=256,
                   threads="", oom_disabled=False), crash_detection_enabled=True, mounts=[],
        egg=dict(id=user, file_denylist=["*.secret"]), container=dict(image="~alpine:3.21")),
        process_configuration=dict(startup=dict(done=["regex:^READY"], user_interaction=[], strip_ansi=True),
                                   stop=dict(type="command", value="exit"), configs=[]))

    class Panel(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, data=None):
            body = json.dumps(data).encode() if data is not None else b""
            self.send_response(200 if body else 204)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_PUT(self):
            parts[self.path] = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("ETag", f'"part-{self.path[-1]}"')
            self.end_headers()

        def do_GET(self):
            path = urlparse(self.path).path
            if path.endswith("/servers"):
                self.reply(dict(data=[], meta=dict(current_page=1, last_page=1, per_page=50, total=0)))
            elif path.endswith("/"+cloud):
                size = int(parse_qs(urlparse(self.path).query)["size"][0])
                if storage:
                    return self.reply(storage.start(cloud,size))
                self.reply(dict(parts=[remote+"/part1", remote+"/part2"], part_size=(size+1)//2))
            elif path == "/archive":
                body = parts["/part1"] + parts["/part2"]
                self.send_response(200)
                self.send_header("Content-Type","application/x-gzip")
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path in ("/source.txt","/slow"):
                self.send_response(200)
                self.send_header("Content-Length","8")
                self.send_header("Content-Disposition",'attachment; filename="from-header.txt"')
                self.end_headers()
                self.wfile.write(b"test")
                if path=="/slow":
                    release_download.wait(15)
                self.wfile.write(b"data")
            elif path.endswith("/install"):
                self.reply(dict(container_image="alpine:3.21", entrypoint="/bin/sh",
                                script="echo installed > /mnt/server/installed\n"))
            elif path.endswith("/"+sid):
                self.reply(server)
            else:
                self.send_error(404)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            path = urlparse(self.path).path
            if path.endswith("/sftp/auth"):
                self.reply(dict(user=user, server=sid, permissions=["*"]))
            else:
                calls.append((path, json.loads(body or b"{}")))
                self.reply()

    panel = ThreadingHTTPServer(("127.0.0.1", 0), Panel)
    threading.Thread(target=panel.serve_forever, daemon=True).start()
    remote = f"http://127.0.0.1:{panel.server_port}"
    system = {name:str(root/name) for name in ("root_directory","log_directory","data","tmp_directory",
                                              "archive_directory","backup_directory")}
    system.update(timezone="UTC", enable_log_rotate=False, check_permissions_on_boot=False,
                  user=dict(rootless=dict(enabled=True, container_uid=os.getuid(), container_gid=os.getgid())),
                  backups=dict(restore_host_allowlist=["127.0.0.1"]),
                  machine_id=dict(enabled=True, directory=str(root/"machine")),
                  sftp=dict(bind_address="127.0.0.1", bind_port=sftp))
    config = dict(uuid=user, token_id="compare", token=secret, remote=remote, system=system,
                  api=dict(host="127.0.0.1",port=api,upload_limit=1,remote_download_allowlist=["127.0.0.1"]),
                  docker=dict(network=dict(name="none", network_mode="none")))
    cert, key = root/"cert.pem", root/"key.pem"
    if tls:
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1",
                        "-keyout",key,"-out",cert],check=True,stderr=subprocess.PIPE)
        config["api"]["ssl"] = dict(enabled=True,cert=str(cert),key=str(key))
    config_path = root/"config.yml"
    config_path.write_text(yaml.safe_dump(config))
    log = root/"daemon.log"
    process = subprocess.Popen([binary,"--config",config_path,"--pprof","--pprof-block-rate","1","--pprof-port",str(profiler)], stdout=log.open("wb"), stderr=subprocess.STDOUT)
    base = ("https" if tls else "http")+f"://127.0.0.1:{api}/api"
    path = "/servers/"+sid
    files = path+"/files"
    data = root/"data"/sid
    results = {}

    def http(method, route, **kw):
        if process.poll() is not None:
            raise RuntimeError("daemon stopped")
        return requests.request(method, base+route, headers={"Authorization":"Bearer "+secret}, timeout=12, verify=str(cert) if tls else True, **kw)

    def transfer(route, scope, claims, name=None, **kwargs):
        signed = token(secret, dict(scope=scope, server_uuid=sid, user_uuid=user,
                                    unique_id=str(uuid.uuid4()), **claims))
        response = requests.request("POST" if kwargs else "GET",base.removesuffix("/api")+route,
                                    params={"token":signed,"directory":"/"}, timeout=12,
                                    verify=str(cert) if tls else True, **kwargs)
        if name:
            results[name] = response.status_code
            results[name+" message"] = response.json()["error"] if not response.ok else None
            return
        results[scope] = response.status_code
        assert response.ok, (scope, response.status_code, response.text[:100])
        return response

    def check(name, method, route, **kw):
        r = http(method, route, **kw)
        results[name] = r.status_code
        return r

    try:
        wait_for(lambda: http("GET","/servers").status_code == 200)
        profile = requests.get(f"http://127.0.0.1:{profiler}/debug/pprof/profile?seconds=1", timeout=15)
        profile.raise_for_status()
        (root/"profile.gz").write_bytes(profile.content)
        subprocess.run(["go","tool","pprof","-top",root/"profile.gz"],check=True,stdout=subprocess.DEVNULL,timeout=20)
        results["pprof"] = True
        block = requests.get(f"http://127.0.0.1:{profiler}/debug/pprof/block",timeout=10)
        block.raise_for_status()
        (root/"block.gz").write_bytes(block.content)
        subprocess.run(["go","tool","pprof","-top",root/"block.gz"],check=True,stdout=subprocess.DEVNULL,timeout=20)
        results["block"] = True
        profiles = f"http://127.0.0.1:{profiler}/debug/pprof/"
        def profile_get(suffix):
            response = requests.get(profiles+suffix, timeout=15)
            assert response.headers.get("X-Content-Type-Options")=="nosniff"
            return response
        index = profile_get("").text
        for name in ("heap","allocs","threadcreate","goroutine","mutex","block"):
            assert name in index
            response = profile_get(name)
            response.raise_for_status()
            results[name+" attachment"] = response.headers["Content-Disposition"]
            (root/"sample.gz").write_bytes(response.content)
            subprocess.run(["go","tool","pprof","-top",root/"sample.gz"],check=True,
                           stdout=subprocess.DEVNULL,timeout=20)
            debug = profile_get(name+"?debug=1")
            assert debug.ok and debug.content
            results[name+" debug"] = debug.headers["Content-Type"]
        results["symbols"] = profile_get("symbol").text
        results["cmdline"] = profile_get("cmdline").content.split(b"\0")[1:2]==[b"--config"]
        for query in ("heap?seconds=0","heap?debug=1&seconds=1","not-a-profile"):
            response = profile_get(query)
            results[query] = [response.status_code,response.text,response.headers.get("X-Go-Pprof")]
        delta = profile_get("heap?seconds=1")
        delta.raise_for_status()
        (root/"delta.gz").write_bytes(delta.content)
        subprocess.run(["go","tool","pprof","-top",root/"delta.gz"],check=True,
                       stdout=subprocess.DEVNULL,timeout=20)
        results["delta"] = delta.headers["Content-Type"]
        trace = profile_get("trace?seconds=0.15")
        trace.raise_for_status()
        (root/"trace.out").write_bytes(trace.content)
        subprocess.run(["go","tool","trace","-d=parsed",root/"trace.out"],check=True,
                       stdout=subprocess.DEVNULL,timeout=20)
        results["trace"] = trace.headers["Content-Disposition"]
        for v in (1,2):
            info = check(f"system{v}", "GET", f"/system?v={v}").json()
            results[f"system{v} keys"] = sorted(info)
        check("create", "POST", "/servers", json=dict(uuid=sid,start_on_completion=True))
        wait_for(lambda: any(p.endswith("/install") for p,b in calls), 45)
        results["installed"] = (data/"installed").read_text().strip()
        wait_for(lambda: http("GET",path).json()["state"] in ("starting","running"))
        wait_for(lambda: subprocess.run(["docker","inspect","-f","{{.State.Running}}",sid],
                                        capture_output=True,text=True).stdout.strip()=="true")
        ws = websocket.create_connection(base.replace("http","ws",1)+path+"/ws", origin=remote,
                                         timeout=8, sslopt={"ca_certs":str(cert)} if tls else {})
        jwt = token(secret, dict(server_uuid=sid, user_uuid=user, sub=user, permissions=["websocket.connect","control.console"],scope="websocket"))
        ws.send(json.dumps(dict(event="auth",args=[jwt])))
        results["auth"] = [json.loads(ws.recv())["event"] for _ in range(2)]
        ws.send(json.dumps(dict(event="send command",args=["echo READY"])))
        seen = set()
        end = time.monotonic()+12
        while time.monotonic()<end and len(seen)<3:
            msg = json.loads(ws.recv())
            if msg["event"]=="stats" or (msg["event"]=="status" and msg["args"]==["running"]) or (msg["event"]=="console output" and msg["args"][0].startswith("READY")):
                seen.add(msg["event"])
        results["live"] = sorted(seen)
        ws.close()
        detail = check("detail","GET",path).json()
        results["detail keys"] = sorted(detail)
        results["config"] = detail["configuration"]
        results["usage keys"] = sorted(detail["utilization"])
        results["state"] = detail["state"]
        results["duplicate error"] = check("duplicate","POST","/servers",json=dict(uuid=sid)).json()["error"]
        results["invalid error"] = check("invalid","POST",path+"/power",json=dict(action="invalid")).json()["error"]
        check("commands","POST",path+"/commands",json=dict(commands=[
            "echo test; touch /home/container/busy; timeout 12 sh -c 'until test -e /home/container/release; do sleep 0.1; done'"
        ]))
        wait_for(lambda: (data/"busy").exists())
        results["log ready"] = "READY" in check("logs","GET",path+"/logs?size=10").json()["data"]
        check("stop","POST",path+"/power",json=dict(action="stop",wait_seconds=-1))
        wait_for(lambda: http("GET",path).json()["state"]=="stopping")
        try:
            busy = check("busy reinstall","POST",path+"/reinstall")
            results["busy message"] = busy.json()["error"]
        finally:
            (data/"release").touch()
        wait_for(lambda: http("GET",path).json()["state"]=="offline")
        check("ws deny","POST",path+"/ws/deny",json={"jtis":[str(uuid.uuid4())]})
        check("ws deny batch","POST",path+"/ws/deny",json={"jtis":["test"]*1001})
        for use_header in (False,True):
            label = "pull header" if use_header else "pull explicit"
            answer = check(label,"POST",files+"/pull",json=dict(url=remote+"/source.txt",root="/",
                           file_name="explicit.txt",use_header=use_header,foreground=True))
            results[label+" stat"] = {k:v for k,v in answer.json().items() if k not in ("created","modified")}
            name = "from-header.txt" if use_header else "explicit.txt"
            results[label+" data"] = (data/name).read_text() if (data/name).is_file() else None
        pending = check("pull async","POST",files+"/pull",json=dict(directory="/",url=remote+"/slow")).json()
        try:
            wait_for(lambda: http("GET",files+"/pull").json()["downloads"])
            active = check("pull list","GET",files+"/pull").json()["downloads"][0]
            results["pull fields"] = sorted(active)
            check("pull cancel","DELETE",files+"/pull/"+pending["identifier"])
            wait_for(lambda: not http("GET",files+"/pull").json()["downloads"])
        finally:
            release_download.set()
        check("write","POST",files+"/write?file=hello.txt",data=b"hello")
        results["contents"] = check("read","GET",files+"/contents?file=hello.txt").text
        results["denied error"] = check("denied","POST",files+"/write?file=bad.secret",data=b"bad").json()["error"]
        missing = check("missing","GET",files+"/contents?file=missing").json()
        results["missing error"] = missing["error"]
        assert uuid.UUID(missing["request_id"])
        (data/"hidden.secret").write_text("fixture")
        items = check("list","GET",files+"/list-directory?directory=/").json()
        results["hidden"] = not any(i["name"]=="hidden.secret" for i in items)
        (data/"hidden.secret").unlink()
        results["file keys"] = sorted(next(i for i in items if i["name"]=="hello.txt"))
        for query in ["", "1"]:
            response = check("download"+query,"GET",files+"/contents?file=hello.txt&download="+query)
            results["mime"+query] = response.headers.get("X-Mime-Type")
            results["attachment"+query] = response.headers.get("Content-Disposition","")
        check("rename","PUT",files+"/rename",json={"root":"/","files":[{"from":"hello.txt","to":"world.txt"}]})
        check("mkdir","POST",files+"/create-directory",json={"root":"/","name":"sub"})
        check("chmod","POST",files+"/chmod",json={"root":"/","files":[{"file":"world.txt","mode":"600"}]})
        results["mode"] = oct((data/"world.txt").stat().st_mode & 0o777)
        after = http("GET",files+"/list-directory?directory=/").json()
        entry = next(i for i in after if i["name"]=="world.txt")
        results["chmod api"] = [entry["mode"],entry["mode_bits"]]
        check("copy","POST",files+"/copy",json={"location":"world.txt"})
        compressed = check("compress","POST",files+"/compress",json={"root":"/","files":["world.txt"]})
        if compressed.ok:
            check("decompress","POST",files+"/decompress",json={"root":"/","file":compressed.json()["name"]})
        payload = root/"value"
        payload.write_bytes(b"sftp-test")
        ftp = subprocess.run(["sshpass","-p","test","sftp","-P",str(sftp),"-oStrictHostKeyChecking=no",
                              "-oUserKnownHostsFile=/dev/null","-oPreferredAuthentications=password",
                              "test."+sid[:8]+"@127.0.0.1"], input=f"put {payload} via.txt\nget via.txt {root}/received\nbye\n",
                             capture_output=True,text=True,timeout=12)
        results["sftp"] = (root/"received").exists() and (root/"received").read_bytes()==payload.read_bytes()
        if not results["sftp"]:
            print(ftp.stderr[-450:])
        transfer("/upload/file","file-upload",{},files={"files":("panel.txt",b"panel test")})
        transfer("/upload/file","file-upload",{},"oversize",files={"files":("large.txt",b"x"*(1024*1024+1))})
        transfer("/upload/file","file-upload",{},"parts limit",files=[("ignored",(None,""))]*1001)
        transfer("/upload/file","file-upload",{},"batch limit",
                 files=[("files",("batch.bin",b"y"*(1024*1024)))]*11)
        (data/"batch.bin").unlink(missing_ok=True)
        downloaded = transfer("/download/file","file-download",dict(file_path="panel.txt"))
        assert downloaded.content == b"panel test"
        results["file attachment"] = downloaded.headers["Content-Disposition"]
        check("backup","POST",path+"/backup",json=dict(adapter="wings",uuid=backup,ignore=""))
        wait_for(lambda: any(p.endswith("/"+backup) for p,b in calls))
        results["backup success"] = next(b["successful"] for p,b in calls if p.endswith("/"+backup))
        archive = transfer("/download/backup","backup-download",dict(backup_uuid=backup))
        results["archive type"] = archive.headers["Content-Type"]
        with tarfile.open(fileobj=io.BytesIO(archive.content),mode="r:gz") as tar:
            entry = next(item for item in tar if item.name.lstrip("./")=="panel.txt")
            assert tar.extractfile(entry).read()==b"panel test"
        check("delete file","POST",files+"/delete",json={"root":"/","files":["world.txt"]})
        check("restore","POST",path+"/backup/"+backup+"/restore",json=dict(adapter="wings",truncate_directory=True))
        wait_for(lambda: any(p.endswith("/restore") for p,b in calls))
        results["restored"] = (data/"world.txt").read_text()
        check("delete backup","DELETE",path+"/backup/"+backup)
        if storage:
            sample = os.urandom(6*1024*1024)
            (data/"sample.bin").write_bytes(sample)
        check("s3 backup","POST",path+"/backup",json=dict(adapter="s3",uuid=cloud,ignore=""))
        wait_for(lambda: any(p.endswith("/"+cloud) for p,b in calls))
        uploaded = next(b for p,b in calls if p.endswith("/"+cloud))
        assert uploaded["successful"], "S3 upload failed"
        if storage:
            download = storage.complete(uploaded)
            results["s3 parts"] = [part["part_number"] for part in uploaded["parts"]]
            (data/"sample.bin").unlink()
        else:
            results["s3 parts"] = uploaded["parts"]
            assert len(parts)==2 and sum(map(len,parts.values()))==uploaded["size"]
            download = remote+"/archive"
        (data/"world.txt").unlink()
        response = check("s3 restore","POST",path+"/backup/"+cloud+"/restore",
                         json=dict(adapter="s3",download_url=download,truncate_directory=True))
        assert response.ok, response.text
        wait_for(lambda: any(p.endswith("/"+cloud+"/restore") and b["successful"] for p,b in calls))
        if storage:
            assert (data/"sample.bin").read_bytes()==sample
        results["s3 restored"] = (data/"world.txt").read_text()
        check("deauthorize","POST","/deauthorize-user",json=dict(user=user,servers=[sid]))
        check("sync","POST",path+"/sync")
        (data/"installed").unlink()
        check("reinstall","POST",path+"/reinstall")
        wait_for(lambda: any(p.endswith("/install") and b.get("reinstall") for p,b in calls),45)
        results["reinstalled"] = (data/"installed").read_text().strip()
        for label, route in (("cancel incoming","/transfers/"+sid), ("cancel outgoing",path+"/transfer")):
            response = check(label,"DELETE",route)
            results[label+" error"] = response.json()["error"]
        # The two test nodes share a Docker socket. Free the offline source's
        # container name before the destination creates its own container.
        subprocess.run(["docker","rm",sid],capture_output=True,timeout=15)
        destination = root/"target"
        destination.mkdir()
        peer_secret = secrets.token_hex(32)
        peer_port = port()
        settings = {key:(str(destination/key) if isinstance(value,str) and value.startswith(str(root)+"/") else value)
                    for key,value in system.items()}
        settings.update(sftp=dict(bind_address="127.0.0.1",bind_port=port()),
                        machine_id=dict(enabled=True,directory=str(destination/"machine")))
        peer_config = dict(config,system=settings,token=peer_secret,uuid=str(uuid.uuid4()),
                           api=dict(host="127.0.0.1",port=peer_port))
        peer_path = destination/"config.yml"
        peer_path.write_text(yaml.safe_dump(peer_config))
        peer_log = destination/"daemon.log"
        receiver = subprocess.Popen([peer,"--config",peer_path],stdout=peer_log.open("wb"),stderr=subprocess.STDOUT)
        try:
            peer_url = f"http://127.0.0.1:{peer_port}/api"
            headers = {"Authorization":"Bearer "+peer_secret}
            wait_for(lambda: requests.get(peer_url+"/servers",headers=headers,timeout=3).ok)
            payload = os.urandom(256*1024)
            (data/"sub").mkdir(exist_ok=True)
            (data/"sub"/"world.dat").write_bytes(payload)
            # JWT timestamps have one-second precision. Issue after the boot second.
            ready_second = int(time.time())
            wait_for(lambda: int(time.time()) > ready_second)
            signed = token(peer_secret,dict(sub=sid,scope="transfer"))
            invalid = requests.post(peer_url+"/transfers",headers={"Authorization":"Bearer "+signed},
                                    files=[("archive",("archive.tar.gz",archive.content)),
                                           ("checksum",(None,"0"*64))],timeout=20)
            results["checksum mismatch"] = invalid.status_code
            wait_for(lambda: any(p.endswith("/transfer/failure") for p,b in calls))
            wait_for(lambda: not (destination/"data"/sid).exists())
            callback_start = len(calls)
            check("transfer","POST",path+"/transfer",json=dict(url=peer_url+"/transfers",token="Bearer "+signed))
            wait_for(lambda: any("/transfer/" in p for p,b in calls[callback_start:]),45)
            assert [p.rsplit("/",1)[-1] for p,b in calls[callback_start:] if "/transfer/" in p]==["success"]
            received = requests.get(peer_url+files+"/contents?file=sub/world.dat",headers=headers,timeout=10)
            assert received.content==payload
            results["peer transfer"] = received.status_code
        except Exception:
            print(peer_log.read_text(errors="replace")[-900:].replace(peer_secret,"[test]"))
            raise
        finally:
            receiver.terminate()
            try:
                receiver.wait(10)
            except subprocess.TimeoutExpired:
                receiver.kill()
                receiver.wait()
        check("update","POST","/update",json={"api":{"upload_limit":32}})
        results["persisted"] = yaml.safe_load(config_path.read_text())["api"]["upload_limit"]
        check("delete server","DELETE",path)
        wait_for(lambda: not data.exists())
        results["deleted"] = True
    except Exception as error:
        print(type(error).__name__, str(error)[:260], log.read_text(errors="replace")[-1800:], flush=True)
        results["failed"] = True
    finally:
        process.terminate()
        try:
            process.wait(12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        panel.shutdown()
        panel.server_close()
        for name in (sid,sid+"_installer"):
            subprocess.run(["docker","rm","-fv",name], capture_output=True,timeout=15)
    print(binary, len(results), "checks", flush=True)
    return results


def compare(binaries, tls=False, storage=None):
    ids = [str(uuid.uuid4()) for _ in range(3)]
    outputs = []
    for index, binary in enumerate(binaries):
        with tempfile.TemporaryDirectory() as directory:
            outputs.append(run(binary,binaries[1-index],Path(directory),*ids,tls,storage))
    go, rust = outputs
    delta = {k:(go.get(k),rust.get(k)) for k in go.keys()|rust.keys() if go.get(k)!=rust.get(k)}
    print("differences",delta)
    assert not delta and not go.get("failed")
    assert go["hidden"] and go["chmod api"]==["-rw-------","600"]
    assert go["cmdline"] and go["symbols"]=="num_symbols: 1\n"
    assert go["pull header data"]==go["pull explicit data"]=="testdata"
    assert go["sftp"] and go["state"]=="running" and go["log ready"]
    assert go["live"]==["console output","stats","status"]
    assert go["backup success"] and go["contents"]==go["restored"]==go["s3 restored"]=="hello"
    assert go["persisted"]==32 and go["installed"]=="installed"
    for key, value in go.items():
        if type(value) is int and key!="persisted":
            expected = {"denied":403,"missing":500,"duplicate":409,"invalid":422,"oversize":400,"parts limit":400,"busy reinstall":409,"batch limit":400,"cancel incoming":409,"cancel outgoing":409,"checksum mismatch":500,"ws deny batch":400}.get(key)
            assert value==expected if expected else 200<=value<300, (key,value)


if __name__ == "__main__":
    tls = sys.argv[3:]==["--tls"]
    if len(sys.argv)!=3 and not tls:
        sys.exit(__doc__)
    compare(sys.argv[1:3], tls)
