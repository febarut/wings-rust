"""Test both Wings binaries against the official Panel image and MariaDB."""
import os
import secrets
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import requests
import yaml
from compare_daemons import port, wait_for


def docker(*args, **kw):
    return subprocess.run(["docker", *args], check=True, **kw)


def compare(panel, binary, root, remote, node, sid, token_id, secret, password):
    api, sftp = port(), port()
    system = {key:str(root/key) for key in ("root_directory","log_directory","tmp_directory",
                                           "data","archive_directory","backup_directory")}
    system.update(timezone="UTC", enable_log_rotate=False, check_permissions_on_boot=False,
                  user=dict(rootless=dict(enabled=True,container_uid=os.getuid(),container_gid=os.getgid())),
                  machine_id=dict(enabled=True,directory=str(root/"machine")),
                  sftp=dict(bind_address="127.0.0.1",bind_port=sftp))
    config = dict(uuid=node,token_id=token_id,token=secret,remote=remote,system=system,
                  api=dict(host="127.0.0.1",port=api),docker=dict(network=dict(name="none",network_mode="none")))
    path = root/"config.yml"
    path.write_text(yaml.safe_dump(config))
    log = root/"daemon.log"
    process = subprocess.Popen([binary,"--config",path], stdout=log.open("wb"),stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{api}/api/servers/{sid}"
    data = root/"data"/sid

    def call(method, suffix="", **kw):
        if process.poll() is not None:
            raise RuntimeError("daemon stopped")
        return requests.request(method,url+suffix,headers={"Authorization":"Bearer "+secret},timeout=15,**kw)

    try:
        wait_for(lambda: call("GET").ok)
        result = dict(configuration=call("GET").json()["configuration"])
        result["sync"] = call("POST","/sync").status_code
        docker("exec",panel,"php","artisan","tinker","--execute=DB::table('servers')->update(['installed_at'=>null]);")
        result["reinstall"] = call("POST","/reinstall").status_code
        wait_for(lambda: (data/"installed").exists(), 45)
        def panel_confirmed():
            query = "echo DB::table('servers')->whereNotNull('installed_at')->whereNull('status')->count();"
            return docker("exec",panel,"php","artisan","tinker","--execute="+query,
                          capture_output=True,text=True).stdout.strip()=="1"
        wait_for(panel_confirmed)
        result["installed"] = (data/"installed").read_text().strip()
        local = root/"received"
        subprocess.run(["sshpass","-e","sftp","-P",str(sftp),"-oStrictHostKeyChecking=no",
                        "-oUserKnownHostsFile=/dev/null","-oPreferredAuthentications=password",
                        "compare."+sid[:8]+"@127.0.0.1"],input=f"get installed {local}\nbye\n",
                       env=dict(os.environ,SSHPASS=password),text=True,check=True,timeout=15)
        result["sftp"] = local.read_text().strip()
        assert result["installed"]==result["sftp"]=="real-panel"
        assert result["sync"]==204 and result["reinstall"]==202
        return result
    except Exception:
        print(log.read_text(errors="replace")[-1800:].replace(secret,"[test]"))
        raise
    finally:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        for container in (sid,sid+"_installer"):
            subprocess.run(["docker","rm","-fv",container],capture_output=True,timeout=15)


def run(panel, remote, binaries):
    node, sid = str(uuid.uuid4()), str(uuid.uuid4())
    token_id, secret, password = secrets.token_hex(8), secrets.token_hex(32), secrets.token_hex(12)
    env = dict(NODE_UUID=node,SERVER_UUID=sid,TEST_ID=token_id,TEST_SECRET=secret,TEST_PASSWORD=password)
    with Path(__file__).with_name("panel_fixture.php").open() as fixture:
        docker("exec","-i",*[part for key in env for part in ("-e",key)],panel,"php",
               env=dict(os.environ,**env),stdin=fixture)
    response = requests.get(remote+"/api/remote/servers",
                            headers={"Authorization":f"Bearer {token_id}.{secret}","Accept":"application/json"},timeout=10)
    assert response.ok, (response.status_code,response.text[:140])
    assert len(response.json()["data"])==1
    results = []
    for binary in binaries:
        with tempfile.TemporaryDirectory() as root:
            results.append(compare(panel,binary,Path(root),remote,node,sid,token_id,secret,password))
            print(binary,"Panel OK")
    go, rust = results
    assert go==rust, {key:(go[key],rust[key]) for key in go if go[key]!=rust[key]}
    print("Panel configuration, sync, reinstall and SFTP matched")


def main(binaries):
    name = "wings-test-"+secrets.token_hex(6)
    db, panel = name+"-db", name+"-panel"
    http = port()
    remote = f"http://127.0.0.1:{http}"
    password = secrets.token_hex(20)
    env = dict(os.environ,MARIADB_PASSWORD=password,DB_PASSWORD=password,APP_KEY=secrets.token_hex(16))
    docker("network","create",name)
    try:
        docker("run","-d","--name",db,"--network",name,"--network-alias","db",
               "-e","MARIADB_RANDOM_ROOT_PASSWORD=yes","-e","MARIADB_DATABASE=panel",
               "-e","MARIADB_USER=panel","-e","MARIADB_PASSWORD","mariadb:11.4",env=env)
        wait_for(lambda: subprocess.run(["docker","exec",db,"healthcheck.sh","--connect","--innodb_initialized"],
                                        capture_output=True).returncode==0, 60)
        docker("run","-d","--name",panel,"--network",name,"--entrypoint","php",
               "-e","APP_KEY","-e","DB_PASSWORD","-e","DB_DATABASE=panel","-e","DB_HOST=db",
               "-e","DB_USERNAME=panel","-e","APP_ENV=testing","-e","APP_URL="+remote,
               "-e","CACHE_DRIVER=array","-e","CACHE_STORE=array","-e","SESSION_DRIVER=array",
               "-e","QUEUE_CONNECTION=sync","-e","MAIL_MAILER=log","-p",f"127.0.0.1:{http}:8000",
               "ghcr.io/pterodactyl/panel:latest","-S","0.0.0.0:8000","-t","public","public/index.php",env=env)
        docker("exec",panel,"php","artisan","migrate","--seed","--force","--quiet")
        run(panel,remote,binaries)
    finally:
        subprocess.run(["docker","rm","-fv",panel,db])
        docker("network","rm",name)


if __name__ == "__main__":
    if len(sys.argv)!=3:
        sys.exit("Usage: compare_panel.py wings-go wings-rust")
    main(sys.argv[1:])
