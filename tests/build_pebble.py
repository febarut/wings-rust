"""Build disposable local-CA variants. Never install these test binaries."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


def build(work, pebble):
    for binary, package in [("pebble","pebble"),("dns","pebble-challtestsrv")]:
        subprocess.run(["go","build","-mod=readonly","-o",work/binary,"./cmd/"+package],cwd=pebble,check=True)
    go = Path("../wings").resolve()
    root = go/"cmd/root.go"
    directory = "https://127.0.0.1:14000/dir"
    code = root.read_text()
    assert code.count("m := autocert.Manager{")==1
    code = code.replace("m := autocert.Manager{",
                        'm := autocert.Manager{Client: &acme.Client{DirectoryURL: "'+directory+'"},')
    code = code.replace('":http", m.HTTPHandler', '"127.0.0.1:5002", m.HTTPHandler')
    (work/"root.go").write_text(code)
    (work/"overlay.json").write_text(json.dumps({"Replace":{str(root):str(work/"root.go")}}))
    subprocess.run(["go","build","-mod=readonly","-buildvcs=false","-overlay",work/"overlay.json",
                    "-o",work/"go-test","."],cwd=go,check=True)
    rust = work/"rust-test"
    rust.mkdir(exist_ok=True)
    for name in ("Cargo.toml","Cargo.lock"):
        shutil.copy(name,rust)
    shutil.copytree("src",rust/"src",dirs_exist_ok=True)
    router = rust/"src/router/mod.rs"
    code = router.read_text()
    assert code.count(".directory_lets_encrypt(true)")==1
    code = code.replace('"0.0.0.0:80"', '"127.0.0.1:5002"')
    code = code.replace(".directory_lets_encrypt(true)",'''
                .directory("https://127.0.0.1:14000/dir")
                .client_tls_config({
                    use rustls_acme::rustls::{ClientConfig,RootCertStore,pki_types::CertificateDer};
                    let mut roots = RootCertStore::empty();
                    roots.add(CertificateDer::from(include_bytes!("../../pebble.der").to_vec()))?;
                    std::sync::Arc::new(ClientConfig::builder_with_provider(
                        rustls_acme::rustls::crypto::aws_lc_rs::default_provider().into())
                        .with_safe_default_protocol_versions()?.with_root_certificates(roots)
                        .with_no_client_auth())
                })''')
    router.write_text(code)
    subprocess.run(["openssl","x509","-in",pebble/"test/certs/pebble.minica.pem",
                    "-outform","DER","-out",rust/"pebble.der"],check=True)
    subprocess.run(["cargo","build","--locked","--offline","--quiet","-j","4"],cwd=rust,check=True)
    shutil.copy(rust/"target/debug/wings",work/"rust-test-bin")


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
