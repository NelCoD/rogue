"""Entrypoints for the disposable Linux containers in the revocation test."""
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys


LAB = Path("/lab")
SHARED = Path("/qa")
GATEWAY = SHARED / "gateway"
SSH = SHARED / "ssh"
# Only the panel container sees its signing keys, database and admin token.
PRIVATE = Path("/run/qa-control")
STATE = PRIVATE / "state"
ROUTES = PRIVATE / "routes.json"
CONTROL = [LAB / "betty-control", "-dir", STATE, "-config", ROUTES]
GATEWAY_IP = "10.245.9.3"
SSH_IP = "10.245.9.4"
ECHO_IP = "10.245.9.10"


def run(*args, data=b""):
    subprocess.run(args, input=data, stdout=subprocess.DEVNULL, check=True, timeout=15)


def gateway_pki(endpoint):
    ca = PRIVATE / "ca.crt"
    key = PRIVATE / "ca.key"
    csr = PRIVATE / "gateway.csr"
    ext = PRIVATE / "gateway.ext"
    ec = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    run("openssl", "req", "-x509", *ec, "-days", "2", "-subj", "/CN=QA gateway CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
        "-keyout", key, "-out", ca)
    run("openssl", "req", "-new", *ec, "-subj", "/CN=QA gateway",
        "-keyout", GATEWAY / "server.key", "-out", csr)
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{endpoint}\n")
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", key, "-set_serial", "1",
        "-days", "1", "-extfile", ext, "-out", GATEWAY / "server.crt")
    shutil.copyfile(ca, GATEWAY / "ca.crt")


def setup(mode):
    # Fail on a reused volume rather than keeping an earlier key or grant.
    PRIVATE.mkdir()
    SHARED.chmod(0o700)
    GATEWAY.mkdir()
    endpoint = SSH_IP if mode == "ssh" else GATEWAY_IP
    gateway_pki(endpoint)
    route = dict(id="qa", gateway="qa", ca_file="ca.crt", exit_location="Lab",
                 endpoint=endpoint, port=22 if mode == "ssh" else 4433, server_name=endpoint,
                 test_subnet=ECHO_IP + "/32", dns=ECHO_IP)
    if mode == "ssh":
        SSH.mkdir()
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", SSH / "host")
        # SSHRoute expects the raw public key, not the OpenSSH wire encoding.
        wire = base64.b64decode((SSH / "host.pub").read_text().split()[1], validate=True)
        if len(wire) != 51 or not wire.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"):
            raise ValueError("unexpected SSH host key")
        route["ssh"] = dict(user="betty-tunnel", gateway_port=14433,
                            host_key=base64.b64encode(wire[-32:]).decode("ascii"))
    ROUTES.write_text(json.dumps(dict(address="192.0.2.2:8443", routes=[route])))
    run(*CONTROL, "-init")
    shutil.copyfile(STATE / "gateway-qa.json", GATEWAY / "betty-gateway.json")
    if mode == "ssh":
        shutil.copyfile(STATE / "gateway-qa.json", SSH / "feed.json")


def manage():
    action = sys.stdin.buffer.readline(16385)
    if len(action) > 16384 or not isinstance(json.loads(action), dict):
        raise ValueError("expected one panel action")
    token = (STATE / "admin.token").read_text().strip()
    # Do not follow redirects or pass the bearer token through argv or the environment.
    conn = http.client.HTTPConnection("127.0.0.1", 8787, timeout=5)
    try:
        conn.request("POST", "/manage", body=action, headers={
            "Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"management HTTP status {response.status}")
        result = json.load(response)
    finally:
        conn.close()
    result.pop("QR", None)
    print(json.dumps(result))


def gateway(mode):
    Path("/etc/rogue").symlink_to(GATEWAY, target_is_directory=True)
    os.environ.update(ROGUE_BENCH="1", ROGUE_ALLOWED_NETWORK="10.245.9.0/24",
                      BETTY_SSH_GATEWAY="1" if mode == "ssh" else "0")
    os.execl(LAB / "rogue-go", "rogue-go")


def sshd():
    import pwd

    for user in ("betty-feed", "betty-tunnel"):
        run("adduser", "-D", "-H", "-s", "/bin/false", user)
    # Alpine creates locked accounts. Permit only public-key authentication.
    run("chpasswd", data=f"betty-tunnel:{secrets.token_hex(32)}\n".encode())
    feed = Path("/etc/betty-ssh")
    feed.mkdir()
    gid = pwd.getpwnam("betty-feed").pw_gid
    os.chown(feed, 0, gid)
    feed.chmod(0o750)
    config = shutil.copyfile(SSH / "feed.json", feed / "feed.json")
    os.chown(config, 0, gid)
    config.chmod(0o640)
    # The helper and all parent directories must be root-owned and executable
    # outside the Windows bind mount, including for AuthorizedKeysCommandUser.
    helper = Path("/opt/betty-ssh")
    helper.mkdir(parents=True)
    helper.chmod(0o755)
    shutil.copyfile(LAB / "betty-ssh-keys", helper / "betty-ssh-keys").chmod(0o755)
    Path("/run/sshd").mkdir(exist_ok=True)
    conf = Path("/run/qa-sshd.conf")
    conf.write_text(f"ListenAddress {SSH_IP}\nHostKey {SSH / 'host'}\n"
                    "AllowUsers betty-tunnel\nPermitRootLogin no\n"
                    "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                    "LogLevel ERROR\n" + (LAB / "02-betty-tunnel.conf").read_text())
    server = ["/usr/sbin/sshd", "-e", "-f", conf]
    run(*server, "-t")
    # Reproduce the host's loopback-only published port in this namespace.
    subprocess.Popen(["socat", "TCP4-LISTEN:14433,bind=127.0.0.1,reuseaddr,fork",
                      f"TCP4:{GATEWAY_IP}:4433"], stdin=subprocess.DEVNULL)
    os.execv(server[0], [*map(str, server), "-D"])


def main():
    if Path(__file__).resolve() != LAB / "lab.py" or not SHARED.is_mount():
        raise SystemExit("requires the isolated revocation lab and its /qa volume")
    os.umask(0o077)
    match sys.argv[1:]:
        case ["setup", "ssh" | "tls" as mode]:
            setup(mode)
        case ["panel"]:
            os.execv(CONTROL[0], list(map(str, CONTROL)))
        case ["manage"]:
            manage()
        case ["gateway", "ssh" | "tls" as mode]:
            gateway(mode)
        case ["sshd"]:
            sshd()
        case _:
            raise SystemExit("expected setup MODE, panel, manage, gateway MODE or sshd")


if __name__ == "__main__":
    main()
