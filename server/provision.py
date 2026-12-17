#!/usr/bin/env python3
"""Provision Rogue TLS identities on the operator's Unix machine."""

import argparse
import contextlib
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile


def server_san(host):
    try:
        return "IP:" + str(ipaddress.IPv4Address(host))
    except ValueError:
        labels = host.split(".")
        if (len(host) > 253 or not any(c.isalpha() for c in host)
                or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                           for label in labels)):
            raise ValueError("supply a DNS hostname or IPv4 address")
        return "DNS:" + host


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdin=subprocess.DEVNULL)


def key(path):
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-out", path)


def sign(authority, output, name, usage, san=None):
    with tempfile.TemporaryDirectory(dir=output) as temp:
        csr = Path(temp, "request.pem")
        extensions = Path(temp, "extensions.cnf")
        policy = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                  "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
                  f"extendedKeyUsage={usage}\n")
        if san:
            policy += f"subjectAltName={san}\n"
        extensions.write_text(policy)
        openssl("req", "-new", "-key", output / (name + ".key"), "-subj", "/CN=rogue-" + name,
                "-out", csr)
        certificate = Path(temp, "certificate.pem")
        openssl("x509", "-req", "-in", csr, "-CA", authority / "ca.crt", "-CAkey",
                authority / "ca.key", "-set_serial", str(secrets.randbits(159) or 1),
                "-days", "365", "-sha256", "-extfile", extensions, "-out", certificate)
        os.replace(certificate, output / (name + ".crt"))


def issue(authority, output, name, usage, san=None):
    key(output / (name + ".key"))
    sign(authority, output, name, usage, san)
    shutil.copyfile(authority / "ca.crt", output / "ca.crt")


@contextlib.contextmanager
def locked(directory):
    import fcntl

    with (directory / ".lock").open("a") as lockfile:
        fcntl.flock(lockfile, fcntl.LOCK_EX)
        yield


def set_pin(directory, contents):
    runtime = directory / "runtime"
    pin = tempfile.NamedTemporaryFile(mode="w", dir=runtime, delete=False)
    try:
        with pin:
            pin.write(contents)
        os.replace(pin.name, runtime / "peer.sha256")
    except BaseException:
        Path(pin.name).unlink(missing_ok=True)
        raise


def new_peer(directory):
    # Keep keys and certificate together across rotation. Only the public pin
    # is part of the server material transferred to the VPS.
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        work = Path(temp)
        bundle = work / "identity"
        bundle.mkdir()
        issue(directory / "authority", bundle, "peer", "clientAuth")
        der = ssl.PEM_cert_to_DER_cert((bundle / "peer.crt").read_text())
        fingerprint = hashlib.sha256(der).hexdigest()
        relative = Path("issued") / fingerprint
        link = work / "link"
        link.symlink_to(relative)
        # Stage a rollback link before switching. The two replacements are
        # serialized by locked(), but a crash between them still needs recovery.
        peer = directory / "peer"
        previous = work / "previous"
        try:
            target = os.readlink(peer)
        except FileNotFoundError:
            previous = None
        else:
            previous.symlink_to(target)

        issued = directory / relative
        switched = False
        bundle.rename(issued)
        try:
            os.replace(link, peer)
            switched = True
            set_pin(directory, fingerprint + "\n")
        except BaseException:
            if switched:
                if previous is None:
                    peer.unlink()
                else:
                    os.replace(previous, peer)
            # Only discard the unpublished identity once the link is restored.
            issued.rename(bundle)
            raise


def initialize(directory, host):
    san = server_san(host)
    # Exclusive creation also protects an existing deployment on accidental retry.
    directory.mkdir(mode=0o700)
    try:
        with locked(directory):
            authority = directory / "authority"
            runtime = directory / "runtime"
            for path in (authority, runtime, directory / "issued"):
                path.mkdir()
            key(authority / "ca.key")
            openssl("req", "-new", "-x509", "-sha256", "-days", "3650",
                    "-key", authority / "ca.key", "-subj", "/CN=Rogue VPN CA",
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-addext", "subjectKeyIdentifier=hash", "-out", authority / "ca.crt")
            issue(authority, runtime, "server", "serverAuth", san)
            new_peer(directory)
    except BaseException:
        shutil.rmtree(directory)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("init", "rotate", "revoke", "renew-server"):
        command = commands.add_parser(action)
        command.add_argument("directory", type=Path)
        if action in ("init", "renew-server"):
            command.add_argument("host", help="DNS name or IPv4 address clients will verify")
    args = parser.parse_args()
    if os.name != "posix":
        parser.error("provisioning requires Unix file locking and OpenSSL")
    os.umask(0o077)
    try:
        if args.action == "init":
            initialize(args.directory, args.host)
        else:
            with locked(args.directory):
                if args.action == "rotate":
                    new_peer(args.directory)
                elif args.action == "renew-server":
                    sign(args.directory / "authority", args.directory / "runtime",
                         "server", "serverAuth", server_san(args.host))
                else:
                    set_pin(args.directory, "")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"provision: {exc}\n")


if __name__ == "__main__":
    main()
