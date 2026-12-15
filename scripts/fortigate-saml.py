#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Connect to a FortiGate IKEv2 profile with browser-based SAML."""

import argparse
from contextlib import ExitStack, suppress
from html import unescape
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.util import find_spec
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urljoin, urlsplit
import webbrowser


class ClientError(Exception):
    pass


class Callback(BaseHTTPRequestHandler):
    timeout = 2

    def log_message(self, format, *args):
        # The request URL contains the short-lived EAP credential.
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        tokens = parse_qs(url.query, keep_blank_values=True).get("tokenid", [])
        if (self.headers.get("Host") not in self.server.callback_hosts
                or url.path != "/" or len(tokens) != 1
                or not re.fullmatch(r"[A-Za-z0-9._~+/-]{1,512}", tokens[0])):
            self.send_response(400)
            self.end_headers()
            return
        self.server.token = tokens[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(
            b'<!doctype html><meta charset="utf-8"><title>VPN sign-in</title>'
            b'<p>Sign-in complete. You can close this tab.</p>'
            b'<script>history.replaceState(null,"","/");</script>'
        )


def saml_login(gateway, port, ca_file):
    uid = secrets.token_hex(16).upper()
    context = ssl.create_default_context(cafile=ca_file)
    with HTTPServer(("127.0.0.1", 0), Callback) as callback:
        callback.token = None
        callback.callback_hosts = {f"{host}:{callback.server_port}" for host in ("127.0.0.1", "localhost")}
        callback.timeout = 0.5
        request = json.dumps({
            "type": "rawData",
            "bytes": f"UID={uid}&REDIRECT_PORT={callback.server_port}",
        })
        connection = http.client.HTTPSConnection(gateway, port, timeout=10, context=context)
        try:
            connection.request("POST", "/saml_login?", request, {
                "Content-Type": "application/json",
                "User-Agent": "FortiSSLVPN (Linux; SV1 [SV{v=02.01; f=05;}])",
            })
            response = connection.getresponse()
            if response.status == 200:
                body = response.read(65536).decode(errors="replace")
                match = re.search(r"""(?:window\.)?location(?:\.href)?\s*=\s*["']([^"']+)""", body)
                location = unescape(match[1]) if match else None
            elif response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
            else:
                raise ClientError(f"FortiGate SAML endpoint returned HTTP {response.status}")
        finally:
            connection.close()
        if not location or any(ord(char) < 33 for char in location):
            raise ClientError("FortiGate did not return a usable SAML redirect")
        redirect = urljoin(f"https://{gateway}:{port}/", location)
        parsed = urlsplit(redirect)
        if (parsed.scheme != "https" or parsed.hostname != gateway.lower()
                or (parsed.port or 443) != port or parsed.username is not None):
            raise ClientError("The initial SAML redirect must use the configured HTTPS endpoint")
        print("Complete the VPN sign-in in your browser.", flush=True)
        if not webbrowser.open(redirect):
            raise ClientError("Could not open the system browser")
        deadline = time.monotonic() + 180
        while callback.token is None and time.monotonic() < deadline:
            callback.handle_request()
        if callback.token is None:
            raise ClientError("Timed out waiting for the browser sign-in")
        return uid, callback.token


def installed_selectors(session, name, child_name):
    for event in session.list_sas({"ike": name}):
        ike = event.get(name, {})
        for child in ike.get("child-sas", {}).values():
            if child.get("name") == child_name.encode() and child.get("state") == b"INSTALLED":
                return {ipaddress.ip_network(ts.decode()) for ts in child.get("remote-ts", [])}
    raise ClientError("No matching IPsec CHILD_SA is installed")


def run_worker():
    if os.environ.get("FORTIGATE_SAML_HOST_NETNS") in (None, os.readlink("/proc/self/ns/net")):
        raise ClientError("The worker requires a separate network namespace")
    import vici
    from vici.exception import CommandException, SessionException

    options = json.load(sys.stdin)
    name, child_name = options["connection"], options["child"]
    uid, token = options.pop("uid"), options.pop("token")
    vici_uri = "unix://vici.sock"
    # Use a private daemon and omit DNS and updown plugins.
    Path("strongswan.conf").write_text(f"""charon {{
    load = random nonce aes sha1 sha2 des md4 hmac gmp openssl pem eap-identity eap-mschapv2 kernel-netlink socket-default vici
    install_routes = yes
    plugins {{
        vici {{
            socket = {vici_uri}
        }}
    }}
}}
""", encoding="utf-8")
    env = dict(os.environ, STRONGSWAN_CONF=str(Path("strongswan.conf").resolve()))
    with ExitStack() as processes:
        daemon = subprocess.Popen([options["charon"], "--pid-file", "charon.pid"], env=env, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        processes.callback(stop, daemon)
        deadline = time.monotonic() + 5
        while not Path("vici.sock").is_socket():
            if daemon.poll() is not None or time.monotonic() >= deadline:
                raise ClientError("The isolated charon daemon could not start")
            time.sleep(0.05)

        # Let swanctl parse the original configuration and resolve relative includes.
        # The overlay has only a transient identity. The token stays in memory.
        overlay = Path("connection.conf")
        overlay.write_text(f'include "{options["config"]}"\n'
                           f'connections {{ {name} {{ local {{ eap_id = {uid}\n }} }} }}\n', encoding="utf-8")
        for command, path in (("--load-conns", overlay.resolve()), ("--load-creds", options["config"])):
            args = [options["swanctl"], command, "--uri", vici_uri, "--file", path]
            if command == "--load-creds":
                args.append("--noprompt")
            if subprocess.run(args, env=env, timeout=12, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode:
                raise ClientError(f"swanctl {command} failed for the configured profile")

        control = processes.enter_context(socket.socket(socket.AF_UNIX))
        control.settimeout(22)
        control.connect("vici.sock")
        session = vici.Session(control)
        profiles = {key: value for entry in session.list_conns() for key, value in entry.items()}
        profile = profiles.get(name, {})
        gateways = [address.lower() for address in profile.get("remote_addrs", [])]
        if (set(profiles) != {name} or gateways != [options["gateway"].lower().encode()]
                or profile.get("local-1", {}).get("eap_id") != uid.encode()
                or child_name not in profile.get("children", {})):
            raise ClientError("Use one connection with the matching gateway, local auth section and child")
        try:
            session.load_shared({"type": "EAP", "id": uid, "data": token, "owners": [uid]})
            del token
            for _ in session.initiate({"ike": name, "child": child_name, "timeout": "18000", "loglevel": "0"}):
                pass
            session.unload_shared({"id": uid})
        except (CommandException, SessionException, OSError):
            raise ClientError("IKEv2 authentication or EAP credential cleanup failed") from None
        selectors = installed_selectors(session, name, child_name)
        relays = {}
        for target in options["ssh"]:
            address = ipaddress.IPv4Address(target)
            if not any(address in selector for selector in selectors):
                raise ClientError(f"{target} is outside the negotiated IPsec selectors")
            # Prevent fallback to the namespace default route if the CHILD_SA disappears.
            subprocess.run(["ip", "-4", "route", "replace", "prohibit", f"{target}/32", "table", "main"],
                           check=True, timeout=3)
            path = Path(f"{target}.sock")
            relay = subprocess.Popen(["socat", f"UNIX-LISTEN:{path},fork,mode=0600",
                                      f"TCP4:{target}:22,connect-timeout=8"])
            processes.callback(stop, relay)
            relays[path] = relay
        deadline = time.monotonic() + 3
        while not all(path.is_socket() for path in relays):
            if any(relay.poll() is not None for relay in relays.values()) or time.monotonic() >= deadline:
                raise ClientError("An SSH relay could not start")
            time.sleep(0.05)
        print("VPN connected. Press Ctrl-C to disconnect.", flush=True)
        for path in relays:
            print(f"SSH socket: {path.resolve()}", flush=True)
        try:
            while True:
                time.sleep(2)
                if installed_selectors(session, name, child_name) != selectors:
                    raise ClientError("The negotiated IPsec selectors changed")
                if any(relay.poll() is not None for relay in relays.values()):
                    raise ClientError("An SSH relay stopped")
        finally:
            control.settimeout(3)
            with suppress(CommandException, SessionException, OSError):
                for _ in session.terminate({"ike": name, "timeout": "1500", "force": "yes"}):
                    pass


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def program(value):
    found = shutil.which(value)
    if not found:
        raise ClientError(f"Required executable unavailable: {value}")
    return str(Path(found).resolve())


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    if sys.argv[1:] == ["--worker"]:
        run_worker()
        return 0

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="A dedicated swanctl.conf file")
    parser.add_argument("--gateway", required=True, help="FortiGate HTTPS hostname or IPv4 address")
    parser.add_argument("--saml-port", type=int, default=1001)
    parser.add_argument("--ca-file", type=Path, help="CA bundle for the gateway HTTPS connection")
    parser.add_argument("--connection", default="fortigate")
    parser.add_argument("--child", default="vpn")
    parser.add_argument("--ssh", action="append", type=ipaddress.IPv4Address, default=[],
                        help="Expose an authorized IPv4 target on TCP/22 through a private UNIX socket")
    parser.add_argument("--charon", default="charon")
    parser.add_argument("--swanctl", default="swanctl")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the helper as your desktop user")
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", args.gateway)
            or not 1 <= args.saml_port <= 65535):
        parser.error("Provide a valid gateway and SAML port")
    if not all(re.fullmatch(r"[A-Za-z0-9_-]+", name) for name in (args.connection, args.child)):
        parser.error("Connection and child names must use letters, digits, underscores or hyphens")
    config = args.config.resolve()
    if (not config.is_file() or config.stat().st_mode & 0o077
            or any(char in str(config) for char in '"\\\r\n*?[]')):
        parser.error("Use a readable, user-private swanctl.conf with a literal path")
    rootlesskit = program("rootlesskit")
    slirp = program("slirp4netns")
    charon = program(args.charon)
    swanctl = program(args.swanctl)
    program("ip")
    if args.ssh:
        program("socat")
    if find_spec("vici") is None:
        raise ClientError("Install the strongSwan Python VICI interface first")

    uid, token = saml_login(args.gateway, args.saml_port, args.ca_file)
    options = dict(config=str(config), gateway=args.gateway, connection=args.connection, child=args.child,
                   ssh=list(dict.fromkeys(str(target) for target in args.ssh)), charon=charon, swanctl=swanctl,
                   uid=uid, token=token)
    del token
    env = dict(os.environ, FORTIGATE_SAML_HOST_NETNS=os.readlink("/proc/self/ns/net"))
    with tempfile.TemporaryDirectory(prefix="fortigate-", dir=os.environ.get("XDG_RUNTIME_DIR")) as runtime:
        command = [rootlesskit, "--net=slirp4netns", f"--slirp4netns-binary={slirp}",
                   "--disable-host-loopback", "--pidns", "--copy-up=/etc", "--",
                   sys.executable, str(Path(__file__).resolve()), "--worker"]
        with subprocess.Popen(command, cwd=runtime, env=env, stdin=subprocess.PIPE, text=True,
                              start_new_session=True) as process:
            try:
                process.communicate(json.dumps(options))
                return process.returncode
            finally:
                stop(process)


def interrupt(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except ClientError as error:
        sys.exit(str(error))
    except (OSError, ValueError, ImportError, http.client.HTTPException, subprocess.SubprocessError):
        sys.exit("Could not complete the FortiGate VPN connection")
