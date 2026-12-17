"""Private controlled LDAPv3 simple-bind peer, never SDK code or a system service."""
import json
import hmac
import os
import ssl
import sysconfig
import socketserver
import sys
import threading
from pathlib import Path
from pyasn1.codec.ber import decoder, encoder
from pyasn1.error import SubstrateUnderrunError
from impacket.ldap import ldapasn1 as ldap

raw = sys.stdin.buffer.readline(65537)
if len(raw) > 65536 or not raw.endswith(b"\n"):
    raise ValueError("bounded explicit LDAP fixture configuration required")
config = json.loads(raw)
root = Path(config["root"]).resolve(strict=True)
if not root.is_dir() or not isinstance(config["dn"], str) or not isinstance(config["password"], str) or not config["dn"] or not config["password"] or max(len(config["dn"].encode()), len(config["password"].encode())) > 4096:
    raise ValueError("explicit synthetic directory and bounded credentials required")
observations = root / "ldap-observations.jsonl"
lock = threading.Lock()
transport = config.get("transport", "plain")
if transport not in ("plain", "tls", "starttls"):
    raise ValueError("explicit supported test transport required")
tls_context = None
public_manifest = config.get("public_tls_manifest")
private = config.get("private_ca", False)
shared = config.get("private_ca_dir")
if type(private) is not bool:
    raise ValueError("boolean private_ca required")
modes = sum((private, shared is not None, public_manifest is not None))
if modes > 1 or (modes and transport == "plain"):
    raise ValueError("select one certificate source with encrypted transport")
details = {"private_ca": private or shared is not None}
if transport != "plain":
    import private_tls_fixture
    directory = root if shared is None else Path(shared)
    if not directory.is_absolute() or directory.is_symlink() or not directory.is_dir():
        raise ValueError("absolute certificate directory required")
    cert_path = directory / "synthetic-ldap-cert.pem"
    key_path = directory / "synthetic-ldap-key.pem"
    ca_path = directory / "private-ca.pem"
    if public_manifest is not None:
        import ldap_tls_fixture
        ldap_tls_fixture.check_dns()
        _, certificate, private_key = ldap_tls_fixture.load_manifest(public_manifest)
        private_tls_fixture.write_private(cert_path, certificate)
        private_tls_fixture.write_private(key_path, private_key)
    elif private:
        private_tls_fixture.issue_ephemeral_ca_bundle(
            root, ca_cn="Isolated LDAP test CA", leaf_cn="localhost", leaf_dns=("localhost",),
            leaf_ips=(), key_algorithm="rsa2048", ca_pem_name=ca_path.name,
            leaf_cert_name=cert_path.name, leaf_key_name=key_path.name)
    elif shared is None:
        private_tls_fixture.issue_self_signed_leaf(cert_path, key_path, cn="synthetic LDAP peer",
                                                   key_algorithm="rsa2048")
    if details["private_ca"]:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        for path in (cert_path, ca_path, key_path):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
                raise ValueError("bounded regular TLS files required")

        def fingerprint(path):
            return x509.load_pem_x509_certificate(path.read_bytes()).fingerprint(hashes.SHA256()).hex()

        details.update(ca_cert=str(ca_path.resolve()), ca_sha256=fingerprint(ca_path),
                       leaf_sha256=fingerprint(cert_path))
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.load_cert_chain(cert_path, key_path)


def record_observation(record):
    with lock:
        with observations.open("a", encoding="utf-8") as output:
            output.write(json.dumps(record) + "\n")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        secure, bound = False, False

        def enable_tls():
            try:
                self.request = tls_context.wrap_socket(self.request, server_side=True)
            except ssl.SSLError as error:
                record_observation({"operation": "tlsHandshakeRejected", "reason": error.reason})
                raise
            record_observation({"operation": "tlsHandshake", "encrypted": True})

        if transport == "tls":
            enable_tls()
            secure = True
        pending = b""
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            pending += data
            if len(pending) > 65536:
                raise ValueError("bounded LDAP request required")
            while pending:
                try:
                    message, pending_next = decoder.decode(pending, asn1Spec=ldap.LDAPMessage())
                except SubstrateUnderrunError:
                    break
                pending = pending_next
                kind = message["protocolOp"].getName()
                if kind == "unbindRequest":
                    return
                response = ldap.LDAPMessage()
                response["messageID"] = message["messageID"]
                start_tls = False
                if kind == "bindRequest":
                    request = message["protocolOp"]["bindRequest"]
                    name = bytes(request["name"]).decode("utf-8")
                    simple = request["authentication"].getName() == "simple"
                    password = bytes(request["authentication"]["simple"]) if simple else b""
                    matched_name = name == config["dn"]
                    matched_password = hmac.compare_digest(password, config["password"].encode())
                    code = 0 if simple and matched_name and matched_password else 49
                    if transport != "plain" and not secure:
                        code = 13  # A misapplied selector must not pass in plaintext.
                    bound = code == 0
                    answer = response["protocolOp"]["bindResponse"]
                    record = {"operation": kind, "dn_matches": matched_name,
                              "password_matches": matched_password, "result_code": code,
                              "encrypted": secure}
                elif kind == "searchRequest":
                    request = message["protocolOp"]["searchRequest"]
                    base_matches = bytes(request["baseObject"]) == b"dc=example,dc=test"
                    filter = request["filter"]
                    filter_matches = (filter.getName() == "equalityMatch"
                                      and bytes(filter["equalityMatch"]["attributeDesc"]) == b"uid"
                                      and bytes(filter["equalityMatch"]["assertionValue"]) == b"ldap-test-user")
                    found = bound and base_matches and filter_matches
                    if found:
                        entry_message = ldap.LDAPMessage()
                        entry_message["messageID"] = message["messageID"]
                        entry = entry_message["protocolOp"]["searchResEntry"]
                        entry["objectName"] = config["dn"]
                        entry["attributes"][0]["type"] = "uid"
                        entry["attributes"][0]["vals"][0] = "ldap-test-user"
                        self.request.sendall(encoder.encode(entry_message))
                    code = 0 if bound else 50
                    answer = response["protocolOp"]["searchResDone"]
                    record = {"operation": kind, "result_code": code,
                              "base_matches": base_matches, "filter_matches": filter_matches,
                              "entries": int(found), "encrypted": secure}
                elif kind == "extendedReq":
                    request = message["protocolOp"]["extendedReq"]
                    if (transport != "starttls" or secure or pending
                            or bytes(request["requestName"]) != b"1.3.6.1.4.1.1466.20037"):
                        raise ValueError("unexpected LDAP extended operation")
                    code, start_tls = 0, True
                    answer = response["protocolOp"]["extendedResp"]
                    answer["responseName"] = "1.3.6.1.4.1.1466.20037"
                    record = {"operation": "startTls", "result_code": code}
                else:
                    raise ValueError("unexpected LDAP operation")
                answer["resultCode"] = code
                answer["matchedDN"] = ""
                answer["diagnosticMessage"] = ""
                record_observation(record)
                self.request.sendall(encoder.encode(response))
                if start_tls:
                    enable_tls()
                    secure = True


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, request, client_address):
        # A malformed wire request remains an error and closes that connection.
        # Exceptions can carry substrate bytes; never echo LDAP passwords.
        print("private LDAP protocol failure: " + sys.exc_info()[0].__name__, file=sys.stderr)


with Server(("127.0.0.1", 0), Handler) as server:
    if server.server_address[1] == 18886:
        raise ValueError("reserved live-instance port refused")
    print(json.dumps({"ready": True, "loopback_only": True,
                      "port": server.server_address[1], "protocol": "ldap", "transport": transport,
                      "public_ca": public_manifest is not None, **details,
                      "python_platform": sysconfig.get_platform()}), flush=True)
    server.serve_forever(poll_interval=0.1)
