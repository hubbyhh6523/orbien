#!/usr/bin/env python3
"""Mock OIDC provider for the #8 slice 2 E2E (20-oidc.sh).

Stdlib only; RS256 signing and key generation go through the openssl
CLI so no pip packages are needed. Serves discovery, JWKS, authorize
(auto-approve), token and end-session endpoints on 127.0.0.1.

The user is chosen with the non-standard `mock_user` query parameter
on the authorize URL (the E2E script appends it; a real provider would
show a login page instead). `mock_scenario` corrupts the issued ID
token for negative tests: wrong_nonce, wrong_aud, expired, bad_sig.
GET /__control/rotate switches signing to a second key and drops the
first from JWKS, exercising the server's unknown-kid refetch.
"""

import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "admin": {
        "sub": "user-admin",
        "email": "admin@example.com",
        "email_verified": True,
        "groups": ["admins"],
        "name": "Admin User",
        "preferred_username": "admin-user",
    },
    "viewer": {
        "sub": "user-viewer",
        "email": "viewer@example.com",
        "email_verified": True,
        "groups": ["viewers"],
        "name": "Viewer User",
        "preferred_username": "viewer-user",
    },
    "outsider": {  # admin group, wrong email domain
        "sub": "user-outsider",
        "email": "eve@other.example.net",
        "email_verified": True,
        "groups": ["admins"],
    },
    "subdomain": {  # subdomain of an allowed domain: exact match must refuse
        "sub": "user-subdomain",
        "email": "mallory@sub.example.com",
        "email_verified": True,
        "groups": ["admins"],
    },
    "unverified": {
        "sub": "user-unverified",
        "email": "unverified@example.com",
        "email_verified": False,
        "groups": ["admins"],
    },
    "unmapped": {  # allowed domain, verified, but no mapped group
        "sub": "user-unmapped",
        "email": "nomap@example.com",
        "email_verified": True,
        "groups": ["random-group"],
    },
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Key:
    def __init__(self, kid: str, directory: str):
        self.kid = kid
        self.path = os.path.join(directory, f"{kid}.pem")
        subprocess.run(
            ["openssl", "genrsa", "-out", self.path, "2048"],
            check=True, capture_output=True,
        )
        out = subprocess.run(
            ["openssl", "rsa", "-in", self.path, "-modulus", "-noout"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        modulus = bytes.fromhex(out.split("=", 1)[1])
        self.jwk = {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": b64url(modulus),
            "e": "AQAB",  # 65537, openssl genrsa default
        }

    def sign(self, signing_input: bytes) -> bytes:
        return subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.path],
            input=signing_input, check=True, capture_output=True,
        ).stdout


class Idp:
    def __init__(self, issuer, client_id, client_secret, redirect_uri):
        self.issuer = issuer
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.tmp = tempfile.mkdtemp(prefix="mock-idp-")
        self.keys = [Key("key-1", self.tmp), Key("key-2", self.tmp)]
        self.bad_key = Key("key-bad", self.tmp)
        self.active = 0
        self.codes = {}  # code -> dict(user, scenario, nonce, challenge, exp)

    def jwks(self):
        # After rotation only the new key is published, like a real IdP
        # retiring the old one.
        return {"keys": [self.keys[self.active].jwk]}

    def discovery(self):
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            "end_session_endpoint": f"{self.issuer}/logout",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid", "profile", "email"],
            "claims_supported": [
                "sub", "email", "email_verified", "groups", "name",
                "preferred_username",
            ],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic", "client_secret_post",
            ],
        }

    def issue_id_token(self, entry):
        user = USERS[entry["user"]]
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "sub": user["sub"],
            "aud": self.client_id,
            "exp": now + 300,
            "iat": now,
            "nonce": entry["nonce"],
            "email": user["email"],
            "email_verified": user["email_verified"],
            "groups": user["groups"],
        }
        for extra in ("name", "preferred_username"):
            if extra in user:
                claims[extra] = user[extra]
        scenario = entry["scenario"]
        if scenario == "wrong_nonce":
            claims["nonce"] = "not-the-nonce-we-sent"
        elif scenario == "wrong_aud":
            claims["aud"] = "some-other-client"
        elif scenario == "expired":
            claims["exp"] = now - 3600
            claims["iat"] = now - 3900
        key = self.keys[self.active]
        header = {"alg": "RS256", "typ": "JWT", "kid": key.kid}
        signing_input = (
            b64url(json.dumps(header).encode())
            + "."
            + b64url(json.dumps(claims).encode())
        ).encode()
        signer = self.bad_key if scenario == "bad_sig" else key
        return signing_input.decode() + "." + b64url(signer.sign(signing_input))


def make_handler(idp: Idp):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # keep test logs readable
            sys.stderr.write("mock-idp: " + fmt % args + "\n")

        def send_json(self, status, obj):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/.well-known/openid-configuration":
                return self.send_json(200, idp.discovery())
            if parsed.path == "/jwks":
                return self.send_json(200, idp.jwks())
            if parsed.path == "/__control/health":
                return self.send_json(200, {"ok": True})
            if parsed.path == "/__control/rotate":
                idp.active = 1
                return self.send_json(200, {"active_kid": idp.keys[1].kid})
            if parsed.path == "/logout":
                return self.send_json(200, {"logged_out": True})
            if parsed.path == "/authorize":
                return self.authorize(q)
            return self.send_json(404, {"error": "not_found"})

        def authorize(self, q):
            def one(name):
                return q.get(name, [""])[0]

            if one("client_id") != idp.client_id:
                return self.send_json(400, {"error": "invalid_client"})
            if one("redirect_uri") != idp.redirect_uri:
                return self.send_json(400, {"error": "invalid_redirect_uri"})
            if one("response_type") != "code":
                return self.send_json(400, {"error": "unsupported_response_type"})
            if one("code_challenge_method") != "S256" or not one("code_challenge"):
                return self.send_json(400, {"error": "pkce_required"})
            user = one("mock_user") or "admin"
            if user not in USERS:
                return self.send_json(400, {"error": "unknown_mock_user"})
            code = secrets.token_urlsafe(24)
            idp.codes[code] = {
                "user": user,
                "scenario": one("mock_scenario"),
                "nonce": one("nonce"),
                "challenge": one("code_challenge"),
                "exp": time.time() + 120,
            }
            location = idp.redirect_uri + "?" + urllib.parse.urlencode(
                {"code": code, "state": one("state")}
            )
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/token":
                return self.send_json(404, {"error": "not_found"})
            length = int(self.headers.get("Content-Length", 0))
            form = urllib.parse.parse_qs(self.rfile.read(length).decode())

            def one(name):
                return form.get(name, [""])[0]

            # Client authentication: Basic header or form fields.
            client_id, client_secret = one("client_id"), one("client_secret")
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                decoded = base64.b64decode(auth[6:]).decode()
                client_id, _, client_secret = decoded.partition(":")
                client_id = urllib.parse.unquote(client_id)
                client_secret = urllib.parse.unquote(client_secret)
            if client_id != idp.client_id or client_secret != idp.client_secret:
                return self.send_json(401, {"error": "invalid_client"})
            if one("grant_type") != "authorization_code":
                return self.send_json(400, {"error": "unsupported_grant_type"})
            entry = idp.codes.pop(one("code"), None)  # single use
            if entry is None or entry["exp"] < time.time():
                return self.send_json(400, {"error": "invalid_grant"})
            if one("redirect_uri") != idp.redirect_uri:
                return self.send_json(400, {"error": "invalid_grant"})
            verifier = one("code_verifier")
            digest = b64url(hashlib.sha256(verifier.encode()).digest())
            if not verifier or digest != entry["challenge"]:
                return self.send_json(400, {"error": "invalid_grant"})
            return self.send_json(200, {
                "access_token": secrets.token_urlsafe(24),
                "token_type": "Bearer",
                "expires_in": 300,
                "id_token": idp.issue_id_token(entry),
            })

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--client-id", required=True)
    ap.add_argument("--client-secret", required=True)
    ap.add_argument("--redirect-uri", required=True)
    args = ap.parse_args()
    issuer = f"http://127.0.0.1:{args.port}"
    idp = Idp(issuer, args.client_id, args.client_secret, args.redirect_uri)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(idp))
    print(f"mock IdP listening on {issuer}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
