#!/usr/bin/env python3
"""Walk a deployment's OAuth discovery the way a strict MCP client does.

MCP authorization (2025-06-18 onward) discovers the authorization server
through the resource server, never by guessing it:

  1. An unauthenticated POST to the MCP endpoint must answer 401 with a
     `WWW-Authenticate: Bearer resource_metadata="..."` pointer.
  2. That RFC 9728 document's `resource` must equal the MCP endpoint the
     client is connecting to, byte for byte (RFC 9728 §3.3).
  3. Each `authorization_servers` entry is an issuer. Its RFC 8414 metadata
     lives at the well-known URL derived from the issuer (§3.1), and the
     `issuer` inside must equal that identifier byte for byte (§3.3) -
     including a trailing slash.
  4. The metadata must offer what an MCP client needs: authorization and
     token endpoints, the `code` response type, PKCE `S256`, and a
     registration endpoint for dynamic client registration.

It also reports what the MCP origin answers at its own
`/.well-known/oauth-authorization-server`, which is the pre-RFC 9728
fallback. A strict client never reads it.

Read-only: GETs and one unauthenticated POST with an empty JSON body. It
registers no client and sends no credentials. Standard library only.

Usage:
    python3 -I scripts/strict-oauth-discovery.py https://matrix-mcp.example.com/mcp

Exits 0 when every strict check passes, 1 otherwise.
"""

import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 15
failures = []


def check(ok, what):
    print(("PASS " if ok else "FAIL ") + what)
    if not ok:
        failures.append(what)
    return ok


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # A strict client compares identifiers against the URL it asked for, so a
    # redirect is reported rather than silently followed.
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(url, method="GET", body=None):
    req = urllib.request.Request(url, method=method, data=body)
    req.add_header("Accept", "application/json, text/event-stream")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with OPENER.open(req, timeout=TIMEOUT) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
    except (urllib.error.URLError, OSError) as e:
        # Unreachable, refused, timed out: a status of 0 fails the caller's
        # check with the reason in the line, rather than a traceback.
        print(f"     {method} {url}: {e}")
        return 0, {}, b""


def parse_json(body, what):
    try:
        return json.loads(body)
    except ValueError:
        check(False, f"{what} is JSON")
        return None


def rfc8414_url(issuer):
    # RFC 8414 §3.1: strip a terminating "/" from the path, then insert the
    # well-known segment between the host and the path.
    u = urllib.parse.urlsplit(issuer)
    path = u.path.rstrip("/")
    return urllib.parse.urlunsplit(
        (u.scheme, u.netloc, "/.well-known/oauth-authorization-server" + path, "", "")
    )


def main(endpoint):
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(endpoint))
    print(f"endpoint {endpoint}")

    status, headers, _ = fetch(endpoint, "POST", b"{}")
    check(status == 401, f"unauthenticated POST answers 401 (got {status})")
    # `headers` is an email.message.Message, so this lookup ignores case.
    challenge = headers.get("WWW-Authenticate") or ""
    m = re.search(r'resource_metadata="([^"]+)"', challenge)
    if not check(m is not None, "401 carries a resource_metadata pointer"):
        return
    prm_url = m.group(1)
    print(f"     resource_metadata {prm_url}")

    status, _, body = fetch(prm_url)
    if not check(status == 200, f"RFC 9728 document answers 200 (got {status})"):
        return
    prm = parse_json(body, "RFC 9728 document")
    if prm is None:
        return
    check(prm.get("resource") == endpoint,
          f"resource {prm.get('resource')!r} == endpoint {endpoint!r} (RFC 9728 §3.3)")
    servers = prm.get("authorization_servers") or []
    if not check(len(servers) >= 1, "at least one authorization server named"):
        return

    for issuer in servers:
        print(f"     issuer {issuer!r}")
        check(issuer.startswith("https://"), "issuer is https")
        as_url = rfc8414_url(issuer)
        status, _, body = fetch(as_url)
        if not check(status == 200, f"RFC 8414 metadata at {as_url} answers 200 (got {status})"):
            continue
        meta = parse_json(body, "RFC 8414 metadata")
        if meta is None:
            continue
        check(meta.get("issuer") == issuer,
              f"metadata issuer {meta.get('issuer')!r} == {issuer!r} byte for byte (RFC 8414 §3.3)")
        for field in ("authorization_endpoint", "token_endpoint", "registration_endpoint"):
            check(str(meta.get(field, "")).startswith("https://"), f"{field} present and https")
        check("code" in meta.get("response_types_supported", []), "response type `code` supported")
        check("S256" in meta.get("code_challenge_methods_supported", []),
              "PKCE S256 advertised (MCP clients must refuse without it)")

    shim = origin + "/.well-known/oauth-authorization-server"
    status, _, body = fetch(shim)
    print(f"INFO {shim} answers {status} (not part of strict discovery)")
    if status == 200:
        try:
            served = json.loads(body).get("issuer")
        except ValueError:
            served = None
        # If the MCP origin served AS metadata, §3.3 would bind it to the
        # MCP origin's identifier, which is not the issuer the PRM names.
        check(served in servers and served == origin,
              f"origin-served issuer {served!r} is both the PRM issuer and this origin")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
    print(f"{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)
