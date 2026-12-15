from ipaddress import ip_address

MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
MAX_JSON_BODY = 2 * 1024**2
PAGE_POLICY = (
    "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self'; "
    "frame-src https://challenges.cloudflare.com; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def local_peer(connection):
    if connection.client is None or any(
        name == "forwarded" or name == "x-real-ip" or name.startswith("x-forwarded-") for name in connection.headers
    ):
        return False
    try:
        return ip_address(connection.client.host).is_loopback
    except ValueError:
        return False


def same_origin(connection, scheme):
    origin = connection.headers.get("origin")
    return (connection.headers.get("sec-fetch-site") not in {"same-site", "cross-site"}
            and (origin is None or origin == f"{scheme}://{connection.headers.get('host', '')}"))


def protect_response(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    if response.headers.get("content-type", "").split(";", 1)[0] == "text/html":
        response.headers.setdefault("Content-Security-Policy", PAGE_POLICY)
    return response
