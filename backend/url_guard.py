import ipaddress
import socket
from urllib.parse import urlparse

MAX_URL_LENGTH = 2048
ALLOWED_PORTS = {None, 80, 443}
BLOCKED_HOSTNAMES = {"localhost"}


def validate_public_url(url):
    """Return (True, "") if url is safe to fetch, else (False, reason)."""
    if not url or len(url) > MAX_URL_LENGTH:
        return False, "URL is empty or too long."
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, "Only http and https links can be scanned."
    if parsed.username or parsed.password:
        return False, "Links with embedded usernames or passwords are blocked."
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False, "Link has no valid hostname."
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local"):
        return False, "Local network addresses are blocked."
    try:
        port = parsed.port
    except ValueError:
        return False, "Link has an invalid port."
    if port not in ALLOWED_PORTS:
        return False, "Only standard web ports (80 and 443) can be scanned."
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False, "Domain does not resolve."
    if not infos:
        return False, "Domain does not resolve."
    for info in infos:
        ip_text = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            return False, "Domain resolves to an invalid address."
        if not ip.is_global:
            return False, "Link points to a private or internal address and is blocked."
    return True, ""
