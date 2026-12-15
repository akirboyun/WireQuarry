import argparse
import os
import socket
import ssl
import tempfile
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .main import create_app

PRIVATE_NETWORKS = tuple(IPv4Network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def network_address(value: str) -> IPv4Address:
    if value == "auto":
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
                # Select the outgoing interface without sending a UDP datagram.
                connection.connect(("192.0.2.1", 9))
                value = connection.getsockname()[0]
        except OSError as error:
            raise ValueError("Ağ IP’si belirlenemedi. Özel IPv4 adresini --address ile belirtin.") from error
    address = IPv4Address(value)
    if not any(address in network for network in PRIVATE_NETWORKS):
        raise ValueError("Cihazınıza atanmış özel bir IPv4 adresi belirtin.")
    return address


def write_private(path: Path, content: bytes):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        file.write(content)
    os.replace(file.name, path)


def network_certificate(directory: Path, address: IPv4Address) -> tuple[Path, Path, str]:
    cert_override = os.environ.get("WIREQUARRY_LAN_CERT")
    key_override = os.environ.get("WIREQUARRY_LAN_KEY")
    if bool(cert_override) != bool(key_override):
        raise ValueError("WIREQUARRY_LAN_CERT ve WIREQUARRY_LAN_KEY birlikte ayarlanmalı.")
    if cert_override and key_override:
        cert, key = Path(cert_override).expanduser(), Path(key_override).expanduser()
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
        return cert, key, x509.load_pem_x509_certificate(cert.read_bytes()).fingerprint(hashes.SHA256()).hex(":")

    directory = directory / "lan-tls" / str(address)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    cert, key = directory / "wirequarry.crt", directory / "wirequarry.key"
    now = datetime.now(timezone.utc)
    if cert.is_file() and key.is_file():
        try:
            current = x509.load_pem_x509_certificate(cert.read_bytes())
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
            if current.not_valid_after_utc > now + timedelta(days=7):
                return cert, key, current.fingerprint(hashes.SHA256()).hex(":")
        except (ValueError, ssl.SSLError):
            pass

    private_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(address))])
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                   .public_key(private_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
                   .add_extension(x509.SubjectAlternativeName([
                       x509.IPAddress(address), x509.IPAddress(IPv4Address("127.0.0.1")), x509.DNSName("localhost"),
                   ]), critical=False)
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                   .sign(private_key, hashes.SHA256()))
    write_private(key, private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
    write_private(cert, certificate.public_bytes(serialization.Encoding.PEM))
    return cert, key, certificate.fingerprint(hashes.SHA256()).hex(":")


def main():
    parser = argparse.ArgumentParser(description="Start WireQuarry on localhost and one private IPv4 address")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--address", default="auto")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port 1 ile 65535 arasında olmalı.")
    try:
        address = network_address(args.address)
        directory = Path(os.environ.get("PACKETLENS_DATA_DIR", Path.cwd() / ".packetlens")).resolve()
        with ExitStack() as cleanup:
            listeners = [cleanup.enter_context(socket.create_server((ip, args.port))) for ip in ("127.0.0.1", str(address))]
            cert, key, fingerprint = network_certificate(directory, address)
            app = create_app(directory, hostlist_auto=os.environ.get("PACKETLENS_HOSTLIST_AUTO", "1") != "0",
                             lan_host=str(address))
            config = uvicorn.Config(app, port=args.port, proxy_headers=False, ssl_certfile=cert, ssl_keyfile=key)
            print(f"WireQuarry: https://{address}:{args.port}/ ve https://127.0.0.1:{args.port}/", flush=True)
            print(f"TLS sertifikası: {cert}\nSHA-256: {fingerprint}", flush=True)
            uvicorn.Server(config).run(sockets=listeners)
    except (OSError, ValueError) as error:
        parser.exit(1, f"WireQuarry: {error}\n")


if __name__ == "__main__":
    main()
