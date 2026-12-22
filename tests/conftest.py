import base64
from dataclasses import dataclass

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


@dataclass(frozen=True)
class RsaKeyMaterial:
    private_key: rsa.RSAPrivateKey
    private_pem: bytes
    private_der: bytes
    public_record: str


@pytest.fixture(scope="session")
def rsa_material() -> RsaKeyMaterial:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    private_der = private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    record = "v=DKIM1; k=rsa; p=" + base64.b64encode(public_der).decode("ascii")
    return RsaKeyMaterial(private_key, private_pem, private_der, record)


def make_dnsfunc(record: str):
    def dnsfunc(name: bytes, timeout: float = 5) -> list[bytes]:
        del name, timeout
        return [record.encode("ascii")]

    return dnsfunc
