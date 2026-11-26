"""Módulo criptográfico para SecureTransfer_Hybrid.

Implementa:
- Hashes de integridad: SHA-384, SHA-512 y BLAKE2 (blake2b).
- Cifrado simétrico: Camellia-256 en modo CBC con padding PKCS7.
- Cifrado asimétrico: RSA (2048 bits) con padding OAEP (SHA-256).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
except ImportError:  # versiones antiguas de cryptography
    from cryptography.hazmat.primitives.ciphers.algorithms import Camellia

from cryptography.hazmat.primitives.padding import PKCS7


CAMELLIA_KEY_SIZE = 32  # 256 bits
CAMELLIA_BLOCK_SIZE_BITS = 128  # Camellia usa bloques de 128 bits (16 bytes)
CAMELLIA_IV_SIZE = 16


class DescifradoError(Exception):
    """Fallo de descifrado (sin detalles internos a propósito)."""


# ---------------------------------------------------------------------------
# Funciones de Hash
# ---------------------------------------------------------------------------

def calcular_sha384(datos: bytes) -> str:
    """Retorna el digest hexadecimal SHA-384 de `datos`."""
    return hashlib.sha384(datos).hexdigest()


def calcular_sha512(datos: bytes) -> str:
    """Retorna el digest hexadecimal SHA-512 de `datos`."""
    return hashlib.sha512(datos).hexdigest()


def calcular_blake2(datos: bytes) -> str:
    """Retorna el digest hexadecimal BLAKE2b de `datos`."""
    return hashlib.blake2b(datos).hexdigest()


def verificar_hash(hash_calculado: str, hash_esperado: str) -> bool:
    """Compara dos hashes hexadecimales en tiempo constante."""
    return hmac.compare_digest(hash_calculado.lower(), hash_esperado.lower())


# ---------------------------------------------------------------------------
# Cifrado Simétrico (Camellia-256-CBC)
# ---------------------------------------------------------------------------

def generar_password_camellia() -> bytes:
    """Genera una llave/password aleatoria de 256 bits para Camellia."""
    return secrets.token_bytes(CAMELLIA_KEY_SIZE)


def cifrar_camellia(datos: bytes, password: bytes) -> bytes:
    """Cifra `datos` con Camellia-CBC + PKCS7. Retorna `iv + ciphertext`."""
    if len(password) not in (16, 24, 32):
        raise ValueError("La llave de Camellia debe tener 16, 24 o 32 bytes.")

    iv = secrets.token_bytes(CAMELLIA_IV_SIZE)
    padder = PKCS7(CAMELLIA_BLOCK_SIZE_BITS).padder()
    datos_padded = padder.update(datos) + padder.finalize()

    cipher = Cipher(Camellia(password), modes.CBC(iv))
    encryptor = cipher.encryptor()
    cifrado = encryptor.update(datos_padded) + encryptor.finalize()
    return iv + cifrado


def descifrar_camellia(datos_cifrados: bytes, password: bytes) -> bytes:
    """Descifra `iv + ciphertext` usando Camellia-CBC + PKCS7."""
    if len(password) not in (16, 24, 32):
        raise ValueError("La llave de Camellia debe tener 16, 24 o 32 bytes.")
    if len(datos_cifrados) < CAMELLIA_IV_SIZE + (CAMELLIA_BLOCK_SIZE_BITS // 8):
        raise ValueError("Datos cifrados inválidos o incompletos.")

    iv = datos_cifrados[:CAMELLIA_IV_SIZE]
    ciphertext = datos_cifrados[CAMELLIA_IV_SIZE:]

    cipher = Cipher(Camellia(password), modes.CBC(iv))
    try:
        decryptor = cipher.decryptor()
        datos_padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = PKCS7(CAMELLIA_BLOCK_SIZE_BITS).unpadder()
        return unpadder.update(datos_padded) + unpadder.finalize()
    except ValueError:
        raise DescifradoError("No fue posible descifrar el contenido.") from None


# ---------------------------------------------------------------------------
# Cifrado Asimétrico (RSA-OAEP)
# ---------------------------------------------------------------------------

def generar_par_llaves_rsa(key_size: int = 2048) -> tuple[bytes, bytes]:
    """Genera un par de llaves RSA en formato PEM: `(llave_privada_pem, llave_publica_pem)`."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def guardar_llaves_rsa(
    ruta_privada: str | Path,
    ruta_publica: str | Path,
    key_size: int = 2048,
) -> tuple[bytes, bytes]:
    """Genera y guarda el par de llaves RSA en disco."""
    private_pem, public_pem = generar_par_llaves_rsa(key_size=key_size)
    Path(ruta_privada).write_bytes(private_pem)
    Path(ruta_publica).write_bytes(public_pem)
    return private_pem, public_pem


def cifrar_password_rsa(password: bytes, llave_publica_pem: bytes) -> bytes:
    """Cifra el password simétrico usando la llave pública RSA (OAEP + SHA-256)."""
    public_key = serialization.load_pem_public_key(llave_publica_pem)
    return public_key.encrypt(
        password,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def descifrar_password_rsa(password_cifrado: bytes, llave_privada_pem: bytes) -> bytes:
    """Descifra el password simétrico usando la llave privada RSA (OAEP + SHA-256)."""
    try:
        private_key = serialization.load_pem_private_key(llave_privada_pem, password=None)
        return private_key.decrypt(
            password_cifrado,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError:
        raise DescifradoError("No fue posible descifrar el contenido.") from None
