"""Emisor seguro para SecureTransfer_Hybrid.

Implementa la fase de envío en el equipo origen:
1. Intercambio y red: solicita IP del receptor, captura su MAC address y
   obtiene/solicita la llave pública RSA.
2. Captura de contenido: permite escribir un mensaje o elegir un archivo
   de cualquier extensión.
3. Hash SHA-384 del mensaje original.
4. Cifrado simétrico Camellia-256 del mensaje y cifrado RSA del password.
5. Hash SHA-512 del mensaje cifrado.
6. Hash BLAKE2 del password cifrado.
"""

from __future__ import annotations

import argparse
import base64
from pathlib import Path
from typing import Any

from cripto import (
    calcular_blake2,
    calcular_sha384,
    calcular_sha512,
    cifrar_camellia,
    cifrar_password_rsa,
    generar_password_camellia,
)
from red import (
    DEFAULT_PORT,
    conectar_a_receptor,
    enviar_json,
    enviar_paquete,
    obtener_mac_remota,
    recibir_json,
)


def preparar_envio(
    datos_originales: bytes,
    llave_publica_pem: bytes,
    tipo: str,
    nombre_archivo: str,
    mac_destino: str | None = None,
) -> tuple[dict[str, Any], bytes, bytes]:
    """Genera los hashes y cifrados requeridos por los pasos 3 a 6 de la rúbrica."""
    # Paso 3: Hash SHA-384 del mensaje original
    hash_sha384 = calcular_sha384(datos_originales)

    # Paso 4: Cifrado simétrico Camellia + cifrado asimétrico RSA del password
    password = generar_password_camellia()
    mensaje_cifrado = cifrar_camellia(datos_originales, password)
    password_cifrado = cifrar_password_rsa(password, llave_publica_pem)

    # Paso 5: Hash SHA-512 del mensaje cifrado
    hash_sha512 = calcular_sha512(mensaje_cifrado)

    # Paso 6: Hash BLAKE2 del password cifrado
    hash_blake2 = calcular_blake2(password_cifrado)

    metadatos = {
        "accion": "enviar",
        "tipo": tipo,
        "nombre_archivo": nombre_archivo,
        "mac_destino": mac_destino or "No disponible",
        "hash_sha384_original": hash_sha384,
        "hash_sha512_cifrado": hash_sha512,
        "hash_blake2_pass": hash_blake2,
    }
    return metadatos, mensaje_cifrado, password_cifrado


def enviar_a_receptor(
    ip: str,
    port: int,
    datos_originales: bytes,
    tipo: str,
    nombre_archivo: str,
    ruta_llave_publica: Path | None = None,
) -> dict[str, Any]:
    """Conecta con el receptor, intercambia llave pública, cifra y envía el paquete."""
    mac_remota = obtener_mac_remota(ip)
    print(f"[+] IP destino : {ip}:{port}")
    print(f"[+] MAC destino: {mac_remota or 'No detectada en tabla ARP'}")

    with conectar_a_receptor(ip, port) as sock:
        handshake = recibir_json(sock)
        llave_publica_red = base64.b64decode(handshake["llave_publica_pem"])

        if ruta_llave_publica is not None:
            llave_publica_pem = ruta_llave_publica.read_bytes()
            print(f"[+] Usando llave pública local: {ruta_llave_publica}")
        else:
            llave_publica_pem = llave_publica_red
            print("[+] Llave pública RSA recibida automáticamente del receptor.")

        metadatos, mensaje_cifrado, password_cifrado = preparar_envio(
            datos_originales=datos_originales,
            llave_publica_pem=llave_publica_pem,
            tipo=tipo,
            nombre_archivo=nombre_archivo,
            mac_destino=mac_remota,
        )

        print(f"[+] SHA-384 (original) : {metadatos['hash_sha384_original']}")
        print(f"[+] SHA-512 (cifrado)  : {metadatos['hash_sha512_cifrado']}")
        print(f"[+] BLAKE2  (pass cif) : {metadatos['hash_blake2_pass']}")

        enviar_json(sock, metadatos)
        enviar_paquete(sock, mensaje_cifrado)
        enviar_paquete(sock, password_cifrado)

        respuesta = recibir_json(sock)
        return respuesta


def main() -> None:
    parser = argparse.ArgumentParser(description="Emisor seguro - SecureTransfer_Hybrid")
    parser.add_argument("--ip", help="IP del receptor")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Puerto TCP (default: {DEFAULT_PORT})")
    args = parser.parse_args()

    print("=== SecureTransfer_Hybrid | EMISOR ===")
    ip = args.ip or (input("1. IP del receptor [127.0.0.1]: ").strip() or "127.0.0.1")

    ruta_pub_input = input(
        "2. Ruta de llave pública RSA (.pem) [Enter para solicitarla al receptor]: "
    ).strip()
    ruta_llave_publica = Path(ruta_pub_input) if ruta_pub_input else None
    if ruta_llave_publica is not None and not ruta_llave_publica.is_file():
        print(f"[!] No se encontró el archivo de llave pública: {ruta_llave_publica}")
        return

    print("\n3. Tipo de contenido a enviar:")
    print("   [1] Escribir mensaje de texto")
    print("   [2] Elegir un archivo/documento (cualquier extensión)")
    opcion = input("Selecciona una opción [1/2]: ").strip()

    if opcion == "1":
        texto = input("Escribe el mensaje a enviar: ")
        datos = texto.encode("utf-8")
        tipo = "texto"
        nombre_archivo = "mensaje_texto.txt"
    elif opcion == "2":
        ruta_str = input("Ruta del archivo a enviar: ").strip().strip('"')
        ruta = Path(ruta_str)
        if not ruta.is_file():
            print(f"[!] El archivo no existe: {ruta}")
            return
        datos = ruta.read_bytes()
        tipo = "archivo"
        nombre_archivo = ruta.name
    else:
        print("[!] Opción inválida.")
        return

    print("\nIniciando transferencia segura...")
    try:
        respuesta = enviar_a_receptor(
            ip=ip,
            port=args.port,
            datos_originales=datos,
            tipo=tipo,
            nombre_archivo=nombre_archivo,
            ruta_llave_publica=ruta_llave_publica,
        )
        estado = "ÉXITO" if respuesta.get("ok") else "RECHAZADO"
        print(f"\n[{estado}] Respuesta del receptor: {respuesta.get('mensaje_estado')}")
    except (OSError, ConnectionError, ValueError) as exc:
        print(f"\n[!] Error durante el envío: {exc}")


if __name__ == "__main__":
    main()
