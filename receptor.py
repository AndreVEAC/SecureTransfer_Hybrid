"""Receptor seguro para SecureTransfer_Hybrid.

Implementa la fase de recepción y validación en el equipo destino:
- Generación/carga del par de llaves RSA (2048 bits).
- Servidor TCP que entrega su llave pública al emisor y recibe el paquete cifrado.
- Validación BLAKE2 del password cifrado (Paso 9).
- Validación SHA-512 del mensaje cifrado (Paso 11).
- Descifrado asimétrico RSA del password (Paso 12).
- Descifrado simétrico Camellia del mensaje y eliminación del archivo cifrado (Paso 10).
- Validación SHA-384 final del mensaje original (Paso 13).
"""

from __future__ import annotations

import argparse
import base64
import time
from pathlib import Path
from typing import Any

from cripto import (
    DescifradoError,
    calcular_blake2,
    calcular_sha384,
    calcular_sha512,
    descifrar_camellia,
    descifrar_password_rsa,
    guardar_llaves_rsa,
    verificar_hash,
)
from red import (
    DEFAULT_PORT,
    enviar_json,
    iniciar_servidor,
    obtener_ip_local,
    obtener_mac_local,
    obtener_mac_remota,
    recibir_json,
    recibir_paquete,
)


DIR_LLAVES = Path("llaves")
DIR_RECIBIDOS = Path("recibidos")


def asegurar_llaves_rsa(dir_llaves: Path = DIR_LLAVES) -> tuple[bytes, bytes]:
    """Carga las llaves RSA existentes o genera un par nuevo en `dir_llaves`."""
    dir_llaves.mkdir(parents=True, exist_ok=True)
    ruta_priv = dir_llaves / "receptor_privada.pem"
    ruta_pub = dir_llaves / "receptor_publica.pem"

    if ruta_priv.exists() and ruta_pub.exists():
        return ruta_priv.read_bytes(), ruta_pub.read_bytes()

    return guardar_llaves_rsa(ruta_priv, ruta_pub)


def _sanitizar_nombre_archivo(nombre: str) -> str:
    """Evita path traversal conservando únicamente el nombre base del archivo."""
    limpio = Path(nombre).name.strip()
    if not limpio or limpio in (".", ".."):
        return f"archivo_{int(time.time())}.bin"
    return limpio


def _eliminar_archivo_seguro(ruta: Path | None) -> None:
    """Elimina un archivo si existe en disco."""
    if ruta is not None and ruta.exists():
        ruta.unlink(missing_ok=True)


def procesar_paquete_recibido(
    metadatos: dict[str, Any],
    mensaje_cifrado: bytes,
    password_cifrado: bytes,
    llave_privada_pem: bytes,
    dir_recibidos: Path = DIR_RECIBIDOS,
) -> dict[str, Any]:
    """Ejecuta la cadena completa de validación y descifrado (Pasos 9 a 13).

    Retorna un diccionario con `ok`, `mensaje_estado`, `tipo`, `ruta_salida` y `contenido`.
    """
    dir_recibidos.mkdir(parents=True, exist_ok=True)
    archivo_cifrado_tmp = dir_recibidos / f".tmp_{int(time.time() * 1000)}.cifrado"
    archivo_cifrado_tmp.write_bytes(mensaje_cifrado)
    ruta_salida: Path | None = None

    try:
        hash_blake2_recibido = str(metadatos.get("hash_blake2_pass", ""))
        hash_sha512_recibido = str(metadatos.get("hash_sha512_cifrado", ""))
        hash_sha384_recibido = str(metadatos.get("hash_sha384_original", ""))
        tipo = str(metadatos.get("tipo", "archivo"))
        nombre_archivo = _sanitizar_nombre_archivo(str(metadatos.get("nombre_archivo", "mensaje.txt")))

        # Paso 9: Validación BLAKE2 del password cifrado
        blake2_calculado = calcular_blake2(password_cifrado)
        if not verificar_hash(blake2_calculado, hash_blake2_recibido):
            _eliminar_archivo_seguro(archivo_cifrado_tmp)
            return {
                "ok": False,
                "paso_fallido": 9,
                "mensaje_estado": "ALERTA: Comunicación alterada (falló validación BLAKE2 del password cifrado). Mensaje eliminado.",
            }
        print("[OK] Paso 9  - Validación BLAKE2 del password cifrado correcta.")

        # Paso 11: Validación SHA-512 del mensaje cifrado
        sha512_calculado = calcular_sha512(mensaje_cifrado)
        if not verificar_hash(sha512_calculado, hash_sha512_recibido):
            _eliminar_archivo_seguro(archivo_cifrado_tmp)
            return {
                "ok": False,
                "paso_fallido": 11,
                "mensaje_estado": "ERROR: Hash SHA-512 del mensaje cifrado no coincide. Mensaje eliminado.",
            }
        print("[OK] Paso 11 - Validación SHA-512 del mensaje cifrado correcta.")

        # Paso 12: Descifrado asimétrico (llave privada RSA para extraer el password)
        try:
            password_simetrico = descifrar_password_rsa(password_cifrado, llave_privada_pem)
        except DescifradoError as exc:
            _eliminar_archivo_seguro(archivo_cifrado_tmp)
            return {
                "ok": False,
                "paso_fallido": 12,
                "mensaje_estado": f"ERROR: Fallo en descifrado asimétrico RSA ({exc}). Mensaje eliminado.",
            }
        print("[OK] Paso 12 - Llave privada RSA extrajo el password simétrico.")

        # Paso 10: Descifrado del mensaje con Camellia y eliminación del archivo cifrado
        try:
            datos_descifrados = descifrar_camellia(mensaje_cifrado, password_simetrico)
        except DescifradoError as exc:
            _eliminar_archivo_seguro(archivo_cifrado_tmp)
            return {
                "ok": False,
                "paso_fallido": 10,
                "mensaje_estado": f"ERROR: Fallo en descifrado Camellia ({exc}). Archivo cifrado eliminado.",
            }
        finally:
            _eliminar_archivo_seguro(archivo_cifrado_tmp)
        print("[OK] Paso 10 - Mensaje descifrado con Camellia y archivo cifrado temporal eliminado.")

        # Paso 13: Validación SHA-384 final del contenido original
        sha384_calculado = calcular_sha384(datos_descifrados)
        if not verificar_hash(sha384_calculado, hash_sha384_recibido):
            return {
                "ok": False,
                "paso_fallido": 13,
                "mensaje_estado": "VULNERACIÓN DETECTADA: Hash SHA-384 final no coincide. Contenido descartado.",
            }
        print("[OK] Paso 13 - Validación SHA-384 final correcta. Sistema listo.")

        if tipo == "archivo":
            ruta_salida = dir_recibidos / nombre_archivo
            ruta_salida.write_bytes(datos_descifrados)
            contenido_texto = None
        else:
            ruta_salida = dir_recibidos / nombre_archivo
            ruta_salida.write_bytes(datos_descifrados)
            contenido_texto = datos_descifrados.decode("utf-8", errors="replace")

        return {
            "ok": True,
            "mensaje_estado": "Sistema listo: integridad absoluta verificada (SHA-384 OK).",
            "tipo": tipo,
            "nombre_archivo": nombre_archivo,
            "ruta_salida": str(ruta_salida),
            "contenido": contenido_texto,
            "tamano_bytes": len(datos_descifrados),
        }
    except Exception as exc:
        _eliminar_archivo_seguro(archivo_cifrado_tmp)
        _eliminar_archivo_seguro(ruta_salida)
        return {
            "ok": False,
            "mensaje_estado": f"ERROR inesperado en recepción: {exc}. Mensaje eliminado.",
        }


def atender_cliente(
    conn,
    addr: tuple[str, int],
    llave_privada_pem: bytes,
    llave_publica_pem: bytes,
    dir_recibidos: Path = DIR_RECIBIDOS,
) -> dict[str, Any]:
    """Atiende una conexión entrante de `emisor.py`."""
    ip_emisor = addr[0]
    mac_emisor = obtener_mac_remota(ip_emisor) or "No disponible"
    print(f"\n[+] Conexión entrante desde {ip_emisor}:{addr[1]} (MAC: {mac_emisor})")

    # Handshake: enviar llave pública RSA al emisor
    enviar_json(
        conn,
        {
            "estado": "listo",
            "llave_publica_pem": base64.b64encode(llave_publica_pem).decode("ascii"),
            "mac_receptor": obtener_mac_local(),
        },
    )

    metadatos = recibir_json(conn)
    if metadatos.get("accion") == "solo_llave":
        return {"ok": True, "mensaje_estado": "Llave pública entregada."}

    mensaje_cifrado = recibir_paquete(conn)
    password_cifrado = recibir_paquete(conn)

    resultado = procesar_paquete_recibido(
        metadatos=metadatos,
        mensaje_cifrado=mensaje_cifrado,
        password_cifrado=password_cifrado,
        llave_privada_pem=llave_privada_pem,
        dir_recibidos=dir_recibidos,
    )

    enviar_json(
        conn,
        {
            "ok": resultado["ok"],
            "mensaje_estado": resultado["mensaje_estado"],
        },
    )

    if resultado["ok"]:
        print(f"    -> Guardado en: {resultado['ruta_salida']} ({resultado['tamano_bytes']} bytes)")
        if resultado.get("tipo") == "texto" and resultado.get("contenido") is not None:
            print(f"    -> Mensaje recibido: {resultado['contenido']}")
    else:
        print(f"    [!] {resultado['mensaje_estado']}")

    return resultado


def main() -> None:
    parser = argparse.ArgumentParser(description="Receptor seguro - SecureTransfer_Hybrid")
    parser.add_argument("--host", default="0.0.0.0", help="Interfaz de escucha (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Puerto TCP (default: {DEFAULT_PORT})")
    args = parser.parse_args()

    llave_privada_pem, llave_publica_pem = asegurar_llaves_rsa()
    ip_local = obtener_ip_local()
    mac_local = obtener_mac_local()

    print("=== SecureTransfer_Hybrid | RECEPTOR ===")
    print(f"IP local   : {ip_local}")
    print(f"MAC local  : {mac_local}")
    print(f"Puerto TCP : {args.port}")
    print(f"Llave pub  : {DIR_LLAVES / 'receptor_publica.pem'}")
    print("Esperando conexiones del emisor... (Ctrl+C para salir)\n")

    servidor = iniciar_servidor(args.host, args.port)
    try:
        while True:
            conn, addr = servidor.accept()
            with conn:
                conn.settimeout(30)
                try:
                    atender_cliente(conn, addr, llave_privada_pem, llave_publica_pem)
                except (ConnectionError, ValueError, OSError) as exc:
                    print(f"[!] Error de comunicación con {addr[0]}: {exc}")
                except Exception as exc:
                    print(f"[!] Error inesperado con {addr[0]}: {exc}")
    except KeyboardInterrupt:
        print("\nReceptor detenido por el usuario.")
    finally:
        servidor.close()


if __name__ == "__main__":
    main()
