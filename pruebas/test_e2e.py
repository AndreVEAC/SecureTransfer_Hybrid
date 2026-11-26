"""Pruebas extremo a extremo para emisor.py y receptor.py."""

from __future__ import annotations

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tempfile
import threading

from cripto import generar_par_llaves_rsa
from emisor import enviar_a_receptor, preparar_envio
from receptor import atender_cliente, procesar_paquete_recibido
from red import iniciar_servidor


def test_transferencia_tcp_texto_y_archivo() -> None:
    priv, pub = generar_par_llaves_rsa()
    with tempfile.TemporaryDirectory() as tmp:
        dir_rec = Path(tmp) / "recibidos"
        srv = iniciar_servidor("127.0.0.1", 0)
        port = srv.getsockname()[1]

        def servidor_worker() -> None:
            for _ in range(2):
                conn, addr = srv.accept()
                with conn:
                    atender_cliente(conn, addr, priv, pub, dir_recibidos=dir_rec)

        hilo = threading.Thread(target=servidor_worker, daemon=True)
        hilo.start()

        # 1. Mensaje de texto
        resp_txt = enviar_a_receptor(
            ip="127.0.0.1",
            port=port,
            datos_originales="Mensaje secreto de prueba".encode("utf-8"),
            tipo="texto",
            nombre_archivo="mensaje_texto.txt",
        )
        assert resp_txt["ok"] is True, resp_txt

        # 2. Archivo binario con intento de path traversal
        datos_bin = bytes(range(256)) * 10
        resp_bin = enviar_a_receptor(
            ip="127.0.0.1",
            port=port,
            datos_originales=datos_bin,
            tipo="archivo",
            nombre_archivo="../../evil.bin",
        )
        assert resp_bin["ok"] is True, resp_bin
        hilo.join(timeout=5)
        srv.close()

        assert (dir_rec / "mensaje_texto.txt").read_text(encoding="utf-8") == "Mensaje secreto de prueba"
        assert (dir_rec / "evil.bin").read_bytes() == datos_bin
        assert not any(p.name.startswith(".tmp_") for p in dir_rec.iterdir())


def test_rechazos_integridad_y_llave() -> None:
    priv, pub = generar_par_llaves_rsa()
    priv_mala, _ = generar_par_llaves_rsa()
    with tempfile.TemporaryDirectory() as tmp:
        dir_rec = Path(tmp) / "recibidos"
        metadatos, msg_cif, pass_cif = preparar_envio(
            datos_originales=b"Datos criticos",
            llave_publica_pem=pub,
            tipo="archivo",
            nombre_archivo="datos.bin",
        )

        # Paso 9: BLAKE2 alterado
        meta_b2 = dict(metadatos, hash_blake2_pass="00" * 64)
        res_b2 = procesar_paquete_recibido(meta_b2, msg_cif, pass_cif, priv, dir_rec)
        assert not res_b2["ok"] and res_b2["paso_fallido"] == 9

        # Paso 11: SHA-512 alterado
        meta_s512 = dict(metadatos, hash_sha512_cifrado="00" * 64)
        res_s512 = procesar_paquete_recibido(meta_s512, msg_cif, pass_cif, priv, dir_rec)
        assert not res_s512["ok"] and res_s512["paso_fallido"] == 11

        # Paso 12: Llave privada incorrecta
        res_rsa = procesar_paquete_recibido(metadatos, msg_cif, pass_cif, priv_mala, dir_rec)
        assert not res_rsa["ok"] and res_rsa["paso_fallido"] == 12

        # Paso 13: SHA-384 final alterado
        meta_s384 = dict(metadatos, hash_sha384_original="00" * 48)
        res_s384 = procesar_paquete_recibido(meta_s384, msg_cif, pass_cif, priv, dir_rec)
        assert not res_s384["ok"] and res_s384["paso_fallido"] == 13

        assert list(dir_rec.iterdir()) == []


if __name__ == "__main__":
    test_transferencia_tcp_texto_y_archivo()
    test_rechazos_integridad_y_llave()
    print("Pruebas E2E OK")
