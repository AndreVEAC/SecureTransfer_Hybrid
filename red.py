"""Módulo de red y captura de MAC para SecureTransfer_Hybrid.

Implementa:
- Detección de IP local.
- Captura de dirección MAC de la contraparte vía tabla ARP (Windows y Linux/macOS).
- Envío y recepción confiable por sockets TCP con prefijo de longitud.
"""

from __future__ import annotations

import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
import uuid
from typing import Any
from pathlib import Path


DEFAULT_PORT = 5050
HEADER_STRUCT = struct.Struct("!Q")
MAX_PAQUETE = 500 * 1024 * 1024  # 500 MB
MAC_REGEX = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")


# ---------------------------------------------------------------------------
# Utilidades de Red y MAC Address
# ---------------------------------------------------------------------------

def obtener_ip_local() -> str:
    """Obtiene la dirección IP local de la interfaz principal en la LAN."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def obtener_mac_local(ip: str | None = None) -> str:
    """Retorna la MAC del adaptador que tiene la IP local (no la de Bluetooth/VPN)."""
    ip = ip or obtener_ip_local()
    patron_ip = re.compile(rf"(?<![\d.]){re.escape(ip)}(?![\d.])")
    sistema = platform.system().lower()

    try:
        if sistema == "windows":
            salida = subprocess.check_output(
                ["ipconfig", "/all"],
                text=True, errors="ignore",
                stderr=subprocess.DEVNULL, timeout=5,
            )
            mac_bloque = None
            for linea in salida.splitlines():
                if linea and not linea[0].isspace():
                    mac_bloque = None  # nuevo adaptador
                match = MAC_REGEX.search(linea)
                if match:
                    mac_bloque = _normalizar_mac(match.group(0))
                elif mac_bloque and patron_ip.search(linea):
                    return mac_bloque
        else:
            salida = subprocess.check_output(
                ["ip", "-o", "-4", "addr", "show"],
                text=True, stderr=subprocess.DEVNULL, timeout=5,
            )
            for linea in salida.splitlines():
                partes = linea.split()
                if len(partes) > 3 and patron_ip.search(linea):
                    ruta = Path(f"/sys/class/net/{partes[1]}/address")
                    if ruta.exists():
                        return _normalizar_mac(ruta.read_text().strip())
    except (OSError, subprocess.SubprocessError):
        pass

    # Respaldo si no se pudo determinar
    mac_int = uuid.getnode()
    return ":".join(f"{(mac_int >> ele) & 0xFF:02X}" for ele in range(40, -1, -8))


def _normalizar_mac(mac: str) -> str:
    return mac.replace("-", ":").upper()


def _buscar_mac_en_salida(salida: str, ip: str) -> str | None:
    """Busca la MAC de `ip` comparando la primera columna exacta."""
    for linea in salida.splitlines():
        columnas = linea.split()
        if columnas and columnas[0] == ip:
            match = MAC_REGEX.search(linea)
            if match:
                return _normalizar_mac(match.group(0))
    return None


def _hacer_ping(ip: str) -> None:
    """Envía un ping rápido para poblar la caché ARP del sistema operativo."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    sistema = platform.system().lower()
    if sistema == "windows":
        cmd = ["ping", "-n", "1", "-w", "500", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]

    try:
        subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def obtener_mac_remota(ip: str) -> str | None:
    """Captura la dirección MAC asociada a `ip` desde la tabla ARP del sistema.

    Si `ip` es loopback (`127.0.0.1` o `localhost`), retorna la MAC local para
    permitir pruebas locales en una sola máquina.
    """
    if ip in ("127.0.0.1", "localhost", "::1"):
        return obtener_mac_local()

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    _hacer_ping(ip)
    sistema = platform.system().lower()

    if sistema == "windows":
        try:
            salida = subprocess.check_output(
                ["arp", "-a", ip],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            mac = _buscar_mac_en_salida(salida, ip)
            if mac:
                return mac
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        for cmd in (["ip", "neigh", "show", ip], ["arp", "-n", ip]):
            try:
                salida = subprocess.check_output(
                    cmd,
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                )
                mac = _buscar_mac_en_salida(salida, ip)
                if mac:
                    return mac
            except (OSError, subprocess.SubprocessError):
                continue

        # Respaldo leyendo /proc/net/arp en Linux
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as f:
                for linea in f:
                    columnas = linea.split()
                    if columnas and columnas[0] == ip and len(columnas) >= 4:
                        if MAC_REGEX.fullmatch(columnas[3]):
                            return _normalizar_mac(columnas[3])
        except OSError:
            pass

    return None


# ---------------------------------------------------------------------------
# Protocolo TCP con Framing por Longitud
# ---------------------------------------------------------------------------

def _recv_exacto(sock: socket.socket, cantidad: int) -> bytes:
    """Lee exactamente `cantidad` bytes del socket o lanza ConnectionError."""
    buffer = bytearray()
    while len(buffer) < cantidad:
        chunk = sock.recv(cantidad - len(buffer))
        if not chunk:
            raise ConnectionError("La conexión se cerró antes de recibir todos los datos.")
        buffer.extend(chunk)
    return bytes(buffer)


def enviar_paquete(sock: socket.socket, datos: bytes) -> None:
    """Envía un bloque de bytes precedido por su longitud de 8 bytes (big-endian)."""
    cabecera = HEADER_STRUCT.pack(len(datos))
    sock.sendall(cabecera + datos)


def recibir_paquete(sock: socket.socket) -> bytes:
    """Recibe un bloque de bytes precedido por su longitud de 8 bytes."""
    cabecera = _recv_exacto(sock, HEADER_STRUCT.size)
    (longitud,) = HEADER_STRUCT.unpack(cabecera)
    if longitud > MAX_PAQUETE:
        raise ConnectionError("Paquete demasiado grande.")
    return _recv_exacto(sock, longitud)


def enviar_json(sock: socket.socket, objeto: dict[str, Any]) -> None:
    """Serializa un diccionario a JSON UTF-8 y lo envía por el socket."""
    enviar_paquete(sock, json.dumps(objeto, ensure_ascii=False).encode("utf-8"))


def recibir_json(sock: socket.socket) -> dict[str, Any]:
    """Recibe un paquete JSON UTF-8 del socket y lo deserializa."""
    datos = recibir_paquete(sock)
    return json.loads(datos.decode("utf-8"))


def iniciar_servidor(host: str = "0.0.0.0", port: int = DEFAULT_PORT) -> socket.socket:
    """Crea y enlaza un socket TCP listo para aceptar conexiones."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(5)
    return srv


def conectar_a_receptor(
    ip: str,
    port: int = DEFAULT_PORT,
    timeout: float = 15.0,
) -> socket.socket:
    """Conecta por TCP al receptor en `(ip, port)`."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((ip, port))
    sock.settimeout(None)
    return sock
