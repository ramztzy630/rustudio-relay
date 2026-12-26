#!/usr/bin/env python3
"""Ganti alamat relay MCP di dalam APK Rustudio, tanpa build ulang.

Teks pengganti harus sama panjang dengan aslinya, jadi path diisi "_".
Tanda tangan lama dibuang; hasilnya wajib di-zipalign dan ditandatangani.
"""
import re
import sys
import zipfile

OLD = b"wss://web.rustudio.org/__mcp_ws"


def replacement(host):
    host = re.sub(r"^(https?|wss?)://", "", host.strip()).rstrip("/").lower()
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", host):
        sys.exit(f"Host tidak valid: {host!r}")
    head = f"wss://{host}/".encode()
    if len(head) > len(OLD):
        sys.exit(f"Host terlalu panjang: {len(host)} karakter, maksimal {len(OLD) - 7}.")
    return head + b"_" * (len(OLD) - len(head))


def main(src, dst, host):
    new, hits = replacement(host), 0
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            if re.fullmatch(r"META-INF/(MANIFEST\.MF|.*\.(SF|RSA|DSA|EC))", info.filename):
                continue
            data = zin.read(info)
            if info.filename.endswith(".so"):
                hits += data.count(OLD)
                data = data.replace(OLD, new)
            zout.writestr(info, data)
    if not hits:
        sys.exit("Alamat relay tidak ditemukan di APK ini; versi ini tidak bisa di-patch.")
    print(f"Diganti {hits} kali -> {new.decode()}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("pakai: patch_apk.py <masuk.apk> <keluar.apk> <host-relay>")
    main(*sys.argv[1:])
