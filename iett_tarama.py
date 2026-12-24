#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
İETT PC Tarama / Durum Raporu
=============================
Ağ üzerindeki İETT bilgi işlem (PC) istasyonlarını tarar, açık portları
ve temel servisleri tespit eder, sonuçları konsola ve CSV dosyasına yazar.

Kullanım:
    python3 iett_tarama.py                      # varsayılan hedeflerle tara
    python3 iett_tarama.py --targets 10.0.0.1-10.0.0.10 --ports 22,80,443,3389
    python3 iett_tarama.py --timeout 1 --threads 50 -o rapor.csv
"""

import argparse
import csv
import ipaddress
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime

# ---------------------------------------------------------------------------
# Varsayılan ayarlar
# ---------------------------------------------------------------------------
DEFAULT_TARGETS = ["127.0.0.1"]          # örnek: kendi makinesi
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443,
                 445, 993, 995, 1433, 3306, 3389, 5432, 5985, 8080]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5985: "WinRM", 8080: "HTTP-Alt",
}


# ---------------------------------------------------------------------------
# Veri modelleri
# ---------------------------------------------------------------------------
@dataclass
class HostResult:
    ip: str
    hostname: str = ""
    alive: bool = False
    open_ports: list = field(default_factory=list)   # [(port, servis), ...]
    scan_time: float = 0.0

    @property
    def status(self) -> str:
        return "AKTİF" if self.alive else "PASİF"


# ---------------------------------------------------------------------------
# Yardımcı fonksiyonlar
# ---------------------------------------------------------------------------
def parse_targets(raw: str) -> list:
    """Hedef listesi: virgülle ayrılmış IP / CIDR / aralık (10.0.0.1-10.0.0.5)."""
    ips = []
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token and "/" not in token:
            start_s, end_s = token.split("-", 1)
            start = ipaddress.ip_address(start_s.strip())
            end = ipaddress.ip_address(end_s.strip())
            if end < start:
                raise ValueError(f"Geçersiz aralık: {token}")
            cur = int(start)
            while cur <= int(end):
                ips.append(str(ipaddress.ip_address(cur)))
                cur += 1
        elif "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            if net.num_addresses > 2:
                ips.extend(str(h) for h in net.hosts())
            else:
                ips.extend(str(h) for h in net)
        else:
            try:
                ips.append(str(ipaddress.ip_address(token)))
            except ValueError:
                # IP değilse hostname olabilir -> çözümle
                try:
                    ips.append(socket.gethostbyname(token))
                except OSError:
                    raise ValueError(f"Geçersiz hedef (IP/CIDR/aralık/hostname): {token}")
    # Tekilleştir, sırayı koru
    seen, uniq = set(), []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            uniq.append(ip)
    return uniq


def parse_ports(raw: str) -> list:
    """Port listesi: '22,80,443' veya '20-25' karışık biçimde."""
    ports = set()
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            a, b = token.split("-", 1)
            a, b = int(a), int(b)
            if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
                raise ValueError(f"Geçersiz port aralığı: {token}")
            ports.update(range(a, b + 1))
        else:
            p = int(token)
            if not 1 <= p <= 65535:
                raise ValueError(f"Port 1-65535 arasında olmalı: {p}")
            ports.add(p)
    return sorted(ports)


def resolve_hostname(ip: str) -> str:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except (socket.herror, socket.gaierror, OSError):
        return ""


def ping_host(ip: str, timeout: float) -> bool:
    """ICMP yerine 80/443/3389 kontrolü + TCP connect ile 'alive' tahmini."""
    for p in (80, 443, 3389, 22, 135, 139, 445):
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def scan_port(ip: str, port: int, timeout: float):
    """Tek port taraması. Açık ise (port, servis) döner, değilse None."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return (port, SERVICE_NAMES.get(port, "bilinmiyor"))
    except OSError:
        return None


def scan_host(ip: str, ports: list, timeout: float, thread_hint: bool = True) -> HostResult:
    start = time.monotonic()
    result = HostResult(ip=ip, hostname=resolve_hostname(ip))

    # Portları paralel dene (host içi)
    found = []
    with ThreadPoolExecutor(max_workers=min(len(ports), 30)) as ex:
        futures = [ex.submit(scan_port, ip, p, timeout) for p in ports]
        for fut in as_completed(futures):
            r = fut.result()
            if r:
                found.append(r)

    found.sort()
    result.open_ports = found
    result.alive = bool(found) or ping_host(ip, timeout=min(timeout, 1.0))
    result.scan_time = time.monotonic() - start
    return result


# ---------------------------------------------------------------------------
# Raporlama
# ---------------------------------------------------------------------------
BANNER = r"""
========================================================
   İETT BİLGİ İŞLEM — PC AĞ TARAMA ARACI v2.0
========================================================
"""


def print_report(results: list, started: datetime, elapsed: float):
    active = [r for r in results if r.alive]
    print(BANNER)
    print(f"Başlangıç      : {started:%d.%m.%Y %H:%M:%S}")
    print(f"Taranan host   : {len(results)}")
    print(f"Aktif host     : {len(active)}")
    print(f"Toplam süre    : {elapsed:.1f} sn")
    print("-" * 56)
    header = f"{'IP':<16}{'Durum':<8}{'Ana bilgisayar adı':<24}"
    print(header + "Açık portlar")
    print("-" * 56)
    for r in results:
        ports = ", ".join(f"{p}/{s}" for p, s in r.open_ports[:6])
        if len(r.open_ports) > 6:
            ports += f" (+{len(r.open_ports) - 6})"
        print(f"{r.ip:<16}{r.status:<8}{(r.hostname or '-'):<24}{ports or '-'}")
    print("-" * 56)
    if not active:
        print("UYARI: Hiç aktif host bulunamadı. Ağ bağlantısını/hedefleri kontrol edin.")


def save_csv(results: list, path: str):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["IP", "Ana Bilgisayar", "Durum", "Açık Portlar", "Tarama Süresi (sn)"])
        for r in results:
            ports = ", ".join(f"{p} ({s})" for p, s in r.open_ports)
            w.writerow([r.ip, r.hostname, r.status, ports, f"{r.scan_time:.2f}"])
    print(f"\nCSV raporu kaydedildi: {path}")


# ---------------------------------------------------------------------------
# Ana giriş
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="İETT PC ağ tarama aracı")
    ap.add_argument("--targets", default=",".join(DEFAULT_TARGETS),
                    help="Virgülle ayrılmış IP / CIDR / aralık (örn. 10.0.0.1-10.0.0.20)")
    ap.add_argument("--ports", default=",".join(map(str, DEFAULT_PORTS)),
                    help="Taranacak portlar (örn. 22,80,443 veya 20-100)")
    ap.add_argument("--timeout", type=float, default=1.0, help="Port başına zaman aşımı sn (varsayılan 1.0)")
    ap.add_argument("--threads", type=int, default=10, help="Eşzamanlı host sayısı")
    ap.add_argument("-o", "--output", default="iett_tarama_raporu.csv", help="CSV çıktı dosyası")
    args = ap.parse_args(argv)

    try:
        targets = parse_targets(args.targets)
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    if not targets:
        print("HATA: En az bir hedef belirtilmeli.", file=sys.stderr)
        return 2

    print(f"[i] {len(targets)} hedef, {len(ports)} port taranıyor...")
    started = datetime.now()
    t0 = time.monotonic()

    results = []
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as ex:
        futures = {ex.submit(scan_host, ip, ports, args.timeout): ip for ip in targets}
        for fut in as_completed(futures):
            ip = futures[fut]
            try:
                results.append(fut.result())
            except Exception as e:  # beklenmedik hata: host'u işaretle ama devam et
                r = HostResult(ip=ip)
                r.hostname = f"HATA: {e}"
                results.append(r)

    results.sort(key=lambda r: tuple(int(x) for x in r.ip.split(".")) if r.ip.count(".") == 3 else (0, 0, 0, 0))
    elapsed = time.monotonic() - t0

    print_report(results, started, elapsed)
    save_csv(results, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
