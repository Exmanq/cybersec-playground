#!/usr/bin/env python3
"""
Simple concurrent port scanner for learning purposes.
Features:
- TCP connect scanning with timeout
- Banner grabbing (best-effort)
- CSV/Markdown report generation
- Target list support
"""
import argparse
import concurrent.futures
import socket
import csv
from datetime import datetime
from pathlib import Path
from typing import List, Tuple

DEFAULT_PORTS = [21,22,23,25,53,80,110,143,443,445,3389,8080,8443]

def scan_port(target: str, port: int, timeout: float=1.0) -> Tuple[int, str, str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((target, port))
            if result != 0:
                return port, "closed", ""
            banner = ""
            try:
                s.sendall(b"\r\n")
                banner = s.recv(256).decode(errors="ignore").strip()
            except Exception:
                pass
            return port, "open", banner
    except Exception as e:
        return port, f"error: {e}", ""

def scan_target(target: str, ports: List[int], workers: int, timeout: float):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(scan_port, target, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            results.append(fut.result())
    return sorted(results, key=lambda x: x[0])

def write_report(target: str, results, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    csv_path = out_dir / f"{target}-{ts}.csv"
    md_path = out_dir / f"{target}-{ts}.md"

    with csv_path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["port", "state", "banner"])
        writer.writerows(results)

    with md_path.open("w") as f:
        f.write(f"# Scan report for {target} (UTC)\n\n")
        f.write("| Port | State | Banner |\n| --- | --- | --- |\n")
        for port, state, banner in results:
            safe_banner = banner.replace("|", "\\|") if banner else ""
            f.write(f"| {port} | {state} | {safe_banner} |\n")
    return csv_path, md_path

def main():
    parser = argparse.ArgumentParser(description="Simple concurrent TCP port scanner")
    parser.add_argument("target", help="IP или домен для сканирования")
    parser.add_argument("--ports", help="Список портов через запятую (по умолчанию популярные)")
    parser.add_argument("--top1000", action="store_true", help="Сканировать top1000 (nmap) порты")
    parser.add_argument("--workers", type=int, default=200, help="Количество потоков (200 по умолчанию)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Таймаут подключения в секундах")
    parser.add_argument("--report-dir", type=Path, default=Path("reports"), help="Каталог для отчётов")
    args = parser.parse_args()

    if args.top1000:
        # top1000 TCP ports from nmap-services (simplified list)
        with open(Path(__file__).parent / "data" / "top1000.txt") as f:
            ports = [int(x.strip()) for x in f if x.strip().isdigit()]
    elif args.ports:
        ports = [int(p) for p in args.ports.split(',') if p.strip()]
    else:
        ports = DEFAULT_PORTS

    results = scan_target(args.target, ports, args.workers, args.timeout)
    csv_path, md_path = write_report(args.target, results, args.report_dir)
    open_count = sum(1 for _, state, _ in results if state == "open")
    print(f"[+] {args.target}: {open_count} open ports. Reports: {csv_path}, {md_path}")

if __name__ == "__main__":
    main()
