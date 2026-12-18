#!/usr/bin/env python3

import argparse
import datetime as dt
import re
import subprocess
import sys
from pathlib import Path


def run_nmap(target: str, top_ports: bool = False, timeout: int = 300) -> str:
    """Запускает nmap -sV и возвращает stdout в greppable формате."""
    cmd = ["nmap", "-sV", "-T4", "-oG", "-"]
    if top_ports:
        cmd += ["--top-ports", "100"]
    cmd.append(target)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError:
        raise RuntimeError("nmap не найден. Установи nmap и добавь в PATH.")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"nmap не ответил за {timeout} секунд.")
    if res.returncode != 0:
        raise RuntimeError(f"nmap завершился с кодом {res.returncode}:\n{res.stderr}")
    return res.stdout


def parse_greppable(output: str):
    """Парсит greppable вывод nmap (-oG -)."""
    hosts = {}
    line_re = re.compile(
        r"^Host:\s+(?P<host>\S+)\s+\((?P<hostname>[^)]*)\).*?Ports:\s+(?P<ports>.+?)\s*(?:#.*)?$"
    )
    for line in output.splitlines():
        m = line_re.match(line.strip())
        if not m:
            continue
        host = m.group("host")
        ports_raw = m.group("ports").split(",")
        ports = []
        for p in ports_raw:
            p = p.strip()
            if not p:
                continue
            parts = p.split("/")
            if len(parts) < 5:
                continue
            port_num = int(parts[0])
            state = parts[1]
            proto = parts[2]
            service = parts[4]
            version = "/".join(parts[5:]).strip() if len(parts) > 5 else ""
            ports.append({
                "port": port_num,
                "state": state,
                "proto": proto,
                "service": service,
                "version": version,
            })
        hosts[host] = ports
    return hosts


def build_markdown(target: str, hosts: dict, scan_time: dt.datetime) -> str:
    lines = [
        "# Nmap Scan Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Date:** {scan_time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Open Ports",
        "",
    ]
    if not hosts:
        lines.append("_Открытых портов не найдено или хост не отвечает._")
        return "\n".join(lines) + "\n"

    for host, ports in hosts.items():
        lines.append(f"### Host `{host}`")
        lines.append("")
        lines.append("| Port | Proto | State | Service | Version |")
        lines.append("|---:|---|---|---|---|")
        for p in ports:
            version = p["version"].replace("|", "\\|")
            lines.append(
                f"| {p['port']} | {p['proto']} | {p['state']} | {p['service']} | {version} |"
            )
        lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Nmap → Markdown отчёт")
    ap.add_argument("target", help="IP или хост, например 192.168.56.101")
    ap.add_argument("-o", "--output", default="report.md", help="файл отчёта (по умолчанию report.md)")
    ap.add_argument("--top-ports", action="store_true", help="сканировать только топ-100 портов")
    ap.add_argument("--timeout", type=int, default=300, help="таймаут nmap, сек")
    args = ap.parse_args()

    print(f"[*] Сканирую {args.target} ...")
    try:
        raw = run_nmap(args.target, args.top_ports, args.timeout)
    except RuntimeError as e:
        print(f"[!] Ошибка: {e}", file=sys.stderr)
        sys.exit(1)

    hosts = parse_greppable(raw)
    md = build_markdown(args.target, hosts, dt.datetime.now())
    Path(args.output).write_text(md, encoding="utf-8")
    print(f"[+] Готово: {args.output} ({len(hosts)} хост(ов))")


if __name__ == "__main__":
    main()