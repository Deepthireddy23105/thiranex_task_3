from __future__ import annotations

import argparse

from vulnerability_scanner import format_report, parse_ports, scan_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan a host for open ports, weak web configurations, and obvious outdated version banners."
    )
    parser.add_argument("target", help="Host, IP address, or URL to scan.")
    parser.add_argument("--ports", help="Comma-separated ports or ranges, e.g. 22,80,443 or 20-25.")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds.")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON.")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    report = scan_target(args.target, ports, timeout=args.timeout)

    if args.json:
        print(report.to_json())
    else:
        print(format_report(report))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
