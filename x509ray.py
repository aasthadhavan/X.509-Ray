import argparse
import hashlib
import json
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


console = Console()

TARGETS = [
    ("github.com", "Production Endpoint"),
    ("www.google.com", "Production Endpoint"),
    ("expired.badssl.com", "Attack Sim: Expired Cert"),
    ("wrong.host.badssl.com", "Attack Sim: Hostname Spoof"),
    ("self-signed.badssl.com", "Attack Sim: Self-Signed MITM"),
    ("untrusted-root.badssl.com", "Attack Sim: Rogue Root CA"),
]


def format_dn(dn_tuple):
    return ", ".join(f"{key}={value}" for rdn in dn_tuple for key, value in rdn) or "N/A"


def format_fingerprint(der):
    fingerprint = hashlib.sha256(der).hexdigest().upper()
    return ":".join(fingerprint[i:i + 2] for i in range(0, len(fingerprint), 2))


def format_fingerprint_lines(fingerprint):
    octets = fingerprint.split(":")
    return "\n".join(
        ":".join(octets[start:start + 16])
        for start in range(0, len(octets), 16)
    )


def parse_openssl_time(value):
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def forensic_fallback(hostname, port=443):
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as secure_sock:
                der = secure_sock.getpeercert(binary_form=True)
                protocol = secure_sock.version()
                cipher = secure_sock.cipher()
                return {
                    "tls": protocol,
                    "cipher": cipher,
                    "fp": format_fingerprint(der),
                }
    except (socket.timeout, socket.gaierror, ConnectionError, OSError, ssl.SSLError) as error:
        return {
            "tls": "Unavailable",
            "cipher": ("Unavailable", "Unavailable", 0),
            "fp": "Unavailable",
            "fallback_error": str(error),
        }


def audit_target(hostname, category, port=443):
    strict_context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with strict_context.wrap_socket(sock, server_hostname=hostname) as secure_sock:
                cert = secure_sock.getpeercert()
                der = secure_sock.getpeercert(binary_form=True)
                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")
                start = parse_openssl_time(not_before)
                expiry = parse_openssl_time(not_after)
                lifespan = (expiry - start).days
                days_left = (expiry - datetime.now(timezone.utc)).days
                cab_compliant = lifespan <= 200

                subject = format_dn(cert.get("subject", ()))
                issuer = format_dn(cert.get("issuer", ()))
                sans = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
                tls_version = secure_sock.version()
                cipher_name, _, cipher_bits = secure_sock.cipher()
                grade = "A+" if (
                    tls_version == "TLSv1.3"
                    and days_left > 15
                    and cab_compliant
                ) else "A"

                detail_grid = Table.grid(padding=(0, 2))
                detail_grid.add_column(style="bold cyan", width=24)
                detail_grid.add_column(style="white")
                detail_grid.add_row(
                    "Security Verdict:",
                    f"[bold green]TRUSTED & VERIFIED (Grade: {grade})[/]",
                )
                detail_grid.add_row("Subject (Entity):", subject)
                detail_grid.add_row("Issuer (Root/Int CA):", issuer)
                detail_grid.add_row("Validity Window:", f"{not_before}  ->  {not_after}")
                detail_grid.add_row(
                    "Lifespan / Remaining:",
                    f"{lifespan} days total | [bold green]{days_left} days left[/]",
                )
                detail_grid.add_row(
                    "2026 CA/B 200d Rule:",
                    "[bold green]COMPLIANT (<= 200 days)[/]"
                    if cab_compliant
                    else "[bold yellow]LEGACY (> 200 days)[/]",
                )
                detail_grid.add_row(
                    "SAN Domains:",
                    ", ".join(sans[:3]) + (f" (+{len(sans) - 3} more)" if len(sans) > 3 else ""),
                )
                detail_grid.add_row(
                    "TLS & Cipher Suite:",
                    f"[bold cyan]{tls_version}[/] | {cipher_name} ({cipher_bits}-bit)",
                )
                detail_grid.add_row(
                    "SHA-256 Fingerprint:",
                    f"[cyan]{format_fingerprint_lines(format_fingerprint(der))}[/]",
                )

                console.print(
                    Panel(
                        detail_grid,
                        title=f"[bold green]PASS[/] | [bold white]{hostname}[/] ({category})",
                        border_style="green",
                        box=box.ROUNDED,
                    )
                )

                return {
                    "target": hostname,
                    "status": "TRUSTED",
                    "grade": grade,
                    "subject": subject,
                    "issuer": issuer,
                    "sans": sans,
                    "not_before": not_before,
                    "not_after": not_after,
                    "lifespan_days": lifespan,
                    "days_left": days_left,
                    "ca_browser_compliant_200d": cab_compliant,
                    "tls": tls_version,
                    "cipher": cipher_name,
                    "cipher_bits": cipher_bits,
                    "sha256": format_fingerprint(der),
                }

    except ssl.SSLCertVerificationError as error:
        fallback = forensic_fallback(hostname, port)
        detail_grid = Table.grid(padding=(0, 2))
        detail_grid.add_column(style="bold red", width=24)
        detail_grid.add_column(style="white")
        detail_grid.add_row(
            "Security Verdict:",
            "[bold red]BLOCKED / UNTRUSTED (Grade: F - Critical Risk)[/]",
        )
        detail_grid.add_row(
            "Rejection Reason:",
            f"[bold yellow]{error.verify_message}[/] (Code: {error.verify_code})",
        )
        detail_grid.add_row(
            "TLS & Cipher Suite:",
            f"{fallback['tls']} | {fallback['cipher'][0]} ({fallback['cipher'][2]}-bit)",
        )
        detail_grid.add_row(
            "Forensic SHA-256 FP:",
            f"[cyan]{format_fingerprint_lines(fallback['fp'])}[/]",
        )

        console.print(
            Panel(
                detail_grid,
                title=f"[bold red]FAIL[/] | [bold white]{hostname}[/] ({category})",
                border_style="red",
                box=box.ROUNDED,
            )
        )

        return {
            "target": hostname,
            "status": "REJECTED",
            "grade": "F",
            "reason": error.verify_message,
            "verify_code": error.verify_code,
            "tls": fallback["tls"],
            "cipher": fallback["cipher"][0],
            "cipher_bits": fallback["cipher"][2],
            "sha256": fallback["fp"],
            "fallback_error": fallback.get("fallback_error"),
        }
    except (socket.timeout, socket.gaierror, ConnectionError, OSError) as error:
        console.print(
            Panel(
                f"[bold yellow]UNREACHABLE[/]\n{type(error).__name__}: {error}",
                title=f"[bold yellow]ERROR[/] | [bold white]{hostname}[/]",
                border_style="yellow",
            )
        )
        return {
            "target": hostname,
            "status": "UNREACHABLE",
            "grade": "N/A",
            "reason": str(error),
        }


def main():
    parser = argparse.ArgumentParser(
        description="X.509RAY TLS and X.509 trust-chain security auditor"
    )
    parser.add_argument("targets", nargs="*", help="Custom hostname(s) to audit")
    parser.add_argument("--port", type=int, default=443, help="TLS port (default: 443)")
    parser.add_argument(
        "--output",
        default="reports/x509ray_report.json",
        help="JSON audit report path (default: reports/x509ray_report.json)",
    )
    args = parser.parse_args()

    targets = (
        [(target, "Custom Target") for target in args.targets]
        if args.targets
        else TARGETS
    )

    banner = Text(
        "X.509RAY  //  AUTOMATED TLS & X.509 TRUST-CHAIN SECURITY AUDITOR",
        style="bold cyan",
        justify="center",
    )
    console.print(Panel(banner, border_style="cyan", box=box.DOUBLE))

    results = []
    with console.status(
        "[bold cyan]Probing TLS endpoints & verifying X.509 certificate chains...[/]",
        spinner="dots",
    ):
        for hostname, category in targets:
            results.append(audit_target(hostname, category, args.port))

    summary = Table(
        title="X.509RAY Executive Audit Matrix",
        box=box.HEAVY_EDGE,
        header_style="bold cyan",
    )
    summary.add_column("Target Host", style="bold white")
    summary.add_column("Status", justify="center")
    summary.add_column("Grade", justify="center")
    summary.add_column("Diagnostic Finding")

    for result in results:
        if result["status"] == "TRUSTED":
            summary.add_row(
                result["target"],
                "[bold green]TRUSTED[/]",
                f"[bold green]{result['grade']}[/]",
                f"Valid CA Chain ({result['days_left']}d remaining)",
            )
        elif result["status"] == "REJECTED":
            summary.add_row(
                result["target"],
                "[bold red]BLOCKED[/]",
                "[bold red]F[/]",
                f"[yellow]{result['reason']}[/]",
            )
        else:
            summary.add_row(
                result["target"],
                "[bold yellow]UNREACHABLE[/]",
                "[bold yellow]N/A[/]",
                f"[yellow]{result['reason']}[/]",
            )

    console.print(summary)
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as report:
        json.dump(results, report, indent=2)
    console.print(
        f"\n[bold green]Audit complete.[/] "
        f"JSON telemetry exported to [bold cyan]{output_path}[/]\n"
    )


if __name__ == "__main__":
    main()