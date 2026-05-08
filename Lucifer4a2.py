"""
Lucifer4a2.py — Analyseur d'adresses IPv4
Analyse multithreadée : DNS inverse, DNSSEC, SSL/TLS, lookup RIPE local.
Proxy SOCKS5/Tor optionnel via --tor.
"""

import argparse
import socket
import dns.resolver
import dns.reversename
import dns.flags
import ssl
import socks
import http.client
import datetime
import threading
import queue
import logging
import ipaddress
import os
import sqlite3
from typing import Optional, Tuple, List, Dict

from rich.console import Console
from rich.progress import (
    Progress, SpinnerColumn, BarColumn, TextColumn,
    TimeElapsedColumn, TimeRemainingColumn, MofNCompleteColumn
)
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box
from rich.live import Live
from rich.layout import Layout
from rich.rule import Rule
from rich.style import Style

# ─────────────────────────────────────────────
# Console globale Rich
# ─────────────────────────────────────────────
console = Console()

# ─────────────────────────────────────────────
# Logging fichier uniquement (pas de doublon console)
# ─────────────────────────────────────────────
logger = logging.getLogger("lucifer")
logger.setLevel(logging.DEBUG)
_fh = logging.FileHandler("lucifer.log", encoding="utf-8")
_fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
logger.addHandler(_fh)


# ─────────────────────────────────────────────────────────────────────────────
# IPAnalyzer
# ─────────────────────────────────────────────────────────────────────────────
class IPAnalyzer:
    def __init__(
        self,
        dns_check: bool = False,
        ssl_check: bool = False,
        ripe_check: bool = False,
        ripe_db_path: str = "ripe.db",
        threads: int = 5,
        use_tor: bool = False,
    ):
        self.dns_check = dns_check
        self.ssl_check = ssl_check
        self.ripe_check = ripe_check
        self.ripe_db_path = ripe_db_path
        self.threads = threads
        self.use_tor = use_tor

        self.queue: queue.Queue = queue.Queue()
        self.results: List[Dict] = []
        self.lock = threading.Lock()

        # Compteurs pour la progression
        self._done = 0
        self._total = 0

        # Connexion SQLite partagée (thread-safe avec check_same_thread=False)
        self._db_conn: Optional[sqlite3.Connection] = None
        if ripe_check and ripe_db_path.endswith(".db") and os.path.exists(ripe_db_path):
            self._db_conn = sqlite3.connect(
                ripe_db_path, check_same_thread=False
            )

    def close(self) -> None:
        """Libère les ressources."""
        if self._db_conn:
            self._db_conn.close()

    # ──────────────────────────────────────────
    # Proxy SOCKS5 / Tor
    # ──────────────────────────────────────────
    def setup_socks5_proxy(self) -> None:
        """Configure le proxy SOCKS5 (Tor sur 127.0.0.1:9050)."""
        try:
            socks.set_default_proxy(socks.SOCKS5, "127.0.0.1", 9050)
            socket.socket = socks.socksocket
            logger.info("Proxy SOCKS5/Tor configuré")
            console.print(
                "  [bold green]✔[/] Proxy [cyan]SOCKS5/Tor[/] activé sur "
                "[dim]127.0.0.1:9050[/]"
            )
        except Exception as exc:
            logger.error("Échec configuration proxy SOCKS5 : %s", exc)
            console.print(f"  [bold red]✘[/] Échec proxy SOCKS5 : {exc}")
            raise

    # ──────────────────────────────────────────
    # Lecture fichier IPs
    # ──────────────────────────────────────────
    def read_ip_file(self, filename: str) -> List[str]:
        """Lit et valide les adresses IPv4 depuis un fichier."""
        ips: List[str] = []
        invalid = 0
        try:
            with open(filename, "r") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        ipaddress.IPv4Address(line)
                        ips.append(line)
                    except ValueError:
                        invalid += 1
                        logger.warning("IP ignorée (invalide) : %s", line)
        except FileNotFoundError:
            console.print(f"[bold red]✘[/] Fichier introuvable : {filename}")
            logger.error("Fichier introuvable : %s", filename)
            return []
        except OSError as exc:
            console.print(f"[bold red]✘[/] Erreur lecture fichier : {exc}")
            logger.error("Erreur lecture fichier : %s", exc)
            return []

        if invalid:
            console.print(
                f"  [yellow]⚠[/]  {invalid} adresse(s) ignorée(s) (format invalide)"
            )
        return ips

    # ──────────────────────────────────────────
    # DNS inverse
    # ──────────────────────────────────────────
    def reverse_dns(self, ip: str) -> Optional[str]:
        """Résolution DNS inverse PTR (TCP si Tor actif)."""
        try:
            reverse_name = dns.reversename.from_address(ip)
            answer = dns.resolver.resolve(
                reverse_name, "PTR", tcp=self.use_tor, lifetime=10
            )
            return str(answer[0].target)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return None
        except Exception as exc:
            logger.debug("DNS inverse %s : %s", ip, exc)
            return None

    # ──────────────────────────────────────────
    # Sécurité DNS
    # ──────────────────────────────────────────
    def _check_dnssec(self, hostname: str) -> Tuple[bool, str]:
        try:
            answers = dns.resolver.resolve(hostname, "A", raise_on_no_answer=False)
            if answers.response.flags & dns.flags.AD:
                return True, "DNSSEC validé"
            return False, "DNSSEC absent ou non validé"
        except Exception as exc:
            return False, f"Erreur DNSSEC : {exc}"

    def _check_dns_records(self, hostname: str) -> Dict[str, List[str]]:
        records: Dict[str, List[str]] = {}
        for rtype in ("A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA"):
            try:
                answers = dns.resolver.resolve(
                    hostname, rtype, raise_on_no_answer=False
                )
                records[rtype] = [str(r) for r in answers]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass
            except Exception as exc:
                logger.debug("DNS %s %s : %s", rtype, hostname, exc)
        return records

    def check_dns_security(self, hostname: str) -> Tuple[bool, str, Dict]:
        dnssec_valid, dnssec_msg = self._check_dnssec(hostname)
        records = self._check_dns_records(hostname)
        return dnssec_valid, dnssec_msg, records

    # ──────────────────────────────────────────
    # SSL / TLS
    # ──────────────────────────────────────────
    def _get_ssl_certificate_details(self, cert: Dict) -> Dict:
        details = {
            "subject": dict(x[0] for x in cert.get("subject", [])),
            "issuer": dict(x[0] for x in cert.get("issuer", [])),
            "version": cert.get("version", "N/A"),
            "serialNumber": cert.get("serialNumber", "N/A"),
            "notBefore": cert.get("notBefore", "N/A"),
            "notAfter": cert.get("notAfter", "N/A"),
            "expired": False,
        }
        try:
            not_after = datetime.datetime.strptime(
                details["notAfter"], "%b %d %H:%M:%S %Y %Z"
            )
            details["expired"] = datetime.datetime.utcnow() > not_after
        except ValueError:
            # Date mal formée → on considère expiré par prudence
            logger.debug("Parsing date SSL échoué : %s", details["notAfter"])
            details["expired"] = True
        return details

    def check_ssl_security(
        self, hostname: str, port: int = 443
    ) -> Tuple[bool, str, Dict]:
        OBSOLETE = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
        try:
            context = ssl.create_default_context()
            # Récupération du certificat
            conn = http.client.HTTPSConnection(
                hostname, port, context=context, timeout=10
            )
            conn.request("HEAD", "/")
            conn.getresponse()
            cert = conn.sock.getpeercert()
            conn.close()

            cert_details = self._get_ssl_certificate_details(cert)
            if cert_details["expired"]:
                return False, "Certificat SSL expiré", cert_details

            # Vérification protocole & cipher
            try:
                with socket.create_connection((hostname, port), timeout=10) as sock:
                    with context.wrap_socket(
                        sock, server_hostname=hostname
                    ) as ssock:
                        cipher = ssock.cipher()
                        protocol = ssock.version()
                        cert_details.update({"cipher": cipher, "protocol": protocol})
                        if protocol in OBSOLETE:
                            return (
                                False,
                                f"Protocole obsolète détecté : {protocol}",
                                cert_details,
                            )
                        return True, "SSL valide, configuration sécurisée", cert_details
            except Exception:
                return True, "Certificat valide (vérif. protocole incomplète)", cert_details

        except ssl.SSLError as exc:
            return False, f"Erreur SSL : {exc}", {}
        except socket.timeout:
            return False, "Timeout connexion SSL", {}
        except ConnectionRefusedError:
            return False, "Connexion refusée (port 443)", {}
        except http.client.HTTPException as exc:
            return False, f"Erreur HTTP : {exc}", {}
        except Exception as exc:
            return False, f"Erreur inattendue : {exc}", {}

    # ──────────────────────────────────────────
    # RIPE (SQLite)
    # ──────────────────────────────────────────
    def get_ripe_info(self, ip_address: str) -> Dict:
        """Recherche l'IP dans la base SQLite locale (connexion partagée)."""
        if not self._db_conn:
            return {"error": "Base RIPE non disponible"}
        try:
            ip_int = int(ipaddress.ip_address(ip_address))
            # Utiliser un curseur dédié par appel (thread-safe avec la connexion partagée)
            cursor = self._db_conn.cursor()
            cursor.execute(
                """
                SELECT * FROM ripe_networks
                WHERE ? BETWEEN first_ip AND last_ip
                ORDER BY (last_ip - first_ip) ASC
                LIMIT 1
                """,
                (ip_int,),
            )
            row = cursor.fetchone()
            if row:
                columns = [desc[0] for desc in cursor.description]
                ripe_data = dict(zip(columns, row))
                if ripe_data.get("descr"):
                    ripe_data["descr"] = ripe_data["descr"].split("\n")
                return ripe_data
            return {"error": "Aucune entrée RIPE trouvée"}
        except Exception as exc:
            logger.debug("RIPE lookup %s : %s", ip_address, exc)
            return {"error": f"Erreur recherche : {exc}"}

    # ──────────────────────────────────────────
    # Worker thread
    # ──────────────────────────────────────────
    def worker(self, progress: Progress, task_id) -> None:
        """Fonction exécutée par chaque thread."""
        while True:
            ip = self.queue.get()
            if ip is None:
                self.queue.task_done()
                break

            result = {
                "ip": ip,
                "hostname": None,
                "dns": None,
                "ssl": None,
                "ripe": None,
            }
            try:
                logger.info("Traitement : %s", ip)

                # DNS inverse
                hostname = self.reverse_dns(ip)
                result["hostname"] = hostname

                # RIPE
                if self.ripe_check:
                    result["ripe"] = self.get_ripe_info(ip)

                if hostname:
                    if self.dns_check:
                        valid, msg, records = self.check_dns_security(hostname)
                        result["dns"] = {"valid": valid, "message": msg, "records": records}

                    if self.ssl_check:
                        valid, msg, details = self.check_ssl_security(hostname)
                        result["ssl"] = {"valid": valid, "message": msg, "details": details}

            except Exception as exc:
                logger.error("Erreur traitement %s : %s", ip, exc)
                result["error"] = str(exc)
            finally:
                with self.lock:
                    self.results.append(result)
                    self._done += 1
                progress.advance(task_id)
                self.queue.task_done()

    # ──────────────────────────────────────────
    # Lancement du traitement
    # ──────────────────────────────────────────
    def process_ips(self, ip_list: List[str]) -> None:
        """Traite la liste d'IPs avec le nombre de threads configuré."""
        self._total = len(ip_list)
        self._done = 0

        with Progress(
            SpinnerColumn(spinner_name="dots2", style="cyan"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=38, style="cyan", complete_style="green"),
            MofNCompleteColumn(),
            TextColumn("•"),
            TimeElapsedColumn(),
            TextColumn("•"),
            TimeRemainingColumn(),
            console=console,
            transient=False,
        ) as progress:
            task_id = progress.add_task(
                f"Scan ({self.threads} threads)", total=self._total
            )

            threads = []
            for _ in range(self.threads):
                t = threading.Thread(
                    target=self.worker, args=(progress, task_id), daemon=True
                )
                t.start()
                threads.append(t)

            for ip in ip_list:
                self.queue.put(ip)

            self.queue.join()

            for _ in range(self.threads):
                self.queue.put(None)
            for t in threads:
                t.join()

        logger.info("Traitement terminé. %d IPs analysées.", self._total)

    # ──────────────────────────────────────────
    # Rapport Rich
    # ──────────────────────────────────────────
    def print_report(self) -> str:
        """Affiche un rapport Rich en console et renvoie la version texte."""
        lines: List[str] = []

        console.print()
        console.rule(
            "[bold white on dark_blue]  RAPPORT FINAL  ", style="bold blue"
        )
        console.print()

        for result in self.results:
            ip = result["ip"]
            hostname = result["hostname"]

            # ── En-tête IP ──────────────────────
            title = Text(f"  ▶  {ip}  ", style="bold white on grey15")
            if hostname:
                title.append(f"  {hostname}", style="dim white on grey15")
            console.print(Panel(title, expand=False, border_style="blue", padding=(0, 1)))

            # ── DNS inverse ─────────────────────
            if hostname:
                console.print(
                    f"  [green]↳[/] DNS inverse : [bold]{hostname}[/]"
                )
            else:
                console.print("  [dim]↳ Aucun PTR trouvé[/]")

            # ── RIPE ────────────────────────────
            if self.ripe_check and result.get("ripe"):
                ripe = result["ripe"]
                if "error" in ripe:
                    console.print(f"  [yellow]⚠[/]  RIPE : {ripe['error']}")
                else:
                    t = Table(
                        box=box.SIMPLE_HEAD,
                        show_header=True,
                        header_style="bold cyan",
                        padding=(0, 1),
                    )
                    t.add_column("Champ", style="dim")
                    t.add_column("Valeur")
                    skip = {"id", "first_ip", "last_ip"}
                    for k, v in ripe.items():
                        if k in skip:
                            continue
                        val = (
                            "\n".join(v) if isinstance(v, list) else str(v or "—")
                        )
                        t.add_row(k, val)
                    console.print(
                        Panel(t, title="[cyan]RIPE NCC[/]", border_style="cyan", padding=(0, 1))
                    )

            # ── DNS sécurité ────────────────────
            if self.dns_check and result.get("dns"):
                dns_r = result["dns"]
                icon = "[green]✔[/]" if dns_r["valid"] else "[red]✘[/]"
                console.print(f"  {icon} DNS : {dns_r['message']}")
                if dns_r.get("records"):
                    rec_table = Table(
                        box=box.SIMPLE,
                        show_header=False,
                        padding=(0, 1),
                    )
                    rec_table.add_column("Type", style="bold magenta", width=8)
                    rec_table.add_column("Valeur", style="dim")
                    for rtype, vals in dns_r["records"].items():
                        rec_table.add_row(rtype, "\n".join(vals))
                    console.print(rec_table)

            # ── SSL ─────────────────────────────
            if self.ssl_check and result.get("ssl"):
                ssl_r = result["ssl"]
                icon = "[green]✔[/]" if ssl_r["valid"] else "[red]✘[/]"
                console.print(f"  {icon} SSL  : {ssl_r['message']}")
                d = ssl_r.get("details", {})
                if d:
                    proto = d.get("protocol", "?")
                    cipher = d.get("cipher")
                    cipher_name = cipher[0] if cipher else "?"
                    exp = "[red]OUI[/]" if d.get("expired") else "[green]NON[/]"
                    console.print(
                        f"     [dim]Protocole:[/] {proto}  "
                        f"[dim]Cipher:[/] {cipher_name}  "
                        f"[dim]Expiré:[/] {exp}"
                    )

            # ── Erreur générale ─────────────────
            if result.get("error"):
                console.print(f"  [bold red]✘[/] Erreur : {result['error']}")

            console.print()

            # Version texte pour le fichier
            lines.append(f"\n=== {ip} ===")
            lines.append(f"Hostname : {hostname or 'N/A'}")
            if self.ripe_check and result.get("ripe"):
                ripe = result["ripe"]
                if "error" in ripe:
                    lines.append(f"RIPE : {ripe['error']}")
                else:
                    for k, v in ripe.items():
                        if k in {"id", "first_ip", "last_ip"}:
                            continue
                        val = "\n    ".join(v) if isinstance(v, list) else str(v or "")
                        lines.append(f"  {k}: {val}")
            if self.dns_check and result.get("dns"):
                dns_r = result["dns"]
                lines.append(
                    f"DNS : {'VALIDE' if dns_r['valid'] else 'NON VALIDE'} — {dns_r['message']}"
                )
                for rtype, vals in dns_r.get("records", {}).items():
                    lines.append(f"  {rtype}: {', '.join(vals)}")
            if self.ssl_check and result.get("ssl"):
                ssl_r = result["ssl"]
                lines.append(
                    f"SSL : {'VALIDE' if ssl_r['valid'] else 'NON VALIDE'} — {ssl_r['message']}"
                )

        return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Bannière
# ─────────────────────────────────────────────────────────────────────────────
def print_banner(args) -> None:
    banner = Text()
    banner.append("  L U C I F E R ", style="bold white")
    banner.append("4a2", style="bold red")
    banner.append("  —  Analyseur IPv4\n", style="dim white")
    banner.append(
        f"  threads={args.threads}  tor={'oui' if args.tor else 'non'}  "
        f"dns={'oui' if args.dns else 'non'}  ssl={'oui' if args.ssl else 'non'}  "
        f"ripe={'oui' if args.ripe else 'non'}",
        style="dim cyan",
    )
    console.print(Panel(banner, border_style="blue", padding=(0, 2)))
    console.print()


# ─────────────────────────────────────────────────────────────────────────────
# main
# ─────────────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Lucifer4a2 — Analyse multithreadée d'adresses IPv4",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  python Lucifer4a2.py --input ips.txt --dns --ssl --ripe --ripe-db ripe.db
  python Lucifer4a2.py --input ips.txt --tor --threads 10
        """,
    )
    parser.add_argument(
        "--input", default="_ip.lst",
        help="Fichier contenant les adresses IP (défaut : _ip.lst)"
    )
    parser.add_argument(
        "--tor", action="store_true",
        help="Activer le proxy SOCKS5/Tor (127.0.0.1:9050)"
    )
    parser.add_argument(
        "--dns", action="store_true",
        help="Activer la vérification DNS (DNSSEC + enregistrements)"
    )
    parser.add_argument(
        "--ssl", action="store_true",
        help="Activer la vérification SSL/TLS"
    )
    parser.add_argument(
        "--ripe", action="store_true",
        help="Activer la recherche dans la base RIPE locale (SQLite)"
    )
    parser.add_argument(
        "--ripe-db", default="ripe.db",
        help="Chemin vers la base SQLite RIPE (défaut : ripe.db)"
    )
    parser.add_argument(
        "--threads", type=int, default=5,
        help="Nombre de threads (défaut : 5)"
    )
    parser.add_argument(
        "--output", default="lucifer_report.txt",
        help="Fichier de sortie du rapport (défaut : lucifer_report.txt)"
    )
    args = parser.parse_args()

    print_banner(args)

    analyzer = IPAnalyzer(
        dns_check=args.dns,
        ssl_check=args.ssl,
        ripe_check=args.ripe,
        ripe_db_path=args.ripe_db,
        threads=args.threads,
        use_tor=args.tor,
    )

    try:
        # ── Tor ─────────────────────────────────
        if args.tor:
            console.print("[bold]Configuration du proxy Tor…[/]")
            analyzer.setup_socks5_proxy()
            console.print()

        # ── Lecture IPs ─────────────────────────
        console.print(f"[bold]Lecture du fichier[/] [cyan]{args.input}[/]…")
        ip_list = analyzer.read_ip_file(args.input)
        if not ip_list:
            console.print("[bold red]✘[/] Aucune adresse IP valide à traiter.")
            return
        console.print(
            f"  [green]✔[/] [bold]{len(ip_list)}[/] adresse(s) chargée(s)\n"
        )

        # ── Résumé des modules actifs ────────────
        active = []
        if args.tor:  active.append("[cyan]Tor[/]")
        if args.dns:  active.append("[magenta]DNS[/]")
        if args.ssl:  active.append("[yellow]SSL[/]")
        if args.ripe: active.append("[green]RIPE[/]")
        if active:
            console.print(
                "  Modules actifs : " + "  ".join(active) + "\n"
            )

        # ── Traitement ──────────────────────────
        analyzer.process_ips(ip_list)

        # ── Rapport ─────────────────────────────
        report_text = analyzer.print_report()

        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report_text)

        console.rule(style="blue")
        console.print(
            f"  [green]✔[/] Rapport sauvegardé → [bold]{args.output}[/]  "
            f"  [dim]Log → lucifer.log[/]"
        )
        console.print()

    except KeyboardInterrupt:
        console.print("\n[bold yellow]⚠[/]  Interruption utilisateur.")
        logger.warning("Interruption clavier.")
    except Exception as exc:
        console.print(f"[bold red]✘[/] Erreur critique : {exc}")
        logger.exception("Erreur critique")
    finally:
        analyzer.close()


if __name__ == "__main__":
    main()
