#!/usr/bin/env python3
"""
by genieyou — ASN Recon Tool
ASN -> CIDRs (BGP) -> IPs -> PTR (DNS Inverse)

uza comme ca frero:
  python3 asn_recon.py -f asns.txt
  python3 asn_recon.py -f asns.txt -o results.txt -t 150 --csv --json
  python3 asn_recon.py -f asns.txt --cidr-only
  python3 asn_recon.py -f asns.txt --max-ips 1024 --no-ipv6

ton fichier asns.txt ca ressemble a ca (1 asn / ligne):
  AS27324
  27324
  # les lignes avec # on ignore

installe ca avant:
  pip install dnspython requests

les sources BGP dans lordre:
  1. RIPE Stat API  (stat.ripe.net)
  2. BGPView API    (api.bgpview.io)
  3. Team Cymru     (whois.cymru.com:43)
"""

# on importe tt ce ki faut, sans ca ca march pas
import argparse
import csv
import ipaddress
import json
import os
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# dns python pr les requetes ptr, si ta pas ca installe le vite
try:
    import dns.resolver
    import dns.reversename
    import dns.exception
except ImportError:
    print("[!] t as pas dnspython frr -> pip install dnspython")
    sys.exit(1)

# requests pr les appels api bgp etc
try:
    import requests
except ImportError:
    print("[!] t as pas requests frr -> pip install requests")
    sys.exit(1)

# ─────────────────────────────────────────────────────────
# les couleurs pr le terminal, c plus joli
# ─────────────────────────────────────────────────────────
R  = "\033[91m"   # rouge = probleme / erreur
G  = "\033[92m"   # vert = tout va bien
Y  = "\033[93m"   # jaune = attention
B  = "\033[94m"   # bleu = info
C  = "\033[96m"   # cyan = titres
W  = "\033[97m"   # blanc
RS = "\033[0m"    # reset la couleur
BD = "\033[1m"    # gras


def banner():
    # le logo genieyou en ascii art, touche pa a ca
    art = (
        "  ____  ____  _  _  __  ____  _  _  __  _  _\n"
        " / ___)(  __)( \\/ )(  )(  __)( \\/ )/  \\/ )( \\\n"
        " \\___ \\ ) _) / \\/ \\ )(  ) _)  \\  /(  O )) \\/ (\n"
        " (____/(____)\\_)(_/(__)(____) (__/  \\__/ \\____/"
    )
    # on affiche le logo avec les couleurs + le sous titre
    print(f"\n{C}{BD}{art}{RS}")
    print(f"{Y}{BD}              [ by genieyou ]{RS}")
    print(f"{B}     ASN -> CIDR (BGP) -> IP -> PTR Reverse DNS{RS}\n")


# ─────────────────────────────────────────────────────────
# LES FONCTIONS POUR CHOPPER LES CIDRs BGP
# ─────────────────────────────────────────────────────────

def fetch_ripe_stat(asn_num: str, session: requests.Session) -> list:
    # on tape ripe stat en 1er, cest le + fiable pr les prefixes bgp
    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn_num}"
    try:
        r = session.get(url, timeout=20)
        r.raise_for_status()
        data = r.json()
        # on extrait juste les prefixes, on jette le reste
        return [p["prefix"] for p in data.get("data", {}).get("prefixes", []) if p.get("prefix")]
    except Exception:
        # si ca fail on rend liste vide, le fallback va prendre le relais
        return []


def fetch_bgpview(asn_num: str, session: requests.Session) -> list:
    # plan B si ripe stat repond po, bgpview a les memes infos
    url = f"https://api.bgpview.io/asn/{asn_num}/prefixes"
    try:
        r = session.get(url, timeout=20)
        r.raise_for_status()
        data = r.json()
        prefixes = []
        # on ramasse ipv4 et ipv6 separement dans la reponse
        for p in data.get("data", {}).get("ipv4_prefixes", []):
            if p.get("prefix"):
                prefixes.append(p["prefix"])
        for p in data.get("data", {}).get("ipv6_prefixes", []):
            if p.get("prefix"):
                prefixes.append(p["prefix"])
        return prefixes
    except Exception:
        return []


def fetch_cymru_whois(asn_num: str) -> tuple:
    # team cymru via socket raw port 43, pr avoir le nom et le pays de lasn
    # si les apis http marchent po, cette methode passe souvent mieux
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(("whois.cymru.com", 43))
        # on envoie le numero asn, cymru repond avec nom + pays
        s.send(f"AS{asn_num}\r\n".encode())
        resp = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk
        s.close()
        # on parse la reponse, le format c  "ASN | pays | nom"
        for line in resp.decode("utf-8", errors="ignore").strip().split("\n"):
            if "|" in line and not line.strip().startswith("AS"):
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 3:
                    return parts[2], parts[1]   # (nom, pays)
    except Exception:
        pass
    # si tt fail on retourne unknown
    return "Unknown", "??"


def fetch_arin_rdap(asn_num: str, session: requests.Session) -> tuple:
    # arin rdap = base de registre americaine, bonne source pr le nom de lasn
    url = f"https://rdap.arin.net/registry/autnum/{asn_num}"
    try:
        r = session.get(url, timeout=15)
        r.raise_for_status()
        data = r.json()
        return data.get("name", "Unknown"), data.get("country", "??")
    except Exception:
        return "Unknown", "??"


def get_asn_data(asn_raw: str, session: requests.Session) -> dict:
    # la fn principale pr un asn, elle fait tt:
    # 1) nettoie le numero  2) choppe les infos  3) choppe les prefixes
    asn_num = re.sub(r"[^0-9]", "", asn_raw.strip())
    if not asn_num:
        # si le gars a mis nawak dans le fichier on saute
        return {"asn": asn_raw, "error": "ASN invalide", "prefixes": []}

    # le dico de base qu on va remplir
    result = {
        "asn": f"AS{asn_num}",
        "asn_num": asn_num,
        "name": "Unknown",
        "country": "??",
        "prefixes": [],
        "source": None,    # d ou viennent les prefixes (ripe ou bgpview)
        "error": None,
    }

    # on essaie arin d abord, cymru en backup si arin connait po
    name, country = fetch_arin_rdap(asn_num, session)
    if name == "Unknown":
        name, country = fetch_cymru_whois(asn_num)
    result["name"] = name
    result["country"] = country

    # on essaie ripe stat d abord, bgpview si ripe repond po
    prefixes = fetch_ripe_stat(asn_num, session)
    if prefixes:
        result["source"] = "RIPE Stat"
    else:
        prefixes = fetch_bgpview(asn_num, session)
        if prefixes:
            result["source"] = "BGPView"

    # on valide chaque prefix, des fois y a des trucs chelou dans les reponses
    valid_v4, valid_v6 = [], []
    for p in prefixes:
        try:
            net = ipaddress.ip_network(p, strict=False)
            if net.version == 4:
                valid_v4.append(p)
            else:
                valid_v6.append(p)
        except ValueError:
            pass  # prefix invalide on jette

    # on trie du + grand au + petit (prefixlen petit = grand subnet)
    valid_v4.sort(key=lambda x: ipaddress.ip_network(x, strict=False).prefixlen)
    valid_v6.sort(key=lambda x: ipaddress.ip_network(x, strict=False).prefixlen)
    result["prefixes"] = valid_v4 + valid_v6

    if not result["prefixes"]:
        result["error"] = "Aucun préfixe BGP trouvé"

    return result


# ─────────────────────────────────────────────────────────
# DNS INVERSE (PTR) — le coeur du truc
# ─────────────────────────────────────────────────────────

# on garde le resolver en global pr eviter de le recreer a chaque fois
# c important pr les perfs avec 50+ threads
_resolver_instance = None

def get_resolver(nameservers: list = None) -> dns.resolver.Resolver:
    # singleton du resolver dns, on le cree 1 fois et on reutilise
    global _resolver_instance
    if _resolver_instance is None:
        _resolver_instance = dns.resolver.Resolver()
        # 8.8.8.8 google, 1.1.1.1 cloudflare, 9.9.9.9 quad9 = les meilleurs
        _resolver_instance.nameservers = nameservers or ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
        _resolver_instance.timeout  = 3   # 3s par requete max
        _resolver_instance.lifetime = 6   # 6s total avec retries
    return _resolver_instance


def reverse_lookup(ip: str) -> tuple:
    # fn appelee par les threads pr chaque ip
    # retourne (ip, [noms]) ou (ip, []) si rien trouve
    try:
        resolver = get_resolver()
        # on inverse lip pr faire la requete ptr (ex: 1.2.3.4 -> 4.3.2.1.in-addr.arpa)
        rev = dns.reversename.from_address(ip)
        answers = resolver.resolve(rev, "PTR")
        # on enleve le point final des noms dns (convention)
        return (ip, [str(a).rstrip(".") for a in answers])
    except Exception:
        # nxdomain, timeout, etc = ip sans ptr, c normal
        return (ip, [])


# ─────────────────────────────────────────────────────────
# OUTILS
# ─────────────────────────────────────────────────────────

def cidr_to_ips(cidr: str, max_ips: int = 65536) -> list:
    # genere toutes les ips d un cidr, avec une limite pr eviter dexploser la ram
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        # un /48 ipv6 = 1 milliard dips, on skip les trop grands
        if net.version == 6 and net.prefixlen < 112:
            return []
        # .hosts() exclut ladresse reseau et broadcast en ipv4
        if net.version == 4 and net.prefixlen < 31:
            ips = [str(ip) for ip in net.hosts()]
        else:
            ips = [str(ip) for ip in net]
        # on coupe si trop grand (ex: /8 = 16 millions dips lol)
        return ips[:max_ips]
    except ValueError:
        return []


def progress_bar(done: int, total: int, found: int, width: int = 25) -> str:
    # la barre de progression qui se met a jour en temps reel dans le terminal
    pct    = done / total if total > 0 else 0
    filled = int(pct * width)
    bar    = "█" * filled + "░" * (width - filled)
    return f"\r  [{bar}] {pct*100:.0f}% ({done}/{total}) | {G}{found} PTR{RS}"


# ─────────────────────────────────────────────────────────
# SAUVEGARDE DES RESULTATS
# ─────────────────────────────────────────────────────────

def save_txt(results, output_file, asns_input, elapsed):
    # fichier texte lisible, bien structure par asn puis par cidr
    with open(output_file, "w", encoding="utf-8") as f:
        f.write("=" * 70 + "\n")
        f.write("  ASN RECON — Resultats DNS Inverse (PTR)  by genieyou\n")
        f.write(f"  Date    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"  ASNs    : {', '.join(asns_input)}\n")
        f.write(f"  PTR     : {len(results)} enregistrement(s)\n")
        f.write(f"  Duree   : {elapsed:.1f}s\n")
        f.write("=" * 70 + "\n")
        cur_asn = cur_cidr = None
        # on trie par asn, puis par cidr, puis par ip numerique
        for asn, org, cidr, ip, hostnames in sorted(
            results, key=lambda x: (x[0], x[2], ipaddress.ip_address(x[3]))
        ):
            # nouvelle section asn
            if asn != cur_asn:
                f.write(f"\n{'─'*70}\n  {asn}  —  {org}\n{'─'*70}\n")
                cur_asn  = asn
                cur_cidr = None
            # nouveau cidr dans la section
            if cidr != cur_cidr:
                f.write(f"\n  [{cidr}]\n")
                cur_cidr = cidr
            # les resultats ptr pour cette ip
            for h in hostnames:
                f.write(f"    {ip:<18}  PTR  {h}\n")


def save_csv(results, csv_file):
    # format csv pr analyser dans excel ou autre, 1 ligne par hostname trouve
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ASN", "Organisation", "CIDR", "IP", "Hostname"])
        for asn, org, cidr, ip, hostnames in results:
            for h in hostnames:
                w.writerow([asn, org, cidr, ip, h])


def save_json(results, json_file):
    # format json structure par asn -> cidr -> liste dips avec leurs noms
    data = {}
    for asn, org, cidr, ip, hostnames in results:
        if asn not in data:
            data[asn] = {"organisation": org, "cidrs": {}}
        if cidr not in data[asn]["cidrs"]:
            data[asn]["cidrs"][cidr] = []
        data[asn]["cidrs"][cidr].append({"ip": ip, "hostnames": hostnames})
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def save_cidrs(cidr_list, cidr_file, asns_input):
    # juste les cidrs bruts, pratique pr les passer a d autres outils
    with open(cidr_file, "w", encoding="utf-8") as f:
        f.write(f"# CIDRs extrait le {datetime.now().strftime('%Y-%m-%d %H:%M')} par genieyou\n")
        f.write(f"# ASNs: {', '.join(asns_input)}\n\n")
        for asn, org, cidr, count in cidr_list:
            f.write(f"{cidr:<22}  # {asn} — {org} ({count:,} IPs)\n")


# ─────────────────────────────────────────────────────────
# MAIN — cest ici que tout se passe
# ─────────────────────────────────────────────────────────

def main():
    banner()

    # les arguments en ligne de commande
    parser = argparse.ArgumentParser(
        description="genieyou ASN Recon: ASN -> CIDRs (BGP) -> PTR (DNS inverse)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
exemples:
  python3 asn_recon.py -f asns.txt
  python3 asn_recon.py -f asns.txt -o out.txt --csv --json -t 100
  python3 asn_recon.py -f asns.txt --cidr-only
  python3 asn_recon.py -f asns.txt --max-ips 512 --no-ipv6
  python3 asn_recon.py -f asns.txt --nameservers 8.8.8.8 1.1.1.1
        """
    )
    # les flags disponibles
    parser.add_argument("-f", "--file",      required=True,  help="ton fichier dasns (1 par ligne)")
    parser.add_argument("-o", "--output",    default="asn_recon_results.txt", help="fichier de sortie txt")
    parser.add_argument("-t", "--threads",   type=int, default=50,    help="nb threads ptr (+ = + rapide mais + bruyant)")
    parser.add_argument("--max-ips",         type=int, default=65536, help="max ips par cidr (evite dexploser la ram)")
    parser.add_argument("--csv",             action="store_true",     help="exporter aussi en csv")
    parser.add_argument("--json",            action="store_true",     help="exporter aussi en json")
    parser.add_argument("--cidr-only",       action="store_true",     help="juste les cidrs, pas de ptr")
    parser.add_argument("--no-ipv6",         action="store_true",     help="ignorer lipv6 (va + vite)")
    parser.add_argument("--nameservers",     nargs="+", default=["8.8.8.8", "1.1.1.1", "9.9.9.9"],
                        help="tes serveurs dns perso si tu veux")

    args = parser.parse_args()

    # verif que le fichier existe avant daller + loin
    if not os.path.exists(args.file):
        print(f"{R}[!] ton fichier existe po: {args.file}{RS}")
        sys.exit(1)

    # lecture du fichier, on saute les lignes vides et les commentaires
    with open(args.file, encoding="utf-8") as f:
        asns_raw = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]

    if not asns_raw:
        print(f"{R}[!] y a rien dans ton fichier frr{RS}")
        sys.exit(1)

    print(f"{G}[+] {len(asns_raw)} asn(s) charge(s) depuis {args.file}{RS}")
    print(f"{B}[+] dns: {', '.join(args.nameservers)} | threads: {args.threads} | max ips/cidr: {args.max_ips:,}{RS}\n")

    # on init le resolver dns une fois pour tt les threads
    get_resolver(args.nameservers)

    # session http reutilisable = + rapide que recreer a chaque appel
    session = requests.Session()
    session.headers["User-Agent"] = "genieyou-asn-recon/1.0"

    # les deux listes principales quon va remplir
    all_results = []  # [(asn, org, cidr, ip, [hostnames])] - les ptrs trouves
    all_cidrs   = []  # [(asn, org, cidr, nb_ips)] - tous les cidrs extraits
    start_time  = time.time()

    # ══════════════════════════════════════════
    # ETAPE 1 : on extrait les CIDRs de chaque ASN
    # ══════════════════════════════════════════
    print(f"{BD}{'═'*60}\n  ETAPE 1 — Extraction des CIDRs BGP\n{'═'*60}{RS}")

    for asn_raw in asns_raw:
        print(f"\n{C}[ASN]{RS} {asn_raw.upper()}", end=" ", flush=True)

        # on appelle la fn qui fait tt le boulot
        info = get_asn_data(asn_raw, session)

        # si on a rien du tout on passe au suivant
        if info.get("error") and not info.get("prefixes"):
            print(f"{R}! {info['error']}{RS}")
            continue

        # compte ipv4 et ipv6 separement pr laffichage
        nb_v4 = sum(1 for p in info["prefixes"] if ":" not in p)
        nb_v6 = sum(1 for p in info["prefixes"] if ":" in p)

        print(
            f"-> {G}{info['name']}{RS} [{info['country']}]  "
            f"{nb_v4} ipv4 + {nb_v6} ipv6"
            + (f"  {B}[src: {info['source']}]{RS}" if info.get("source") else "")
        )

        prefixes = info["prefixes"]
        # si --no-ipv6 on filtre les adresses avec deux points (ipv6)
        if args.no_ipv6:
            prefixes = [p for p in prefixes if ":" not in p]

        for prefix in prefixes:
            try:
                net  = ipaddress.ip_network(prefix, strict=False)
                # -2 pour le broadcast et ladresse reseau en ipv4
                nb_h = net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0)
                print(f"  {B}>{RS} {prefix:<22}  ({nb_h:>10,} ips)")
                all_cidrs.append((info["asn"], info["name"], prefix, nb_h))
            except ValueError:
                continue  # prefix bizarre on skip

    # si on a rien trouve du tout on arrete la
    if not all_cidrs:
        print(f"\n{R}[!] 0 cidr trouve, verifie tes asns ou ta co{RS}")
        sys.exit(1)

    # on sauvegarde les cidrs meme si on fait pas le ptr apres
    cidr_file = args.output.replace(".txt", "_cidrs.txt")
    save_cidrs(all_cidrs, cidr_file, asns_raw)
    print(f"\n{G}[+] {len(all_cidrs)} cidr(s) sauvegardes -> {cidr_file}{RS}")

    # si le gars voulait juste les cidrs on sarrete la
    if args.cidr_only:
        print(f"\n{Y}[i] mode --cidr-only actif, ptr pas fait ciao{RS}\n")
        sys.exit(0)

    # ══════════════════════════════════════════
    # ETAPE 2 : on fait le PTR sur chaque IP
    # ══════════════════════════════════════════
    print(f"\n{BD}{'═'*60}\n  ETAPE 2 — Resolution DNS inverse (PTR)\n{'═'*60}{RS}")

    for asn, org, cidr, _ in all_cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            # un /48 ipv6 = trop grand on skip sinon ca tourne pendant 3 ans
            if net.version == 6 and net.prefixlen < 112:
                print(f"\n  {Y}[!] skip {cidr} (ipv6 trop grand pr ptr){RS}")
                continue
        except ValueError:
            continue

        # on genere les ips du cidr
        ips = cidr_to_ips(cidr, max_ips=args.max_ips)
        if not ips:
            continue

        # on informe si on a limite les ips
        limited = len(ips) == args.max_ips and len(ips) < (net.num_addresses - 2)
        print(f"\n{C}[CIDR]{RS} {cidr}  {B}({asn} — {org}){RS}")
        print(f"  {B}>{RS} scan ptr: {len(ips):,} ips"
              + (f" {Y}[cap a {args.max_ips:,}]{RS}" if limited else "")
              + f" avec {args.threads} threads")

        resolved  = 0    # compteur de ptrs trouves
        cidr_hits = []   # les resultats de ce cidr

        # on lance tous les threads dun coup, as_completed nous donne les resultats au fur et a mesure
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            futures = {executor.submit(reverse_lookup, ip): ip for ip in ips}
            for i, future in enumerate(as_completed(futures), 1):
                ip, hostnames = future.result()
                # on rafraichit la barre toutes les 200 ips ou a la fin
                if i % 200 == 0 or i == len(ips):
                    print(progress_bar(i, len(ips), resolved), end="", flush=True)
                # si on a trouve un hostname on stocke
                if hostnames:
                    resolved += 1
                    cidr_hits.append((ip, hostnames))
                    all_results.append((asn, org, cidr, ip, hostnames))
        print()  # saut de ligne apres la barre

        # affichage des resultats de ce cidr
        if cidr_hits:
            cidr_hits.sort(key=lambda x: ipaddress.ip_address(x[0]))
            print(f"  {G}[+] {resolved} ptr trouve(s) :{RS}")
            # on affiche max 20 resultats pr pas spammer le terminal
            for ip, hostnames in cidr_hits[:20]:
                for h in hostnames:
                    print(f"    {W}{ip:<18}{RS}  ->  {G}{h}{RS}")
            if len(cidr_hits) > 20:
                print(f"    {Y}... +{len(cidr_hits)-20} autres dans le fichier{RS}")
        else:
            print(f"  {Y}[i] 0 ptr sur ce cidr, normal si cest du cloud{RS}")

    # ══════════════════════════════════════════
    # ETAPE 3 : sauvegarde de tout
    # ══════════════════════════════════════════
    elapsed = time.time() - start_time

    print(f"\n{BD}{'═'*60}\n  ETAPE 3 — Sauvegarde\n{'═'*60}{RS}")

    # txt toujours
    save_txt(all_results, args.output, asns_raw, elapsed)
    print(f"  {G}[+]{RS} txt  -> {args.output}")

    # csv si demande
    if args.csv:
        csv_f = args.output.replace(".txt", ".csv")
        save_csv(all_results, csv_f)
        print(f"  {G}[+]{RS} csv  -> {csv_f}")

    # json si demande
    if args.json:
        json_f = args.output.replace(".txt", ".json")
        save_json(all_results, json_f)
        print(f"  {G}[+]{RS} json -> {json_f}")

    # recap final de tout ce quon a fait
    print(f"""
{BD}{'─'*50}
  RESUME  by genieyou
{'─'*50}{RS}
  asns traites    : {len(asns_raw)}
  cidrs extraits  : {len(all_cidrs)}
  ptrs trouves    : {G}{BD}{len(all_results)}{RS}
  duree totale    : {elapsed:.1f}s
{BD}{'─'*50}{RS}
""")


# point dentree du script
if __name__ == "__main__":
    main()
