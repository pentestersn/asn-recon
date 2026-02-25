<div align="center">

```
  ____  ____  _  _  __  ____  _  _  __  _  _
 / ___)(  __)( \/ )(  )(  __)( \/ )/  \/ )( \
 \___ \ ) _) / \/ \ )(  ) _)  \  /(  O )) \/ (
 (____/(____)\_ )(_/(__)(____) (__/  \__/ \____/
              [ by genieyou ]
```

# asn-recon

**ASN → CIDRs (BGP) → IPs → PTR Reverse DNS**

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=flat-square)]()

</div>

---

## C'est quoi

Tu donnes une liste de numéros **ASN**, le script fait tout le reste :

1. **Extrait les CIDRs** annoncés en BGP (via RIPE Stat / BGPView)
2. **Génère toutes les IPs** de chaque plage réseau
3. **Résout le DNS inverse (PTR)** sur chaque IP en parallèle multi-thread
4. **Exporte les résultats** en TXT, CSV et/ou JSON

Utile pour la reconnaissance d'infrastructure réseau, le bug bounty ou l'audit de ta propre orga.

---

## Installation

```bash
git clone https://github.com/genieyou/asn-recon.git
cd asn-recon
pip install -r requirements.txt
```

---

## Utilisation

### 1. Prépare ton fichier `asns.txt`

Un ASN par ligne. Format `AS12345` ou juste `12345`. Les `#` sont des commentaires.

```
# exemple de fichier asns.txt
AS12345
AS67890
# AS11111  <- commenté, ignoré
```

### 2. Lance le script

```bash
# scan de base
python3 asn_recon.py -f asns.txt

# avec export CSV + JSON et 100 threads
python3 asn_recon.py -f asns.txt -o resultats.txt --csv --json -t 100

# juste extraire les CIDRs BGP, sans faire le PTR
python3 asn_recon.py -f asns.txt --cidr-only

# limiter à 512 IPs par CIDR, ignorer l'IPv6
python3 asn_recon.py -f asns.txt --max-ips 512 --no-ipv6

# utiliser ses propres serveurs DNS
python3 asn_recon.py -f asns.txt --nameservers 8.8.8.8 1.1.1.1
```

---

## Options

| Option | Défaut | Description |
|--------|--------|-------------|
| `-f`, `--file` | *(requis)* | Fichier contenant les ASNs |
| `-o`, `--output` | `asn_recon_results.txt` | Fichier de sortie TXT |
| `-t`, `--threads` | `50` | Threads pour la résolution PTR |
| `--max-ips` | `65536` | Limite d'IPs par CIDR |
| `--csv` | — | Exporter aussi en CSV |
| `--json` | — | Exporter aussi en JSON |
| `--cidr-only` | — | Extraire les CIDRs seulement, pas de PTR |
| `--no-ipv6` | — | Ignorer les préfixes IPv6 |
| `--nameservers` | `8.8.8.8 1.1.1.1 9.9.9.9` | Serveurs DNS à utiliser |

---

## Fichiers générés

```
resultats_cidrs.txt   ← plages CIDR extraites (compatible avec d'autres outils)
resultats.txt         ← résultats PTR organisés par ASN et CIDR
resultats.csv         ← (si --csv) une ligne par hostname
resultats.json        ← (si --json) arborescence ASN > CIDR > IP > hostnames
```

**Exemple de sortie TXT :**
```
======================================================================
  ASN RECON — Resultats DNS Inverse (PTR)  by genieyou
  Date    : 2026-01-01 12:00:00
  ASNs    : AS12345
  PTR     : 42 enregistrement(s)
  Duree   : 18.4s
======================================================================

──────────────────────────────────────────────────────────────────────
  AS12345  —  Example Organisation
──────────────────────────────────────────────────────────────────────

  [203.0.113.0/24]
    203.0.113.1           PTR  mail.example.org
    203.0.113.10          PTR  vpn.example.org
    203.0.113.25          PTR  web01.example.org
```

**Exemple de sortie JSON :**
```json
{
  "AS12345": {
    "organisation": "Example Organisation",
    "cidrs": {
      "203.0.113.0/24": [
        { "ip": "203.0.113.1",  "hostnames": ["mail.example.org"] },
        { "ip": "203.0.113.10", "hostnames": ["vpn.example.org"]  }
      ]
    }
  }
}
```

---

## Sources de données BGP

Le script interroge les sources dans l'ordre avec fallback automatique :

| Priorité | Source | Type |
|----------|--------|------|
| 1 | **RIPE Stat** | API HTTPS |
| 2 | **BGPView** | API HTTPS |
| 3 | **ARIN RDAP** | API HTTPS |
| 4 | **Team Cymru** | Whois TCP/43 |

---

## Pipeline avec d'autres outils

Le fichier `_cidrs.txt` est directement compatible avec la suite ProjectDiscovery :

```bash
# scan HTTP avec httpx
cat resultats_cidrs.txt | grep -v "^#" | awk '{print $1}' | \
  mapcidr -silent | httpx -silent -status-code -title

# scan ports avec naabu
cat resultats_cidrs.txt | grep -v "^#" | awk '{print $1}' | \
  mapcidr -silent | naabu -p 80,443,8080,8443

# résolution PTR avec dnsx
cat resultats_cidrs.txt | grep -v "^#" | awk '{print $1}' | \
  mapcidr -silent | dnsx -ptr -resp-only
```

---

## Dépendances

```
dnspython>=2.3.0
requests>=2.28.0
```

---

## Disclaimer

Cet outil est conçu pour la **recherche en sécurité éthique**, le **bug bounty** et l'**audit de sa propre infrastructure**.

> N'utilise pas cet outil sur des systèmes sans autorisation explicite.  
> L'auteur n'est pas responsable d'une utilisation abusive.  
> **Scanne uniquement ce que tu es autorisé à scanner.**

---

## Licence

MIT — voir [LICENSE](LICENSE)

---

<div align="center">Made with 💙 by <a href="https://github.com/pentestersn"><b>Youssef Destefani</b></a></div>
