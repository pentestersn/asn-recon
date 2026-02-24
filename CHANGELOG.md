# Changelog

Toutes les modifications notables du projet sont documentées ici.

---

## [1.0.0] — 2026-02-24

### Première release publique

- Extraction des CIDRs BGP depuis RIPE Stat, BGPView et Team Cymru
- Résolution PTR multi-threadée avec barre de progression
- Export en TXT, CSV et JSON
- Mode `--cidr-only` pour extraire uniquement les plages réseau
- Support IPv4 et IPv6 avec option `--no-ipv6`
- Limite configurable d'IPs par CIDR (`--max-ips`)
- Serveurs DNS personnalisables (`--nameservers`)
- Fallback automatique entre les sources BGP
