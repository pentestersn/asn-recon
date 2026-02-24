# Comment mettre asn-recon sur GitHub

## 1. Crée le repo sur GitHub

Va sur https://github.com/new et crée un repo avec ces paramètres :
- **Repository name** : `asn-recon`
- **Description** : `ASN → CIDRs (BGP) → IPs → PTR Reverse DNS Recon Tool`
- **Visibility** : Public ou Private selon toi
- **Ne coche pas** "Add a README file" (on en a déjà un)

---

## 2. Push depuis ton terminal

```bash
# Entre dans le dossier
cd asn-recon/

# Initialise git
git init

# Ajoute tous les fichiers
git add .

# Premier commit
git commit -m "initial commit - asn-recon by genieyou"

# Lie au repo GitHub (remplace TON_USERNAME par ton vrai pseudo GitHub)
git remote add origin https://github.com/TON_USERNAME/asn-recon.git

# Push
git branch -M main
git push -u origin main
```

---

## 3. Vérifie que c'est en ligne

Va sur `https://github.com/TON_USERNAME/asn-recon`

Tu devrais voir :
- `asn_recon.py`
- `README.md` avec le logo affiché
- `requirements.txt`
- `LICENSE`
- `.gitignore`
- `asns.txt.example`

---

## 4. Ajouter les topics GitHub (optionnel mais classe)

Sur ton repo GitHub :
1. Clique sur l'engrenage ⚙️ à côté de "About"
2. Dans "Topics" ajoute : `python`, `recon`, `bgp`, `dns`, `asn`, `pentest`, `bug-bounty`, `cybersecurity`
3. Sauvegarde

---

## Mettre à jour le repo plus tard

```bash
# Après avoir modifié des fichiers
git add .
git commit -m "description de ce que t'as changé"
git push
```
