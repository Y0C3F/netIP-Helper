# Mode Opératoire — netIP-Helper

Guide d'utilisation opérationnel de **netIP-Helper** (`v1.0.0`) — Suite d'ingénierie réseau, d'analyse IPv4/IPv6, de calcul CIDR, de validation de ports et d'investigation OSINT d'adresses IP publiques.

---

## 1. Prérequis & Démarrage Rapide

- **Aucun backend requis** : l'application fonctionne à 100 % côté client dans un navigateur moderne (Chrome, Edge, Firefox).
- **Lancement direct** : ouvrez simplement `index.html` dans votre navigateur.
- **Lancement via serveur local (recommandé)** :
  ```powershell
  cd netIP-Helper
  python -m http.server 8765 --bind 127.0.0.1
  ```
  Puis accédez à **http://127.0.0.1:8765**.

> **Astuce ergonomie :** Chaque zone de saisie pré-remplie avec un exemple s'efface automatiquement dès que vous cliquez dedans pour vous permettre de saisir immédiatement vos propres données.

---

## 2. Utilisation des 5 Modules

### Module 1 — Public IP Analyzer (OSINT & Géolocalisation)
**Objectif :** Extraire automatiquement les adresses IP publiques depuis une liste ou un extrait de logs, filtrer les adresses privées (RFC 1918 / RFC 6598) et enrichir chaque IP publique.

1. Collez vos IPs ou un extrait de logs dans **Public IP Addresses or Log Snippet** (ou cliquez sur **Import .txt / .csv**).
2. *(Optionnel)* Renseignez votre token **IPinfo.io** si vous disposez d'une clé. Sans clé, l'outil bascule automatiquement sur `ipinfo.io` → `ipwho.is` → `ipapi.co` → base d'infrastructure intégrée.
3. Cliquez sur **Analyze Public IPs**.
4. Consultez :
   - Les compteurs en haut (**Total Tokens Parsed**, **Unique Public IPs**, **Private / Filtered**, **Investigation Status**).
   - Le tableau enrichi avec **ASN / Organisation**, **Hostname / rDNS**, **Géolocalisation**, et les liens directs vers **IPinfo**, **AbuseIPDB**, **VirusTotal**, **Shodan**, et **BGP.he.net**.
   - Le rapport texte détaillé et le bouton **Export CSV**.

---

### Module 2 — IP / Subnet Analyzer (IPv4 & IPv6)
**Objectif :** Valider, normaliser (y compris compression canonique IPv6 RFC 5952) et classifier en lot des adresses ou sous-réseaux.

1. Saisissez vos adresses IPv4/IPv6 ou sous-réseaux séparés par virgule, point-virgule ou saut de ligne (ou importez un fichier `.txt`/`.csv`).
2. Cliquez sur **Analyze & Classify**.
3. L'outil classe chaque entrée :
   - `Public` (routage Internet)
   - `Private` (RFC 1918 : `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` ou CGNAT RFC 6598 `100.64.0.0/10`, IPv6 `fc00::/7`, `fe80::/10`)
   - `Loopback`, `Link-Local`, `Multicast`, `Reserved` ou `Invalid`
4. Exportez les résultats en **CSV** (`Export CSV`), **TXT** (`Export TXT`), ou copiez le rapport (`Copy Text`).

---

### Module 3 — CIDR & Subnet Calculator (IPv4 & IPv6)
**Objectif :** Calculer avec exactitude les plages et masques d'un sous-réseau.

1. Entrez une notation CIDR IPv4 (ex. `10.24.16.45/22`) ou IPv6 (ex. `2001:db8::1/64`), ou cliquez sur l'un des **Presets**.
2. Cliquez sur **Calculate Subnet**.
3. Récupérez immédiatement :
   - **Normalized CIDR**, **Network Address**, **Broadcast Address**
   - **Subnet Mask**, **Wildcard Mask**, **Prefix Mask Density**
   - **Usable Host Range** (`First – Last`) et **Usable Hosts / Total Addresses**

---

### Module 4 — Port Info & Validator
**Objectif :** Valider des ports, plages de ports et protocoles, et identifier les ports à risque.

1. Saisissez des expressions séparées par virgules dans le validateur : ports simples (`22`, `3389`), plages (`8080-8090`), ou protocoles (`tcp/443`, `udp/53`).
2. Cliquez sur **Validate** pour voir le statut, le nombre de ports, la classification (Well-Known / Registered / Ephemeral) et le **Risk Profile** (`CRITICAL`, `HIGH`, `MEDIUM`, `Standard`).
3. Utilisez la barre de recherche de la **Well-Known Ports Database** (57 ports référencés) pour filtrer par numéro, protocole ou service.

---

### Module 5 — Membership & Overlap Check
**Objectif :** Vérifier si une IP ou un sous-réseau appartient à un autre, et auditer une liste de CIDR contre les chevauchements.

1. **IP Membership & Two-Subnet Comparator** : saisissez **Address / Subnet A** et **Target Subnet B**, puis cliquez sur **Check Membership & Compare** pour obtenir la relation (`IDENTICAL`, `A_SUBSET_OF_B`, `B_SUBSET_OF_A`, `PARTIAL_OVERLAP`, `DISJOINT`).
2. **Batch Subnet Overlap Detector** : collez une liste de CIDR/IPs séparés par virgules ou retours à la ligne, puis cliquez sur **Detect Subnet Overlaps** pour lister toutes les paires qui se chevauchent.

---

## 3. Historique de Session & Confidentialité

- Cliquez sur **Session History** en haut à droite pour revoir toutes vos opérations de la session en cours.
- Tout traitement mathématique et de classification est effectué **localement dans votre navigateur**. Seules les requêtes de l'onglet **Public IP Analyzer** interrogent des API publiques d'enrichissement IP (`ipinfo.io`, `ipwho.is`, `ipapi.co`) lorsque vous lancez une analyse.
