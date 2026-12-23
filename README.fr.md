# NetScaler Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur d'exposition NetScaler pour le bulletin Citrix CTX697305, construit par OVIA à partir de la veille CVE : la faille principale mord par la configuration, pas par la seule version, donc le vérificateur prend la version et l'ensemble de fonctions configurées à partir d'un inventaire fourni par l'opérateur et ne sonde jamais un appareil.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

Le bulletin Citrix CTX697305 a été divulgué le 13 novembre 2026, mené par CVE-2026-107412 à CVSS 4.0 9.5, des débordements de mémoire non authentifiés là où l'appareil fonctionne comme passerelle ou serveur virtuel AAA, avec CVE-2026-107415 à 9.3 derrière une action Email OTP. La veille CVE nocturne a fait remonter la paire le 12 décembre 2026 et le vérificateur a été construit le 15 décembre 2026 : ni la faille principale ni sa partenaire ne figurent dans le catalogue CISA KEV et aucune preuve de concept publique n'est au dossier, donc le registre répond à l'exposition à partir des faits de version et de configuration que l'opérateur fournit. UNKNOWN ne compte jamais comme un succès.

# Vérification d'exposition NetScaler : CTX697305

Copyright (c) 2026 OVIA. Tous droits réservés.
Développé et détenu par OVIA. OVIA conserve tous les droits de licence.

Un vérificateur côté inventaire, conscient de la configuration, pour le bulletin Citrix NetScaler CTX697305. La faille principale mord par la configuration, pas par la seule version, donc le vérificateur prend la version et l'ensemble de fonctions configurées à partir d'un inventaire fourni par l'opérateur et ne sonde jamais un appareil.

## Exécution

```
python3 netscaler_check.py --inventory appliances.json
python3 netscaler_check.py --inventory appliances.csv --json
```

Codes de sortie : 1 lorsqu'un verdict d'appareil est EXPOSED, 0 sinon, 2 en cas d'erreur d'usage ou de lecture.

## Le bulletin

- **CVE-2026-107412 : CVSS 4.0 9.5 (NetScaler CNA).** Débordements de mémoire multiples, non authentifiés, lorsque l'appareil fonctionne comme passerelle (SSL VPN, ICA Proxy, CVPN, RDP Proxy) ou serveur virtuel AAA. Corrigé en 14.1-73.57 et 13.1-64.39.
- **CVE-2026-107415 : CVSS 4.0 9.3.** Mêmes versions ; exige une action Email OTP dans la configuration.
- **Groupe, CVSS 8.7 chacun, selon la fonction :** CVE-2026-107411 (RTSP ALG), CVE-2026-107413 (action SAML), CVE-2026-107414 (action WebAuth), CVE-2026-111340 (KBA).

Divulgué le 13 novembre 2026. Ni la faille principale ni sa partenaire ne figurent dans le catalogue CISA KEV et aucune preuve de concept publique n'est au dossier ; l'EPSS se situe près de 0,31 % et 0,33 %. Aucune exploitation n'est affirmée.

## Verdicts

**EXPOSED** (version vulnérable avec une configuration passerelle/AAA, ou une action Email OTP), **AT RISK** (version vulnérable, chemin d'exposition non configuré, ou une fonction du groupe activée), **PATCHED** (version au niveau corrigé ou au-delà), **UNKNOWN** (version sur une branche hors des lignes du bulletin, ou champs de configuration non consignés, jamais un succès).

## Limites

Les verdicts couvrent les appareils et les champs fournis. Les branches autres que 14.1 et 13.1 renvoient UNKNOWN parce que les lignes du bulletin vérifiées pour cette vérification couvrent ces deux branches ; un verdict sur une autre branche attend la ligne de version corrigée propre au bulletin pour cette branche.

## Licence

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
