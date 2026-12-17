# Rapport de corrections de sécurité

**Projet :** Récits entre nous  
**Date :** 17 décembre 2026  
**Périmètre :** constats de l’audit manuel portant sur l’API Node.js et l’application locale.

## Résumé

L’audit a relevé quatre risques : la possibilité de repérer les adresses déjà inscrites, la création non limitée de comptes, l’absence de limite de publication et une protection anti-bruteforce principalement fondée sur l’adresse IP. Les corrections ci-dessous réduisent ces risques tout en conservant le fonctionnement du forum.

## Corrections réalisées

### 1. Énumération des comptes et temps de connexion

**Constat :** l’inscription renvoyait une erreur distincte lorsqu’un email existait déjà. À la connexion, le serveur calculait le hash scrypt seulement si le compte existait, ce qui créait une différence de temps mesurable.

**Correction :** l’inscription renvoie désormais la même réponse générique pour une nouvelle adresse et une adresse déjà utilisée. Elle ne crée pas de session automatiquement; l’utilisateur doit ensuite se connecter. À la connexion, le serveur vérifie un hash factice si l’adresse n’existe pas, afin de rapprocher le temps de traitement des deux cas.

### 2. Inscriptions répétées

**Constat :** une même adresse IP pouvait créer un nombre illimité de comptes.

**Correction :** le serveur limite les inscriptions à cinq tentatives par adresse IP sur quinze minutes. Ce compteur est séparé de celui des connexions afin que des échecs de connexion ne bloquent pas les inscriptions du même réseau.

### 3. Publication répétée d’histoires

**Constat :** la taille d’une histoire était limitée, mais le nombre et la fréquence des publications ne l’étaient pas.

**Correction :** un compte peut publier une histoire toutes les dix secondes et ne peut pas dépasser cinquante histoires présentes sur une période de vingt-quatre heures. Le contrôle du délai est réalisé juste avant l’écriture SQLite pour éviter que des requêtes simultanées ne le contournent.

### 4. Protection anti-bruteforce

**Constat :** la limite fondée uniquement sur l’adresse IP pouvait pénaliser les personnes partageant un réseau et être contournée en changeant d’adresse IP.

**Correction :** les échecs de connexion sont maintenant suivis par compte et par IP, avec un blocage progressif après plusieurs échecs. Les identifiants de compte utilisés par ce compteur sont hachés en mémoire. Le serveur limite aussi le volume total des requêtes d’authentification par IP.

Pour un déploiement derrière un proxy inverse, `TRUSTED_PROXY_IPS` permet de déclarer les adresses des proxies autorisés. Le serveur n’utilise alors `X-Forwarded-For` que lorsque la connexion provient d’un proxy déclaré. Cette variable doit rester vide si aucun proxy de confiance n’est configuré.

## Vérifications réalisées

Les essais d’intégration ont été effectués dans une copie temporaire du projet, avec une base SQLite jetable.

| Essai | Résultat observé |
|---|---:|
| Inscription avec une adresse nouvelle puis déjà utilisée | Réponse et statut identiques; aucune session créée |
| Connexion avec un compte valide | `200` |
| Publication sans jeton CSRF | Refus `403` |
| Publication avec jeton CSRF | Acceptée `201` |
| Nouvelle publication immédiate par le même compte | Refus `429` |
| Échecs répétés de connexion pour le même compte | Cinq réponses `401`, puis blocage progressif `429` |
| Inscriptions répétées depuis la même IP | Le seuil déclenche le refus `429` |
| Syntaxe JavaScript | `node --check server.js` et `node --check public/app.js` réussis |
| Vérification des modifications | `git diff --check` réussi |

Les essais ont utilisé une base jetable; la base de données réelle du projet n’a pas été modifiée.

## Fichiers modifiés

- `server.js` : réponses d’inscription neutres, hash factice, limites par IP et par compte, délai de publication et prise en compte optionnelle d’un proxy de confiance.
- `public/app.js` : affichage du message neutre d’inscription et demande de connexion après inscription.
- `README.md` : documentation des limites et de la configuration du proxy de confiance.
- `.env.example` : ajout de la variable optionnelle `TRUSTED_PROXY_IPS`.

## Limites restantes

Ces protections réduisent les risques testés sans prouver l’absence de toute faille. Les compteurs anti-abus sont conservés en mémoire et sont réinitialisés au redémarrage du serveur. Le quota journalier compte les histoires encore présentes en base. Pour une mise en production, il faudrait notamment persister les compteurs, utiliser HTTPS derrière un proxy correctement configuré, et surveiller les ressources et les sauvegardes.
