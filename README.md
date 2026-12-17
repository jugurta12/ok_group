# Récits entre nous

Forum de partage d’histoires construit avec Node.js et SQLite, sans dépendance npm externe. L’interface est en français.

## Prérequis et démarrage

Node.js 22.5 ou plus récent (le module SQLite intégré de Node est utilisé).

1. Copiez `.env.example` vers `.env`.
2. Créez des secrets aléatoires et remplacez les valeurs correspondantes dans `.env` :

   ```sh
   node -e "console.log('SESSION_SECRET=' + require('node:crypto').randomBytes(48).toString('hex')); console.log('ENCRYPTION_KEY=' + require('node:crypto').randomBytes(32).toString('hex'))"
   ```

3. Configurez `ADMIN_EMAIL` et un mot de passe admin d’au moins 12 caractères.
4. Lancez `npm start`, puis ouvrez <http://localhost:3000>.

Le compte admin est créé au premier démarrage si l’adresse n’existe pas encore. Le serveur écoute sur `127.0.0.1`. En production, placez-le derrière un proxy HTTPS et définissez `NODE_ENV=production` pour activer l’attribut `Secure` du cookie.

Si le serveur est derrière un proxy inverse de confiance, définissez `TRUSTED_PROXY_IPS` avec son adresse (par exemple `127.0.0.1`). L’application n’accepte alors l’adresse client depuis `X-Forwarded-For` que pour les connexions provenant de cette adresse. Ne renseignez cette valeur que si le port de l’application n’est accessible qu’à travers ce proxy.

## Fonctionnalités

- Inscription, connexion et déconnexion avec les rôles `user` et `admin`.
- Publication, lecture, modification et suppression des histoires (un utilisateur modifie ses propres histoires, l’admin peut les modérer).
- Recherche SQL des publications et API JSON (`/api/stories`, `/api/stories/:id`, `/api/me`, `/api/admin`).
- Upload d’avatar JPEG, PNG ou WebP, limite de 2 Mo et contrôle des signatures de fichier.
- Champ personnel chiffré en AES-256-GCM avant stockage SQLite. Il est révélé seulement à son auteur et à l’admin. Le texte des histoires reste en clair pour permettre la lecture et la recherche.

## Mesures de sécurité incluses

- Requêtes SQLite préparées, contraintes de rôles, clés étrangères et suppression sécurisée activée.
- Mots de passe dérivés avec scrypt et sel aléatoire; comparaisons en temps constant.
- Cookie de session HttpOnly, SameSite Strict, expiration après huit heures et jeton CSRF pour les mutations. Les sessions expirent aussi au redémarrage du serveur.
- Limite de 5 inscriptions par IP et 30 requêtes d’authentification par IP sur 15 minutes; échecs de connexion suivis aussi par compte avec délai progressif. Les inscriptions ont leur compteur distinct pour éviter qu’un bruteforce bloque les inscriptions du même réseau.
- Publication limitée à une histoire toutes les 10 secondes et à 50 histoires existantes par compte sur 24 heures; nettoyage des sessions et compteurs expirés.
- Même vérification scrypt pour un email connu ou inconnu afin de limiter l’énumération de comptes par mesure du temps de réponse.
- Échappement des données dans l’interface et affichage des récits comme texte, en-têtes CSP, X-Content-Type-Options et X-Frame-Options.
- `.env`, base SQL et uploads ignorés par Git.

## Données et limites du prototype

`data/forum.sqlite` contient les utilisateurs et récits; les avatars sont dans `uploads/`. Sauvegardez la base, les avatars et les clés hors du dépôt. Si `ENCRYPTION_KEY` est perdue, les notes personnelles chiffrées ne peuvent plus être déchiffrées. Une clé de production doit être conservée dans un gestionnaire de secrets et faire l’objet d’une rotation planifiée.

Les sessions sont conservées en mémoire, adaptées à une démonstration mono-processus. Pour un déploiement public, ajouter un stockage de sessions durable, un proxy HTTPS correctement configuré, des sauvegardes, et une politique de modération/confidentialité adaptée au public visé.
