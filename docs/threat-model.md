# TP3 — Threat modeling STRIDE (campusconnect)

Phase Plan (section 5 du sujet). Actifs : comptes utilisateurs, jetons JWT,
données personnelles (profils, inscriptions), base SQLite, secret applicatif.
Points d'entrée : API Flask `/api/*`, flux OAuth CampusID, import de sauvegarde,
aperçu d'événement (template), avatar depuis URL.

| Flux / fonctionnalité | Catégorie STRIDE | Menace identifiée | Impact | Mesure de réduction |
|---|---|---|---|---|
| Récupération d'avatar depuis une URL utilisateur (`/api/profile/<id>/avatar-from-url`) | Tampering / Elevation of Privilege | Le serveur contacte une adresse interne au lieu de l'image attendue (SSRF, bloc F TP2) | Fuite de secrets internes, accès au réseau local | Liste blanche d'hôtes, blocage IP privées/loopback/métadonnées, timeout, pas de redirection |
| Import d'une sauvegarde de profil (pickle) (`/api/profile/import`) | Tampering / Elevation of Privilege | Désérialisation non sûre exécutant du code (bloc H TP2) | RCE sur le serveur | Ne jamais désérialiser de données non fiables ; JSON signé HMAC, validation de schéma |
| Accès à une ressource par identifiant (`GET /api/profile/<id>`, `/api/registrations/<id>`) | Information Disclosure / Elevation of Privilege | Un utilisateur accède aux données d'un autre (IDOR/BOLA, bloc B TP2) | Fuite du profil admin, `password_hash` exposé | Contrôle d'appartenance (`sub == user_id` ou rôle admin), DTO de sortie sans hash |
| **Aperçu de message d'événement (template fourni par le client)** (`POST /api/events/<id>/preview`) | Elevation of Privilege / Tampering | Template Jinja2 fourni par le client rendu côté serveur (SSTI, bloc I TP2) ; un non-organisateur peut l'utiliser | Divulgation de la config Flask, chemin vers RCE via `__subclasses__` | Ne jamais rendre un template client ; variables sur gabarit fixe, sandbox Jinja2, contrôle du rôle organisateur |
| **Mise à jour de profil** (`PUT /api/profile/<id>`) | Elevation of Privilege / Tampering | Mass assignment : champs sensibles (`role`, `paid`) acceptés depuis le JSON (bloc E TP2) | Auto-promotion admin, inscription payante offerte | Liste blanche stricte des champs modifiables (`email`, `bio`, `avatar`), champs privilégiés via logique métier uniquement |

## Limites

Le threat modeling anticipe les failles de logique métier (IDOR, mass assignment, SSTI)
que les scanners automatiques des phases suivantes ne détectent pas toujours.
Chaque menace est ensuite vérifiée concrètement : Semgrep (Code), Trivy fs/image/config
(Build/Deploy), ZAP baseline (Test), supervision des logs (Operate).
