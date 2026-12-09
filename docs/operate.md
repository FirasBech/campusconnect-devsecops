# TP3 — Phase Operate : supervision runtime

Une fois déployée, la sécurité continue : observer les conteneurs, lire les logs
du WAF et de l'application, détecter les activités anormales (tentatives de
connexion répétées, erreurs inhabituelles, appels à des endpoints sensibles).

## État des conteneurs (vérifié le 2026-12-09)

```
campusconnect-app      Up (healthy)   5002/tcp        (gunicorn, réseau Docker interne)
campusconnect-waf      Up (healthy)   8081->8080      (ModSecurity CRS, port hôte 8081 car 8080 occupé par mongo-express)
campusconnect-direct   Up (healthy)   5002->5002      (instance directe pour le scan ZAP sans WAF)
```

Commandes de supervision :

```powershell
docker compose -f docker-compose.waf.yml ps
docker compose -f docker-compose.waf.yml logs -f waf
docker logs campusconnect-app --tail 100
docker stats
```

## Détection runtime — exemples relevés

| Événement | Source | Règle / signal | Décision |
|---|---|---|---|
| Sonde SQLi `?id=1' OR '1'='1` via WAF | ModSecurity (`waf_logs.txt`) | CRS 942100 (libinjection), score 8 | Journalisé (DetectionOnly) ; rejeté en mode Blocking (seuil 5) |
| Sonde XSS `?q=<script>alert(1)</script>` | ModSecurity | CRS 941100/941110/941160/941390, score 23 | Idem |
| Requête bénigne `/` via WAF | ModSecurity + app | 200, aucune alerte critique | Acceptée |
| Scan ZAP baseline à travers le WAF | ZAP + ModSecurity | Alertes corrélées (cf. section Test) | ZAP signale, le WAF agit : en DetectionOnly, corréler les deux journaux |

## Procédure en cas d'alerte

1. Identifier le flux : IP cliente, URI, règle CRS déclenchée, score d'anomalie.
2. Vérifier l'application : la requête a-t-elle atteint Flask (logs gunicorn) ?
3. Si score ≥ 5 en production : passer le WAF en `MODSEC_RULE_ENGINE: Blocking`.
4. Rechercher le motif dans l'historique (`docker logs ... | Select-String`) :
   répétition = scan/brute force probable → bloquer à la source, rotation des secrets si compromission suspectée.

## Limites

- Supervision manuelle par `docker logs` : en production, centraliser (ELK/Loki) et alerter sur les scores CRS.
- Le mode `DetectionOnly` sert à la phase de découverte du TP ; il ne protège pas.
- Les conteneurs tournent avec l'utilisateur 1000 (`appuser`) et le système de fichiers en lecture seule pour le service corrigé — surface réduite en cas de compromission.
