---
description: Évaluer une nouvelle demande ou idée pour ConAuth au regard des principes du projet, avec une vérification empirique, et rendre un verdict.
---

# /empirical-research — Évaluer une idée par la preuve

**Usage** : `/empirical-research <demande ou idée>`

Idée à évaluer : $ARGUMENTS

## Règles

1. Réponds en français ou en anglais, dans la langue de la demande (français par défaut). Travaille sur une **branche à part** ; ne pousse rien, n'ouvre pas de PR et ne commente rien sur GitHub sans l'accord d'Ethan.
2. **Ne tranche jamais** un changement de principe ou de périmètre (par exemple ajouter OIDC, un fournisseur d'identité externe ou le transport HTTP+SSE historique) : pose la question à Ethan.
3. N'invente aucun chiffre : chaque résultat cite la commande lancée et sa sortie.
4. Référence : `main`. Les PR #1 à #8 sont fusionnées, dont la PR #8 (docs) le 29 décembre 2026. Vérifie les PR ouvertes avant de commencer.
5. `GROK.md` est à la racine du dépôt. Lis-le et ajoute ses règles aux principes ci-dessous.
6. N'utilise jamais de vrais secrets dans un prototype : génère-les avec `./scripts/generate-env.sh` et ne les affiche pas.
7. Un essai avec un vrai client IA (Claude, ChatGPT, Gemini, Grok) demande un déploiement HTTPS public : demande l'accord d'Ethan avant.

## Étapes

### 1. Reformuler
En une ou deux phrases : le problème, le changement proposé, qui est concerné (personne qui auto-héberge, client IA, serveur MCP en amont, administrateur).
Si l'idée touche une limite connue de `Docs/status.md` ou une PR passée (#1 à #8), cite-la.

### 2. Confronter aux principes

Rappel : Ethan veut le front disponible en français et en anglais (29 décembre 2026). Une idée qui touche les pages de connexion, de consentement ou d'administration doit prévoir les deux langues.

Pour chaque principe, note **conforme**, **en tension** ou **contraire**, avec la raison.

| Principe | Source |
|---|---|
| Léger et sans fournisseur d'identité externe : pas de Keycloak, Authentik ni Auth0 | `README.md` |
| Auto-hébergeable avec Docker Compose ; démarrage rapide documenté | `README.md`, `Docs/deployment.md` |
| OAuth 2.1 avec PKCE `S256` obligatoire ; jetons liés à un seul `/mcp/{server_id}` | `README.md`, `Docs/oauth.md` |
| Pas de transmission du jeton de l'appelant au serveur MCP en amont | `README.md`, `Docs/mcp-bridge.md` |
| Échec fermé : pas de démarrage avec un secret manquant, par défaut ou trop court | `Docs/architecture.md`, `Docs/status.md` |
| HTTPS en production ; HTTP local seulement avec `CONAUTH_NON_PRODUCTION=true` ; ne pas publier le port 8080 sans TLS | `README.md`, `Docs/deployment.md` |
| Tout POST authentifié par cookie exige un jeton CSRF ; une origine étrangère est refusée | `Docs/oauth.md`, `Docs/status.md` |
| Connexion, DCR et récupération CIMD limités en débit | `README.md`, `Docs/deployment.md`, `conauth/ratelimit.py` |
| Les commandes MCP configurées font partie de la base de confiance ; l'isolation stdio réduit l'héritage accidentel de secrets | `Docs/mcp-bridge.md` |
| Journal d'audit sans arguments d'outil, mots de passe ni jetons | `Docs/admin.md` |
| Jetons et codes stockés sous forme de hash SHA-256 | `Docs/architecture.md` |
| La doc suit le code : page concernée et `Docs/status.md` mises à jour dans le même changement | `Docs/README.md` |
| Ne pas rouvrir un constat de sécurité corrigé (C1, H1 à H4, Medium, Low, CSRF Chrome) | PR #3, #5, #7 ; `Docs/status.md` |

Un principe **contraire** suffit pour un verdict « rejeter », sauf si Ethan décide de changer le principe.

### 3. Hypothèse liée à une métrique
Formule : « Si <idée>, alors <métrique de /project-goals> passe de <valeur actuelle> à <valeur attendue>,
sans dégrader <métrique de garde : 62 tests verts, ruff propre, CI verte, aucun constat de sécurité rouvert>. »
Si `/project-goals` n'a pas encore été lancé, reprends ses métriques depuis le dépôt.

### 4. Doser l'effort selon la réversibilité

| Décision | Exemples | Effort |
|---|---|---|
| Facile à défaire | texte d'interface, traduction, page de doc, valeur par défaut d'un réglage | Lecture du code + tests existants |
| Coûteuse à défaire | règle OAuth, contrôle CSRF ou d'origine, limite de débit, isolation stdio, schéma de base, format de `conauth.yaml` | Prototype sur une branche + comparaison avant/après + test de non-régression |
| Très coûteuse ou engageante | changement de protocole (OIDC, HTTP+SSE, resources/prompts), stockage des jetons, exposition publique, changement d'un principe | Prototype + suite complète + essai `docker compose` + lecture de la spécification + avis d'Ethan |

### 5. Lancer la vérification la moins chère qui tranche
Dans l'ordre, s'arrêter dès que la preuve suffit :

```bash
# 1. Tests et lint existants
pip install -e ".[dev]"
ruff check conauth tests
pytest -q

# 2. Lecture de la spécification concernée (OAuth 2.1, RFC 8414, RFC 9728, RFC 7591, RFC 8707, RFC 7009, CIMD, MCP Streamable HTTP)
#    Citer la section lue et ce qu'elle impose.

# 3. Prototype sur une branche : git switch -c recherche/<idée>
#    Ajouter un test qui mesure l'hypothèse, par exemple une régression comme
#    tests/test_medium_low.py::test_login_accepts_chrome_opaque_origin.

# 4. Essai docker compose proche de l'auto-hébergement
cp .env.example .env && cp conauth.example.yaml conauth.yaml && ./scripts/generate-env.sh
docker compose up --build -d && curl -fs http://127.0.0.1:8080/health
curl -si -X POST http://127.0.0.1:8080/mcp/demo | head -20   # 401 + WWW-Authenticate attendu
docker compose down

# 5. Essai avec un vrai client IA derrière HTTPS : seulement avec l'accord d'Ethan.
```

Compare avant/après sur la même machine, avec la même commande, et garde les deux sorties.

### 6. Verdict
- **Adopter** : principes respectés, hypothèse confirmée, métriques de garde intactes.
- **Rejeter** : principe contraire, ou hypothèse infirmée, ou métrique de garde dégradée.
- **À creuser** : preuve insuffisante, ou décision de principe ou de périmètre qui revient à Ethan.

Ne fusionne rien : propose une PR si le verdict est « adopter ». Si le changement modifie un comportement,
propose de mettre à jour la page `Docs/` concernée et `Docs/status.md` dans la même PR (`Docs/README.md`).

## Modèle de sortie

```
Idée : <reformulation>
Liens : <limite connue / PR #n / constat de sécurité éventuels>
Branche évaluée : <main / autre> — commit <sha>

Principes :
- <principe> : conforme | en tension | contraire — <raison, source>

Hypothèse : <métrique> de <avant> à <attendu>, garde : <métriques>
Réversibilité : facile | coûteuse | très coûteuse → effort : <niveau>

Vérifications :
- <commande> → <résultat chiffré>
- avant / après : <tableau si comparaison>

Verdict : adopter | rejeter | à creuser
Preuves : <fichiers, sorties>
Doc à mettre à jour : <pages Docs/ éventuelles>
Question pour Ethan : <si besoin>
Suite proposée : <PR, changement de principe, essai supplémentaire>
```
