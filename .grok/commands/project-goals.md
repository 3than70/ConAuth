---
description: Énoncer et vérifier les critères de succès mesurables de ConAuth, pour le projet entier et chaque sous-système.
---

# /project-goals — Mesurer le succès de ConAuth

**Usage** : `/project-goals` (bilan complet) ou `/project-goals <sous-système>`
(oauth, mcp, sécurité, tests, ci, config, docs, ui).

Argument éventuel : $ARGUMENTS

## Règles

1. Réponds en français ou en anglais, dans la langue de la demande (français par défaut). Ne modifie aucun code : cette commande **mesure et rapporte**.
2. **N'invente aucun chiffre.** Une valeur actuelle vient d'une commande lancée maintenant, ou d'un fichier cité.
   Sinon, écris « non mesuré ».
3. Une cible absente du dépôt s'écrit **« à définir par Ethan »**. Ne la fixe pas toi-même.
4. **Référence : `main`.** Les PR #1 à #8 sont toutes fusionnées ; la PR #8 (docs, `Docs/status.md`) a été
   fusionnée le 29 décembre 2026 (commit `efd0cef`). Aucune PR n'est ouverte à cette date. Vérifie quand même
   la branche courante (`git branch --show-current`) et les PR ouvertes avant de rapporter.
5. `GROK.md` est à la racine du dépôt. Lis-le :
   une de ses règles violée passe en premier dans le rapport.
6. Ne pousse rien, n'ouvre pas de PR, ne commente rien sur GitHub.

## Procédure

1. Lis `README.md`, `Docs/README.md`, `Docs/status.md`, `Docs/architecture.md`, `Docs/oauth.md`,
   `Docs/mcp-bridge.md`, `Docs/admin.md`, `Docs/deployment.md`, et `GROK.md`.
2. Lance les mesures de la section « Mesure » qui s'appliquent.
3. Pour chaque ligne : objectif, métrique, valeur mesurée (avec source), cible, écart.
4. Termine par : limites connues encore ouvertes, métriques sans cible, incohérences entre la doc et le code.

## Objectif global

ConAuth est un pont **léger, open source (MIT) et auto-hébergeable** qui transforme un serveur MCP local
(stdio ou HTTP) en point d'accès MCP distant (Streamable HTTP) protégé par OAuth 2.1, sans fournisseur
d'identité externe (ni Keycloak, ni Authentik, ni Auth0). Claude, ChatGPT, Gemini et Grok doivent pouvoir
s'y connecter directement (`README.md`).

La v1 est sur `main` avec `Docs/`, les correctifs de sécurité Critical/High (PR #3) et Medium/Low (PR #5),
et le correctif CSRF de connexion Chrome (PR #7) (`Docs/status.md`).

| Métrique | Valeur actuelle | Cible | Comment mesurer |
|---|---|---|---|
| Auto-hébergement par `docker compose up -d` | Le quickstart du `README.md` enchaîne `git clone`, deux `cp`, `./scripts/generate-env.sh` puis `docker compose up -d` ; une fois `.env` et `conauth.yaml` prêts, le lancement tient en `docker compose up -d`. Durée réelle : non mesurée | Quickstart reproductible jusqu'à `/health` ; durée cible à définir par Ethan | Suivre le quickstart du `README.md` dans un dossier propre, puis `curl -fs http://127.0.0.1:8080/health` |
| Clients IA connectés en réel (Claude, ChatGPT, Gemini, Grok) | Non mesuré. La PR #1 a fait un essai local (401 + `WWW-Authenticate`, connexion/consentement OAuth, `tools/call` stdio, refresh), pas avec un vrai client IA | Les 4 clients cités par le `README.md` ; seuil à définir par Ethan | Essai manuel derrière HTTPS (`Docs/status.md`, « Next steps ») |
| Adoption open source (étoiles, forks, issues, releases) | 1 étoile, 0 fork, 0 issue ou PR ouverte, aucune release ni tag ; pas de description ni de topics (GitHub, 29 décembre 2026) | à définir par Ethan | Page GitHub du dépôt, onglets Releases et Issues |
| Limites connues ouvertes | Les points listés dans `Docs/status.md` « Known limits » (voir sous-systèmes) | à définir par Ethan | `Docs/status.md` |

## Sous-systèmes

### 1. Flux OAuth 2.1 et conformité aux spécifications (`conauth/oauth/`)

- **Objectif** : serveur d'autorisation OAuth 2.1 intégré : Authorization Code avec PKCE `S256` obligatoire,
  découverte RFC 9728 et RFC 8414, DCR (RFC 7591) et CIMD, jetons liés à un seul `/mcp/{server_id}` (RFC 8707),
  refresh rotatifs, révocation RFC 7009 (`README.md`, `Docs/oauth.md`).
- **Métriques** :
  - Tests de découverte, de flux OAuth et de CIMD verts : `tests/test_discovery.py` (5), `tests/test_oauth_flow.py` (4), `tests/test_cimd.py` (8).
  - `resource` obligatoire et lié à un seul serveur ; le code d'autorisation dure 60 s par défaut ; la réutilisation d'un code ou d'un refresh tourné révoque les jetons (`Docs/oauth.md`, `Docs/status.md`).
  - `/.well-known/openid-configuration` renvoie 404 : OIDC n'est pas annoncé (`Docs/oauth.md`).
  - Clients CIMD traités comme publics ; `private_key_jwt` rejeté tant qu'il n'est pas vérifié (`Docs/status.md`, limite connue).
  - Conformité vérifiée contre un vrai client IA ou une suite de conformité OAuth/MCP : **non mesuré**.
- **Cible** : tous les tests verts ; conformité réelle à définir par Ethan.
- **Mesure** :
  ```bash
  pytest -q tests/test_discovery.py tests/test_oauth_flow.py tests/test_cimd.py
  curl -s http://127.0.0.1:8080/.well-known/oauth-authorization-server
  curl -s http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp/demo
  curl -si -X POST http://127.0.0.1:8080/mcp/demo | grep -i www-authenticate
  ```

### 2. Pont MCP (`conauth/mcp/`)

- **Objectif** : exposer chaque serveur de `conauth.yaml` sur `POST /mcp/{server_id}` en Streamable HTTP,
  superviser les processus stdio et relayer les serveurs HTTP, sans jamais transmettre le jeton OAuth de l'appelant (`README.md`, `Docs/mcp-bridge.md`).
- **Métriques** :
  - Tests stdio et HTTP verts : `tests/test_mcp_stdio.py` (4), `tests/test_http_upstream.py` (1).
  - Seules 6 méthodes sont relayées (`initialize`, `notifications/initialized`, `notifications/cancelled`, `ping`, `tools/list`, `tools/call`) ; les autres renvoient « method not found » (`Docs/mcp-bridge.md`).
  - Sessions MCP liées au client et au hash du jeton ; expiration après inactivité `CONAUTH_MCP_SESSION_IDLE_SECONDS` = 1800 s (`Docs/deployment.md`).
  - Redémarrage stdio après crash avec un délai de 0,5 s à 8 s (`Docs/mcp-bridge.md`).
  - Limites connues : pas de transport HTTP+SSE historique ; le flux SSE en GET est un keepalive non reprenable ; un seul processus stdio partagé par tous les clients d'un serveur ; pas de resources, prompts ni sampling (`Docs/mcp-bridge.md`, `Docs/status.md`).
  - Versions de protocole acceptées à l'initialisation : `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05` (`Docs/mcp-bridge.md`).
- **Cible** : tests verts ; limites à lever ou à garder : à définir par Ethan.
- **Mesure** : `pytest -q tests/test_mcp_stdio.py tests/test_http_upstream.py tests/test_medium_low.py -k "session or unlisted"`

### 3. Sécurité (`conauth/web/csrf.py`, `conauth/ratelimit.py`, `conauth/settings.py`, `conauth/redact.py`)

- **Objectif** : fermer les constats de la revue de sécurité et empêcher CSRF, force brute, SSRF par CIMD et fuite de secrets.
- **Constats de la revue** :
  - **Critical et High** : C1 (secrets au démarrage), H1 (récupération CIMD), H2 (limitation de la connexion), H3 (jeton statique), H4 (isolation stdio), corrigés par la PR #3 et consignés par la PR #4. Reste de H4 : dans l'image par défaut, les processus stdio partagent l'uid `conauth` ; landlock est appliqué au mieux (PR #3, `Docs/status.md`).
  - **Medium et Low** : corrigés par la PR #5 et consignés par la PR #6 (`Docs/status.md`).
  - **CSRF connexion Chrome** : `Origin: null` accepté si le jeton CSRF est valide ; une origine étrangère reste refusée (PR #7, consignée par la PR #8).
  - La revue elle-même n'est pas dans le dépôt : les identifiants Medium/Low ne sont connus que par leur description.
- **Métriques** :
  - Tests de sécurité verts : `tests/test_security.py` (14), `tests/test_medium_low.py` (23).
  - CSRF : tout POST authentifié par cookie exige un jeton CSRF ; `Sec-Fetch-Site: cross-site` ou `same-site` est refusé (`Docs/oauth.md`, `conauth/web/csrf.py`).
  - Limitation de débit, valeurs par défaut (`Docs/deployment.md`) : connexion 10 par IP et 50 au total par 900 s, blocage après 5 échecs pendant 900 s ; DCR 10 par IP et 30 au total par 3600 s, 50 clients au plus ; CIMD 30 récupérations par 60 s. Ces compteurs sont en mémoire du processus (`conauth/ratelimit.py`).
  - Journal d'audit sans arguments d'outil ni secrets ; noms d'outils limités à 128 caractères (`Docs/admin.md`).
- **Cible** : 0 constat Critical/High/Medium/Low ouvert ; isolation complète par utilisateur système : à définir par Ethan.
- **Mesure** :
  ```bash
  pytest -q tests/test_security.py tests/test_medium_low.py
  pytest -q -k "csrf or origin or rate_limit or lockout"
  git grep -nE 'CONAUTH_(ADMIN_PASSWORD|SECRET_KEY)=.+' -- . ':!.env.example'   # aucune valeur attendue
  ```

### 4. Tests (`tests/`)

- **Objectif** : chaque comportement documenté et chaque correctif de sécurité a un test de non-régression.
- **Métriques** : `pytest -q` : **62 passed** sur `main` `efd0cef` (vérifié en local le 29 décembre 2026, Python 3.13 ; `Docs/status.md` indique aussi 62). Historique : 18 (PR #1), 39 (PR #3), 61 (PR #5), 62 (PR #7).
  Aucune mesure de couverture dans `pyproject.toml` ni dans la CI.
- **Cible** : 100 % des tests verts ; couverture : à définir par Ethan.
- **Mesure** : `pip install -e ".[dev]" && pytest -q`

### 5. CI et Docker (`.github/workflows/ci.yml`, `Dockerfile`, `docker-compose.yml`)

- **Objectif** : chaque push et chaque PR passent ruff, pytest et la construction de l'image ; l'image tourne en non-root et refuse de démarrer sans secrets.
- **Métriques** :
  - 2 jobs CI : `test` (ruff + pytest, Python 3.12) et `docker` (`docker build -t conauth:ci .`). Les deux sont verts sur `main` `efd0cef` (29 décembre 2026). Les seuls échecs de l'historique sont les premiers commits de la v1, avant la correction du checkout SHA-256.
  - La CI construit l'image mais ne lance pas `docker compose up` ni `/health`.
  - Image : utilisateur `conauth` (uid 10001), `HEALTHCHECK` sur `/health` (`Dockerfile`). Port publié seulement sur `127.0.0.1:8080` (`docker-compose.yml`).
- **Cible** : CI verte sur `main` ; essai `docker compose` en CI : à définir par Ethan.
- **Mesure** :
  ```bash
  ruff check conauth tests
  cp .env.example .env && cp conauth.example.yaml conauth.yaml && ./scripts/generate-env.sh
  docker compose up --build -d && curl -fs http://127.0.0.1:8080/health && docker compose ps
  docker compose --profile postgres up -d    # PostgreSQL optionnel
  ```

### 6. Configuration et secrets (`conauth/settings.py`, `.env.example`, `scripts/generate-env.sh`, `conauth.yaml`)

- **Objectif** : aucun secret par défaut ; démarrage refusé si un secret manque, est un défaut publié ou est trop court.
- **Métriques** :
  - `CONAUTH_ADMIN_PASSWORD` : 12 caractères au moins ; `CONAUTH_SECRET_KEY` : 32 au moins ; `CONAUTH_STATIC_TOKEN` : 32 au moins s'il est défini ; mot de passe PostgreSQL : 16 au moins hors mode non-production (`conauth/settings.py`).
  - `.env.example` laisse les secrets vides ; `scripts/generate-env.sh` écrit des valeurs uniques ; Compose exige les deux secrets (`Docs/deployment.md`).
  - `.env` et `conauth.yaml` sont ignorés par git (`.gitignore`).
  - Production : URL publique en `https://` obligatoire sauf `CONAUTH_NON_PRODUCTION=true` ; jeton statique refusé en HTTPS sauf `CONAUTH_STATIC_TOKEN_BREAK_GLASS=true` (`Docs/deployment.md`).
  - Une variable `${VAR}` manquante fait échouer le chargement ; les secrets ConAuth ne sont pas injectés dans l'environnement MCP sauf `CONAUTH_ALLOW_SECRET_EXPANSION=true` (`Docs/mcp-bridge.md`).
- **Cible** : démarrage refusé dans tous les cas de secret invalide (tests `test_settings_*`) ; autres cibles à définir par Ethan.
- **Mesure** :
  ```bash
  pytest -q tests/test_security.py -k settings
  pytest -q tests/test_medium_low.py -k "config or database_url or https_required"
  git ls-files | grep -E '(^|/)(\.env|conauth\.yaml)$'   # aucune ligne attendue
  ```

### 7. Documentation (`README.md`, `Docs/`)

- **Objectif** : le `README.md` guide l'installation et la connexion des clients ; `Docs/` décrit le comportement réel ; « When the project changes, update the matching page and status.md in the same change » (`Docs/README.md`).
- **Métriques** :
  - 6 pages dans `Docs/` ; `Docs/status.md` cite la PR #7 fusionnée (`c4649c2`), ce qui correspond à `main`.
  - Guides de connexion pour Claude, ChatGPT, Gemini et Grok dans le `README.md`.
  - Écart relevé : le quickstart du `README.md` clone `https://github.com/Than70/Conauth.git` (casse différente de `Than70/ConAuth`).
  - Documentation en anglais seulement.
- **Cible** : doc alignée sur le code à chaque changement (`Docs/README.md`) ; autres cibles à définir par Ethan.
- **Mesure** : relire `Docs/status.md` face à `git log --oneline -5` et comparer chaque page de `Docs/` au code qu'elle décrit.

### 8. Interface web (`conauth/web/`)

- **Objectif** : pages de connexion, de consentement et d'administration rendues côté serveur, sans framework front (`Docs/admin.md`). Ethan a indiqué le 29 décembre 2026 que le front doit être disponible en deux langues, français et anglais.
- **Métriques** : les gabarits déclarent `<html lang="en">` (`conauth/web/templates/base.html`) ; aucun mécanisme de traduction dans `conauth/`. Langues disponibles : **anglais seulement** ; le français manque.
- **Cible** : français et anglais disponibles (demande d'Ethan) ; façon de choisir la langue : à définir par Ethan.
- **Mesure** : `grep -rn 'lang=' conauth/web/templates` et relecture des textes visibles de `login.html`, `consent.html`, `admin.html`, `index.html`, `error.html`.

## Format du rapport

```
Branche : <nom> (main / autre) — commit <sha>
PR ouvertes : <liste ou aucune>
Règles GROK.md : OK | VIOLÉ : <laquelle, preuve>

| Sous-système | Métrique | Valeur mesurée (source) | Cible | Écart |
|---|---|---|---|---|

Limites connues encore ouvertes : …
Métriques sans cible : …
Écarts entre doc et code : …
Prochaine mesure utile : …
```
