"""French and English text for the server-rendered pages.

English source strings are the catalog keys, so a missing entry falls back to English.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from conauth.settings import Settings
from conauth.web.csrf import CSRF_FIELD, ensure_csrf_token, validate_browser_post

LANGUAGE_COOKIE = "conauth_lang"
LANGUAGE_MAX_AGE = 60 * 60 * 24 * 365
DEFAULT_LANGUAGE = "en"
LANGUAGES = {"fr": "Français", "en": "English"}

# Pages that can be reloaded with GET after a language change.
_RETURN_PATHS = {"/", "/admin", "/admin/totp", "/login/totp", "/authorize"}
# Pages rendered by a POST, and the GET page that shows the same step.
_POST_RETURN_PATHS = {
    "/admin/totp/start": "/admin/totp",
    "/admin/totp/confirm": "/admin/totp",
    "/admin/totp/disable": "/admin",
    "/login/totp": "/login/totp",
}

FRENCH = {
    # Shared
    "Language": "Langue",
    "Continue": "Continuer",
    "Client": "Client",
    "Server": "Serveur",
    "Status": "État",
    "Revoke": "Révoquer",
    "Admin password": "Mot de passe administrateur",
    "Authentication code": "Code d’authentification",
    "Two-factor authentication": "Authentification à deux facteurs",
    "Enable two-factor authentication": "Activer l’authentification à deux facteurs",
    # Landing page
    "OAuth 2.1 bridge for remote MCP": "Passerelle OAuth 2.1 pour serveurs MCP distants",
    "Admin": "Administration",
    "Remote MCP endpoints": "Points d’accès MCP distants",
    "Connect Claude, ChatGPT, Gemini, or Grok to one of these Streamable HTTP URLs. "
    "Each endpoint requires an OAuth 2.1 access token.": (
        "Connectez Claude, ChatGPT, Gemini ou Grok à l’une de ces URL Streamable HTTP. "
        "Chaque point d’accès exige un jeton d’accès OAuth 2.1."
    ),
    "No MCP servers configured.": "Aucun serveur MCP configuré.",
    "Sign in as admin to view configured MCP endpoints.": (
        "Connectez-vous en tant qu’administrateur pour voir les points d’accès MCP configurés."
    ),
    "Discovery": "Découverte",
    "Protected resource metadata": "Métadonnées de la ressource protégée",
    "Authorization server metadata": "Métadonnées du serveur d’autorisation",
    "Health": "État du service",
    # Login
    "Admin sign in": "Connexion administrateur",
    "Sign in to ConAuth": "Connexion à ConAuth",
    "Sign in": "Connexion",
    "Enter the ConAuth admin password to continue.": (
        "Saisissez le mot de passe administrateur de ConAuth pour continuer."
    ),
    "Enter the 6-digit code from your authenticator app, or a one-time recovery code.": (
        "Saisissez le code à 6 chiffres de votre application d’authentification, "
        "ou un code de récupération à usage unique."
    ),
    "Invalid password": "Mot de passe incorrect",
    "Invalid authentication code": "Code d’authentification incorrect",
    "Too many login attempts": "Trop de tentatives de connexion",
    "Too many attempts": "Trop de tentatives",
    "CSRF check failed": "Échec de la vérification CSRF",
    # Consent
    "Authorize application": "Autoriser l’application",
    "Authorize {name}": "Autoriser {name}",
    "Unverified client. The application chose its own name. "
    "Approve only if you started this login and recognize the redirect domain.": (
        "Client non vérifié. L’application a choisi elle-même son nom. "
        "N’approuvez que si vous êtes à l’origine de cette connexion et reconnaissez le domaine de redirection."
    ),
    "This application wants to access one ConAuth MCP server.": (
        "Cette application demande l’accès à un serveur MCP de ConAuth."
    ),
    "Client ID": "Identifiant du client",
    "Registration": "Enregistrement",
    "Redirect domain": "Domaine de redirection",
    "Redirect URI": "URI de redirection",
    "Resource": "Ressource",
    "Scopes": "Portées",
    "Duration": "Durée",
    "Stays connected without asking again, for up to {count} days after its last use "
    "and {maximum} days in total. "
    "You can revoke it from the admin page.": (
        "Reste connectée sans nouvelle demande, jusqu’à {count} jours après sa dernière utilisation "
        "et {maximum} jours au total. "
        "Vous pouvez la révoquer depuis la page d’administration."
    ),
    "Stays connected without asking again, for up to {count} hours after its last use "
    "and {maximum} days in total. "
    "You can revoke it from the admin page.": (
        "Reste connectée sans nouvelle demande, jusqu’à {count} heures après sa dernière utilisation "
        "et {maximum} jours au total. "
        "Vous pouvez la révoquer depuis la page d’administration."
    ),
    "This client uses a localhost redirect URI. Only approve if you started this login yourself.": (
        "Ce client utilise une URI de redirection localhost. "
        "N’approuvez que si vous avez vous-même lancé cette connexion."
    ),
    "Approve": "Approuver",
    "Deny": "Refuser",
    # Two-factor enrollment
    "Scan the QR code with an authenticator app, or enter the secret or otpauth URI by hand. "
    "Then confirm with a 6-digit code. Two-factor authentication stays off until that code is accepted.": (
        "Scannez le code QR avec une application d’authentification, ou saisissez le secret ou l’URI otpauth "
        "à la main. Confirmez ensuite avec un code à 6 chiffres. L’authentification à deux facteurs reste "
        "désactivée tant que ce code n’est pas accepté."
    ),
    "QR code": "Code QR",
    "QR code for the authenticator otpauth URI": "Code QR de l’URI otpauth pour l’application d’authentification",
    "Secret": "Secret",
    "otpauth URI": "URI otpauth",
    "Confirm and enable": "Confirmer et activer",
    "Cancel": "Annuler",
    "Recovery codes": "Codes de récupération",
    "Store these codes now. Each code works once, and ConAuth will not show them again.": (
        "Conservez ces codes dès maintenant. Chaque code ne sert qu’une fois, et ConAuth ne les affichera plus."
    ),
    "Back to admin": "Retour à l’administration",
    # Dashboard
    "ConAuth admin": "Administration de ConAuth",
    "Sign out": "Se déconnecter",
    "Authenticator codes are required after the admin password. Unused recovery codes: {count}.": (
        "Un code d’authentification est demandé après le mot de passe administrateur. "
        "Codes de récupération non utilisés : {count}."
    ),
    "Authentication or recovery code": "Code d’authentification ou de récupération",
    "Disable two-factor authentication": "Désactiver l’authentification à deux facteurs",
    "Could not disable two-factor authentication": "Impossible de désactiver l’authentification à deux facteurs",
    "Enrollment is in progress. Confirm a code from your authenticator app to turn it on.": (
        "Activation en cours. Confirmez un code de votre application d’authentification pour la terminer."
    ),
    "Continue enrollment": "Poursuivre l’activation",
    "Optional. After you enroll, admin and consent login ask for a 6-digit code. "
    "The local quickstart stays password-only until then.": (
        "Facultatif. Une fois cette option activée, un code à 6 chiffres est demandé à la connexion, pour "
        "l’administration comme pour le consentement. D’ici là, seul le mot de passe est demandé."
    ),
    "MCP servers": "Serveurs MCP",
    "Endpoint": "Point d’accès",
    "Tools": "Outils",
    "No tools reported": "Aucun outil signalé",
    "No servers configured.": "Aucun serveur configuré.",
    "OAuth clients": "Clients OAuth",
    "Type": "Type",
    "Redirect URIs": "URI de redirection",
    "revoked": "révoqué",
    "No registered clients yet.": "Aucun client enregistré pour le moment.",
    "Active sessions": "Sessions actives",
    "Expires": "Expiration",
    "Clients that can still reach a server, including those that renew their access later.": (
        "Clients qui peuvent encore accéder à un serveur, y compris ceux qui renouvellent leur accès plus tard."
    ),
    "Disconnect everything": "Tout déconnecter",
    "Every client will need a new approval. Other admin browsers are signed out.": (
        "Chaque client devra être approuvé de nouveau. Les autres navigateurs administrateur sont déconnectés."
    ),
    "No active sessions.": "Aucune session active.",
    "Audit log": "Journal d’audit",
    "Tool calls only. Arguments and secrets are never stored.": (
        "Appels d’outils uniquement. Les arguments et les secrets ne sont jamais conservés."
    ),
    "Time": "Date",
    "Tool": "Outil",
    "Latency": "Latence",
    "No tool calls recorded yet.": "Aucun appel d’outil enregistré pour le moment.",
    # Server and audit states
    "running": "en marche",
    "starting": "démarrage",
    "restarting": "redémarrage",
    "stopped": "arrêté",
    "error": "erreur",
    "ok": "ok",
    "upstream failed to start": "le serveur amont n’a pas démarré",
    "upstream unreachable": "le serveur amont est injoignable",
    "tools refresh failed": "échec de l’actualisation des outils",
    "stdio server failed to become ready": "le serveur stdio n’est pas devenu disponible",
    "stdio server failed": "échec du serveur stdio",
    "process exited": "le processus s’est arrêté",
    # Authorization errors
    "Authorization error": "Erreur d’autorisation",
    "Back to ConAuth": "Retour à ConAuth",
    "response_type must be code": "response_type doit valoir code",
    "client_id is required": "client_id est obligatoire",
    "redirect_uri is invalid": "redirect_uri n’est pas valide",
    "PKCE S256 is required": "PKCE S256 est obligatoire",
    "resource is required": "resource est obligatoire",
    "resource must be a single MCP server URL": "resource doit être l’URL d’un seul serveur MCP",
    "unknown client_id": "client_id inconnu",
    "redirect_uri is not registered for this client": "redirect_uri n’est pas enregistrée pour ce client",
    "CIMD client_id must be an HTTPS URL": "Le client_id CIMD doit être une URL HTTPS",
    "CIMD client_id must contain a path": "Le client_id CIMD doit contenir un chemin",
    "CIMD client_id must not contain credentials or a fragment": (
        "Le client_id CIMD ne doit contenir ni identifiants ni fragment"
    ),
    "CIMD client_id must not contain dot path segments": (
        "Le client_id CIMD ne doit pas contenir de segments de chemin « . » ou « .. »"
    ),
    "CIMD client_id is missing a host": "Le client_id CIMD ne contient pas d’hôte",
    "CIMD client_id is too long": "Le client_id CIMD est trop long",
    "CIMD client_id has an invalid port": "Le port du client_id CIMD n’est pas valide",
    "CIMD client_id resolved to a non-public address": "Le client_id CIMD pointe vers une adresse non publique",
    "CIMD client_id must not target localhost": "Le client_id CIMD ne doit pas cibler localhost",
    "CIMD client_id does not match document URL": "Le client_id CIMD ne correspond pas à l’URL du document",
    "CIMD document must include redirect_uris": "Le document CIMD doit contenir redirect_uris",
    "CIMD redirect_uri is not allowed": "La redirect_uri CIMD n’est pas autorisée",
    "CIMD private_key_jwt is not supported": "private_key_jwt n’est pas pris en charge pour CIMD",
    "CIMD clients cannot use shared-secret authentication": (
        "Les clients CIMD ne peuvent pas utiliser l’authentification par secret partagé"
    ),
    "CIMD documents must not include client_secret": "Les documents CIMD ne doivent pas contenir client_secret",
    "CIMD grant_types are not supported": "Les grant_types CIMD ne sont pas pris en charge",
    "CIMD fetch rate limit exceeded": "Limite de récupérations CIMD dépassée",
    "CIMD document must be served as JSON": "Le document CIMD doit être servi au format JSON",
    "CIMD document is too large": "Le document CIMD est trop volumineux",
    "CIMD document is not valid JSON": "Le document CIMD n’est pas un JSON valide",
    "CIMD document must be a JSON object": "Le document CIMD doit être un objet JSON",
    "CIMD fetch failed": "Échec de la récupération CIMD",
    "CIMD connection peer is unknown": "Le pair de la connexion CIMD est inconnu",
    "CIMD connection did not use the pinned address": "La connexion CIMD n’a pas utilisé l’adresse épinglée",
    "CIMD TLS peer certificate is missing": "Le certificat TLS du pair CIMD est absent",
    "CIMD fetch returned an invalid HTTP response": "La récupération CIMD a renvoyé une réponse HTTP non valide",
    "CIMD response headers are invalid": "Les en-têtes de la réponse CIMD ne sont pas valides",
    "CIMD fetch returned an invalid HTTP status": "La récupération CIMD a renvoyé un statut HTTP non valide",
    "CIMD Content-Length is invalid": "Le Content-Length CIMD n’est pas valide",
    "CIMD fetch ended before the document was complete": (
        "La récupération CIMD s’est terminée avant la fin du document"
    ),
    "CIMD chunked response ended early": "La réponse CIMD par blocs s’est terminée trop tôt",
    "CIMD chunked response is invalid": "La réponse CIMD par blocs n’est pas valide",
}

# Messages that end with a variable detail.
FRENCH_PREFIXES = {
    "unable to resolve CIMD host: ": "impossible de résoudre l’hôte CIMD : ",
    "CIMD fetch failed with HTTP ": "Échec de la récupération CIMD, statut HTTP ",
}

router = APIRouter()


def translate(language: str, text: str, **values: Any) -> str:
    if language == "fr":
        translated = FRENCH.get(text)
        if translated is None:
            translated = text
            for prefix, replacement in FRENCH_PREFIXES.items():
                if text.startswith(prefix):
                    translated = replacement + text[len(prefix) :]
                    break
        text = translated
    return text.format(**values) if values else text


def _accepted_language(header: str) -> str:
    best = DEFAULT_LANGUAGE
    best_quality = 0.0
    for item in header.split(","):
        tag, *params = (part.strip().lower() for part in item.split(";"))
        language = tag.split("-", 1)[0]
        if language not in LANGUAGES:
            continue
        quality = 1.0
        for param in params:
            if param.startswith("q="):
                try:
                    quality = float(param[2:])
                except ValueError:
                    quality = 0.0
        if quality > best_quality:
            best, best_quality = language, quality
    return best


def request_language(request: Request) -> str:
    chosen = request.cookies.get(LANGUAGE_COOKIE)
    if chosen in LANGUAGES:
        return chosen
    return _accepted_language(request.headers.get("accept-language") or "")


def safe_language_return(value: str) -> str:
    """Return a local page path. Only /authorize keeps its query."""
    path, _, query = value.partition("?")
    if path not in _RETURN_PATHS:
        return "/"
    return f"{path}?{query}" if path == "/authorize" and query else path


def _current_page(request: Request) -> str:
    path = request.url.path
    if request.method == "POST":
        return _POST_RETURN_PATHS.get(path, "/")
    return safe_language_return(f"{path}?{request.url.query}")


def language_context(request: Request) -> dict[str, Any]:
    """Template context processor."""
    language = request_language(request)

    def t(text: str, **values: Any) -> str:
        return translate(language, text, **values)

    return {
        "t": t,
        "lang": language,
        "languages": LANGUAGES,
        "language_return": _current_page(request),
        "language_csrf": ensure_csrf_token(request),
    }


@router.post("/language")
async def set_language(request: Request) -> RedirectResponse:
    form = await request.form()
    response = RedirectResponse(safe_language_return(str(form.get("return_to") or "")), status_code=303)
    language = str(form.get("lang") or "")
    if language in LANGUAGES and validate_browser_post(request, str(form.get(CSRF_FIELD) or "")):
        settings: Settings = request.app.state.settings
        response.set_cookie(
            LANGUAGE_COOKIE,
            language,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=LANGUAGE_MAX_AGE,
            path="/",
        )
    return response
