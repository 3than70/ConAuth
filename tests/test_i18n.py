from __future__ import annotations

import ast
import html
import re
from pathlib import Path
from string import Formatter
from urllib.parse import urlencode

import conauth
import pytest
from conauth.web.i18n import FRENCH, FRENCH_PREFIXES, LANGUAGE_COOKIE, safe_language_return, translate
from fastapi.testclient import TestClient

from tests.oauth_helpers import ORIGIN, csrf_token, login_admin, pkce_pair, register_client
from tests.test_totp import _enroll

PACKAGE = Path(conauth.__file__).resolve().parent
TEMPLATES = sorted((PACKAGE / "web" / "templates").glob("*.html"))
FR = {"Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8"}


def _switch(client: TestClient, language: str, return_to: str = "/", **overrides):
    data = {"lang": language, "return_to": return_to, "csrf_token": csrf_token(client), **overrides}
    return client.post("/language", data=data, headers=ORIGIN, follow_redirects=False)


def _authorize_url(client: TestClient) -> str:
    client_id = register_client(client)["client_id"]
    _verifier, challenge = pkce_pair()
    query = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": "http://127.0.0.1:9876/callback",
        "state": "a b&c",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "scope": "mcp:tools",
        "resource": "http://testserver/mcp/demo",
    }
    return f"/authorize?{urlencode(query)}"


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("", "en"),
        ("fr", "fr"),
        ("fr-CA,fr;q=0.9,en;q=0.8", "fr"),
        ("en-US,en;q=0.9,fr;q=0.8", "en"),
        ("en;q=0.4,fr;q=0.7", "fr"),
        ("de-DE,fr;q=0.5", "fr"),
        ("de-DE,*;q=0.5", "en"),
        ("fr;q=0", "en"),
        ("fr;q=bad", "en"),
    ],
)
def test_browser_language_is_the_default(client: TestClient, header: str, expected: str) -> None:
    page = client.get("/", headers={"Accept-Language": header})
    assert f'<html lang="{expected}">' in page.text


def test_choice_overrides_browser_language(client: TestClient) -> None:
    assert "Administration" in client.get("/", headers=FR).text
    changed = _switch(client, "en", "/admin")
    assert changed.status_code == 303
    assert changed.headers["location"] == "/admin"
    assert "HttpOnly" in changed.headers["set-cookie"]
    page = client.get("/admin", headers=FR)
    assert '<html lang="en">' in page.text
    assert "Admin password" in page.text


def test_language_change_requires_csrf_origin_and_known_language(client: TestClient) -> None:
    client.get("/")
    _switch(client, "fr", csrf_token="wrong")
    _switch(client, "de")
    client.post(
        "/language",
        data={"lang": "fr", "csrf_token": csrf_token(client)},
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert LANGUAGE_COOKIE not in client.cookies


@pytest.mark.parametrize(
    "value",
    ["", "https://evil.example/", "//evil.example", "/\\evil.example", "/logout", "/admin/../x", "/authorize/x"],
)
def test_language_return_rejects_other_targets(value: str) -> None:
    assert safe_language_return(value) == "/"


def test_login_page_keeps_authorize_request(client: TestClient) -> None:
    url = _authorize_url(client)
    page = client.get(url, headers=FR)
    assert "Mot de passe administrateur" in page.text
    return_to = re.search(r'name="return_to" value="([^"]+)"', page.text)
    assert return_to
    assert html.unescape(return_to.group(1)) == url
    assert _switch(client, "en", url).headers["location"] == url


def test_failed_login_is_translated_and_keeps_next(client: TestClient) -> None:
    url = _authorize_url(client)
    client.get(url)
    failed = client.post(
        "/login",
        data={"password": "wrong", "next": url, "csrf_token": csrf_token(client)},
        headers={**ORIGIN, **FR},
    )
    assert failed.status_code == 401
    assert "Mot de passe incorrect" in failed.text
    return_to = re.search(r'name="return_to" value="([^"]+)"', failed.text)
    assert return_to
    assert html.unescape(return_to.group(1)) == url


def test_consent_and_dashboard_in_french(client: TestClient) -> None:
    url = _authorize_url(client)
    login_admin(client)
    consent = client.get(url, headers=FR)
    assert "Client non vérifié" in consent.text
    assert 'value="approve">Approuver<' in consent.text
    dashboard = client.get("/admin", headers=FR)
    assert "Journal d’audit" in dashboard.text
    assert "en marche" in dashboard.text


def test_client_name_is_not_a_format_string_and_stays_escaped(client: TestClient) -> None:
    assert translate("fr", "Authorize {name}", name="{0} <b>") == "Autoriser {0} <b>"
    page = client.app.state.templates.env.get_template("consent.html").render(
        t=lambda text, **values: translate("fr", text, **values),
        client={"client_name": "<b>"},
        params={},
        languages={},
        title="Authorize application",
    )
    assert "Autoriser &lt;b&gt;" in page


def test_authorization_error_in_french(client: TestClient) -> None:
    page = client.get("/authorize?response_type=token", headers=FR)
    assert page.status_code == 400
    assert "Erreur d’autorisation" in page.text
    assert "response_type doit valoir code" in page.text


def test_recovery_codes_page_has_no_language_switch(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    pages = []
    post = client.post

    def record(url, *args, **kwargs):
        response = post(url, *args, **kwargs)
        pages.append((url, response.text))
        return response

    monkeypatch.setattr(client, "post", record)
    _enroll(client)
    by_url = dict(pages)
    assert 'name="return_to" value="/admin/totp"' in by_url["/admin/totp/start"]
    assert 'action="/language"' not in by_url["/admin/totp/confirm"]


def _template_strings() -> set[str]:
    found: set[str] = set()
    for path in TEMPLATES:
        for match in re.finditer(r"""\bt\((?:"([^"]+)"|'([^']+)')""", path.read_text(encoding="utf-8")):
            found.add(match.group(1) or match.group(2))
    return found


def _message_strings() -> set[str]:
    """Collect literals that Python code hands to the templates."""
    found: set[str] = set()

    def literals(node: ast.AST | None) -> None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value:
            found.add(node.value)
        elif isinstance(node, ast.JoinedStr):
            literals(node.values[0])
        elif isinstance(node, ast.IfExp):
            literals(node.body)
            literals(node.orelse)
        elif isinstance(node, ast.BoolOp):
            for value in node.values:
                literals(value)

    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", "")
                if name == "CimdError":
                    literals(node.args[0])
                elif name in {"_login_page", "_totp_page", "_enroll_page", "_authorize_error"}:
                    for argument in node.args[1:]:
                        literals(argument)
                for keyword in node.keywords:
                    if name == "_admin_dashboard" and keyword.arg == "error":
                        literals(keyword.value)
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values, strict=True):
                    if isinstance(key, ast.Constant) and key.value in {"title", "error", "message"}:
                        if path.name in {"admin.py", "app.py"} or path.parts[-2:] == ("oauth", "routes.py"):
                            literals(value)
            elif isinstance(node, ast.Assign):
                target = node.targets[0]
                attribute = getattr(target, "attr", "")
                if attribute == "last_error" or (attribute == "status" and path.parent.name == "mcp"):
                    literals(node.value)
                elif getattr(target, "id", "") == "error":
                    literals(node.value)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name in {
                "_check_authorize_params",
                "_authorize_client",
            }:
                for item in ast.walk(node):
                    if isinstance(item, ast.Return):
                        literals(item.value.elts[1] if isinstance(item.value, ast.Tuple) else item.value)
    return found


# The product name, and error codes returned as JSON or in redirects.
UNTRANSLATED = {"ConAuth", "access_denied", "not_found", "unknown_resource"}


def test_every_visible_string_has_a_french_entry() -> None:
    template_strings = _template_strings()
    messages = _message_strings()
    assert len(template_strings) > 60
    assert {"Invalid password", "unknown client_id", "CIMD fetch failed", "process exited"} <= messages
    known = set(FRENCH) | set(FRENCH_PREFIXES) | UNTRANSLATED
    assert (template_strings | messages) - known == set()


def test_translations_keep_placeholders() -> None:
    def fields(text: str) -> set[str]:
        return {name for _, name, _, _ in Formatter().parse(text) if name}

    for source, target in FRENCH.items():
        assert target.strip(), source
        assert fields(source) == fields(target), source


def test_templates_have_no_hardcoded_text() -> None:
    for path in TEMPLATES:
        text = re.sub(r"\{#.*?#\}|\{%.*?%\}|\{\{.*?\}\}", "", path.read_text(encoding="utf-8"), flags=re.S)
        words = {part.strip() for part in re.findall(r">([^<>]+)<", text)}
        assert {word for word in words if re.search(r"[A-Za-z]{3}", word)} <= {"ConAuth", "· ConAuth"}, path.name
