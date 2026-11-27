"""Language of dashboard, notifications and CLI output (English or German).

Texts are written bilingually at the call site: ``tr("Deutsch", "English")``. Log messages
and the MCP interface are always English.
"""

from __future__ import annotations

LANGUAGES = ("en", "de")
DEFAULT_KEY = "language_default"

_lang = "en"


def set_language(lang: str) -> None:
    global _lang
    _lang = lang if lang in LANGUAGES else "en"


def language() -> str:
    return _lang


def tr(de: str, en: str) -> str:
    """Returns the German or English variant, depending on the active language."""
    return de if _lang == "de" else en


def parse(value: str) -> str:
    """'de', 'DE', 'de_DE.UTF-8', 'de:en' -> 'de'. Empty -> ''. Unknown -> ValueError."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    code = value.split(":")[0].split("_")[0].split("-")[0].split(".")[0]
    if code not in LANGUAGES:
        raise ValueError(value)
    return code


def resolve(configured: str, state) -> str:
    """Sets the active language: LANGUAGE from the env wins. Without it, installations from before
    0.1.4 (German only) stay German, new installations start in English. The choice is stored."""
    lang = configured
    if not lang:
        lang = state.meta_get(DEFAULT_KEY) or ""
        if lang not in LANGUAGES:
            lang = "de" if state.meta_get("initialized") else "en"
            state.meta_set(DEFAULT_KEY, lang)
    set_language(lang)
    return lang
