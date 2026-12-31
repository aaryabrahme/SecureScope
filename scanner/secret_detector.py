import re
from typing import Any

from constants import (
    HIGH,
    HIGH_ENTROPY_SECRET,
    MIN_SECRET_ENTROPY,
    MIN_SECRET_LENGTH,
)
from scanner.entropy import calculate_entropy
from scanner.masking import MASKED_VALUE

_LEADING_TRIM = "\"'(),;[]{}<>"
_TRAILING_TRIM = "\"'(),;[]{}<>." + ":"

_URL_RE = re.compile(
    r"^(?:https?|ftp|ftps|ws|wss|file|mailto)://|^(?:www\.)[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    re.IGNORECASE,
)
_WIN_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]|^\\\\[^\\]+\\")
_POSIX_OR_REL_PREFIX_RE = re.compile(r"^(?:/|\./|\.\./|~/)")
_RELATIVE_PATH_RE = re.compile(
    r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+){2,}$"
    r"|^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.[A-Za-z0-9]{1,10}$"
)
_SEPARATED_ALPHA_RE = re.compile(r"^[A-Za-z]+(?:[_-][A-Za-z]+)+$")
_CAMEL_CASE_RE = re.compile(r"^(?:[a-z]{2,}|[A-Z][a-z]{2,})(?:[A-Z][a-z]{2,})+$")


def _clean_token(token: str) -> str:
    return token.strip().lstrip(_LEADING_TRIM).rstrip(_TRAILING_TRIM)


def _is_url_or_path(token: str) -> bool:
    if _URL_RE.search(token):
        return True
    if _WIN_PATH_RE.search(token) or "\\" in token:
        return True
    if _POSIX_OR_REL_PREFIX_RE.search(token):
        return True
    # Avoid filtering standard base64 tokens that happen to contain '/' alongside '+' or '='
    if "/" in token and not any(ch in token for ch in "+="):
        if _RELATIVE_PATH_RE.match(token):
            return True
    return False


def _is_word_or_identifier(token: str) -> bool:
    if token.isalpha() and (token.islower() or token.isupper() or token.istitle()):
        return True
    if _SEPARATED_ALPHA_RE.match(token):
        return True
    if _CAMEL_CASE_RE.match(token):
        return True
    return False


def detect_high_entropy_strings(
    text: str,
) -> list[dict[str, Any]]:
    """
    Detect potential secrets based on Shannon entropy.

    Strings that are sufficiently long and highly random
    (excluding normal words, identifiers, URLs, and file paths)
    are flagged with masked values as possible API keys, tokens,
    or passwords.

    Returns:
        List of entropy-based findings with masked values.
    """

    findings: list[dict[str, Any]] = []

    for word in text.split():

        clean_word = _clean_token(word)

        if not clean_word:
            continue

        if len(clean_word) < MIN_SECRET_LENGTH:
            continue

        if _is_url_or_path(clean_word) or _is_word_or_identifier(clean_word):
            continue

        entropy = calculate_entropy(clean_word)

        if entropy >= MIN_SECRET_ENTROPY:

            findings.append(
                {
                    "type": HIGH_ENTROPY_SECRET,
                    "value": MASKED_VALUE,
                    "entropy": round(entropy, 2),
                    "reason": (
                        "String contains high randomness and "
                        "may represent a secret token"
                    ),
                    "risk": HIGH,
                }
            )

    return findings
