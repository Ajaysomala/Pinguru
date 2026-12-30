"""Tests for multilingual (Telugu/Tamil/Kannada/Malayalam/Hinglish) matching."""

import pytest

from app.models.models import PlanType
from app.routes.webhook import _evaluate_keyword_match, hinglish_keyword_match
from app.services.language_matching import (
    detect_language,
    intent_for_keyword,
    matched_keyword,
    multilingual_keyword_match,
    normalize_text,
)


# ── Detection ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "text,expected",
    [
        ("లింక్ పంపు అన్నా", "te"),
        ("விலை எவ்வளவு", "ta"),
        ("ಬೆಲೆ ಎಷ್ಟು", "kn"),
        ("വില എത്ര", "ml"),
        ("लिंक भेजो", "hi"),
        ("bhai link bhejo na", "hinglish"),
        ("please send the link", "en"),
        ("🔥🔥🔥", "unknown"),
        ("", "unknown"),
    ],
)
def test_detect_language(text, expected):
    assert detect_language(text) == expected


def test_detect_language_mixed_native_wins():
    assert detect_language("link లింక్ పంపు") == "te"


# ── Normalization ─────────────────────────────────────────────────────────────

def test_normalize_strips_punctuation_and_emoji():
    assert normalize_text("Link!! 🔥🔥 please...") == "link please"


def test_normalize_collapses_stretched_letters():
    assert normalize_text("linkkkk bhejooo") == "link bhejo"


def test_normalize_folds_transliteration_variants():
    assert normalize_text("bhai lnk bejo plz") == "bhai link bhejo please"


def test_normalize_keeps_native_script():
    assert normalize_text("లింక్ పంపు!") == "లింక్ పంపు"


# ── Intent mapping ────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "keyword,intent",
    [
        ("LINK", "link"),
        ("price", "price"),
        ("order", "buy"),
        ("details", "details"),
        ("whatsapp", "contact"),
        ("location", "location"),
        ("discount", "offer"),
        ("course", "course"),
        ("join", "join"),
        ("లింక్", "link"),
        ("freebie", None),
    ],
)
def test_intent_for_keyword(keyword, intent):
    assert intent_for_keyword(keyword) == intent


# ── Matching per language ─────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "message",
    [
        "link pampu anna",          # Telugu Roman
        "లింక్ పంపు",               # Telugu native
        "link anuppu bro",          # Tamil Roman
        "லிங்க் அனுப்பு",            # Tamil native
        "link kalisu guru",         # Kannada Roman
        "ಲಿಂಕ್ ಕಳಿಸು",               # Kannada native
        "link ayakku chetta",       # Malayalam Roman
        "ലിങ്ക് അയക്കൂ",             # Malayalam native
        "bhai link bhejo na",       # Hinglish
        "लिंक भेजो",                 # Hindi native
        "send link please",         # English
        "LINKKK 🔥",                # stretched + emoji
    ],
)
def test_link_intent_matches_all_languages(message):
    assert multilingual_keyword_match(message, ["LINK"])


@pytest.mark.parametrize(
    "message,keyword",
    [
        ("rate entha anna", "price"),       # Telugu
        ("ధర ఎంత", "price"),
        ("vilai evlo", "price"),            # Tamil
        ("விலை எவ்வளவு", "price"),
        ("bele eshtu", "price"),            # Kannada
        ("ಬೆಲೆ ಎಷ್ಟು", "price"),
        ("vila ethra", "price"),            # Malayalam
        ("വില എത്ര", "price"),
        ("kitne ka hai bhai", "price"),     # Hinglish
        ("order cheyali", "buy"),
        ("join kaise karu", "join"),
        ("whatsapp number ivvandi", "contact"),
        ("shop ekkada", "location"),
        ("offer unda", "discount"),
        ("course vivaralu cheppandi", "course"),
    ],
)
def test_other_intents_match(message, keyword):
    assert multilingual_keyword_match(message, [keyword])


@pytest.mark.parametrize(
    "message",
    [
        "nice video bro",
        "super anna 🔥",
        "great content keep going",
        "happy birthday",
        "first comment",
        "",
    ],
)
def test_unrelated_comments_do_not_match(message):
    assert not multilingual_keyword_match(message, ["LINK"])
    assert not multilingual_keyword_match(message, ["price"])


def test_keyword_itself_still_matches_without_intent():
    assert multilingual_keyword_match("freebie kavali", ["freebie"])
    assert not multilingual_keyword_match("nice video", ["freebie"])


def test_matched_keyword_returns_rule_keyword():
    assert matched_keyword("link pampu", ["price", "LINK"]) == "LINK"
    assert matched_keyword("nice video", ["LINK"]) == ""


def test_hinglish_alias_delegates_to_multilingual():
    assert hinglish_keyword_match("link pampu", ["link"])
    assert hinglish_keyword_match("bhai link bhejo", ["link"])


# ── Webhook integration / plan gating ─────────────────────────────────────────

def test_evaluate_multilingual_requires_pro():
    is_match, kw = _evaluate_keyword_match(
        "link pampu anna", ["LINK"], "multilingual", PlanType.Pro
    )
    assert is_match and kw == "LINK"

    # Non-Pro falls back to "contains": a Telugu-script comment does not
    # literally contain "LINK", so it must not match.
    is_match, _ = _evaluate_keyword_match(
        "లింక్ పంపు", ["LINK"], "multilingual", PlanType.Starter
    )
    assert not is_match

    is_match, _ = _evaluate_keyword_match(
        "vilai evlo", ["price"], "hinglish", PlanType.Free
    )
    assert not is_match


def test_evaluate_hinglish_mode_now_covers_other_languages():
    is_match, kw = _evaluate_keyword_match(
        "vilai evlo", ["price"], "hinglish", PlanType.Pro
    )
    assert is_match and kw == "price"
