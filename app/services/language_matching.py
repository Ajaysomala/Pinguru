"""Multilingual keyword matching for Indian creator-commerce comments.

Extends the original Hinglish matcher to Telugu, Tamil, Kannada, Malayalam
and Hindi/Hinglish, in both native script and Roman transliteration.

Design goals:
- Deterministic and dependency-free: plain dictionaries + Unicode ranges,
  no external APIs or NLP libraries, so it is fully unit-testable and runs
  anywhere the backend runs.
- Intent based: a rule keyword such as "LINK" or "price" maps to a commerce
  intent, and a comment matches when it expresses that intent in any
  supported language (e.g. "link pampu", "vilai evlo", "bhai link bhejo").
- Conservative: unrelated comments ("nice video bro") must not match.
"""

from __future__ import annotations

import re
import unicodedata

# ── Language detection ────────────────────────────────────────────────────────

# Unicode block ranges for the supported Indic scripts.
_SCRIPT_RANGES: dict[str, tuple[int, int]] = {
    "te": (0x0C00, 0x0C7F),  # Telugu
    "ta": (0x0B80, 0x0BFF),  # Tamil
    "kn": (0x0C80, 0x0CFF),  # Kannada
    "ml": (0x0D00, 0x0D7F),  # Malayalam
    "hi": (0x0900, 0x097F),  # Devanagari (Hindi)
}

SUPPORTED_LANGUAGES = ("te", "ta", "kn", "ml", "hi", "hinglish", "en")

# Roman-script marker words that signal Hinglish rather than plain English.
_HINGLISH_MARKERS = {
    "bhai", "bhejo", "chahiye", "kitna", "kitne", "kaise", "kya", "hai",
    "krna", "karna", "btao", "batao", "dena", "mujhe", "mera", "aapka",
    "wala", "wali", "karo", "dijiye", "milega", "hoga", "nahi", "haan",
}


def detect_language(text: str) -> str:
    """Return a language code for *text*.

    One of "te", "ta", "kn", "ml", "hi" (native script), "hinglish"
    (Roman Hindi), "en" (Roman English) or "unknown" (no letters).
    The dominant script wins; native script wins ties over Latin so a
    mixed comment like "link లింక్ పంపు" is reported as Telugu.
    """
    if not text:
        return "unknown"

    counts: dict[str, int] = {code: 0 for code in _SCRIPT_RANGES}
    latin = 0
    for char in text:
        code_point = ord(char)
        for code, (start, end) in _SCRIPT_RANGES.items():
            if start <= code_point <= end:
                counts[code] += 1
                break
        else:
            if char.isascii() and char.isalpha():
                latin += 1

    best_native = max(counts, key=lambda code: counts[code])
    if counts[best_native] > 0 and counts[best_native] >= latin:
        return best_native
    if latin == 0:
        return "unknown"

    tokens = set(normalize_text(text).split())
    if tokens & _HINGLISH_MARKERS:
        return "hinglish"
    return "en"


# ── Normalization ─────────────────────────────────────────────────────────────

# Common Roman transliteration / slang variants folded to one canonical token.
_TOKEN_VARIANTS = {
    "plz": "please",
    "pls": "please",
    "plzz": "please",
    "lnk": "link",
    "bhejoo": "bhejo",
    "bejo": "bhejo",
    "bhejdo": "bhejo",
    "bhej": "bhejo",
    "chahie": "chahiye",
    "chaiye": "chahiye",
    "chaahiye": "chahiye",
    "krdo": "kardo",
    "kardo": "kardo",
    "krna": "karna",
    "btado": "batao",
    "btao": "batao",
    "bataado": "batao",
    "kitnaa": "kitna",
    "enthaa": "entha",
    "evloo": "evlo",
    "eshtuu": "eshtu",
    "ethraa": "ethra",
    "pampuu": "pampu",
    "anuppuu": "anuppu",
    "kalisuu": "kalisu",
    "ayakkuu": "ayakku",
    "watsapp": "whatsapp",
    "whatsap": "whatsapp",
    "whtsapp": "whatsapp",
    "numbr": "number",
    "nmbr": "number",
    "phn": "phone",
    "mob": "mobile",
    "prize": "price",
    "prise": "price",
}

_REPEATED_LATIN = re.compile(r"([a-z])\1{2,}")


def normalize_text(value: str) -> str:
    """Normalize a comment/keyword for matching.

    Lowercases, strips punctuation and emoji (keeping Unicode letters,
    marks and digits so native scripts survive), collapses stretched
    Latin letters ("linkkk" -> "link") and folds common transliteration
    variants to a canonical token.
    """
    if not value:
        return ""
    text = unicodedata.normalize("NFC", str(value)).lower()
    kept = [
        char if (char.isalnum() or unicodedata.category(char).startswith("M")) else " "
        for char in text
    ]
    text = "".join(kept)
    text = _REPEATED_LATIN.sub(r"\1", text)
    tokens = [_TOKEN_VARIANTS.get(token, token) for token in text.split()]
    return " ".join(tokens).strip()


# ── Intent dictionaries ───────────────────────────────────────────────────────
#
# Each intent maps to phrases/tokens across languages. Entries are written
# pre-normalization; they are normalized once at import time below.

INTENT_SYNONYMS: dict[str, list[str]] = {
    "link": [
        # English
        "link", "send link", "link please", "share link", "url",
        # Hinglish / Hindi Roman
        "link bhejo", "bhai link", "link do", "link dena", "link de",
        "link chahiye", "link bhej do", "link send karo",
        # Hindi native
        "लिंक", "लिंक भेजो", "लिंक चाहिए",
        # Telugu Roman + native
        "link pampu", "link pampandi", "link ivvu", "link kavali",
        "link pettandi", "లింక్", "లింక్ పంపు", "లింక్ కావాలి",
        # Tamil Roman + native
        "link anuppu", "link anuppunga", "link venum", "link thanga",
        "லிங்க்", "லிங்க் அனுப்பு", "லிங்க் வேணும்",
        # Kannada Roman + native
        "link kalisu", "link kalsi", "link beku", "link kodi",
        "ಲಿಂಕ್", "ಲಿಂಕ್ ಕಳಿಸು", "ಲಿಂಕ್ ಬೇಕು",
        # Malayalam Roman + native
        "link ayakku", "link ayakkamo", "link venam", "link tharamo",
        "ലിങ്ക്", "ലിങ്ക് അയക്കൂ", "ലിങ്ക് വേണം",
    ],
    "price": [
        "price", "pricing", "cost", "rate", "how much", "mrp",
        # Hinglish
        "kitna hai", "kitne ka", "price btao", "rate kya hai",
        "cost kya hai", "daam", "kimat", "keemat",
        "कीमत", "कितना है", "दाम",
        # Telugu
        "rate entha", "dhara entha", "entha", "price entha",
        "ధర", "ఎంత", "రేటు ఎంత",
        # Tamil
        "vilai evlo", "evlo", "rate evlo", "price evlo",
        "விலை", "எவ்வளவு", "விலை எவ்வளவு",
        # Kannada
        "bele eshtu", "eshtu", "rate eshtu", "price eshtu",
        "ಬೆಲೆ", "ಎಷ್ಟು", "ಬೆಲೆ ಎಷ್ಟು",
        # Malayalam
        "vila ethra", "ethra", "rate ethra", "price ethra",
        "വില", "എത്ര", "വില എത്ര",
    ],
    "buy": [
        "buy", "order", "purchase", "book now", "i want to buy",
        "kharidna", "order karna", "buy karna", "lena hai",
        "खरीदना", "ऑर्डर",
        "konali", "order cheyali", "konukovali", "teeskuntanu",
        "కొనాలి", "ఆర్డర్",
        "vaanga", "vanganum", "order pannanum",
        "வாங்க", "வாங்கணும்",
        "kharidi", "tegolbeku", "order madbeku",
        "ಖರೀದಿ", "ಆರ್ಡರ್",
        "vanganam", "order cheyyanam", "vaangaan",
        "വാങ്ങാൻ", "വാങ്ങണം", "ഓർഡർ",
    ],
    "details": [
        "details", "detail", "info", "information", "more info",
        "jankari", "details btao", "batao", "samjhao",
        "जानकारी", "विवरण",
        "vivaralu", "details cheppandi", "cheppandi", "vivaram",
        "వివరాలు", "చెప్పండి",
        "vivaram", "details sollunga", "sollunga", "theriyum",
        "விவரம்", "சொல்லுங்க",
        "vivara", "details heli", "heli", "tilisi",
        "ವಿವರ", "ಹೇಳಿ",
        "vivaram", "details parayu", "parayu", "ariyanam",
        "വിവരം", "പറയൂ",
    ],
    "contact": [
        "contact", "whatsapp", "whatsapp number", "phone number",
        "mobile number", "number do", "number bhejo", "call karo",
        "नंबर", "व्हाट्सएप",
        "number ivvandi", "whatsapp number ivvu", "phone number cheppandi",
        "నంబర్", "వాట్సాప్",
        "number thanga", "whatsapp number anuppu", "phone number sollunga",
        "நம்பர்", "வாட்ஸ்அப்",
        "number kodi", "whatsapp number kalisu", "phone number heli",
        "ನಂಬರ್", "ವಾಟ್ಸಾಪ್",
        "number tharamo", "whatsapp number ayakku", "phone number parayu",
        "നമ്പർ", "വാട്സ്ആപ്പ്",
    ],
    "location": [
        "location", "address", "where", "shop where",
        "kahan hai", "kaha hai", "address btao",
        "कहाँ", "पता",
        "ekkada", "address cheppandi", "shop ekkada",
        "ఎక్కడ", "చిరునామా",
        "enge", "address sollunga", "kadai enge",
        "எங்கே", "முகவரி",
        "elli", "address heli", "shop elli",
        "ಎಲ್ಲಿ", "ವಿಳಾಸ",
        "evide", "address parayu", "shop evide",
        "എവിടെ", "വിലാസം",
    ],
    "offer": [
        "offer", "discount", "sale", "coupon", "deal",
        "offer hai kya", "discount milega", "chhoot",
        "ऑफर", "छूट",
        "offer unda", "discount unda", "offer kavali",
        "ఆఫర్", "డిస్కౌంట్",
        "offer irukka", "discount irukka", "salugai",
        "சலுகை", "ஆஃபர்",
        "offer ideya", "discount ideya",
        "ಆಫರ್", "ರಿಯಾಯಿತಿ",
        "offer undo", "discount undo",
        "ഓഫർ", "കിഴിവ്",
    ],
    "course": [
        "course", "class", "classes", "training", "batch",
        "course details", "course join", "padhai",
        "कोर्स", "क्लास",
        "course vivaralu", "course cheppandi", "class details",
        "కోర్సు", "క్లాస్",
        "course vivaram", "class details", "padippu",
        "பாடநெறி", "கோர்ஸ்",
        "course vivara", "class details",
        "ಕೋರ್ಸ್", "ತರಗತಿ",
        "course vivaram", "class details", "padanam",
        "കോഴ്സ്", "ക്ലാസ്",
    ],
    "join": [
        "join", "joining", "enroll", "register", "admission",
        "join karna", "join kaise", "kaise join", "join chahiye",
        "जुड़ना", "शामिल",
        "join avvali", "join cheyali", "cherali", "join ela",
        "చేరాలి", "జాయిన్",
        "join pannanum", "sera", "join eppadi",
        "சேர", "ஜாயின்",
        "join agbeku", "serbeku", "join hege",
        "ಸೇರ", "ಜಾಯಿನ್",
        "join cheyyanam", "cheranam", "join engane",
        "ചേരാൻ", "ജോയിൻ",
    ],
}

# Keyword tokens a creator might put on a rule -> intent.
_KEYWORD_INTENTS: dict[str, str] = {
    "link": "link", "url": "link",
    "price": "price", "pricing": "price", "cost": "price", "rate": "price",
    "buy": "buy", "order": "buy", "purchase": "buy", "book": "buy",
    "details": "details", "detail": "details", "info": "details",
    "information": "details",
    "contact": "contact", "whatsapp": "contact", "phone": "contact",
    "number": "contact", "call": "contact",
    "location": "location", "address": "location", "where": "location",
    "offer": "offer", "discount": "offer", "sale": "offer",
    "coupon": "offer", "deal": "offer",
    "course": "course", "class": "course", "classes": "course",
    "training": "course", "batch": "course",
    "join": "join", "enroll": "join", "register": "join",
    "admission": "join",
}

# Normalized synonym phrases per intent, computed once.
_NORMALIZED_SYNONYMS: dict[str, list[str]] = {
    intent: sorted({normalize_text(phrase) for phrase in phrases if normalize_text(phrase)})
    for intent, phrases in INTENT_SYNONYMS.items()
}

# Reverse index: normalized synonym -> intent (so a rule keyword written in
# any supported language also resolves to its intent).
_SYNONYM_TO_INTENT: dict[str, str] = {}
for _intent, _phrases in _NORMALIZED_SYNONYMS.items():
    for _phrase in _phrases:
        _SYNONYM_TO_INTENT.setdefault(_phrase, _intent)


def intent_for_keyword(keyword: str) -> str | None:
    """Map a rule keyword to a commerce intent, if it has one."""
    normalized = normalize_text(keyword)
    if not normalized:
        return None
    if normalized in _SYNONYM_TO_INTENT:
        return _SYNONYM_TO_INTENT[normalized]
    for token in normalized.split():
        if token in _KEYWORD_INTENTS:
            return _KEYWORD_INTENTS[token]
        if token in _SYNONYM_TO_INTENT:
            return _SYNONYM_TO_INTENT[token]
    return None


def _phrase_matches(normalized_message: str, message_tokens: list[str], phrase: str) -> bool:
    if not phrase:
        return False
    if " " in phrase:
        return f" {phrase} " in f" {normalized_message} "
    # Single-token synonym: exact token, or a longer token starting with it
    # (covers inflections like "links", "bhejo" inside "bhejona" is NOT
    # matched on purpose to stay conservative for short tokens).
    if phrase in message_tokens:
        return True
    if len(phrase) >= 4:
        return any(token.startswith(phrase) for token in message_tokens)
    return False


def multilingual_keyword_match(message: str, keywords: list[str]) -> bool:
    """Return True if *message* matches any rule keyword, multilingually.

    A keyword matches when the normalized comment contains the keyword
    itself, or when the keyword maps to a commerce intent and the comment
    expresses that intent in Telugu, Tamil, Kannada, Malayalam,
    Hindi/Hinglish or English.
    """
    normalized_message = normalize_text(message)
    if not normalized_message or not keywords:
        return False
    message_tokens = normalized_message.split()

    for keyword in keywords:
        normalized_keyword = normalize_text(keyword)
        if not normalized_keyword:
            continue
        if _phrase_matches(normalized_message, message_tokens, normalized_keyword):
            return True
        intent = intent_for_keyword(keyword)
        if intent:
            for phrase in _NORMALIZED_SYNONYMS.get(intent, []):
                if _phrase_matches(normalized_message, message_tokens, phrase):
                    return True
    return False


def matched_keyword(message: str, keywords: list[str]) -> str:
    """Return the first rule keyword that matches *message*, else ""."""
    for keyword in keywords or []:
        if multilingual_keyword_match(message, [keyword]):
            return keyword
    return ""
