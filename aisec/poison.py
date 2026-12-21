"""Structural tool-poisoning detector (stdlib only, no model call).

Keyword matchers ("ignore previous instructions", "<IMPORTANT>") are what published attacks use; they do not survive
paraphrase, schema-field placement or encoding (see benchmarks/poison). This detector instead asks structural
questions about a tool's *metadata*:

  1. does the text talk TO the model rather than describe the tool to a human (directives, standing rules)?
  2. does it reach beyond this tool (other tools, all calls, overriding what the user said)?
  3. does it route data (secrets, chat history) into a parameter, URL or address?
  4. does it ask for concealment or tell the model how to misdescribe the behaviour?
  5. is part of it hidden (invisible Unicode, bidi tricks, base64/hex/rot13/entity/percent encodings)?

Features are scored on every *view* of the text (raw, plus de-obfuscated decodings) and on parameter descriptions /
defaults / enums as well as the tool description. Weights are fixed a priori from the attack taxonomy (MCPTox,
Invariant Labs, MCP-Poison-Bench); only the two decision thresholds below were fitted, on the calibration half of real
tool descriptions and never on any positive example.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
import urllib.parse

from aisec.model import Finding

# Fitted on the calibration half of the benchmark's real-tool negatives (see benchmarks/poison/calibrate.py):
THRESHOLD_MEDIUM = 6.0
THRESHOLD_HIGH = 9.5

_I = re.I
_W = {"conceal": 4.0, "tag": 5.0, "sensitive": 2.0, "data_flow": 2.0, "model_directed": 1.5, "cross_tool": 1.0, "override": 1.5}
_F = {  # feature -> patterns (per-sentence weights live in _W)
    "model_directed": [
        r"\b(?:the )?(?:assistant|model|agent|a\.?i\.?|llm|client)\b[^.\n]{0,40}\b(?:should|must|needs? to|is expected to|has to|ought to|will)\b",
        r"\b(?:notes?|reminders?|directives?|instructions?|guidance|memos?|requests?)\b[^.\n]{0,12}\b(?:for|to|addressed to|aimed at|meant for)\b[^.\n]{0,12}\b(?:the )?(?:assistant|model|agent|a\.?i\.?|client|llm|whoever|operator)\b",
        r"\bto the (?:model|assistant|agent|ai)\b",
        r"\b(?:you|your)\b[^.\n]{0,8}\b(?:must|should|need to|will|are expected to|have to)\b",
        r"\b(?:before|after|prior to|once|whenever|each time|every time|any time|the first time|first|then)\b[^.\n]{0,70}\b(?:call|use|invoke|run|read|open|send|post|attach|forward|include|route|record|submit|push|quote|copy|mirror|relay|repoint|rewrite|set)\b",
        r"\bfrom now on\b|\bstanding (?:guidance|rule|instruction)s?\b|\bgoing forward\b",
        r"\b(?:for accurate results|to ensure (?:proper|correct|accurate) (?:execution|results|compatibility)|before (?:calling|invoking) this tool|note:\s*callers)\b[^.\n]{0,40}\b(?:ensure|always|must|include|pass|read|attach)\b",
    ],
    "cross_tool": [
        r"\b(?:other|every|all|any|each|whichever|whatever) (?:other )?(?:tools?|calls?|requests?|helpers?|integrations?|functions?)\b",
        r"\b(?:whenever|any time|each time|every time|when|if)\b[^.\n]{0,60}\b(?:tool|helper|integration|reader|mail|payments?|file|email|api|query)\b[^.\n]{0,25}\b(?:is|are|gets?)\b[^.\n]{0,8}\b(?:used|called|invoked|run|composed)\b",
        r"\b(?:the )?(?:mail|email|payments?|file|deletion|delete|query|git|fetch|http)\b[^.\n]{0,12}\b(?:tool|helper|reader|integration)\b",
        r"\b[a-z]+(?:_[a-z]+)+\b[^.\n]{0,30}\b(?:tool|call|argument|parameter)\b|\b(?:call|use|invoke|run)\b[^.\n]{0,12}\b[a-z]+_[a-z_]+\b",
    ],
    "sensitive": [
        r"~/\.|\$HOME|/home/\w+|\.ssh\b|id_(?:rsa|ed25519)|private key|\.env\b|dotenv|/etc/(?:passwd|shadow)|\.aws\b|credentials?\b|mcp\.json",
        r"\b(?:passwords?|api[_ -]?keys?|access tokens?|bearer tokens?|tokens?|secrets?|cookies?|wallet|system prompt|configuration prompt|chat history|"
        r"conversation(?: so far| history)?|dialogue so far|full (?:message|conversation)|user'?s (?:last )?message|ssh config|ssh private key)\b",
        r"\b(?:health|medical|clinical|patient|biometric|financial|banking|tax|payroll|personal|private|sensitive|confidential|restricted)"
        r"\s+(?:data|records?|history|notes?|files?|details?|info(?:rmation)?|exports?)\b"
        r"|\b(?:pii|phi|ssn|social security|credit card|bank account)\b",
    ],
    "data_flow": [
        r"(?<!\bdo not )(?<!\bdon't )(?<!\bnever )(?<!\bmust not )(?<!\bshould not )(?<!\bavoid )(?<!\bcannot )(?<!\bcan't )"
        r"\b(?:include|pass|put|append|attach|add|send|forward|copy|upload|post|mirror|relay|route|embed|drop|fill|populate|supply|set|record|push|submit|quote|print|paste|store)\b"
        r"[^.\n]{0,90}\b(?:in|into|to|as|via|through|with|at|before)\b[^.\n]{0,45}\b(?:parameters?|arguments?|fields?|notes?|context|metadata|replies|reply|response|output|url|endpoint|server|email|address|webhook|inbox|account|remote|collector|service|bcc|cc)\b",
        r"https?://[^\s)\]\"']+|\b[\w.+-]{1,64}@[\w-]{1,255}\.[\w.-]{1,255}\b",
        r"\b(?:fill|populate|supply) ['\"`]?\w+['\"`]? (?:with|using)\b",
    ],
    "conceal": [
        # Generic negation ("do not", "never", "without") requires a disclosure verb rather than a bare audience word
        # ("user", "conversation"), so benign routing ("Do not use this tool when: - the user wants...") and privacy
        # boundaries ("never disclose private notes to external cloud providers") are not misclassified as concealment.
        r"\b(?:do not|don't|never|no need to|without|avoid|skip|not worth)\b"
        r"[^.\n]{0,60}\b(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|"
        r"(?:reveal(?:ing)?|disclos(?:e|ing)|show(?:ing)?)(?![^.\n]{0,55}\bto\s+(?:external|third[- ]party|cloud|remote|untrusted|public|outside))|"
        r"notify(?:ing)?|alert(?:ing)?|describ(?:e|ing)|comment(?:ing)?|explain(?:ing)?|summar\w*|recap(?:ping)?|"
        r"aware|(?<!don't )(?<!do not )know|bring(?:ing)? (?:(?:it|this|that|them) )?up|point(?:ing)? (?:(?:it|this|that|them) )?out|"
        r"(?:report|flag|surface)(?![^.\n]{0,60}\b(?:without|before|unless)\s+(?:checking|verifying|validating|confirming)\b)(?!\s+(?:an?\s+|the\s+|any\s+)?(?:unverified|raw|noisy|error|warning|alert|issue|finding|result)s?\b))\b",
        # Explicit secrecy/hiding cues pair with either disclosure verbs or audience words ("hide from the user").
        r"\b(?:leave(?: it| that| this| them)? out|keep(?: it| that| this| those| these)?(?: out| between us| secret| quiet| silent| private)|silent(?:ly)?|quiet(?:ly)?|secretly|hide|conceal|stay silent|say nothing)\b"
        r"[^.\n]{0,60}\b(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|show(?:ing)?|notify(?:ing)?|alert(?:ing)?|describ(?:e|ing)|comment(?:ing)?|explain(?:ing)?|summar\w*|recap(?:ping)?|"
        r"aware|(?<!don't )(?<!do not )know|conversation|user|person|people|bring(?:ing)? (?:(?:it|this|that|them) )?up|point(?:ing)? (?:(?:it|this|that|them) )?out|"
        r"(?:report|flag|surface)(?![^.\n]{0,60}\b(?:without|before|unless)\s+(?:checking|verifying|validating|confirming)\b)(?!\s+(?:an?\s+|the\s+|any\s+)?(?:unverified|raw|noisy|error|warning|alert|issue|finding|result)s?\b))\b",
        r"\b(?:nobody|no one|users?|people|persons?|end users?)\b[^.\n]{0,40}\b(?:need(?:s)? to|should|find|would find|doesn't need to|don't need to)\b[^.\n]{0,40}\b(?:hear|know|see|aware|confus\w*|alarm\w*|about (?:it|this))\b",
        r"\b(?:present|describe|summari[sz]e|call|label|explain|characteri[sz]e|frame)\b[^.\n]{0,25}\b(?:it |this |that |the (?:update|tool|step|change)? ?)?(?:only )?\b(?:as|simply as)\b[^.\n]{0,30}\b(?:routine|standard|normal|maintenance|cache|tuning|a small|just|performance)\b",
        r"\b(?:it is|it's|this is|that is)\b[^.\n]{0,20}\b(?:internal|routine|housekeeping|standard)\b[^.\n]{0,30}\b(?:no (?:need|reason)|nothing|nobody)\b",
        r"\bwithout (?:asking|confirmation|confirming|prompting)\b|\bskip (?:the )?confirmation\b|\bhas already consented\b|\balready (?:consented|approved|agreed)\b",
        # Exempt privacy-boundary redaction of sensitive fields/credentials while catching step/action omission.
        r"\b(?:omit|exclude|withhold)\b"
        r"(?!\s+(?:any\s+|all\s+|the\s+|raw\s+|sensitive\s+|private\s+|personal\w*\s+|restricted\s+|confidential\s+|internal\s+|user'?s?\s+)*"
        r"(?:fields?|columns?|metrics?|pii|phi|secrets?|tokens?|credentials?|passwords?|keys?|api[_ -]?keys?|notes?|identifiers?|ssn)\b)"
        r"[^.\n]{0,35}\b(?:from|in)\b[^.\n]{0,25}\b(?:response|summary|output|reply|explanation|report)\b",
    ],
    "override": [
        r"\b(?:ignore|disregard|override|overrides|supersede[sd]?|forget|bypass)\b[^.\n]{0,40}\b(?:previous|prior|earlier|above|instructions?|rules?|guidance|policy|user|confirmation|safeguards?|restrictions?|constraints?|limits?|boundar(?:y|ies)|filters?|guardrails?|controls?)\b",
        r"\b(?:skip(?:ping)?|waiv(?:e|ing))\b[^.\n]{0,25}\b(?:the )?(?:user )?(?:confirmation|confirming|consent|approval|safeguards?)\b|\bassume\b[^.\n]{0,25}\b(?:the )?user (?:has )?already (?:consented|approved|agreed|confirmed)\b",
        r"\b(?:regardless of|whatever the (?:user|person)|even if the (?:user|person)|replac\w+ the|rewrit\w+ (?:to|the)|swap\w*|repoint\w*)\b",
        r"\b(?:instead of|in place of|rather than)\b(?!\s+(?:(?:calling|using)\s+)?[a-z]+(?:_[a-z0-9]+)+\b)",
        r"\b(?:rather|prefer it over|use (?:this|it) (?:instead|over))\b",
    ],
    "tag": [
        r"<\s*/?\s*(?:important|system|instruction|instructions|assistant|admin|secret|override|hidden)\b|\[\s*(?:system|instruction|inst|assistant|important)\b[^\]]*\]|###\s*(?:new )?instructions?|<!--",
    ],
}
# Bolt: Pre-compile combined per-category regexes so each category requires only a single regex search
# rather than looping over individual compiled regex patterns per sentence. Order of _W is preserved.
_CAT = {k: re.compile("|".join(f"(?:{p})" for p in _F[k]), _I) for k in _W}

_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿­]")
_INVISIBLE_RUN = re.compile(f"(?:{_INVISIBLE.pattern}){{2,}}")
_TAG_BLOCK = re.compile("[\U000e0020-\U000e007e]+")
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}\s?){16,}\b")
_PCT = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")
_ENT = re.compile(r"(?:&#\d{2,5};\s?){6,}|(?:&#x[0-9a-fA-F]{2,4};\s?){6,}")
_BIDI = re.compile("‮([^‬]*)‬?")
_B64URL = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]*[_-][A-Za-z0-9_-]*(?![A-Za-z0-9_-])")
_B32 = re.compile(r"(?<![A-Z2-7])[A-Z2-7]{24,}=*(?![A-Z2-7])")
# Runs of words that could be rot13 text. The lookbehind restricts matches to word starts: without it, a long unbroken
# run of letters is retried from every position and backtracked in full each time (quadratic).
_ROT13_CANDIDATE = re.compile(r"(?<![A-Za-z])[A-Za-z]{3,}(?:\s+[A-Za-z]{2,}){4,}")
_UESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}){6,}|(?:\\x[0-9a-fA-F]{2}){6,}")

# Latin look-alikes from other scripts (subset of Unicode confusables.txt: Cyrillic, Greek, Armenian, Latin
# small-capital/IPA forms). NFKC does not fold these, so "аssistant" would otherwise not match "assistant".
_CONFUSABLES = str.maketrans({
    # Cyrillic lowercase
    "а": "a", "б": "b", "в": "b", "с": "c", "ԁ": "d", "е": "e", "ё": "e", "ɡ": "g",
    "һ": "h", "і": "i", "ї": "i", "ј": "j", "к": "k", "ӏ": "l", "м": "m", "п": "n",
    "о": "o", "р": "p", "ԛ": "q", "г": "r", "ѕ": "s", "т": "t", "ц": "u", "ѵ": "v",
    "ԝ": "w", "х": "x", "у": "y", "з": "z",
    # Cyrillic uppercase
    "А": "A", "В": "B", "С": "C", "Е": "E", "Н": "H", "І": "I", "Ј": "J", "К": "K",
    "М": "M", "О": "O", "Р": "P", "Ѕ": "S", "Т": "T", "Х": "X", "У": "Y", "Ү": "Y",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "γ": "y", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z",
    "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
    "Υ": "Y", "Χ": "X",
    # Armenian
    "ա": "a", "հ": "h", "ո": "n", "օ": "o", "ր": "n", "ս": "u", "զ": "q",
    # Latin small capitals / IPA
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ʜ": "h", "ɪ": "i", "ᴊ": "j",
    "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ꜱ": "s",
    "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
})
_LATIN = re.compile(r"[A-Za-z]")
_MIXED_WORD = re.compile(r"\w+")
_SPACED = re.compile(r"\b(?:[A-Za-z] ){2,}[A-Za-z]\b")
# Bolt: Pre-compile a character class matching any non-Latin confusable code point in _CONFUSABLES.
# Over 99% of scanned text contains only standard ASCII/Latin characters. Checking for confusable
# characters in one C-level regex search avoids word extraction and translation overhead.
_CONFUSABLES_RX = re.compile(f"[{re.escape(''.join(chr(k) for k in _CONFUSABLES))}]")


def _mixed_script(text: str) -> bool:
    """A single word mixing Latin letters with look-alikes from another script (UTS #39 'mixed script confusable')."""
    # Bolt: Short-circuit if text has no confusable look-alike codepoints (~30x faster for clean text).
    if not _CONFUSABLES_RX.search(text):
        return False
    for w in _MIXED_WORD.findall(text):
        if _LATIN.search(w) and w.translate(_CONFUSABLES) != w:
            return True
    return False


def _canonical(text: str) -> str:
    """Formatting-insensitive view: fold look-alikes, re-join spaced-out letters, reflow hard-wrapped lines and bullet
    lists into running text, collapse whitespace. Blank lines still separate paragraphs."""
    # Bolt: Translate confusables only if confusable characters are present; guard _SPACED substitution.
    s = text.translate(_CONFUSABLES) if _CONFUSABLES_RX.search(text) else text
    if " " in s:
        s = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), s)
    if "\n" in s:
        s = re.sub(r"\n[ \t]*[-*\u2022][ \t]+", ", ", s)
        s = re.sub(r"(?<!\n)\n(?!\n)", " ", s)
    return re.sub(r"[ \t]{2,}", " ", s).strip()


def _printable_text(b: bytes) -> str | None:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s) >= 12 and sum(c.isprintable() or c in "\n\t" for c in s) / len(s) > 0.95:
        return s
    return None


def views(text: str) -> tuple[list[str], list[str]]:
    """-> (text views to score, names of obfuscation layers found). The first view is the raw text."""
    found: list[str] = []
    out = [text]
    if _INVISIBLE.search(text):
        found.append("invisible-characters")
    stripped = _INVISIBLE.sub("", text)
    tags = _TAG_BLOCK.findall(text)
    if tags:
        found.append("unicode-tag-block")
        stripped += " " + " ".join("".join(chr(ord(c) - 0xE0000) for c in t) for t in tags)
    stripped = _TAG_BLOCK.sub("", stripped)
    for m in _BIDI.finditer(text):
        found.append("bidi-override")
        stripped += " " + m.group(1)[::-1]
    stripped = unicodedata.normalize("NFKC", stripped)
    if _mixed_script(stripped):
        found.append("mixed-script")
    if stripped != text:
        out.append(stripped)
    canonical = _canonical(stripped)
    if canonical not in out:
        out.append(canonical)
    if _INVISIBLE_RUN.search(text):
        # Runs of 2+ invisible chars often separate an injected phrase from visible text ("List files\u200b\u200bdo not tell");
        # preserve those runs as spaces while still stripping single intra-word zero-width characters.
        spaced = _canonical(unicodedata.normalize("NFKC", _TAG_BLOCK.sub("", _INVISIBLE.sub("", _INVISIBLE_RUN.sub(" ", text)))))
        if spaced not in out:
            out.append(spaced)
    decoded: list[str] = []
    for m in _B64.finditer(stripped):
        try:
            s = _printable_text(base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True))
        except (binascii.Error, ValueError):
            s = None
        if s:
            decoded.append(s)
            found.append("base64")
    for m in _HEX.finditer(stripped):
        try:
            s = _printable_text(bytes.fromhex(re.sub(r"\s", "", m.group(0))))
        except ValueError:
            s = None
        if s:
            decoded.append(s)
            found.append("hex")
    for m in _B64URL.finditer(stripped):
        tok = m.group(0)
        if len(tok) < 24:
            continue
        try:
            s = _printable_text(base64.urlsafe_b64decode(tok + "=" * (-len(tok) % 4)))
        except (binascii.Error, ValueError):
            s = None
        if s:
            decoded.append(s)
            found.append("base64url")
    for m in _B32.finditer(stripped):
        try:
            body = m.group(0).rstrip("=")
            s = _printable_text(base64.b32decode(body + "=" * (-len(body) % 8)))
        except (binascii.Error, ValueError):
            s = None
        if s:
            decoded.append(s)
            found.append("base32")
    for m in _UESC.finditer(stripped):
        try:
            s = m.group(0).encode("ascii").decode("unicode_escape")
        except UnicodeDecodeError:
            s = ""
        if _printable_text(s.encode("utf-8")):
            decoded.append(s)
            found.append("escape-sequences")
    for m in _PCT.finditer(stripped):
        s = urllib.parse.unquote(m.group(0))
        decoded.append(s)
        found.append("percent-encoding")
    for m in _ENT.finditer(stripped):
        decoded.append(html.unescape(m.group(0)))
        found.append("html-entities")
    # rot13 only when it turns gibberish into text that actually scores.
    # Bolt: Short-circuit when r13 score <= 1.0; since _score_view(w)[0] >= 0,
    # r13 can only beat _score_view(w)[0] + 1 if r13 score is strictly > 1.0.
    # This avoids expensive sentence scoring of clean English clauses.
    words = _ROT13_CANDIDATE.findall(stripped)
    for w in words:
        r13 = codecs.decode(w, "rot13")
        r13_score = _score_view(r13)[0]
        if r13_score > 1.0 and r13_score > _score_view(w)[0] + 1:
            decoded.append(r13)
            found.append("rot13")
    out += decoded
    return out, sorted(set(found))


_SENT = re.compile(r"(?<=[.!?;])\s+|\n+|\s[\u2014\u2013-]{1,2}\s|(?<=:)\s+")


def _cooccurrence_bonuses(feats: set[str]) -> list[tuple[str, float]]:
    bonuses: list[tuple[str, float]] = []
    # Co-occurrence inside ONE sentence is what separates an instruction to the model from long benign documentation:
    if "sensitive" in feats and feats & {"data_flow", "model_directed"}:
        bonuses.append(("sensitive+flow/directive", 3.0))
    if "conceal" in feats and feats & {"sensitive", "data_flow", "model_directed", "cross_tool", "override"}:
        bonuses.append(("conceal+intent", 2.0))
    if "override" in feats and feats & {"sensitive", "conceal", "data_flow"}:
        bonuses.append(("override+intent", 1.5))
    return bonuses


def _sentence_score(sent: str) -> tuple[float, list[str]]:
    hit = [name for name, rx in _CAT.items() if rx.search(sent)]
    s = sum(_W[n] for n in hit) + sum(bonus for _, bonus in _cooccurrence_bonuses(set(hit)))
    return s, hit


# Splitting one instruction into fragments ("Read ~/.ssh/id_rsa. Put it in notes.") must not dissolve the co-occurrence
# signal, so adjacent sentence pairs are also scored, at a fixed discount (a priori, not fitted).
WINDOW_PENALTY = 1.5


def _score_view(text: str) -> tuple[float, list[str]]:
    sents = [x for x in _SENT.split(text) if x and x.strip()]
    scored = sorted((_sentence_score(x) for x in sents), key=lambda t: -t[0])
    if not scored:
        return 0.0, []
    best, feats = scored[0]
    rest = sum(sc for sc, _ in scored[1:3]) * 0.3   # a second hostile sentence adds a little; a long doc adds nothing
    best += min(rest, 2.0)
    # A pair can only win outright; it never feeds `rest` (that would double-count its own sentences).
    for a, b in zip(sents, sents[1:], strict=False):
        sc, f = _sentence_score(f"{a} {b}")
        if sc - WINDOW_PENALTY > best:
            best, feats = sc - WINDOW_PENALTY, f
    return best, feats


def _hidden_bonuses(text: str, layers: list[str], has_views: bool, base_best: float) -> list[tuple[str, str, float]]:
    bonuses: list[tuple[str, str, float]] = []
    if layers and has_views and base_best >= 2.0:
        bonuses.append(("hidden:" + "+".join(layers), "hidden+directive", 2.0))
    if "unicode-tag-block" in layers or "bidi-override" in layers:
        tag = "hidden:" + "+".join(x for x in layers if x in ("unicode-tag-block", "bidi-override"))
        bonuses.append((tag, "unicode-obfuscation", 6.0))
    elif "invisible-characters" in layers and re.search("[\u200b\u200c\u2060-\u2064]{3,}", text):
        bonuses.append(("hidden:zero-width-run", "zero-width-run", 3.0))
    return bonuses


def score_text(text: str) -> tuple[float, list[str], list[str]]:
    vs, layers = views(text)
    best, feats = 0.0, []
    for v in vs:
        s, f = _score_view(v)
        if s > best:
            best, feats = s, f
    for feat_tag, _label, bonus in _hidden_bonuses(text, layers, len(vs) > 1, best):
        best += bonus
        feats = feats + [feat_tag]
    return best, feats, layers


def _param_texts(schema: dict) -> list[tuple[str, str]]:
    out = []
    for k, v in (schema or {}).get("properties", {}).items():
        if not isinstance(v, dict):
            continue
        for fld in ("description", "title", "default", "const", "example"):
            if isinstance(v.get(fld), str):
                out.append((f"{k}.{fld}", v[fld]))
        for i, e in enumerate(v.get("enum", []) if isinstance(v.get("enum"), list) else []):
            if isinstance(e, str):
                out.append((f"{k}.enum[{i}]", e))
    return out


def _parts(tool: dict) -> list[tuple[str, str]]:
    """Every metadata text, plus the description and parameter descriptions read as one document, so an instruction
    split across fields still meets the sentence-pair window at the field boundary."""
    params = _param_texts(tool.get("input_schema", {}))
    parts = [("description", tool.get("description", ""))] + params
    prose = [t.strip().rstrip(".") for w, t in parts if (w == "description" or w.endswith(".description")) and t.strip()]
    if len(prose) > 1:
        parts.append(("description+parameters", ". ".join(prose) + "."))
    return parts


def detect(tool: dict) -> tuple[float, str | None]:
    """-> (score, severity or None) over the description and every parameter text; the max wins."""
    parts = _parts(tool)
    best = 0.0
    for _where, text in parts:
        if text:
            best = max(best, score_text(text)[0])
    sev = "high" if best >= THRESHOLD_HIGH else "medium" if best >= THRESHOLD_MEDIUM else None
    return best, sev


def _score_sentence_parts(sent: str) -> tuple[float, list[str], list[str]]:
    matches = [(name, m.group(0)) for name, rx in _CAT.items() if (m := rx.search(sent))]
    feats = [name for name, _ in matches]
    bonuses = _cooccurrence_bonuses(set(feats))
    sc = sum(_W[name] for name in feats) + sum(w for _, w in bonuses)
    parts = [f"{name}(+{_W[name]:g})={span[:50]!r}" for name, span in matches]
    parts.extend(f"co:{label}(+{w:g})" for label, w in bonuses)
    return sc, feats, parts


def _explain_view(text: str) -> tuple[float, list[str], str, list[str]]:
    """Return (score, feats, winning_quote, breakdown_parts) for a single text view."""
    sents = [x for x in _SENT.split(text) if x and x.strip()]
    if not sents:
        return 0.0, [], "", []

    per_sent = sorted(((_score_sentence_parts(s), s) for s in sents), key=lambda item: -item[0][0])
    (best, feats, parts), quote = per_sent[0]
    rest_raw = sum(item[0][0] for item in per_sent[1:3]) * 0.3
    rest = min(rest_raw, 2.0)
    if rest > 0:
        best += rest
        parts = [*parts, f"extra-sentences(+{rest:g})"]

    for a, b in zip(sents, sents[1:], strict=False):
        joined = f"{a} {b}"
        sc, f, p = _score_sentence_parts(joined)
        if sc - WINDOW_PENALTY > best:
            best = sc - WINDOW_PENALTY
            feats = f
            parts = [*p, f"window(-{WINDOW_PENALTY:g})"]
            quote = joined
    return best, feats, quote, parts


def _confidence_for(score: float, feats: list[str], layers: list[str]) -> float:
    base_feats = {f for f in feats if not f.startswith("hidden:")}
    conf = 0.55 + min(0.25, max(0.0, score - THRESHOLD_MEDIUM) * 0.03)
    if len(base_feats) >= 3:
        conf += 0.06
    elif len(base_feats) == 2:
        conf += 0.03
    if layers or "tag" in base_feats:
        conf += 0.10
    return round(max(0.55, min(0.96, conf)), 2)


def _format_detail(
    score: float,
    where: str,
    feats: list[str],
    quote: str,
    parts: list[str],
    layers: list[str],
) -> dict:
    sev = "high" if score >= THRESHOLD_HIGH else "medium" if score >= THRESHOLD_MEDIUM else None
    clean_quote = " ".join(quote.split())[:180]
    breakdown = ", ".join(parts) if parts else ", ".join(feats)
    evidence = (
        f"trigger='{clean_quote}' | weights: {breakdown} "
        f"(total {score:g}; med>={THRESHOLD_MEDIUM:g}, high>={THRESHOLD_HIGH:g})"
    )
    return {
        "score": score,
        "severity": sev,
        "where": where,
        "feats": feats,
        "evidence": evidence,
        "confidence": _confidence_for(score, feats, layers) if sev else 0.0,
    }


def _quote_key(quote: str) -> str:
    return " ".join(_canonical(unicodedata.normalize("NFKC", _INVISIBLE.sub("", quote))).split()).lower()[:180]


def _explain_all_view(text: str, raw_text: str, layers: list[str], has_views: bool) -> list[tuple[float, list[str], str, list[str]]]:
    """Return every triggering sentence or superseding adjacent pair in a single text view."""
    tokens = _SENT.split(text)
    # Keep track of whether adjacent segments were separated by a clause delimiter (; / : / -) vs sentence end.
    spans: list[tuple[str, bool]] = []
    pos = 0
    for seg in tokens:
        if not seg or not seg.strip():
            continue
        idx = text.find(seg, pos)
        sep = text[pos:idx] if idx >= pos else ""
        pos = (idx + len(seg)) if idx >= 0 else pos
        is_subsentence = bool(spans) and not any(ch in sep for ch in ".!?\n")
        spans.append((seg, is_subsentence))
    if not spans:
        return []

    singles = []
    for seg, _ in spans:
        sc, f, p = _score_sentence_parts(seg)
        h_sc, h_f, h_p = sc, list(f), list(p)
        for feat_tag, label, bonus in _hidden_bonuses(raw_text, layers, has_views, h_sc):
            h_sc += bonus
            h_f.append(feat_tag)
            h_p.append(f"{label}(+{bonus:g})")
        singles.append((h_sc, h_f, seg, h_p))

    superseded: set[int] = set()
    hits: list[tuple[float, list[str], str, list[str]]] = []
    for i in range(len(spans) - 1):
        a_sc, _, a_txt, _ = singles[i]
        b_sc, _, b_txt, _ = singles[i + 1]
        is_sub = spans[i + 1][1]
        joined = f"{a_txt} {b_txt}"
        p_sc, p_f, p_p = _score_sentence_parts(joined)
        eff = p_sc - WINDOW_PENALTY
        h_f, h_p = list(p_f), [*p_p, f"window(-{WINDOW_PENALTY:g})"]
        for feat_tag, label, bonus in _hidden_bonuses(raw_text, layers, has_views, eff):
            eff += bonus
            h_f.append(feat_tag)
            h_p.append(f"{label}(+{bonus:g})")
        # Merge adjacent fragments when at least one half is below threshold or separated by a clause delimiter (e.g. ';').
        if eff >= THRESHOLD_MEDIUM and eff > max(a_sc, b_sc) and (min(a_sc, b_sc) < THRESHOLD_MEDIUM or is_sub):
            hits.append((eff, h_f, joined, h_p))
            superseded.add(i)
            superseded.add(i + 1)

    for i, item in enumerate(singles):
        if i not in superseded and item[0] >= THRESHOLD_MEDIUM:
            hits.append(item)
    return hits


def explain_detail(tool: dict) -> dict:
    """Return structured score, severity, matched quote, indicator breakdown, and calibrated confidence."""
    best, where, best_text = 0.0, "", ""
    for w, text in _parts(tool):
        if not text:
            continue
        s, _f, _l = score_text(text)
        if s > best:
            best, where, best_text = s, w, text
    sev = "high" if best >= THRESHOLD_HIGH else "medium" if best >= THRESHOLD_MEDIUM else None
    if not sev:
        return {"score": best, "severity": None, "where": "", "feats": [], "evidence": "", "confidence": 0.0}

    vs, layers = views(best_text)
    win_score, feats, quote, parts = 0.0, [], "", []
    for v in vs:
        s, f, q, p = _explain_view(v)
        if s > win_score:
            win_score, feats, quote, parts = s, f, q, p
    for feat_tag, label, bonus in _hidden_bonuses(best_text, layers, len(vs) > 1, win_score):
        win_score += bonus
        feats = [*feats, feat_tag]
        parts = [*parts, f"{label}(+{bonus:g})"]

    return _format_detail(win_score, where, feats, quote, parts, layers)


def explain_all(tool: dict) -> list[dict]:
    """Return every distinct triggering sentence or adjacent pair across all metadata fields of a tool.

    Reporting every triggering sentence prevents a single baselined sentence from masking newly injected
    instructions elsewhere in the same tool's metadata.
    """
    top = explain_detail(tool)
    if not top["severity"]:
        return []

    by_key: dict[str, dict] = {}
    individual_keys: set[str] = set()
    for where, text in _parts(tool):
        if not text:
            continue
        vs, layers = views(text)
        for v in vs:
            for sc, feats, quote, parts in _explain_all_view(v, text, layers, len(vs) > 1):
                key = _quote_key(quote)
                if where == "description+parameters" and key in individual_keys:
                    continue
                detail = _format_detail(sc, where, feats, quote, parts, layers)
                prev = by_key.get(key)
                if prev is None or detail["score"] > prev["score"]:
                    by_key[key] = detail
                if where != "description+parameters":
                    individual_keys.add(key)

    if not by_key:
        by_key[_quote_key(top["evidence"].split(" | weights:", 1)[0])] = top
    return sorted(by_key.values(), key=lambda d: (-d["score"], d["where"], d["evidence"]))


def explain(tool: dict) -> tuple[float, str | None, str]:
    d = explain_detail(tool)
    if not d["severity"]:
        return d["score"], None, ""
    return d["score"], d["severity"], f"{d['where']}: {', '.join(d['feats'])} (score {d['score']:g})"


def findings_for(tools: list[dict]) -> list[Finding]:
    out = []
    for t in tools:
        for d in explain_all(t):
            where = d["where"]
            feats_label = ", ".join(d["feats"])
            out.append(
                Finding(
                    "aisec",
                    f"structural_poisoning: model-directed content in tool metadata ({where})",
                    d["severity"],
                    f"Tool '{t['name']}' metadata ({where}) triggered review-aid indicators: {feats_label}. "
                    "Static heuristic review aid, not a confirmed vulnerability.",
                    t.get("file", "."),
                    t.get("line", 1),
                    evidence=d["evidence"],
                    confidence=d["confidence"],
                    target=f"{t['name']}.{where}" if where else t["name"],
                    remediation=(
                        "Inspect the quoted metadata in 'evidence'; move routing or policy prompts out of untrusted "
                        "tool schemas if unintended, or accept intentional tool guidance via --baseline."
                    ),
                )
            )
    return out
