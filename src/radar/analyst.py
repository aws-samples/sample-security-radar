"""Analyst station (J-class, M2-PLAN §3): event evidence → analysis card. The LLM writes sentences with
citations; code checks every sentence (citation exists, every number appears in the cited text) and marks
it grounded or not. Ungrounded sentences are kept and flagged — never silently dropped, never shown as fact.
Severity, level, amounts and ranking are never asked of the LLM."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from typing import Any

from radar import llm
from radar.limits import Limits

PROMPT_VERSION = "brief-v1"   # not bumped for facts_block (12-11): Sonnet 5.5 is unchanged by it, a bump would rewrite ~1,200 cards
SECTIONS = ("bluf", "what", "impact", "exploitation", "actions", "unknowns")
PROMPT_MAX_BYTES = 60_000
ITEM_TEXT_MAX = 1_200
MAX_TOKENS = 8_000            # reasoning + JSON; 2_000 truncated in the 2026-10-23 probe

_MONTHS = {m: str(i) for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"], 1)}
_MONTHS.update({m[:3]: v for m, v in list(_MONTHS.items())})
# a number in a brief: digits, ",ddd" thousands groups, dotted parts ("8.3.38"). A comma NOT followed by exactly three
# digits separates two numbers — live 12-21 「8.3 升至 8.3.38,8.4 升至」 and 「nistp256,32 位」 were read as one number
# ("8.3.38,8.4"), which no source can hold
_NUM = re.compile(r"\d+(?:,\d{3}(?!\d))*(?:\.\d+)*")
# a value in a source or a brief: a number and its scale word. Briefs are written in Chinese from English reports, so
# the model is asked to convert: "$9 billion" ⇒ 「90 亿美元」, "$3.8M" ⇒ 「380 万」 (live 12-21: 31 of 57 partial cards
# were only that). Equal VALUES ground the number; "90" alone is not a value of 9 billion.
_CN_SCALE = {"万亿": 1e12, "亿": 1e8, "万": 1e4}
_EN_SCALE = {"thousand": 1e3, "k": 1e3, "million": 1e6, "mn": 1e6, "m": 1e6, "billion": 1e9, "bn": 1e9, "b": 1e9,
             "trillion": 1e12}
_VALUE = re.compile(r"(?<![\d.])(\d+(?:,\d{3}(?!\d))*(?:\.\d+)?)(?!\d|\.\d)"
                    r"(?:\s?(万亿|亿|万)|\s?(thousand|million|billion|trillion|bn|mn|k|m|b)(?![a-z]))?", re.IGNORECASE)
_CN_AFTER = re.compile(r"\s?(万亿|亿|万)")
# 「8.2 系列」「9.2.x」「10.x」: a version line, grounded by any version of that line in the source ("8.2.37")
_SERIES_AFTER = re.compile(r"\.[x*](?![a-z0-9])|\s?(?:系列|分支|版本线|(?:series|branch|line)(?![a-z]))", re.IGNORECASE)
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

Call = Callable[[str, str, int], llm.LlmResult]


def trim_evidence(evidence: list[dict[str, Any]], structured: set[str] | frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    """The evidence a brief is written from, within PROMPT_MAX_BYTES. All of it when it fits (unchanged: the
    input_hash of every event that fits stays the same). When it does not (R1.8, audit 02 Q6 #2): the list was cut
    oldest-first, so a 391-report event was briefed from its first 44 reports for ever — and the hash, taken after the
    cut, never changed again. Now: structured records (`structured` item ids), the first report, then the newest of
    each tier in turn (T1, T2, T3, …) until the budget; returned in time order."""
    cut = [dict(e, text=(e.get("text") or "")[:ITEM_TEXT_MAX]) for e in evidence]
    room = PROMPT_MAX_BYTES - 4_000                                   # leave room for instructions
    size = lambda e: len(json.dumps(e, ensure_ascii=False).encode())
    if sum(map(size, cut)) <= room:
        return cut
    order = list(range(len(cut)))                                    # input is time-ordered (handlers._evidence)
    picks = [i for i in order if cut[i]["item_id"] in structured] + order[:1]
    by_tier: dict[str, list[int]] = {}
    for i in reversed(order):                                        # newest first within a tier
        by_tier.setdefault(str(cut[i].get("tier") or "T9"), []).append(i)
    queues = [by_tier[t] for t in sorted(by_tier)]
    while any(queues):
        for q in queues:
            if q:
                picks.append(q.pop(0))
    chosen, used = set(), 0
    for i in dict.fromkeys(picks):
        if used + size(cut[i]) <= room:
            chosen.add(i)
            used += size(cut[i])
    return [cut[i] for i in order if i in chosen]


# What the code decided, said to the model (12-11 replay, 40 cards, blind review by Opus 5.5): without it a model infers
# "KEV-listed = exploited" itself, and only Sonnet reliably does — Haiku 5.5's major errors 35 → 13 with it, DeepSeek
# V3.2 33 → 23, Sonnet 5.5 unchanged (3 · 3). The station's own meaning of each level (pipeline._exploitation).
FACT_MEANING: dict[str, dict[str, str]] = {
    "vuln": {"confirmed": "exploitation in the wild is CONFIRMED (the CVE is in CISA KEV, or an authoritative source "
                          "says it is exploited)",
             "reported": "exploitation is REPORTED by at least one source but not confirmed by an authoritative one",
             "poc": "a public proof-of-concept / exploit exists; no report of exploitation in the wild",
             "none": "no exploit and no report of exploitation"},
    "web3": {"confirmed": "the attack HAPPENED (corroborated by independent sources or an on-chain transaction)",
             "reported": "the attack is reported but not yet corroborated"},
}


def facts_block(facts: dict[str, Any] | None, domain: str = "vuln") -> str:
    """The prompt lines stating the code-decided facts ('' when there are none to state)."""
    if not facts:
        return ""
    meaning = FACT_MEANING.get(domain, FACT_MEANING["vuln"]).get(facts.get("exploitation") or "none")
    lines = [f"- exploitation = {facts.get('exploitation') or 'none'}: {meaning}." if meaning else ""]
    if facts.get("cves"):
        lines.append(f"- CVEs of this event: {', '.join(facts['cves'])}.")
    if facts.get("amount"):
        lines.append(f"- loss (USD, latest undisputed figure, 2 significant digits): about {float(facts['amount']):,.0f}.")
    body = "\n".join(x for x in lines if x)
    if not body:
        return ""
    return ("FACTS DECIDED BY CODE (authoritative — never contradict, hedge or omit them; in `exploitation` state the "
            "status above plainly first, then add what the evidence says about attacks; `unknowns` may list what is "
            "unknown about the attacks, never whether exploitation happened when it is confirmed):\n" + body + "\n\n")


# 12-11 replay (40 cards, Opus 5.5 blind): GPT-6.2 Sol + facts wrote half of Sonnet's content and lost 0–40 on coverage;
# with this paragraph 2–32 (6 ties), major errors 4 vs 1. Measured on OpenAI models only ⇒ added for them only: Claude's
# prompt stays byte-identical (no card is rewritten), other families are unmeasured (docs/archive/model-eval-20261209.md)
COVERAGE = ("COVERAGE (a reader acts on this card alone): write every section the evidence supports, 2–4 sentences each. "
            "Include, when the evidence has them: affected products and exact version ranges, fixed versions, the "
            "preconditions an attacker needs (authentication, configuration, exposure), the impact, disagreements "
            "between sources (scores, status), and concrete checks or steps for defenders. Do not pad: never repeat a "
            "point, never add what the evidence does not say.\n\n")


def coverage_for(model: str) -> str:
    """The COVERAGE paragraph for the model families it was measured on (OpenAI), else nothing."""
    return COVERAGE if model.startswith("openai.") or ".openai." in model else ""


def render_prompt(evidence: list[dict[str, Any]], facts: dict[str, Any] | None = None, domain: str = "vuln",
                  model: str = "") -> str:
    schema = ('{"bluf":[S],"what":[S],"impact":[S],"exploitation":[S],"actions":[S],"unknowns":[S]} '
              'where S = {"text": "<one sentence in Chinese>", "cite": ["<item_id>", ...]}')
    return ("You are a senior security analyst writing an event brief for an on-call team.\n"
            "Rules:\n- Use ONLY the evidence items below. Every sentence must cite ≥1 item_id that supports it.\n"
            "- Never state numbers, versions, dates, amounts or addresses that do not appear in the cited items.\n"
            "- Do NOT assign severity, priority, confidence or verification level — code does that.\n"
            "- bluf: exactly one sentence (≤60 Chinese characters) answering: what happened and why it matters now.\n"
            "- exploitation: say explicitly when sources disagree (e.g. one says not observed, another reports attempts).\n"
            "- actions: concrete steps a defender or protocol team can take, only if supported by evidence.\n"
            "- unknowns: what is not yet known or unconfirmed.\n"
            f"Output JSON only, shape: {schema}\n\n" + facts_block(facts, domain) + coverage_for(model) + "EVIDENCE:\n"
            + json.dumps(evidence, ensure_ascii=False))


def input_hash(evidence: list[dict[str, Any]], model: str = llm.MODEL_BRIEF) -> str:
    blob = json.dumps(evidence, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(f"{PROMPT_VERSION}\x1f{model}\x1f{blob}".encode()).hexdigest()


def facts_of(ev: Any) -> dict[str, Any]:
    """The facts the CODE decided about an event — what a brief may become wrong about. Stored with the brief
    (analysis["facts"], internal) so the station can tell whether any of them moved."""
    amt, moved = ev.amount_usd_latest, membership_at(ev)
    # membership_at only when there is one: an event never merged / repaired keeps the stored facts byte-identical
    return {"severity": ev.severity, "exploitation": ev.exploitation or "none", "cves": sorted(ev.cves or []),
            "amount": None if not amt else float(f"{float(amt):.2g}"),     # 2 significant digits: $12.3M ≈ $12.4M
            **({"membership_at": moved} if moved else {})}


IMMEDIATE_FACTS = ("severity", "exploitation")     # a brief contradicting these is wrong now: rewrite at once
MEMBERSHIP_KINDS = ("merged", "repaired")          # timeline kinds that change WHICH reports the event is (pipeline, moves)


def membership_at(ev: Any) -> str | None:
    """When the event's reports last changed by a merge (pipeline: another event absorbed) or a repair move (radar.moves:
    a report moved in or out), or None. Stamped at processing time, so it compares with a brief's generated_at."""
    return max((str(t.get("at") or "") for t in (getattr(ev, "timeline", None) or [])
                if isinstance(t, dict) and t.get("kind") in MEMBERSHIP_KINDS), default="") or None


def needs_rewrite(analysis: dict[str, Any] | None, evidence: list[dict[str, Any]], facts: dict[str, Any],
                  now_iso: str = "", cooldown_h: float = 6) -> str | None:
    """Why this brief must be (re)generated, or None to keep it — one definition for the station and its tests.

    Live 11-19: 1,422 generations in 7 days (~203/day) because every new report changed the evidence hash. Replayed
    over 7 days of real reports: rewriting on code-decided facts only = ~10 a day. New reports repeating the story,
    new figures and re-fetches keep the brief (its citations still resolve; the page's code-made sections carry the
    rest). CVE / amount changes wait `cooldown_h` after the last brief (a multi-CVE advisory gains its CVEs one by one)."""
    if not analysis:
        return "new"
    if analysis.get("status") == "failed":
        return "failed"
    ids = {e["item_id"] for e in evidence}
    if any(c not in ids for k in SECTIONS for s in (analysis.get(k) or []) for c in (s.get("cite") or [])):
        return "cited_report_gone"          # a citation that no longer resolves would show as ungrounded
    old = analysis.get("facts")
    if old is None:
        return None if analysis.get("input_hash") == input_hash(evidence) else "legacy"   # stamped while current
    for k in IMMEDIATE_FACTS:
        if old.get(k) != facts.get(k):
            return f"facts_{k}"
    gen = str(analysis.get("generated_at") or "")
    for k in ("cves", "amount"):
        if old.get(k) != facts.get(k):
            if gen and now_iso and _hours(gen, now_iso) < cooldown_h:
                return None
            return f"facts_{k}"
    # a merge or a repair move after the brief: it was written about other reports (12-21: 6 of the 84 P0/P1 briefs ≥ 2
    # days older than their event; the facts alone did not move). Same cooldown — merges come in bursts.
    moved = facts.get("membership_at")
    if moved and (not gen or _hours(gen, moved) > 0):
        return None if gen and now_iso and _hours(gen, now_iso) < cooldown_h else "membership"
    return None


def _hours(a: str, b: str) -> float:
    from radar import timeutil
    ta, tb = timeutil.parse(a), timeutil.parse(b)
    return (tb - ta).total_seconds() / 3600 if ta and tb else float("inf")


def _normalise(text: str) -> str:
    """Source text as numbers can be matched in it: thousands separators removed, month names also
    present as their number ('October 17' ⇒ '… 10 17'), so a localised date in the brief is groundable."""
    t = text.lower()
    t = re.sub(r"(?<=\d),(?=\d{3}\b)", "", t)
    for name, num in _MONTHS.items():
        t = re.sub(rf"\b{name}\b", f"{name} {num}", t)
    return t


def _values(src: str) -> list[float]:
    """Every number of a normalised source text as a value, its scale word applied ("$6.3 billion", "63亿" ⇒ 6.3e9)."""
    out = []
    for n, cn, en in _VALUE.findall(src):
        out.append(float(n.replace(",", "")) * (_CN_SCALE[cn] if cn else _EN_SCALE[en.lower()] if en else 1))
    return out


def _whole(p: str) -> str:
    # whole numbers only (R1.8, audit 02 Q6 #1): "6" was grounded by "2026" and "1.5" by "11.5". A dot after a letter
    # is no decimal point: 「27.0.0-alpha.0.3.0」 holds "0.3.0" (live 12-21, Node.js)
    return rf"(?<!\d)(?<!\d\.){re.escape(p)}(?!\d|\.\d)"


def _in(n: str, after: str, src: str, values: list[float]) -> bool:
    """Is the brief's number `n` (followed in the brief by `after`) in the normalised source `src` / its `values`?"""
    plain = n.replace(",", "")
    cn = _CN_AFTER.match(after)
    if cn and plain.count(".") <= 1:     # 「90 亿」 is a value: only an equal value grounds it, never a bare "90"
        v = float(plain) * _CN_SCALE[cn.group(1)]
        return any(abs(v - x) <= 1e-9 * v for x in values)
    if re.search(_whole(plain), src):
        return True
    if "." in plain and _SERIES_AFTER.match(after) and re.search(rf"(?<!\d)(?<!\d\.){re.escape(plain)}\.\d", src):
        return True                       # 「8.2 系列」 / 「9.2.x」: the source names a version of that line
    if plain.isdigit() and _SERIES_AFTER.match(after) and re.search(rf"(?<!\d)(?<!\d\.){plain}\.\d", src):
        return True                       # 「10.x」
    if plain.count(".") <= 1 and float(plain) >= 1000:   # "404,500" against "$404.5K": the same amount in other words
        v = float(plain)                                  # (not "5.0" against "5": a small number is matched as written)
        return any(abs(v - x) <= 1e-9 * v for x in values)
    return False


# dates: a brief writes 「2026-07-14」「7 月 14 日」 for "July 14, 2026" or for the report's published_at, which the model is
# shown with each item. Matched as whole dates — month AND day (AND year / time when both sides have them) — so the
# published_at stamps lend no loose two-digit numbers (a perturbed 「14 月 16 日」 must not be grounded by "…T14:16:…")
_DATE_ISO = re.compile(r"(?<!\d)(\d{4})-(\d{1,2})-(\d{1,2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?Z?)?(?!\d)")
_DATE_CN = re.compile(r"(?<!\d)(?:(\d{4})\s*年\s*)?(\d{1,2})\s*月\s*(\d{1,2})\s*日")
_MONTH_RX = "|".join(sorted([*_MONTHS, "sept"], key=len, reverse=True))
_DATE_EN = re.compile(rf"\b({_MONTH_RX})\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?\b(?:,?\s+(\d{{4}}))?"
                      rf"|(?<!\d)(\d{{1,2}})\s+({_MONTH_RX})\b\.?(?:,?\s+(\d{{4}}))?", re.IGNORECASE)
Date = tuple[int | None, int, int, str | None]


def _iso_dates(text: str) -> list[tuple[re.Match[str], Date]]:
    return [(m, (int(m[1]), int(m[2]), int(m[3]), f"{m[4]}:{m[5]}:{m[6] or '00'}" if m[4] else None))
            for m in _DATE_ISO.finditer(text)]


def _source_dates(text: str, stamps: list[str]) -> set[Date]:
    """Every date of a cited text and of its reports' published_at, as (year or None, month, day, time or None)."""
    out = {d for _, d in _iso_dates(" ".join([text, *stamps]))}
    out |= {(int(m[1]) if m[1] else None, int(m[2]), int(m[3]), None) for m in _DATE_CN.finditer(text)}
    for m in _DATE_EN.finditer(text):
        name, day, year = (m[1], m[2], m[3]) if m[1] else (m[5], m[4], m[6])
        out.add((int(year) if year else None, int(_MONTHS.get(name.lower()[:3], "0")), int(day), None))
    return out


def _dated(body: str, have: set[Date]) -> str:
    """The brief sentence with every date the sources hold blanked out (its numbers are then not checked again)."""
    def held(d: Date) -> bool:
        y, mo, da, t = d
        # a year the brief writes must be the source's (「2029 年 12 月 17 日」 is not "Dec 17"); a time likewise
        return any(mo == h[1] and da == h[2] and (y is None or y == h[0]) and (t is None or t == h[3]) for h in have)
    spans = [m.span() for m, d in _iso_dates(body) if held(d)]
    spans += [m.span() for m in _DATE_CN.finditer(body) if held((int(m[1]) if m[1] else None, int(m[2]), int(m[3]), None))]
    for a, b in sorted(spans, reverse=True):
        body = body[:a] + " " + body[b:]
    return body


def _check(sentence: dict[str, Any], by_id: dict[str, str], facts: dict[str, Any] | None = None,
           stamps: dict[str, str] | None = None) -> dict[str, Any]:
    """One sentence as the page shows it (schemas/site-data Sentence: text, cite, grounded, issues) — see _grade."""
    return _grade(sentence, by_id, facts, None, stamps)[0]


def _grade(sentence: dict[str, Any], by_id: dict[str, str], facts: dict[str, Any] | None = None,
           elsewhere: str | None = None, stamps: dict[str, str] | None = None) -> tuple[dict[str, Any], list[str]]:
    """One sentence and the numbers it fails on. Grounded when it cites known reports and every number (≥ 2 digits, or
    with a decimal point) is in the cited reports — or is a fact the code stated in the prompt (facts_block: the loss,
    the event's CVEs). An ungrounded number is named ("79.6万 uncited_item") with why: "uncited_item" (another report
    of the event holds it: a wrong citation) or "absent" (no report does); "not_in_cited" when `elsewhere` (the other reports' text) is not given. `stamps` =
    item_id → published_at (dates only, see _DATE_ISO)."""
    text = str(sentence.get("text") or "").strip()
    cites = [str(c) for c in (sentence.get("cite") or [])]
    issues: list[str] = []
    missing: list[str] = []
    if not cites:
        issues.append("no_citation")
    elif any(c not in by_id for c in cites):
        issues.append("unknown_citation")
    else:
        src = _normalise(" ".join(by_id[c] for c in cites))
        values = _values(src)
        if facts and facts.get("amount"):
            values.append(float(facts["amount"]))      # said to the model as "about 5,000,000" (facts_block)
        own = {c.upper() for c in (facts or {}).get("cves") or []}
        body = _CVE_ID.sub(lambda m: " " if m.group(0).upper() in own else m.group(0), text)   # facts_block lists them
        raw_src = " ".join(by_id[c] for c in cites)
        body = _dated(body, _source_dates(raw_src, [(stamps or {}).get(c, "") for c in cites]))
        other = _normalise(elsewhere) if elsewhere is not None else None
        other_values = _values(other) if other is not None else []
        for m in _NUM.finditer(body):
            n, after = m.group(0), body[m.end():m.end() + 8]
            plain = n.replace(",", "")
            if not (len(plain) >= 2 or "." in plain) or _in(n, after, src, values):
                continue
            cn = _CN_AFTER.match(after)
            why = "not_in_cited" if other is None else "uncited_item" if _in(n, after, other, other_values) else "absent"
            missing.append(f"{n}{cn.group(1) if cn else ''} {why}")
        if missing:
            issues.append("ungrounded_number")
    return {"text": text, "cite": cites, "grounded": not issues, "issues": issues}, missing


def items_of(v: Any) -> list[dict[str, Any]]:
    """A section as a list of sentence objects. Claude returns `[{text, cite}, …]` as asked; DeepSeek V3.2, Kimi K2.5
    and Nova 2 Lite often return a single `{text, cite}` (12-10 replay: 17 / 38 / 24 of 40 cards). Iterating that dict
    yields its keys, so the whole section silently vanished — the card came out empty. One object = one sentence;
    anything else (a string, a number) is dropped as before."""
    if isinstance(v, dict):
        return [v]
    return [s for s in v if isinstance(s, dict)] if isinstance(v, list) else []


def validate(raw: dict[str, Any], evidence: list[dict[str, Any]], facts: dict[str, Any] | None = None) -> dict[str, Any]:
    """The card with every sentence checked. A partial card says why in `reason` (live 12-21: 57 partial cards, reason
    None for all, none explainable): the first issue code, then which number of which section and why —
    "ungrounded_number: impact 79.6万 uncited_item; impact 49.4万 uncited_item"; the code is the text before the colon.
    Kept to `reason`: the published card's shape is fixed by schemas/site-data.schema.json (extra keys are refused)."""
    by_id = {e["item_id"]: f"{e.get('title', '')} {e.get('text', '')}" for e in evidence}
    # published_at is part of each item the model is shown: 「条目发布于 2026-11-19T03:26:43Z」 is grounded by it (as a date)
    stamps = {e["item_id"]: str(e.get("published_at") or "") for e in evidence}
    out: dict[str, Any] = {}
    detail: list[str] = []
    codes: list[str] = []
    for k in SECTIONS:
        out[k] = []
        for s in items_of(raw.get(k)):
            cites = {str(c) for c in (s.get("cite") or [])}
            rest = " ".join(t for i, t in by_id.items() if i not in cites)
            sent, miss = _grade(s, by_id, facts, rest, stamps)
            out[k].append(sent)
            detail += [f"{k} {x}" for x in miss] or [f"{k} {c}" for c in sent["issues"][:1]]
            codes += sent["issues"][:1]
    all_s = [s for k in SECTIONS for s in out[k]]
    out["status"] = "ok" if all_s and all(s["grounded"] for s in all_s) else "partial"
    if out["status"] == "ok":
        out["reason"] = None
    elif not codes:
        out["reason"] = "empty"          # no sentence at all
    else:
        cap = Limits.BRIEF_UNGROUNDED_KEPT
        more = f"; +{len(detail) - cap} more" if len(detail) > cap else ""
        out["reason"] = f"{codes[0]}: " + "; ".join(detail[:cap]) + more
    return out


def regrade(analysis: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """A stored card checked again by the current grader — no model call; the caller writes it only when it differs
    (`regrade(a, ev) != a`), so a current card costs no write. `evidence` = the event's reports (each text is cut to
    ITEM_TEXT_MAX here, as the model saw it); the facts are the ones the card was written with. A failed card has no
    sentences to check and is returned as is."""
    if analysis.get("status") == "failed":
        return analysis
    raw = {k: [{"text": s.get("text"), "cite": s.get("cite")} for s in analysis.get(k) or []] for k in SECTIONS}
    cut = [dict(e, text=(e.get("text") or "")[:ITEM_TEXT_MAX]) for e in evidence]
    return {**analysis, **validate(raw, cut, analysis.get("facts"))}


# a "text" value up to the quote that closes it: the one followed by the next key (`, "cite":`) or the object's end. Models
# quote a phrase inside Chinese text with bare ASCII quotes (对"已被利用"的判断) — live 14 days to 12-11: 6 Sonnet 5.5 cards
# failed bad_json; 12-11 replay: Sonnet 4.6 10 / 40 — and the whole card was lost for one unescaped pair.
_TEXT_VALUE = re.compile(r'("text"\s*:\s*")(.*?)("\s*(?:,\s*"[a-z_]+"\s*:|\}))', re.DOTALL)


def _escape_inner_quotes(s: str) -> str:
    return _TEXT_VALUE.sub(lambda m: m.group(1) + re.sub(r'(?<!\\)"', r'\\"', m.group(2)) + m.group(3), s)


def _parse(text: str) -> dict[str, Any] | None:
    m = re.search(r"\{.*\}", text or "", re.DOTALL)
    if not m:
        return None
    for blob in (m.group(0), _escape_inner_quotes(m.group(0))):   # as written first; the repair only on failure
        try:
            d = json.loads(blob)
        except json.JSONDecodeError:
            continue
        return d if isinstance(d, dict) else None
    return None


def analyze(evidence: list[dict[str, Any]], now_iso: str, call: Call | None = None,
            model: str = llm.MODEL_BRIEF, facts: dict[str, Any] | None = None, domain: str = "vuln") -> dict[str, Any]:
    evidence = trim_evidence(evidence)
    res = (call or llm.converse)(render_prompt(evidence, facts, domain, model), model, MAX_TOKENS)  # resolved at call time
    base = {"generated_at": now_iso, "model": res.model or model, "input_hash": input_hash(evidence, model)}
    empty = {k: [] for k in SECTIONS}
    if res.status != "ok":
        return {**base, **empty, "status": "failed", "reason": res.status}
    raw = _parse(res.text)
    if raw is None:
        return {**base, **empty, "status": "failed", "reason": "bad_json"}
    return {**base, **validate(raw, evidence, facts)}

# --- what a brief sentence may not say against the code's own fields (harness audit 11-19, R1 / P1: the grounded BLUF
# becomes the event summary → the Slack P0 📝 line, feeds, webhooks, the site; grounding checks citations and numbers
# only, and 61 % of passing sentences have no number at all) ---
_CLAIM_EXPLOITED = re.compile(r"在野利用|已被利用|遭到利用|被积极利用|正被利用|actively exploited|exploited in the wild|"
                              r"under active exploitation|being exploited|has been exploited|were exploited", re.IGNORECASE)
_DENY_EXPLOITED = re.compile(r"(?:尚无|没有|未见|未发现|暂无|无)[^，。,.;；]{0,8}(?:在野利用|被利用|利用)|"
                             r"no (?:known |public |evidence of |reports? of )?[a-z -]{0,20}exploit|"
                             r"not (?:yet |been |known to be )*(?:actively )?exploited", re.IGNORECASE)
_USD = re.compile(r"\$\s?(\d+(?:\.\d+)?)\s?(k|m|b|million|billion|thousand)?\b", re.IGNORECASE)
_SCALE = {"k": 1e3, "thousand": 1e3, "m": 1e6, "million": 1e6, "b": 1e9, "billion": 1e9}


def contradiction(text: str, ev: dict[str, Any]) -> str | None:
    """Why this sentence contradicts the event's code-decided fields, or None. `ev` = the published view fields
    (cves, exploitation, amount_usd_latest, amount_disputed)."""
    from radar import keys
    named, own = set(keys.cves(text)), set(ev.get("cves") or [])
    # only against CVEs the code holds: an event with none (the code missed it — live: Chrome CVE-2026-125350) has
    # nothing to contradict, and the brief naming its CVE is the better text (30-day replay 11-19: 7 of 8 such)
    if named and own and not named <= own:
        return "cve_not_in_event"
    denied = bool(_DENY_EXPLOITED.search(text))
    claimed = bool(_CLAIM_EXPLOITED.search(_DENY_EXPLOITED.sub(" ", text)))
    code = ev.get("exploitation") or "none"
    if claimed and code not in ("reported", "confirmed"):
        return "exploited_claim_not_in_code"
    if denied and code == "confirmed":
        return "denies_confirmed_exploitation"
    amount = ev.get("amount_usd_latest")
    if amount and not ev.get("amount_disputed"):
        for n, unit in _USD.findall(text):
            v = float(n) * _SCALE.get(unit.lower(), 1) if unit else float(n)
            if v >= 1000 and abs(v - float(amount)) > 0.15 * float(amount):
                return "amount_not_event"
    return None
