"""Rule-based signals from free text. M2 adds an LLM extractor on top; these rules stay as the floor and
as the regression oracle for it."""

from __future__ import annotations

import re
from collections.abc import Callable

from radar.limits import Limits
from radar.model import Exploited


def _memo_text(fn):
    """Memoise a pure text → amounts function. Live 2026-11-11: insights.progress replays every prefix of an event,
    so one page re-ran these regexes over the same report bodies k times (Publish: one page > 200 s, every cycle
    failed). Lists come back as fresh copies — callers may extend them."""
    import functools

    @functools.lru_cache(maxsize=8192)
    def cached(text):
        r = fn(text)
        return tuple(r) if isinstance(r, list) else r

    @functools.wraps(fn)
    def call(text):
        r = cached(text)
        return list(r) if isinstance(r, tuple) else r
    call.cache_info = cached.cache_info     # type: ignore[attr-defined]
    call.cache_clear = cached.cache_clear   # type: ignore[attr-defined]
    return call


# negations are checked first: "no evidence of exploitation in the wild" must be "no", not "yes"
_NEG = re.compile(
    r"\b(no (?:evidence|indication|reports?|known)\b[^.]{0,60}\b(?:exploit|in the wild|attack)"
    r"|not aware of (?:any )?(?:active )?(?:exploit|attacks?|in[- ]the[- ]wild|malicious)"
    r"|not (?:been |being )?(?:actively )?exploited"
    r"|has not been exploited"
    # live 2026-11-18: Cyberscoop on Java4Shell — 「No exploitation in the wild had been reported as of this article's
    # publication」 — read as exploited, and the event became a P0 the team channel received
    r"|no (?:active |known |confirmed )?exploitation\b[^.]{0,60}\b(?:reported|observed|seen|detected|known|confirmed)"
    r"|(?:none|no one|nothing)\b[^.]{0,60}\b(?:added to|listed in)\b[^.]{0,30}\b(?:KEV|Known Exploited)"
    # Tenable's Java4Shell FAQ, 11-17: 「we are not aware of any reports of exploitation …, and it is not listed in CISA's
    # Known Exploited Vulnerabilities (KEV) catalog」 — 「Known Exploited」 was read as exploited
    r"|not aware of (?:any )?(?:public )?reports? of (?:active )?exploitation"
    # ZDI's monthly review: 「None of the other Adobe bugs … are listed as publicly known or under active attack」
    r"|\b(?:none|no)\b[^.]{0,100}\b(?:under active attack|actively exploited|exploited in the wild)"
    r"|\bnot (?:been |yet )?(?:listed|included|added)\b[^.]{0,40}\b(?:KEV|Known Exploited)"
    # cyberscoop on OpenEMR, 12-08 audit: 「But they aren’t on the known exploited vulnerabilities list」 — the catalog's name
    # read as a claim; the Veeam event it had attached to became P1 confirmed
    r"|\b(?:are|is|were|was)(?:n[’']t| not)\b[^.;,]{0,30}\b(?:on|in)\b[^.;,]{0,30}\b(?:KEV|Known Exploited)"
    # a key-theft notice: 「no malicious release has been found」 — the theft is the event, the tampered release is not
    r"|\bno (?:malicious|backdoored|compromised|tampered|trojani[sz]ed)\b[^.]{0,40}\b(?:versions?|releases?|updates?|builds?)\b)"
    r"|未(?:发现|监测到|观察到)[^。]{0,10}在野|暂无在野"
    # an advisory's status table: 「在野利用状态 未发现」 is a field name followed by "not found" (live 2026-11-11: 奇安信's
    # Apache HTTP/2 advisory read as exploited in the wild, T1 ⇒ P0)
    r"|在野利用(?:状态|情况)?\s*[:：]?\s*(?:未发现|未知|暂无|无\b|否)",
    re.IGNORECASE,
)
_YES = re.compile(
    r"\b(exploited in the wild|actively exploited|active exploitation|under active attack"
    r"|exploits? (?:for [^.]{0,60} )?exists? in the wild|exploitation in the wild"
    r"|may have been exploited|limited,? (?:and )?targeted attacks?|observed (?:being )?exploited"
    r"|exploited as a zero-?day|zero-?day (?:attacks?|exploited)|known exploited"
    # 「QNAP Warns Users as Plex2Shell Flaws Are Used to Hack NAS Devices」: a headline that says the flaws are in use
    r"|(?:are|were|is|was|being|been) (?:actively )?used (?:to|in attacks to) (?:hack|attack|breach|compromise|hijack)"
    # the attacker as the subject (12-08 timeliness review: 「Attackers are actively exploiting CVE-…」 and 「threat actors
    # have exploited …」 read as unclear, so the event waited for another report before it could be P0)
    # …not 「how attackers exploit」 (a technique, a webinar: 「How Hackers Exploit MFA: Webinar …」) nor a repository
    # name (sploitus 「PowerShell-for-Hackers exploit」) — renormalize dry run 12-08
    r"|(?<!how )(?<![-/])(?:hackers?|attackers?|threat actors?|adversar(?:y|ies)|cyber ?criminals?|ransomware (?:gangs?|groups?|operators?))"
    r"\s+(?:are\s+|have\s+(?:been\s+)?|were\s+|now\s+)?(?:actively\s+)?exploit(?:s|ed|ing)?"
    r"|exploited in (?:attacks|the wild)"
    # a legitimate project's own release, tampered and shipped, IS the attack (a supply-chain compromise in use) — not a
    # new typosquatted package (「malicious packages」 appear daily and stay unclear)
    r"|(?:malicious|backdoored|compromised|tampered|trojani[sz]ed)\s+(?:[\w.@/-]+\s+){0,2}(?:versions?|releases?|updates?|builds?)"
    # …and something happened to it: shipped, found, or doing harm — 「malicious update protection」 is a product feature
    r"\s+(?:of\s+[\w.@/-]+\s+)?(?:(?:were|was|have been|has been|got|are|is)\s+)?"
    r"(?:published|pushed|released|uploaded|distributed|shipped|found|discovered|spotted|detected|leak(?:s|ed)?|steal(?:s)?|stole"
    r"|drop(?:s|ped)?|deliver(?:s|ed)?|install(?:s|ed)?))\b"
    r"|投毒版本|恶意版本(?:已|被)?(?:发布|推送)|被植入后门的(?:版本|更新)"
    r"|Exploited:Yes|在野利用|已被(?:黑客)?利用|已发现在野",
    re.IGNORECASE,
)
_POC = re.compile(r"\b(proof[- ]of[- ]concept|PoC (?:exploit|released|published|available)|exploit code (?:released|published))\b"
                  r"|PoC已公开|POC公开|公开了?(?:PoC|POC|利用代码)", re.IGNORECASE)
# a statement that a working / public exploit exists (decision 2026-12-17). Live 12-16/17, CVE-2026-145930 「Dirty Wrap」:
# oss-security 「The exploit linked below was confirmed effective in the 6 major distros」, Telegram 「Public exploit out.」,
# a CERT advisory's table 「POC状态 已公开 … EXP状态 已公开」 — none read as an exploit, the event stayed P2. The bare words
# exploit / exploited / exploitation say nothing of the kind (「could be exploited」), and neither does a denial or a
# hypothetical in front of the phrase (_POC_PUBLIC_NEG) or after it (_POC_PUBLIC_NOT). 「exploit」 as a verb is no exploit:
# 「public」 is read only after a linking verb (「the exploit is public」) — a 30-day dry run found Talos' 「actors exploit
# public-facing application vulnerabilities」. CVE records (VulDB's CNA) say 「The exploit has been published and
# may be used」 — VulDB's own finding, read as one
_POC_PUBLIC = re.compile(
    r"\bpublic(?:ly)?(?:[- ]available|[- ]released)? exploits?\b"
    r"|\bexploits?(?: code)? (?:(?:is|are|was|were|has been|have been) )?(?:now |already )?(?:publicly )?(?:available|released|published)\b"
    r"|\bexploits?(?: code)? (?:is|are|was|were|has been|have been)(?: now| already)? public\b(?![- ]facing)"
    r"|\bexploits? (?:is |are )?out\b(?![- ]of)"
    r"|\bworking (?:exploits?|PoC)\b|\bexploits? linked below\b|\bexploits?\b[^.]{0,60}?\bconfirmed (?:effective|working|to work)\b"
    r"|(?:利用代码|EXP|漏洞利用|利用工具)\s*(?:状态\s*[:：]?\s*)?已(?:经)?公开|POC\s*状态\s*[:：]?\s*已公开"
    r"|已有公开(?:的)?(?:漏洞)?利用|公开(?:的)?(?:漏洞)?利用(?!状态|情况)", re.IGNORECASE)
# …read on the words before the phrase, within its sentence: 「no public exploit」, 「not aware of any public exploit」,
# 「before a public exploit appears」, 「if a working exploit is released」, 「暂无公开利用」, 「尚未发现公开利用」
_POC_PUBLIC_NEG = re.compile(
    r"\b(?:no|not|never|without|lack of|yet to|before|until|unless|once|if|whether|when)\b[^.!?;。！？；\n]{0,30}$"
    r"|(?:暂无|尚无|尚未|没有|未发现|未见|未)(?:有|出现|发现)?(?:任何)?$", re.IGNORECASE)
# …and on the words after it: a denial (「is not available」), or a question — an FAQ heading 「Is exploit code available?」
# (Tenable), a table's column 「公开利用链是否可RCE」 (ThreatBook) — both from the same dry run
_POC_PUBLIC_NOT = re.compile(r"^\s*(?:(?:is|are|was|has|have)\s+)?(?:not|never)\b|^\s*(?:isn|aren|wasn|hasn|haven)['’]t\b"
                             r"|^[^.!。！\n]*[?？]|^[^。！？\n]{0,6}是否", re.IGNORECASE)

# the loss words: on their own they make an incident only outside a result / position / valuation (web3_incident).
# The theft words are _THEFT, next to web3_incident — one list, not two (two copies left M162 / M1347 testing a dead one)
_LOSS_WORD_INCIDENT = re.compile(r"\b(?:loss|lost)\b|损失", re.IGNORECASE)
_SEC_EVENT = re.compile(
    r"\b(zero-?day|0-?day|ransomware|data breach|breach(?:ed)?|hack(?:ed)?|exploit(?:ed|ation)?|backdoor"
    r"|supply[- ]chain attack|malware|leak(?:ed)?|vulnerabilit(?:y|ies)|RCE|remote code execution)\b"
    r"|(?<![A-Za-z0-9])CVE-\d{4}"     # lookbehind, not \b: a CVE next to Chinese text (「厂商发布CVE-2026-1234修复」)
    # a supply-chain compromise names no flaw: stolen signing / CI keys, a malicious release, a hijacked package.
    # Live 2026-12-07: Aikido's 「Stolen HashiCorp release keys put Terraform and Vault users at risk」 matched no word
    # above, stayed context and opened no event — a colleague looked for it in the radar and found nothing
    r"|\b(?:stolen|leaked|exposed|compromised)\s+(?:[\w.-]+\s+){0,2}(?:keys?|credentials?|tokens?|secrets?|certificates?)\b"
    r"|\b(?:signing|release|private|CI|API|access|publishing)\s+(?:keys?|credentials?|tokens?|secrets?)\s+(?:were\s+|was\s+)?(?:stolen|leaked|exposed|compromised)\b"
    r"|\bmalicious\s+(?:[\w.-]+\s+){0,2}(?:packages?|releases?|versions?|updates?|builds?|commits?|extensions?|libraries|library|dependenc(?:y|ies)|images?|binar(?:y|ies)|plugins?)\b"
    r"|\b(?:hijack(?:ed|ing)?|typosquat\w*|account takeover)\b"
    r"|漏洞|勒索|泄露|攻击|在野|被黑|入侵|投毒|失陷|劫持|恶意(?:包|版本|更新|插件|代码)|(?:密钥|凭证|凭据|令牌)(?:被盗|遭窃)",
    re.IGNORECASE,
)

_AMOUNT = re.compile(
    # 「$137 万」 / 「$1.2 亿」: a dollar sign with a Chinese unit (live 2026-11-13: a tweet's 「滑点损失 $137 万」 read as
    # $137 and, being T1, replaced the event's $1.37M headline). 万 / 亿 end a number without a word boundary before 美元.
    r"(?:US)?\$\s?~?\s?([0-9][0-9,]*(?:\.[0-9]+)?)\s*(k|thousand|m|mn|million|b|bn|billion|万|亿)?(?:\b|(?<=[万亿]))"
    r"|([0-9][0-9,]*(?:\.[0-9]+)?)\s*(万|亿)?\s*美元"
    # a dollar stablecoin is dollars (live 2026-11-16, Lighter: 「提取约 1039 万 USDC」 / 「约 1039 万 USDC 被转出」 named no
    # amount, so the first two reports opened no event and their name never reached the one that formed later)
    r"|(?<![A-Za-z0-9.,])([0-9][0-9,]*(?:\.[0-9]+)?)\s*(k|thousand|m|mn|million|b|bn|billion|万|亿)?\s*枚?\s*"
    r"(?:USDC|USDT|DAI|FDUSD|USDe|PYUSD|BUSD|USD1)(?![A-Za-z0-9])"   # USD1: World Liberty's dollar coin
    # 「Bitget Loses USD 351.6 Million」 (TRM, live 2026-11-05: no amount, so the theft stayed a separate event) — but not the
    # ticker USD1 (live 2026-12-02: 「2782.4 万枚 USD1 从 Binance 黑客钱包转回」 read as $1, and the Binance theft's loss
    # became $1.00); 「USD1.2M」 is still $1.2M
    r"|\bUSD(?!1(?![0-9.,]))\s?~?\s?([0-9][0-9,]*(?:\.[0-9]+)?)\s*(k|thousand|m|mn|million|b|bn|billion)?\b",
    re.IGNORECASE,
)
_MULT = {"k": 1e3, "thousand": 1e3, "m": 1e6, "mn": 1e6, "million": 1e6, "b": 1e9, "bn": 1e9, "billion": 1e9,
         "万": 1e4, "亿": 1e8}


# Which measure an amount in a report is (live 2026-10-30, the Binance theft: one headline number mixed the loss with
# freezes, borrows / sales inside the story and an estimate of user assets). Frozen wins over context, context over loss;
# a headline with neither cue is a loss figure. Decided on the report's title — that is where 快讯 / tweets state what the
# number is.
# seize / forfeit: 12-08 audit — 「US sues to seize $1.1 billion…」 and about 30 more DOJ seizure reports in the Binance
# story read as new losses (「seiz(?:ed|ure)」 missed the verb)
_FROZEN = re.compile(r"\b(?:froze|frozen|freez\w*|blacklist\w*|recover(?:ed|s)?|seiz\w*|forfeit\w*|returned)\b"
                     r"|冻结|追回|返还|归还|没收", re.IGNORECASE)
# 「（未扣除已冻结及返还资金）」 says the number is *before* freezes: the negated phrase is removed before any cue is read
# (live 2026-11-01, PANews' monthly roundup — its yearly total read as a freeze)
# 「court refuses to seize cryptocurrency」 is no seizure (12-08: 「Over $75,000 in USDT stolen … : court refuses to seize
# cryptocurrency」 lost its loss once 「seize」 became a freeze word)
_NEGATED = re.compile(r"(?:未扣除|不含|未计入|不包括|扣除前|before|excluding|not including|refus\w* to|declin\w* to"
                      r"|拒绝)[^，。；;,)）]{0,24}", re.IGNORECASE)

# An industry roundup ("10月加密行业重大黑客事件达56起，损失达64.8亿美元", "Crypto hacks in October: $6.5B") reports
# statistics across incidents: none of its amounts is the event's loss or freeze (live 2026-11-01: its yearly $8.6B
# total became the Binance frozen headline). Decided on the title.
_ROUNDUP = re.compile(
    r"\d+\s*起|(?:月度|年度|季度|上半年|下半年|全年|今年|年内|本月|本周|周报|月报)|(?:\d{1,2}|[一二三四五六七八九十]+)月[^，。]{0,8}(?:黑客|攻击|安全)事件"
    r"|\b(?:monthly|weekly|quarterly|year-to-date|ytd|roundup|recap|this year|so far in 20\d\d)\b"
    r"|\b(?:hacks?|exploits?|losses)\b[^.]{0,40}\bin (?:january|february|march|april|may|june|july|august|september|october"
    r"|november|december|q[1-4]|20\d\d)\b|\b\d+\s+(?:hacks|exploits|incidents)\b"
    # live 2026-11-11: 「#CertiKStatsAlert 🚨 In October we've confirmed ~$6.5B lost to exploits」 — a month's tally that
    # became a $9.2B "incident" at the top of the loss ranking
    r"|\bin (?:january|february|march|april|may|june|july|august|september|october|november|december|q[1-4])\b"
    r"[^.]{0,60}\blost to (?:hacks?|exploits?|scams?|attacks?)\b|#\w*stats\w*alert", re.IGNORECASE)


# A how-to / explainer / guide is advice, not a report of an event (live 2026-11-25: Securelist's 「How to protect against
# preinstalled Android malware」 — one T1 article, "exploited" because the malware it describes is in the wild — opened
# a vulnerability P0 of its own). Headline-anchored: 「How attackers exploited X」 is a report and does not match.
_GUIDE_TITLE = re.compile(
    r"^\s*(?:how to (?:protect|defend|detect|prevent|secure|mitigate|stay safe|avoid|harden|spot|check|tell)\b"
    r"|(?:a |the )?(?:beginner'?s |complete |practical )?guide (?:to|for)\b|what (?:is|are) (?:a |an |the )?\w"
    r"|(?:\d+ )?(?:tips|best practices|ways) (?:to|for)\b)"
    r"|^\s*如何(?:防范|防御|防护|保护|检测|识别|应对|避免|加固)|(?:防护|安全|加固|排查)指南\s*$"
    # a buyer's guide or a product launch names threats to sell a product (12-08 dry run of the supply-chain words:
    # 「12 Account Takeover (ATO) Protection Solutions : The 2026 Buyer’s Verdict Guide」, 「Stop Malicious Dependencies
    # Before they Execute: Evo Dependency Firewall is Launching to Open Preview」)
    r"|\bbuyer[’']?s\b.*\bguide\b|\bis launching\b|\b(?:open|public) preview\b|\bnow (?:generally )?available\b"
    # a vendor's periodic report, product introduction or podcast (12-08 review: 9 of the 10 events since 11-17 made of
    # research-blog reports only — 「The State of Ransomware Q3 2026」, 「30th November – Threat Intelligence Report」,
    # 「Exploits and vulnerabilities in Q3 2026」, 「Introducing Function-Level Reachability for Rust」, a Risky Biz podcast)
    r"|^\s*(?:the )?state of\b|\bthreat intelligence report\s*$|\b(?:in|for) Q[1-4] 20\d\d\s*$|^\s*introducing\b"
    r"|\bpodcast\b"
    # a compliance / response playbook lists the CVEs to patch first (live 2026-12-08: Tenable's 「Start with exposure: a
    # BOD 26-04 compliance playbook for federal agencies」 named PHP2Shell's and Java4Shell's CVEs and joined the two)
    r"|\b(?:compliance|response|remediation|patching|patch) playbook\b",
    re.IGNORECASE)


def is_guide(title: str | None) -> bool:
    return bool(_GUIDE_TITLE.search(title or ""))


@_memo_text
def is_roundup_report(title: str | None) -> bool:
    return bool(_ROUNDUP.search(title or ""))


# industry statistics across incidents — a tally of many thefts, its own kind of digest: one outlet's copy is the same
# thing as another's (pipeline._digest_keys), and none is evidence for the incidents it adds up
_LOSS_TALLY_PAT = (
    # (R1.3, corpus story "ark-report": ARK Invest's 「自2017年以来加密行业因黑客攻击
    # 累计损失约269亿美元」 joined the Binance event through a body mention — 8 of its 15 reports)
    r"累计损失|行业(?:累计|全年|总)?损失|自\s*20\d\d\s*年(?:以)?来|首超链上收入"
    # a month's tally (12-08 audit: five copies of GoPlus's 「11 月 Web3 安全损失 2.37 亿美元，权限问题占 94.9%」 sat in the
    # French-bank theft event); an incident names a victim between the month and the loss (「12月3日，Upbit 遭攻击损失…」)
    r"|(?:\d{1,2}|[一二三四五六七八九十]+)\s*月(?:份)?\s*(?:Web3|加密(?:行业|货币)?|区块链|DeFi)\s*(?:安全)?\s*(?:事件)?\s*损失"
    r"|\bhack(?:ing)? losses (?:head|equal|hit|exceed|surpass|top)|\bsince 20\d\d\b[^.]{0,40}\blosses\b"
    # a year's tally (live 2026-12-15: CertiK's 「2026 年 Web3 安全事件损失达 96.2 亿美元」 and TRM's 「Crypto Hack Losses Reach
    # Record Nearly $9 Billion in 2026」 — 30 of the 45 reports of a Binance follow-up event, whose loss became $9.62B).
    # 「2026年12月3日，X 遭攻击损失…」 is an incident: the year is followed by a date, not by the industry
    r"|20\d\d\s*年\s*(?:度\s*)?(?:Web3|加密|区块链|DeFi)[^，。,；]{0,14}?(?:损失|被盗(?:金额|总额)?)"
    r"|\b(?:crypto|web3|defi|blockchain)\s+(?:hack(?:ing)?|attack|theft|exploit|security|scam)s?\s+losses\b"
    r"|\btheft records?\b|\brecord \$[\d.,]+\s*(?:b|bn|billion)\b[^.]{0,20}\blosses\b"
    r"|\b(?:crypto )?hacks? (?:hit|reach|top|near) (?:a )?record\b|\b20\d\d (?:crypto )?hack losses\b"
    # … and in theft words (live 2026-12-21: Chainalysis's yearly report and its copies — 「Crypto Theft Tops $10 Billion
    # Amid Rising Nation-State and AI Threats」, 「Annual Stolen Funds Exceed $10 Billion」, 「2026 年加密盗窃创历史新高」 —
    # sat in a bucket of 「loss」 articles that then absorbed the Binance theft). 「Crypto theft at」 only before a figure:
    # 「Crypto Theft Hits EU Entity」 / 「crypto theft at Bybit」 name a victim: only before a figure or 「record」
    r"|\bcrypto theft (?:tops|exceeds?|hits|reaches|surpass\w*|at) (?:a )?(?:record\b|\$?\d)|\b(?:annual|yearly) stolen funds\b"
    r"|\b(?:crypto )?theft estimates\b|\btheft losses (?:exceed|top|hit|reach)|\bof all crypto (?:stolen|taken)\b"
    # 「Crypto theft in 2026: losses exceed $10 billion」 (live 2026-12-21: still a $9B "theft" after the line above)
    r"|\bcrypto theft in 20\d\d\b"
    r"|20\d\d\s*年\s*加密(?:货币)?盗窃")
_LOSS_TALLY = re.compile(_LOSS_TALLY_PAT, re.IGNORECASE)
# A digest tells several stories under one headline: a weekly newsletter, a bulletin, a Patch Tuesday review, a market
# wrap. It is not a report OF an event (roadmap R8.3). In one week digests were the largest single source of wrong
# events: a bulletin lent the Apache event a $26M email scam and an "exploited" that was about Outlook; a newsletter
# naming two CVEs opened a P0 of its own; a threat-intelligence weekly merged unrelated incidents.
# "Security Bulletin" alone is a vendor's advisory (Android, NVIDIA, AWS) and is not matched.
_DIGEST_TITLE = re.compile(
    # "newsletter" / "weekly" as what the piece IS, not as its subject (「SEGA newsletter data breach」, 「Weekly Loss」)
    r"\bnewsletter\s*(?:round|edition|issue|#|\d|[:–-])|\b(?:weekly|monthly|daily) (?:newsletter|recap|roundup|round-up"
    r"|digest|review|report|update|threat|security|intel\w*)\b|\bweek in (?:security|review)\b|\bthis week in\b"
    r"|\b(?:roundup|round-up|recap|month in review|patch tuesday|threat intelligence report|security update review)\b"
    r"|\b(?:news|security|threat) digest\b|^(?:srsly )?risky (?:bulletin|biz|business)\b"
    r"|(?:安全|威胁|情报|漏洞|行业)(?:日报|周报|月报)|周报|要闻一览|要闻速览|(?:^|[：:｜|\s])(?:加密)?[早晚]报"
    r"|一周(?:安全)?(?:回顾|速览|盘点|要闻)|本周(?:安全)?(?:回顾|速览|要闻)"
    # daily round-ups (R1.6, live 2026-11-15: 「每日安全动态推送(26/11/9)」 chained an OpenSSH event to a Linux TCP CVE and
    # an APT flaw — one CVE key to one story, one name key to another)
    r"|每日(?:安全)?(?:动态|简讯|简报|资讯|速递|推送|情报)|安全(?:动态|资讯)(?:推送|汇总|速递)"
    r"|" + _LOSS_TALLY_PAT,
    re.IGNORECASE)
# a newsletter whose headline says nothing ("Never be afraid to ask questions"): it introduces itself in its opening
_DIGEST_LEAD = re.compile(r"this week'?s (?:edition|newsletter|episode)|welcome to this week|threat source newsletter", re.IGNORECASE)


def is_digest(title: str | None, text: str | None = None) -> bool:
    return bool(_DIGEST_TITLE.search(title or "") or _DIGEST_LEAD.search((text or "")[:600]))


def digest_kind(title: str | None, text: str | None = None) -> str | None:
    """What kind of digest: the phrase that makes it one, as a slug ("patch-tuesday", "weekly-recap", "newsletter").
    Two digests are the same thing only if they are the same kind (pipeline._digest_keys adds who and when)."""
    m = _DIGEST_TITLE.search(title or "") or _DIGEST_LEAD.search((text or "")[:600])
    if not m:
        return None
    if _LOSS_TALLY.search(title or ""):
        return "loss-tally"
    slug = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "-", m.group(0).lower()).strip("-")
    return "newsletter" if "newsletter" in slug or "edition" in slug or "this-week" in slug else slug
_CONTEXT = re.compile(
    r"\b(?:liquidat\w*|short(?:ed|ing|s)?|long(?:ed|s)?|profit\w*|arbitrag\w*|reserves?|market cap|volume|borrow\w*"
    r"|sold|sell(?:s|ing)?|dump\w*|swap\w*|holds?|holding"
    # a company's accounts, not a theft (live 2026-11-11: 「Bitmine posts $6.3B net loss for fiscal 2026」 read as a
    # $6.3B Web3 loss; Bitdeer's Q3 「net loss widens to $125.5 million」 likewise)
    r"|net loss\w*|operating loss\w*|unrealized|impairment\w*|revenue|earnings|fiscal|净亏损|未实现|浮亏|减值|营收|财报"
    # the victim's size, not its loss (live 2026-11-04: 「该行资产规模达2350亿美元」 became a $235B Web3 loss)
    r"|in assets|assets under management|AUM|TVL|total value locked|valuation|valued at|raised|funding"
    # the attacker spending / moving stolen funds — a part of the loss, never the loss (Pando: 「买入7548枚ETH，约合1672万」)
    r"|bought|buys?|buying|purchas\w*|launder\w*|tornado"
    # a demand or a unit price, not money lost (GMO: 「约80亿日元（约合5070万美元）的赎金要求」; 「均价2280.34美元」)
    r"|ransom\w*|average price|per (?:ETH|BTC|token|coin)|stakes?|shares|customer assets"
    # users withdrawing, not the attacker (「Binance net outflows surge to $5.8B as withdrawals resume」)
    r"|net (?:out|in)flows?)\b"
    r"|爆仓|做空|做多|浮盈|获利|盈利|套利|用户资产|储备|市值|交易量|借出|抛售|售出|卖出|兑换|换成|持有"
    # 出售 too (live 2026-12-15: 「币安黑客24小时内再出售26487枚ETH」 — the attacker's sale became the Binance follow-up
    # event's loss); 「转出」 is not here: 「热钱包异常转出 3.6 亿」 IS the theft
    r"|出售"
    r"|资产规模|资产总额|总资产|管理资产|管理规模|锁仓|估值|融资|买入|购入|抄底|洗走|洗钱|混币|Tornado|转移"
    r"|赎金|勒索金|均价|单价|价格|每枚|净流出|净流入|股份|股权|托管资产"
    # an offering, a raise, a revenue figure (12-08 audit: 「WHI Holdings因网络攻击取消7.52亿美元IPO」 a $752M P1,
    # 「Aikido融下3.7亿美元」, 「…近5亿美元的收入损失」)
    r"|(?<![A-Za-z])IPO(?![A-Za-z])|收入|融下|募得|募集|筹集|raises"
    # an old theft retold — the hacker of 「4 年前从 Pando Rings 项目盗取约 2200 万美元」 is moving funds now; that loss
    # is history, not this event's (live 2026-11-05: #6 on the wall's loss ranking)
    r"|(?:\d+|[一二三四五六七八九十两]+)\s*年前|\d+\s+years?\s+ago", re.IGNORECASE)


# an amount stated *as* the loss beats a context word elsewhere in a tweet ("$NEM Loss: ~$821,920 … as sell volume")
_LOSS_STATED = re.compile(r"\bloss:?\s*~?\s*\$|\b(?:lost|stolen|drained|exploited for|hacked for)\b[^.]{0,24}\$"
                          r"|\$\s?[0-9][0-9,.]*\s*(?:k|m|mn|b|bn|million|billion)?\b[^.]{0,30}\b(?:stolen|drained)\b"
                          r"|(?:被盗|损失|盗走|转走|(?<!净)流出|遭窃|失窃)(?:约|超过?|逾|达|近)?\s*[0-9]"
                          # a few words may sit between (「盗走欧盟实体1.06亿美元资金」) — then the number must be dollars and
                          # the gap no trade / ratio (「被盗关联地址已售出约470万枚UNI」, 「损失占用户资产比例为1.6%」)
                          r"|(?:被盗|损失|盗走|遭窃|失窃)[^，。；;0-9售卖买兑换借持占比]{1,8}?(?:约|超过?|逾|达|近)?\s*"
                          r"[0-9][0-9,.]*\s*(?:万|亿)?美元", re.IGNORECASE)




# a report saying the victim was hit AGAIN is a new incident (live 2026-11-11: 「Initia confirms second exploit in 3
# weeks, $3.27M stolen」 joined the 10-23 Initia event by name while the 11-10 one stood alone)
_REPEAT = re.compile(r"\b(?:second|another|new|fresh|third|latest)\s+(?:\w+\s+){0,2}(?:exploit|hack|attack|breach|incident|drain)s?\b"
                     r"|\b(?:hacked|exploited|attacked|drained|breached)\s+again\b|再次|又一次|第二次|第三次|又遭|再度", re.IGNORECASE)


# A figure the report denies, or funds released: it outranks a stated loss (12-08 audit, both P1: 「OKX Star辟谣交易所被盗超
# 20亿美元的说法」 made a $2.0B theft, 「… as $1.9B Unfrozen」 a $1.9B one). Not 「denies」 / 「rumours」: 「X denies
# insolvency rumours after $40M hack」 states the loss.
_NOT_A_LOSS = re.compile(r"辟谣|不实|谣言|假消息|解冻|\b(?:FUD|debunk\w*|false (?:claims?|reports?)|unfr[eo]\w*)\b",
                         re.IGNORECASE)


def attacker_moves(title: str | None) -> bool:
    """The attacker moving / selling / laundering what it stole (pipeline._follow_up_later)."""
    return bool(_ATTACKER_MOVES.search(title or ""))


def repeat_incident(title: str | None) -> bool:
    return bool(_REPEAT.search(title or ""))


@_memo_text
def amount_kind(text: str | None) -> str:
    """'frozen' | 'context' | 'loss' for the amount a report states: frozen > not-a-loss > stated loss > context > loss."""
    t = _NEGATED.sub("", text or "")
    if _FROZEN.search(t):
        return "frozen"
    if _NOT_A_LOSS.search(t):
        return "context"
    if _not_incident_head(t.split("\n", 1)[0]):      # a legal step, a result, a forecast, a sale (decision 2026-12-21)
        return "context"
    if _ATTACKER_LOSS.search(t) or _ATTACKER_MOVES.search(t) or _FUND_FLOW.search(t):
        return "context"
    if _LOSS_STATED.search(t) or not _CONTEXT.search(t):
        return "loss"
    return "context"


# Shared text helpers. The attack-stage rules that lived here (phase / PHASES) moved to radar.stages, the one stage enum.
_A = r"(?<![A-Za-z0-9])"          # ASCII lookarounds: \b never fires next to CJK text
_Z = r"(?![A-Za-z0-9])"
_CLAUSE = re.compile(r"[，,；;。：:！？!?\n]|\.(?=\s)")


_ACTORS = ((re.compile(_A + r"(?:North Korea\w*|DPRK|Lazarus|TraderTraitor|BlueNoroff|APT38)" + _Z + r"|朝鲜", re.IGNORECASE),
            "North Korea (Lazarus / TraderTraitor)"),)


# A denial or rebuttal of the link names nobody (04-reconstruction B1: a T1/T2 「No evidence links the hack to North
# Korea」 showed 「归因 North Korea · 已点名」). Two reaches:
# - a rebuttal ("no evidence", "rejects blame", 辟谣 …) is about the attribution itself, so it voids its whole sentence:
#   in 「no evidence, as of today, links … to Lazarus」 the actor sits in a later clause than the negation;
# - a plain negation ("unrelated", "denied", "not tied", 无关, 并非 …) is about whatever its clause says, so it voids only
#   that clause: 「朝鲜黑客组织Lazarus所为，与此前Phemex事件无关」 and "Lazarus behind the hack, says ZachXBT, who denied any
#   role of insiders" still name Lazarus (review of p0/signals: the sentence-wide reach lost both).
# not 未发现 / 不是: 「…或涉朝鲜，未发现私钥泄露」 denies something else in the same clause
_REBUTTAL = re.compile(_A + r"(?:no evidence|rejects? (?:blame|claims?|reports?|attribution)|rebut\w*|refut\w*"
                       r"|no (?:link|connection))" + _Z + r"|驳斥|辟谣|没有证据", re.IGNORECASE)
_NEGATION = re.compile(_A + r"(?:not (?:related|linked|connected|tied|involved|responsible|behind)|unrelated"
                       r"|den(?:y|ies|ied))" + _Z + r"|否认|无关|并非", re.IGNORECASE)
_SENTENCE = re.compile(r"[。！？；;!?\n]|\.(?=\s)")


def _strip_denials(text: str) -> str:
    return "\n".join(c for s in _SENTENCE.split(text) if not _REBUTTAL.search(s)
                     for c in _CLAUSE.split(s) if not _NEGATION.search(c))


@_memo_text
def attribution_actor(text: str | None) -> str | None:
    """A named threat actor the text attributes the incident to — a linkage ("same attacker as …") is not an actor, nor
    is a sentence denying the link."""
    text = _strip_denials(text or "")
    return next((name for rx, name in _ACTORS if rx.search(text or "")), None)


# an FAQ heading asks, it does not say: 「Has Java4Shell been exploited in the wild?」 (Tenable, 11-17 — answered "no")
_QUESTION = re.compile(r"(?i)^\s*(?:has|have|is|are|was|were|do|does|did|can|could|will|would)\b[^.!]{0,160}?(?:\?|$)")


def _exploited_sentence(text: str) -> Exploited:
    if _NEG.search(text):
        return "no"
    if _QUESTION.match(text):
        return "unclear"
    return "yes" if _YES.search(text) else "unclear"


# Path A to P0 (Neo 2026-11-18: 「爆出来就应该挺重要」, 「CVSS ≥ 9 或明确未认证 RCE」): a sentence that says the flaw is
# critical — an unauthenticated / pre-auth remote code execution, or a CVSS base score of 9.0–10.0
_CRITICAL = re.compile(
    r"(?i)\b(?:unauthenticated|pre-?auth(?:entication)?|without (?:any )?authentication|no authentication)\b[^.]{0,80}?"
    r"\b(?:remote code execution|RCE|arbitrary code execution|code execution)\b"
    r"|\b(?:remote code execution|RCE)\b[^.]{0,40}?\b(?:unauthenticated|pre-?auth(?:entication)?|without (?:any )?authentication)\b"
    r"|(?:未认证|无需认证|免认证|未经身份验证|无需身份验证)[^。]{0,30}?(?:远程代码执行|代码执行|RCE)"
    r"|\bCVSS(?:\s*v?[234](?:\.\d)?)?(?:\s*base)?(?:\s*score)?(?:\s*of)?\s*[:：]?\s*(?:9\.\d|10(?:\.0)?)\b"
    # 「a critical 9.8-rated flaw」, 「rated 9.8 out of 10」, 「severity score of 9.8」 (live 2026-11-19: the vCenter tweet
    # "A critical 9.8-rated VMware vCenter flaw" was not read as critical — only 「CVSS 9.8」 was)
    r"|(?<![\d.])(?:9\.\d|10(?:\.0)?)[- ]rated\b"
    r"|\brated (?:a )?(?:9\.\d|10(?:\.0)?)(?:\s*(?:/|out of)\s*10)?(?![\d.])"
    r"|\bseverity (?:score|rating) of (?:9\.\d|10(?:\.0)?)(?![\d.])")
# 「does not allow unauthenticated RCE」 / 「requires authentication」 next to it is not the claim
_CRITICAL_NEG = re.compile(r"(?i)\b(?:does not|doesn't|cannot|can't|not)\s+(?:allow|lead to|enable|permit)\b"
                           r"|\brequires? (?:prior |valid )?authentication\b")


def _critical_sentence(text: str) -> Exploited:
    if not _CRITICAL.search(text):
        return "unclear"
    return "no" if _CRITICAL_NEG.search(text) else "yes"


# Path C (2026-11-26, PostgreSQL CVE-2026-6460: 「a database user who can create objects run code on the server」 with a
# public PoC, CVSS 8.8 — authenticated, so not 「critical」, and it was never pushed): a report that THE EVENT's flaw
# executes code. Same attribution as critical_about; the cloud-product, exploit and reporter conditions are pipeline's.
_CODE_EXEC = re.compile(
    r"(?i)\b(?:remote code execution|RCE|arbitrary code execution|execute (?:arbitrary )?(?:code|commands|system commands)"
    r"|run (?:arbitrary )?code|(?:os |system )?command execution|code execution)\b"
    r"|(?:远程代码执行|任意代码执行|执行任意(?:代码|命令|系统命令)|命令执行)")
_CODE_EXEC_NEG = re.compile(r"(?i)\b(?:does not|doesn't|cannot|can't|not|no)\s+(?:allow|lead to|enable|permit|result in)\b"
                            r"[^.]{0,30}\bcode execution\b|\bno (?:evidence of )?(?:remote )?code execution\b")


def _code_exec_sentence(text: str) -> Exploited:
    if not _CODE_EXEC.search(text):
        return "unclear"
    return "no" if _CODE_EXEC_NEG.search(text) else "yes"


def code_exec_about(title: str, text: str, own_cves: set[str], event_cves: set[str]) -> bool:
    return bool(_claim_about(_code_exec_sentence, title, text, own_cves, event_cves))


# Path C's second branch (decision 2026-12-17, after CVE-2026-145930 「Dirty Wrap」 — any unprivileged user → root, Docker
# container → host, public exploit — stayed P2): a report that THE EVENT's flaw gives root / SYSTEM / kernel privileges or
# escapes a container, VM or sandbox. Root, not 「privileges」: an application's own escalation (subscriber → admin) does
# not qualify, and the component gate (radar.p0class Product.host) keeps a browser's sandbox escape out.
_ROOT_VERB = (r"(?:gain(?:s|ed|ing)?|obtain(?:s|ed|ing)?|get(?:s|ting)?|gives?|gave|grant(?:s|ed|ing)?|achiev(?:e|es|ed|ing)"
              r"|acquir(?:e|es|ed|ing)|escalat(?:e|es|ed|ing|ion)|elevat(?:e|es|ed|ing|ion))")
_ESCAPED = r"(?:containers?|VMs?|virtual machines?|guests?|sandbox(?:es)?)"
_ROOT_ESCAPE = re.compile(
    rf"(?i)\b{_ROOT_VERB}\b[^.]{{0,30}}?(?:\broot\b(?!\s+(?:cause|causes|directory|folder|path|certificates?|certs?|CAs?|domains?"
    r"|zones?|of|keys?|store|node)\b)|\b(?-i:SYSTEM)\b|\bkernel[- ](?:level |mode )?privileges?\b|\bring ?0\b)"
    r"|\blocal privilege (?:escalation|elevation)\b|\b(?-i:LPE)\b"
    rf"|\b(?:container|VM|guest|sandbox|hypervisor)[- ]escapes?\b|\bescap(?:e|es|ed|ing)\b[^.]{{0,40}}?\b{_ESCAPED}\b"
    rf"|\bescap(?:e|es|ed|ing)\b[^.]{{0,40}}?\bto the host\b|\bbreak(?:s|ing)? out (?:of|from) (?:the |a |its )?{_ESCAPED}"
    r"|\bguest[- ]to[- ]host\b|\bcontainers?\s*(?:→|->|to)\s*(?:the )?host\b"
    r"|提权(?:到|至)\s*root|本地(?:权限)?提权|本地权限提升|(?:获得|获取|拿到)\s*root\s*权限|容器逃逸|虚拟机逃逸|逃逸(?:到|至)宿主机")
# a denial, or root as what the attacker must already have (「requires root」, 「who already has root」)
_ROOT_ESCAPE_NEG = re.compile(
    r"(?i)\b(?:does not|doesn't|cannot|can't|not|no)\s+(?:allow|lead to|enable|permit|result in)\b[^.]{0,40}"
    r"\b(?:root|privilege (?:escalation|elevation)|escape)\b|\bno (?:container |VM |guest |sandbox )?escape\b"
    r"|\b(?:requires?|requiring|already (?:has|have|having)|who (?:already )?(?:has|have))\s+(?:\w+\s+){0,2}root\b"
    r"|(?:无法|不能|不会)(?:导致)?(?:逃逸|提权)")


def _root_escape_sentence(text: str) -> Exploited:
    if not _ROOT_ESCAPE.search(text):
        return "unclear"
    return "no" if _ROOT_ESCAPE_NEG.search(text) else "yes"


def root_escape_about(title: str, text: str, own_cves: set[str], event_cves: set[str]) -> bool:
    return bool(_claim_about(_root_escape_sentence, title, text, own_cves, event_cves))


def critical_about(title: str, text: str, own_cves: set[str], event_cves: set[str]) -> bool:
    """Does this report say THE EVENT's flaw is critical (unauthenticated RCE, or CVSS ≥ 9)? Attributed to the event the
    way exploited_about attributes 「exploited」 — a newsletter's sentence about another bug is not this event's."""
    return bool(_claim_about(_critical_sentence, title, text, own_cves, event_cves))


def exploited_about(title: str, text: str, own_cves: set[str], event_cves: set[str]) -> bool:
    """Does this report say that THE EVENT's vulnerability is being exploited? `exploited()` answers for a text; a text
    is often about several things. Live 2026-11-14, three P0s: a disclosure-policy post (its sentence about "actively
    exploited" bugs in general), a newsletter attached to the Apache event through one CVE (its exploited sentence was
    about another story), a weekly digest. The claim counts when its sentence
      - names a CVE of the event; or
      - is the headline; or
      - names no CVE, and the report is about this event only (every CVE it names is the event's); or
      - names no CVE in a report that names none at all, and the sentence shares a name with the headline
        ("SignDrop … exploited" under a SignDrop headline — not a remark in a policy essay)."""
    if (said := _claim_about(_exploited_sentence, title, text, own_cves, event_cves, decide=False)) is not None:
        return said
    # No sentence here says it, yet the report was judged "exploited": the sentence lies beyond the stored text (items
    # keep Limits.ITEM_TEXT_MAX characters), or the judgement predates a rule. Only the first is believed — a text that
    # was not cut is all there is unless today's rule reads the whole text as exploited (a headline 「Flaws Are Used to
    # Hack…」) — live 2026-11-18: Tenable's 3,470-character Oracle patch-day post, judged "exploited" by an older rule,
    # made Java4Shell 「有在野利用报道」 and posted a thread reply nobody's sentence supports.
    whole = exploited(f"{title or ''}\n{text or ''}")
    return (whole == "yes" or (whole != "no" and len(text or "") >= Limits.ITEM_TEXT_MAX)) and own_cves <= event_cves


def _claim_about(sentence: Callable[[str], str], title: str, text: str, own_cves: set[str], event_cves: set[str],
                 decide: bool = True) -> bool | None:
    """The attribution rule both claims share (see exploited_about). decide=False ⇒ None when no sentence makes the
    claim (the caller has a fallback)."""
    head = {t for t in re.findall(r"[A-Za-z][A-Za-z0-9]{3,}", title or "")}
    found = False
    for n, s in enumerate([title or "", *_SENTENCE.split(text or "")]):
        if sentence(s) != "yes":
            continue
        found = True
        named = {f"CVE-{y}-{m}" for y, m in _CVE.findall(s)}
        if named:
            # an event nobody gave a CVE yet (a media report whose CVE is not a key) has nothing to contradict the claim
            if named & event_cves or not event_cves:
                return True
            continue
        if n == 0 or (own_cves and own_cves <= event_cves):
            return True
        if not own_cves and head & set(re.findall(r"[A-Za-z][A-Za-z0-9]{3,}", s)) - _HEAD_COMMON:
            return True
    if found:
        return False
    return False if decide else None


_CVE = re.compile(r"(?<![A-Za-z0-9])CVE-(\d{4})-(\d{4,7})(?![A-Za-z0-9])", re.IGNORECASE)   # = keys.CVE_RE (keys imports nothing)
# words a headline and any sentence share without naming anything
_HEAD_COMMON = frozenset(["Vulnerability", "Vulnerabilities", "Security", "Exploit", "Exploited", "Exploits", "Attack",
                          "Attacks", "Attackers", "Zero", "Critical", "Update", "Updates", "Advisory", "Patch", "Flaw",
                          "With", "From", "That", "This", "Have", "Been", "Will", "Edition", "Policy"])


def exploited(text: str) -> Exploited:
    """Judged per sentence: a negation in one ("no evidence of exploitation for the other bugs") does not cancel "actively
    exploited" in another (07-code-quality B5: Patch Tuesday roundups read as not exploited). Within a sentence the
    negation still wins."""
    if not text:
        return "unclear"
    verdicts = {_exploited_sentence(s) for s in _SENTENCE.split(text)}
    return "yes" if "yes" in verdicts else "no" if "no" in verdicts else "unclear"


def poc(text: str) -> bool:
    text = text or ""
    if _POC.search(text):
        return True
    return any(not _POC_PUBLIC_NEG.search(text[:m.start()]) and not _POC_PUBLIC_NOT.search(text[m.end():])
               for m in _POC_PUBLIC.finditer(text))


# A loss that is not an incident: a company's result, a trader's position, a holding's mark-to-market. Live 2026-11-16
# the loss board's top three non-Binance rows were these — 「BitMine … $8.83 billion loss」 (unrealised), 「Whale … closing
# his long … at a $2.45M loss」, 「Dunamu Swings to $13.8 Million Q3 Net Loss」 — each became a "Web3 theft" because the
# word "loss" alone made one. Only a theft word makes such a text an incident.
# fund flows: 「Bitcoin ETFs Lost a Record $6.2 Billion: Which Two Altcoins Escaped?」 — investors leaving, not a theft
# (live 2026-12-15: opened a P2 event of its own once the Binance event stopped holding it through tok:etfs, and its
# $6.2B read as that event's loss). Not an incident, and its figure is context
_FUND_FLOW_PAT = r"\b(?:ETF|ETP|fund)s?\b[^.]{0,30}\b(?:lost|lose|loses|losing|bleed\w*|outflows?)\b"
_FUND_FLOW = re.compile(_FUND_FLOW_PAT, re.IGNORECASE)
_NOT_INCIDENT_LOSS = re.compile(
    r"\b(?:net|operating|quarterly|annual|Q[1-4]|unreali[sz]ed|paper|trading)\s+(?:\w+\s+)?loss(?:es)?\b"
    r"|\bfirst\s+operating\s+loss\b|\bswings?\s+to\b[^.]{0,40}\bloss\b"
    r"|\bclos(?:es|ed|ing)\s+(?:his|her|their|its|a|the)\s+(?:\w+\s+)?(?:long|short)\b|\bat\s+a\s+\$?[\d.,]+\s*[KMB]?\s+loss\b"
    r"|\bworst\s+asset\b|净亏损|经营亏损|营业亏损|季度亏损|财报|浮亏|账面亏损|平仓"
    # a market move: 「Nasdaq closes with 2.5% loss」 (CoinDesk live updates, 2026-11-16, in Dunamu's event)
    r"|\b\d+(?:\.\d+)?\s?%\s+(?:\w+\s+)?loss(?:es)?\b|跌幅"
    # a liquidated position: 「Machi … got liquidated again」, 「多头仓位…遭完全清算，损失1769万美元」 (live, 2026-11)
    r"|\bliquidat(?:ed|ion|ions)\b|爆仓|强平|遭(?:完全)?清算|仓位[^，。]{0,12}清算"
    r"|\b(?:leveraged\s+)?(?:long|short)\s+positions?\b|杠杆(?:多|空)单"   # 「Machi … to fund leveraged long positions」
    # live 2026-12-21 (decision 2026-12-21), each opened a web3 event on the bare word 「loss」, some at P1 / P0:
    # an analyst's forecast — 「Morgan Stanley Sees Anthropic Stock Up 44% Despite an Expected $20 Billion Loss in 2027」
    # (the seed of the bucket that later absorbed the Binance theft)
    r"|\b(?:expected|projected|forecast(?:ed)?|anticipated|predicted)\s+(?:\S+\s+){0,3}?loss(?:es)?\b"
    # a filing / write-down / book loss — 「Forward Industries confirms $548M loss in audited 10-K as Solana treasury
    # halves」 raised that bucket to P0; 「英伟达计提 18 亿美元资产减值损失」, 「Tether 黄金及比特币持仓账面损失或达 60.6 亿美元」 (P1 $6.06B),
    # a stock's investors marked to market — 「路透：Trump Media 投资者损失或超 22 亿美元」 (the replay made it a $2.2B P1)
    r"|\b10-[KQ]\b|\b(?:impairment|write-?downs?)\b|减值|账面损失|投资者(?:合计)?损失"
    # a sale at a loss — 「Tony G Corp sells half its bitcoin at a loss」 (P1 $116M), 「BTCS sold ether at a loss」
    r"|\bat a (?:steep |big |heavy |huge |significant |major )?loss\b"
    # a trader's own result — 「…, taking a ~$1.25M loss」, 「Whale Who Bought at $4,752 Now Sits on a $96M Loss」,
    r"|\b(?:tak(?:e|es|ing|en)|sits?|sitting|book(?:s|ed|ing)?|realiz(?:e|es|ed|ing))\s+(?:on\s+)?an?\s+~?\$?[\d.,]+\s*"
    r"(?:[KMB]|million|billion)?\s+loss\b"
    # 「AguilaTrades lost all 6 trades」, 「10 tokens traded, 10 losses」, 「Buy the Top, Sell the Bottom: How This ETH
    # Trader Lost $25 Million?」 (P1 each but the last), 「鲸鱼…多单…被清算，损失 $62 万」 (a P2 the replay raised to P1)
    r"|\b(?:lost|losing) all \d+ trades\b|\btokens? traded\b|\bwinning trades?\b|\bbuy the top\b|\bsell the bottom\b|被(?:全部|完全)?清算|遭\s*\d+\s*次清算"
    # coins presumed lost, not stolen: a quoted 「lost」 — 「$14.7B in ‘Lost’ Bitcoin Has Moved Since 2018: Report」 (P1
    # $14.7B), 「… Refuting $250 Billion ‘Lost’ Claim」 — and 「Galaxy Says Wallet Moves Inflated Bitcoin Loss Data」
    r"|['‘’\"“”]lost['‘’\"“”]|\bloss data\b"
    # a share of a holding — 「Texas lost half of its $10 million Bitcoin investment」
    r"|\b(?:lost|lose|loses|losing)\s+(?:half|a third|a quarter|\d+(?:\.\d+)?%)\s+of\b"
    # a sale, or not selling in time — 「赵长鹏：币安因未立即抛售FTT损失约5.8亿美元」 (not 「滑点损失」 alone: a tweet's
    # 「卖出 … 滑点损失 $137 万」 keeps its figure, tests/test_keys_signals.py)
    r"|(?:抛售|卖出|出售)[^，。；]{0,12}损失"
    r"|" + _FUND_FLOW_PAT,
    re.IGNORECASE)
# A court's or a prosecutor's step in a case is not a theft, even in theft words (decision 2026-12-21; live: 「Scattered
# Spider 成员因盗取加密货币被判 6 年监禁」 a P1 at $95M, 「China hands illegal Bitcoin miner six-year sentence for using
# stolen power」 a $10B event, 「Nest Clearing … serve court orders in $6.3B hack」 $6.3B, 「美国上诉法院裁定 Circle 无需赔偿
# 100 万美元误转稳定币损失」 P1). It may still attach to its incident as context; it opens none and states no loss.
# Read on the headline only: an incident report's body recalls earlier cases. A seizure / forfeiture / freeze is not
# vetoed: its figure is a freeze (_FROZEN), and the Binance frozen total is built from those reports. Nor is 「faces up to
# 20 years in prison」 / 「面临最高20年监禁」: an admission that first reports a theft (「前FBI特工承认盗取约247万美元加密货币」)
# stays an incident (tests/test_pipeline_replay.py, the FBI stories).
_LEGAL_STEP = re.compile(
    r"\b(?:sentenc(?:e|ed|es|ing)|indict(?:s|ed|ment)?|plead(?:s|ed)? guilty|guilty plea|convict\w*|acquit\w*|jailed"
    r"|extradit\w*|appeals? court|court of appeals?|appeal(?:s|ed)? (?:ruling|against)|court[- ]order(?:s|ed)?|charged with"
    r")\b"
    r"|\b(?:lawsuit|class[- ]action|sues|sued|suing|fined)\b"
    r"|判处|被判|获刑|有期徒刑|起诉|公诉|认罪|定罪|引渡|上诉|二审|宣判|法院(?:命令|裁定|下令)|罚款|罚金|诉讼",
    re.IGNORECASE)


def _legal_step(head: str) -> bool:
    # 「…起诉Coinbase，指控其拒绝归还被盗资金」: a refusal to return is no return (_NEGATED, as amount_kind reads it)
    return bool(_LEGAL_STEP.search(head)) and not _FROZEN.search(_NEGATED.sub("", head))


# A seizure, forfeiture or recovery by the authorities is a step in an older theft's story, not a theft (live 12-21: ~40
# single-report P2 web3 events in 45 days — 「US files action to recover over $1 billion … stolen in Binance hack」,
# 「美国司法部提起诉讼，寻求没收…」). Its figure stays a freeze (amount_kind); it only stops opening an event of its own
_AUTHORITY = (r"\bU\.S\.|\b(?:US|United States|DOJ|Justice Department|FBI|IRS|authorities|prosecutors?|court|police"
              r"|Washington|government|feds?|marshals?|regulators?|SEC)\b|司法部|法院|警方|执法|检方|政府|当局")
_COURT_SEIZURE = re.compile(
    r"\bforfeit\w*|没收|罚没|追赃"
    rf"|(?:{_AUTHORITY})[^.。]{{0,60}}\b(?:seiz\w*|recover\w*)\b"
    rf"|\b(?:seiz\w*|recover\w*)\b[^.。]{{0,40}}(?:{_AUTHORITY})", re.IGNORECASE)


def court_seizure(title: str | None) -> bool:
    """The headline reports the authorities seizing / forfeiting / recovering funds (pipeline.normalize: no event of its
    own; the report still attaches to its theft by keys). 「court refuses to seize」 is none (_NEGATED)."""
    head = _NEGATED.sub("", (title or "").split("\n", 1)[0])
    return bool(_COURT_SEIZURE.search(head))


def not_incident_head(head: str) -> bool:
    """Public name of _not_incident_head (pipeline._amounts: a vetoed headline lends its body no stated loss)."""
    return _not_incident_head(head)


def _not_incident_head(head: str) -> bool:
    """A headline that reports a legal step, or states a loss that is a result / forecast / position / sale (no theft
    word): its figures are context, never a stolen amount (amount_kind, amount_mentions)."""
    return _legal_step(head) or (not _THEFT.search(head) and bool(_LOSS_WORD_INCIDENT.search(head))
                                 and bool(_NOT_INCIDENT_LOSS.search(head)))
# stole / steals / theft / heist: 「North Korean hackers stole $1.5 billion from Bybit」 was not an incident headline;
# 黑客: 「冻结币安黑客约3050万美元」
_THEFT = re.compile(
    r"\b(drained|exploit(?:ed)?|hack(?:ed)?|stolen|stole|steals?|theft|heist|attack(?:ed|er)?|compromis(?:e|ed)|rug ?pull"
    r"|drainer|(?<=[\dKMBkmb] )drains?|drains? (?:on|of|from)|draining|phishing|private key|flash ?loan|breach(?:ed)?|security incident|(?:key|api|credential)s? leak(?:ed|s)?"
    r"|leak(?:ed)? (?:api |private )?keys?)\b|被盗|被黑|攻击|漏洞|盗取|黑客|安全事件|泄露",
    re.IGNORECASE)   # breach / security incident: 「Lighter Halts Withdrawals After $15.5M Security Breach」 was no incident


def web3_incident(text: str) -> bool:
    """A theft word, or a loss word in a text that is not about a result, a position or a valuation — and a headline
    that is not a court's or a prosecutor's step (_LEGAL_STEP)."""
    t = text or ""
    if _legal_step(t.split("\n", 1)[0]):
        return False
    if _THEFT.search(t):
        return True
    return bool(_LOSS_WORD_INCIDENT.search(t)) and not _NOT_INCIDENT_LOSS.search(t)


def security_event(text: str) -> bool:
    return bool(_SEC_EVENT.search(text or ""))


def _amount_spans(text: str):
    """(value, start, end) of every amount in text."""
    for m in _AMOUNT.finditer(text):
        num, unit = next(((m.group(i), m.group(i + 1)) for i in (1, 3, 5, 7) if m.group(i)), (None, None))
        if not num:
            continue
        try:
            v = float(num.replace(",", ""))
        except ValueError:
            continue
        yield v * _MULT.get((unit or "").lower(), 1.0), m.start(), m.end()


def _amounts_in(text: str):
    for v, _, _ in _amount_spans(text):
        yield v


def parse_amount(text: str | None) -> float | None:
    """'$ 90,500' → 90500; '~$90.5K' → 90500; '$387.5 million' → 3.875e8; '3.2 亿美元' → 3.2e8; '-' → None.
    Returns the largest amount mentioned (loss headlines put the total first, but tweets add sub-amounts)."""
    return max(_amounts_in(text), default=None) if text else None


# 「约63亿美元被盗」 is the loss; 「已冻结约30亿美元被盗资产」 is a freeze OF stolen assets — 被盗 there modifies the noun
_STOLEN_AFTER = re.compile(r"\s*(?:in\s+)?(?:stolen|lost|drained|theft|heist|hack(?:ed)?|exploit(?:ed)?)\b(?!\s+(?:funds|assets|tokens|coins))"
                           # 「the record $6.3 billion Binance hack」 / 「$6.43 billion Binance crypto heist」: a name or two between
                           r"|\s+(?:[A-Za-z][\w.'-]*\s+){1,3}(?:hack|heist|theft|exploit)\b"
                           r"|\s*(?:被盗|损失|失窃)(?!的?(?:资产|资金|代币|币|款))", re.IGNORECASE)


# a body clause that adds up many thefts (live 12-21, it_ab0c7203b27ad70e, an FBI alert article: 「more than $10 billion in
# crypto was stolen in 2026 through early December」, 「took nearly $8 billion across 41 attacks」 — its "$10B" made it a
# $10B P1, and two more reports of that alert would have made it a $10B P0)
_TALLY_CLAUSE = re.compile(
    _LOSS_TALLY_PAT
    + r"|\b(?:stolen|lost|taken|drained)\b[^.;]{0,30}\b(?:in|during|so far in|since) 20\d\d\b"
      r"|\bacross \d+ (?:attacks|hacks|incidents|exploits|thefts)\b|\b(?:this|last) year\b|\byear[- ]to[- ]date\b"
      # a ranking across thefts (the same article: 「The largest theft was the $6.4 billion Binance hack」 — another story)
      r"|\b(?:the )?(?:largest|biggest) (?:single )?(?:theft|hack|heist|exploit)s?\b|最大的一起"
      r"|(?:今年|年内|全年|年初至今)[^，。；]{0,20}(?:被盗|损失|盗取)", re.IGNORECASE)


@_memo_text
def stated_losses(text: str | None) -> list[float]:
    """Body amounts whose own clause STATES a loss (被盗 / 损失 / stolen / drained …). A body sentence without any cue is
    not a loss by default — a headline is about the event, a body sentence often is not (live 2026-11-04, Binance:
    「币安托管资产约1440亿美元」, 「USDT 下降至341亿美元」, 「TVL…低于3000亿美元」, 「$171 billion in customer assets」)."""
    out = []
    for c in _CLAUSE.split(_NEGATED.sub("", text or "")):
        if _TALLY_CLAUSE.search(c):     # a statistic across many thefts in the body (a year's total) states no loss of this one
            continue
        spans = list(_amount_spans(c))
        for i, (v, a, b) in enumerate(spans):
            lo = spans[i - 1][2] if i else 0
            hi = spans[i + 1][1] if i + 1 < len(spans) else len(c)
            # an amount the next words call stolen is the loss, whatever the rest of the clause says (live 2026-11-11:
            # 「$2.85 billion of the $6.43 billion stolen from Binance has been frozen」 and 「accounts tied to the $6.3 billion
            # theft」 made $6.43B / $6.3B freezes — Binance's frozen total exceeded its loss)
            own = "loss" if _STOLEN_AFTER.match(c, b) else _stretch_kind(c[lo:hi])   # stated_losses
            if own == "loss" or (own is None and (_LOSS_STATED.search(c) or _LOSS_WORD.search(c))
                                 and not _CONTEXT.search(c) and not _FROZEN.search(c)):
                out.append(v)
    return out


def loss_amount(title: str | None, text: str | None) -> float | None:
    """The amount a prose report states as the loss: the largest loss in its headline (a headline figure without a cue is
    the loss — that is what 快讯 headlines are), else the largest loss its body states (stated_losses); None when it
    states none. Live 2026-11-04: the largest number in 「损失超1.33亿美元的…银行…该行资产规模达2350亿美元」 is the bank's
    size, and the radar showed a $235B Web3 loss."""
    # the headline decides when it states a loss (the docstring's rule; the code took the max over headline AND body —
    # live 2026-11-16: Protos 「Abraxas may have lost $17M in Lighter API leak」 became $6B from its body, Unchained's
    # 「$15M Lost」 $388M, and the Lighter event's figure followed the latest report to $6.00B)
    head = [v for v, k in amount_mentions(title) if k == "loss"]
    body = stated_losses(text)
    if head:
        # … unless the body states the same figure more precisely ("$5.5 Billion" in the title, "$5.57 billion" below)
        close = [b for b in body if any(abs(b - h) <= Limits.AMOUNT_REFINE_RATIO * h for h in head)]
        return max(close or head)
    if body:
        return max(body)
    # no stated loss: the report's own figure still matters as another measure (「Tether冻结9.71亿美元」, 「用户资产约
    # 1651.2亿美元」) — pipeline._amounts decides which; a body figure no clause states as a loss is never one
    return max((v for v, _ in amount_mentions(title)), default=None) or parse_amount(text)


# Clause breaks for amount_mentions: CJK punctuation, ; ! ?, a comma not inside a number ("$5,800,000"), a full stop
# followed by a space (not a decimal point).
_CLAUSE = re.compile(r"[，；。！？;!?]|,(?!\d)|\.(?=\s)")


_LOSS_WORD = re.compile(r"\b(?:hack\w*|stolen|drain\w*|lost|loss(?:es)?|impact|exploit\w*|theft)\b|被盗|损失|盗走|黑客",
                        re.IGNORECASE)


# a clause that only names a part of the previous clause's frozen figure — its provenance (live 2026-12-15: 「Tether
# Says It Froze $3.7B in Illicit USDT in 2026, Including $1.7B Linked to Binance Hack」 made $1.7B the Binance follow-up's
# loss: 「linked to Binance Hack」 reads as _STOLEN_AFTER's "the $X Binance hack")
_PART_OF = re.compile(r"\s*(?:including|incl\.|of which|among them|其中|包括)?\s*(?:about|nearly|over|more than|almost|~)?\s*"
                      r"\$\s*[\d.,]+\s*(?:billion|bn|b|million|mn|m|k)?\b\s*(?:linked|tied|traced|related|connected|from|of)\b",
                      re.IGNORECASE)
_CONVERSION = re.compile(r"\s*(?:约合|折合|约值|价值约?|合计约?|相当于|约为|worth|valued at|≈|~)", re.IGNORECASE)


# the attacker LOSING funds is not the victim's loss (audit 02 Q1 #11: ZachXBT 「Binance hacker just lost $2.1M of the
# stolen ETH to an MEV bot」 replaced the $6.3B headline). It outranks "lost … $" and "… stolen" (both read as the loss).
# Order matters: 「users lost $5M to the hacker」 stays a loss — the attacker must be the one who lost.
_ATTACKER_LOSS = re.compile(r"\b(?:hacker|attacker|exploiter|thief|scammer)s?\b[^.,;:]{0,20}?\b(?:just\s+)?(?:lost|lose|loses|losing)\b"
                            r"|(?:黑客|攻击者)[^，。,]{0,8}(?:亏损|损失了|亏掉)", re.IGNORECASE)
# the attacker moving what it stole is a part of the loss, never the loss (live 2026-12-15: 「币安黑客分 54 笔转出 1,910 万美元
# ETH」 and "Address Linked to Binance Hack Moves 11,898 Ether Worth $16.3 Million" replaced a $6.34B theft's figure).
# The attacker must be the subject: 「热钱包异常转出 3.6 亿」 (no attacker named) is the theft itself
_ATTACKER_MOVES = re.compile(
    r"(?:黑客|攻击者|盗币者|被盗资金|被盗关联地址)[^，。,；;]{0,24}?(?:转出|转移|转入|转至|跨链|兑换|换成|出售|卖出|抛售|洗)"
    r"|\b(?:hacker|attacker|exploiter|thief|hack)s?\b[^.;:]{0,30}?\b(?:mov(?:e|es|ed|ing)|transferr?(?:s|ed|ing)?|bridg\w*"
    # 12-21 merge-guard review: "shifts" / "splits" and 转至 / 换成 were missed (the figures still fed loss points)
    r"|launder\w*|sells?|sold|swap\w*|shift\w*|split\w*)\b"
    # … and in the passive (12-21 integration replay: 「$137M in Stolen Binance ETH Moves」, 「$63M in Ethereum moved from
    # Binance hack wallets」 kept a follow-up's figure a "loss" once the active wordings were read as moves)
    # (「$5M stolen and moved to Tornado」 stays the loss: 「stolen」 must name the coins that move)
    r"|\bstolen\s+(?:[A-Z][\w.-]*\s+)?(?:ETH|ether(?:eum)?|BTC|bitcoin|crypto|funds|assets|tokens|USDT|USDC)\b[^.;:]{0,20}?"
    r"\b(?:mov(?:e|es|ed|ing)|shift\w*)\b|\bmov(?:e|es|ed)\s+from\b[^.;:]{0,30}?\bhack",
    re.IGNORECASE)
_HISTORIC = re.compile(r"(?:\d+|[一二三四五六七八九十两]+)\s*年前|\d+\s+years?\s+ago", re.IGNORECASE)


def _stretch_kind(span: str) -> str | None:
    """Measure stated in one amount's own stretch of text, None when it states none (amount_kind precedence)."""
    span = _NEGATED.sub("", span)
    if _FROZEN.search(span):
        return "frozen"
    if _NOT_A_LOSS.search(span):
        return "context"
    if _ATTACKER_LOSS.search(span) or _ATTACKER_MOVES.search(span) or _FUND_FLOW.search(span):
        return "context"
    if _HISTORIC.search(span):           # 「4 年前…被盗约2200万美元」: a past theft, even when stated as a loss
        return "context"
    if _LOSS_STATED.search(span):
        return "loss"
    if _CONTEXT.search(span):
        return "context"
    return "loss" if _LOSS_WORD.search(span) else None


@_memo_text
def amount_mentions(text: str | None) -> list[tuple[float, str]]:
    """Every amount in a report with its own measure. Live 2026-10-30: 「损失约63亿美元，已冻结约30亿美元资产」 judged as
    one text was "frozen", and its largest number — the $6.3B loss — became the frozen headline; The Defiant's "estimates
    the impact at $6.3 billion and says about $3 billion has been frozen" has both inside one clause. An amount reads the
    text between its neighbours in its clause; when that states no measure ("froze $500M and $200M"), the clause's."""
    # a headline that is no theft states no loss in any clause: 「…被判 6 年监禁」's 1160 万 or 「…，taking a ~$1.25M loss」
    # are context; a freeze stays a freeze (decision 2026-12-21)
    if _not_incident_head((text or "").split("\n", 1)[0]):
        return [(v, "frozen" if k == "frozen" else "context") for v, k in _mentions(text)]
    return _mentions(text)


def _mentions(text: str | None) -> list[tuple[float, str]]:
    out: list[tuple[float, str]] = []
    clauses = _CLAUSE.split(text or "")
    for n, c in enumerate(clauses):
        spans = list(_amount_spans(c))
        # 「买入7548枚ETH，约合1672万美元」: a clause that only converts another one into dollars states no measure of its
        # own — it inherits the previous clause's, or, leading a headline (「价值约922万美元，…通过Tornado转移」), the next
        # one's (live 2026-11-04, Pando Rings: the purchase and the laundering read as the loss)
        ref = clauses[n - 1] if n else (clauses[1] if len(clauses) > 1 else "")
        whole = (_stretch_kind(ref) or amount_kind(ref)) if ref and _CONVERSION.match(c) else amount_kind(c)
        if n and _PART_OF.match(c) and amount_kind(clauses[n - 1]) == "frozen":
            out += [(v, "frozen") for v, _, _ in spans]
            continue
        for i, (v, a, b) in enumerate(spans):
            lo = spans[i - 1][2] if i else 0
            hi = spans[i + 1][1] if i + 1 < len(spans) else len(c)
            # an amount the next words call stolen is the loss, whatever the rest of the clause says (live 2026-11-11:
            # 「$2.85 billion of the $6.43 billion stolen from Binance has been frozen」 and 「accounts tied to the $6.3 billion
            # theft」 made $6.43B / $6.3B freezes — Binance's frozen total exceeded its loss)
            # 「Hacker Moves $63 Million in Stolen Ether」: the attacker moving it, said before the amount, wins over the
            # 「in stolen …」 after it (12-21 merge-guard review); 「of the $6.3 billion stolen」 after a move stays the loss
            own = "loss" if _STOLEN_AFTER.match(c, b) and not _ATTACKER_MOVES.search(c, lo, hi) \
                else _stretch_kind(c[lo:hi])   # amount_mentions
            out.append((v, whole if _CONVERSION.match(c) else (own or whole)))
    return out


# A figure the sentence gives to a named victim by comparison — 「after the $1.4B Bybit hack」, 「Kraken Drops LayerZero for
# Chainlink After $292M Kelp Exploit」, 「继 Bybit 被盗 14 亿美元之后」 (12-21 integration, left open: a body naming another
# victim's theft without a ranking word still counted as a body loss). _STOLEN_AFTER reads 「$1.4B Bybit hack」 as the
# loss; whether Bybit is ANOTHER victim is the event's to say (pipeline._amounts: no headline of it names Bybit as its
# subject), so this only finds the figure and the words that name its victim.
_ATTRIBUTED_EN = re.compile(
    # not 「than」 / 「like」: 「Loses More Than $303,000 in Five-Transaction Exploit」 is the victim's own loss (replay 12-22)
    r"\b(?:after|following|since|surpassing|eclipsing|in\s+the\s+wake\s+of|on\s+the\s+heels\s+of)\s+"
    r"(?:the\s+|a\s+|an\s+)?(?:(?:record|massive|infamous|recent|notorious)\s+)?"
    r"(?P<amt>\$\s?[0-9][0-9,.]*\s*(?:billion|million|bn|mn|[bmk])?)\s+"
    # the victim's words: not the figure's unit (「$40 million hack」 names nobody)
    r"(?P<name>(?:(?!(?:billion|million|bn|mn|crypto)\b)[A-Za-z][\w.'’-]*\s+){1,3}?)(?:crypto\s+)?"
    r"(?:hack|heist|theft|exploit|breach|drain)s?\b", re.IGNORECASE)
_ATTRIBUTED_ZH = re.compile(
    r"继\s*(?P<name>[A-Za-z][\w.-]{1,20}|[\u4e00-\u9fff]{2,6}?)\s*(?:交易所\s*)?(?:被盗|遭黑客攻击|遭攻击|被黑)\s*"
    r"(?:约|超过?|逾|达|近)?\s*(?P<amt>[0-9][0-9,.]*\s*(?:万|亿)?\s*美元)[^，。；]{0,8}?(?:之后|后)"
    # 「Bybit 15 亿美元黑客案后 THORChain 恢复以太坊交易」
    r"|(?<![\w\u4e00-\u9fff])(?P<name2>[A-Za-z][\w.-]{1,20})\s*(?P<amt2>[0-9][0-9,.]*\s*(?:万|亿)?\s*美元)\s*"
    r"(?:黑客|被盗|攻击)(?:案|事件)?(?:之)?后")


def attributed_figures(text: str | None) -> list[tuple[float, str]]:
    """(value, the words naming its victim) for each figure `text` attributes to a named victim by comparison."""
    out = []
    for rx in (_ATTRIBUTED_EN, _ATTRIBUTED_ZH):
        for m in rx.finditer(text or ""):
            amt, name = (m.group("amt"), m.group("name")) if m.group("amt") else (m.group("amt2"), m.group("name2"))
            v = parse_amount(amt)
            if v is not None:
                out.append((v, name.strip()))
    return out


def without_attributions(text: str | None) -> str:
    """`text` without the comparisons attributed_figures finds — what a headline says about its own subject."""
    for rx in (_ATTRIBUTED_EN, _ATTRIBUTED_ZH):
        text = rx.sub(" ", text or "")
    return text or ""


def loss_amounts(title: str | None, text: str | None) -> list[float]:
    """Every amount a report states as a loss: its headline's (cue-less headline figures included) and its body's stated
    ones (both its own and an earlier figure it repeats: 「总额已超1.33亿…此前损失超1.06亿」) — each is a clustering key
    (pipeline amt:), so a follow-up that cites the first figure joins its story."""
    return sorted({v for v, k in amount_mentions(title) if k == "loss"} | set(stated_losses(text)))
