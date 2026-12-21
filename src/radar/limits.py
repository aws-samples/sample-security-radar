"""All thresholds in one place (degradation-and-guards §5). Changing a number here changes behaviour
everywhere; tests import these instead of repeating literals."""

from __future__ import annotations


class Limits:
    TIMEOUT_WATCHDOG_S = 15         # a station logs phases + stack this long before its Lambda deadline
    # a reissued-id source's report with its event's title + text, published this close to a held one, is a copy (12-08:
    # Google News gave one article a new id per fetch, up to 6 copies; tg_bwenews kept 3 per post after channel renames)
    COPY_PUBLISHED_WINDOW_S = 300
    # R5.6 Bedrock calls per UTC day, per model tier — ~3× measured (2026-11-14: Haiku 715, Sonnet 203 ≈ $6/day). The
    # per-cycle caps bound one run; these bound a day of runs (the 5-minute cycle doubled them). Past the cap a call
    # is not made: llm.converse returns status error / daily_cap and #/ops daily_cap_reached says so.
    BEDROCK_CALLS_PER_DAY_FAST = 2_500
    BEDROCK_CALLS_PER_DAY_BRIEF = 800
    # scripts/model_trial.py bars (a deploy's models before the deploy): measured 12-15 on the labelled corpora with the
    # default pair — cards parsed 1.0, sentences grounded ≥ 0.9; judging: Bedrock-measured accepted judges 0.938–1.0
    TRIAL_CARDS_PARSED_MIN = 0.8
    TRIAL_SENTENCES_GROUNDED_MIN = 0.8
    TRIAL_SAME_PRECISION_MIN = 0.9
    SEND_JUDGE_REASON_MAX = 60      # characters of the arbitration reason kept (the prompt asks for ≤ 60; security review 2026-11-26)
    SEND_JUDGE_PER_RUN = 4          # send arbitration (radar.send_judge): Haiku calls per analyze run, P0 first
    ATTACK_PATHS_PER_CYCLE = 2       # R9.5: Sonnet calls per analyze run for attack paths (~30 s each)
    MODEL_CALL_RESERVE_S = 120       # analyze starts no model call with less left (live 11-19: avg run 448 s of 600, max 600 = timed out)
    BRIEF_FACT_STAMPS_PER_RUN = 300  # legacy briefs given their facts per analyze run (no model call; 817 on 11-19)
    BRIEF_UNGROUNDED_KEPT = 10       # numbers / faults named in a partial brief's reason (12-21: at most 11 in one card)
    GHSA_ALIAS_PER_RUN = 5           # R12: GitHub advisory lookups per analyze run (token: 5,000 / h)
    GHSA_ALIAS_RECHECK_H = 1         # a GHSA with no CVE yet is asked again after this long
    GHSA_ALIAS_SCAN_MIN = 15         # the unreviewed-advisory scan (one call) at most this often
    RAW_MARKER_TTL_DAYS = 14        # RAW#…/DONE markers expire (R5.3): Process lists only today's and yesterday's batches
    SPEND_TTL_DAYS = 90             # SPEND#<day> counters expire (R5.3)
    ROW_WARN_BYTES = 250_000        # any table row above this is noted ⇒ #/ops row_near_limit (DynamoDB max 400 KB)
    ROW_MAX_BYTES = 395_000         # … above this the write is refused with the key and the size (R5.3), not a 400 from
                                    # DynamoDB that names neither
    EVENT_ROW_ZIP_BYTES = 100_000      # an event row above this is stored zlib-compressed (dynamo.row_doc reads both)
    EVENT_ROW_COMPACT_BYTES = 300_000  # an event row above this is compacted before the write (its derived stream only)
    EVENT_STREAM_KEEP = 300         # … and if still too big: the newest report-added / amount-changed entries kept
    # --- cycle & collection (research/17) ---
    CYCLE_MINUTES = 5               # EventBridge rate; infra/stack.py reads this constant
    REFRESH_EVERY_MINUTES = 55      # time-driven refresh (P0→P1 freshness, V4): ≥ this since the last one (ledger), ~hourly
    COLLECT_BATCH = 12              # light sources per Collect invocation (heavy ones run alone)
    COLLECT_THREADS = 8             # host groups fetched concurrently inside one invocation
    COLLECT_DEADLINE_S = 150        # of the 180 s Collect timeout: sources not started by then wait one cycle, logged
    CVE_PENDING_RETRIES = 5         # runs a CVE waits for its unreadable record before it is given up (logged)
    CVE_PENDING_MAX = 200           # CVEs waiting in the source state (~450 B each ⇒ ≤ 90 KB of the 400 KB row)
    MAX_CVE_RECORDS = 60            # CVE records fetched per run (cvelistV5 delta; ~130 new CVEs a day)
    CVE_LIST_EVENT_CVSS = 9.0       # a CVE List entry opens an event only when critical (else it is context)
    # --- incremental collection (collect.incremental) ---
    SEEN_CAP = 3000                 # older entries remembered per source beyond its current response (≈ 45 B each)
    STALE_ON_ARRIVAL_DAYS = 90       # first captured this long after its publication ⇒ context only (pipeline.stale_on_arrival)
    FIRST_RUN_DAYS = 3              # a newly added feed hands over only its last 3 days, not its archive
    POC_RETRIES = 3                 # runs a DeFiHackLabs entry waits for its unreadable .sol before going without it
    # --- clustering ---
    ENTITY_WINDOW_DAYS = 3          # same normalized entity within ±N days ⇒ same web3/incident event
    DISCLOSURE_LAG_DAYS = 14        # … a victim's incident record may be dated this long before the news that names it
    ENTITY_SPAN_DAYS = 21           # … rolling from the latest evidence, at most this long after the first report
    AMOUNT_OUTLIER_RATIO = 100         # a lone prose loss this many times the event's other figures is an outlier …
    MAX_PLAUSIBLE_LOSS_USD = 20_000_000_000   # … and so is any lone prose loss above this (largest theft on record ≈ $6.3B)
    LATE_LOSS_TOLERANCE = 0.2          # a later report of the victim with a loss within ±20 % of the event's …
    LATE_LOSS_DAYS = 30                # … up to this long after the latest evidence is the same theft
    LATE_LOSS_EXACT_TOLERANCE = 0.02   # a loss within ±2 % (the same figure restated) …
    LATE_LOSS_EXACT_DAYS = 180         # … stays evidence this long (a recovery / post-mortem months later)
    AMOUNT_KEY_WEIGHT = 5              # a shared specific loss figure scores like 5 shared names
    AMOUNT_KEY_MIN_USD = 10_000_000    # amt:<value> clustering key: only a figure this large …
    AMOUNT_KEY_ROUND_USD = 10_000_000  # … and not a multiple of this (「1亿」「$50M」 are common)
    ECHO_TITLE_SIMILARITY = 0.85    # titles this similar from different sources ⇒ echo (same origin)
    MIN_ENTITY_TOKEN_LEN = 3

    # --- verification ---
    FINALIZE_QUIET_DAYS_WEB3 = 7    # web3 V3/V2 → V4 after this many days with stable amount
    FINALIZE_QUIET_DAYS_VULN = 14
    AMOUNT_STABLE_RATIO = 0.10      # |latest - value 7d ago| / latest below this ⇒ stable
    AMOUNT_DISPUTE_RATIO = 3.0      # max/min across sources above this ⇒ amount_disputed
    AMOUNT_CONSENSUS_REPORTERS = 3  # independent reporters needed to raise a hack database's loss (Chainflip 11-22)
    AMOUNT_CONSENSUS_RATIO = 0.15   # … agreeing within this share, and above the database figure by more than it
    AMOUNT_DISPUTE_FLOOR = 0.01     # a source's figure below this share of the largest one is a sub-amount or a price, not a rival loss estimate

    # --- severity ---
    P0_PATH_C_REPORTERS = 1         # path C (code execution in a cloud component + public exploit): reporters needed
    P0_LATE_POC_DAYS = 7            # a PoC this many days after the first report does not make a P0 alone (pipeline._late_poc_only)
    P0_FRESH_HOURS = 72             # P0 = "act now": first seen or escalated within this window, else P1
    ITEM_TEXT_MAX = 4000            # an item keeps this many characters of its text (pipeline.normalize)
    WEB3_P0_USD = 1_000_000
    P0_PATH_A_REPORTERS = 2         # path A: a critical flaw is P0 once this many independent reporting sources say it
    P0_PATH_D_CVSS = 9.0            # path D (C1e, Neo 12-09): a CVE record this severe counts as critical
    WEB3_P1_USD = 100_000
    CVSS_CRITICAL = 9.0

    # --- publish ---
    PUBLISH_WINDOW_DAYS = 60
    PUBLISH_MAX_EVENTS = 500
    EXCERPT_MAX_CHARS = 600

    # --- collection ---
    HTTP_TIMEOUT_S = 25
    # 12-01 five-Region egress probe (24 h, doonsec): a failing connection to a cross-border host stalls in TCP connect
    # (196 of 255 failures) and never recovers; a good one connects + handshakes in < 1 s. So the first attempt gets
    # this for connect + TLS (the body read keeps HTTP_TIMEOUT_S), and a connect-phase failure is tried once more with
    # the full timeouts (a slow-but-working host loses ≤ 2 × this, nothing else)
    HTTP_CONNECT_TIMEOUT_S = 5
    HTTP_CONNECT_WINDOW_S = 11       # a 1st-attempt failure later than this is a slow answer, not a stalled connect
                                     # (≤ 2 A records × HTTP_CONNECT_TIMEOUT_S + 1 s) — never retried
    SEARCH_URL_READS_PER_RUN = 400   # R3.5: items read per publish for search rows' source URLs (new rows only, once each)
    SOURCE_BUDGET_S = 60             # R2.5: wall time of every request one source makes in a run (direct + fallback +
                                     # follow-ups); live max 86 s (ex_bit2me 11-13) of the 150 s batch deadline
    SOURCE_BUDGET_MIN_CALL_S = 3     # less left than this ⇒ the next call is refused, not started with a uselessly short timeout
    CHAIN_RPC_TIMEOUT_S = 6          # C6: one eth_getTransactionReceipt; worst case 8 × 6 s = 48 s of a 600 s process station
    CHAIN_CHECKS_PER_CYCLE = 8       # C6: RPC calls per 10-min cycle (process station stays well inside its timeout)
    RPC_WALL_S_PER_CYCLE = 120       # all public-RPC calls of one process run (verify + on-chain + attack-tx, fallbacks included); 5-min cycles since 2026-11-10 (typical use ≈ 20 s)
    CHAIN_RECHECK_H = 6              # C6: not_found / RPC error ⇒ re-check after this long …
    CHAIN_MAX_ATTEMPTS = 3           # … at most this many times (then the verdict stays not_found)
    # M4 D6 on-chain reconstruction (radar.onchain): P0 web3 incidents only
    ONCHAIN_ACTIVE_DAYS = 3          # reconstruct while the event is this young (laundering moves for days; issuers freeze for hours)
    ONCHAIN_WINDOW_BEFORE_H = 3      # window starts before first_seen (the drain precedes the first report: Binance 20:24 vs 20:51)
    ONCHAIN_WINDOW_AFTER_H = 24      # … and ends after it
    ONCHAIN_MIN_USD = 1_000_000      # floor of the row / receiver threshold (onchain.min_usd) …
    ONCHAIN_MAX_MIN_USD = 10_000_000 # … its ceiling: routine CEX withdrawals run to a few $M (Binance 18:21–19:55: $1–3M)
    ONCHAIN_LOSS_SHARE = 0.005       # … and its scale: 0.5 % of the incident's loss
    ONCHAIN_CODE_RECHECK_MIN = 60    # eth_getCode of a victim wallet at most this often
    ONCHAIN_MAX_ROWS = 300           # rows kept per case (one ledger entry each, ≤ 400 KB)
    ONCHAIN_MAX_DOWNSTREAM = 8       # receivers followed (≤ 2 hops) — the case must not explode into a chain-wide crawl
    ONCHAIN_CALLS_PER_CYCLE = 40     # all events together; typical 0.5 s/call ⇒ 20 s; worst case 40 × 6 s = 240 s of the 600 s process station
    ATTACKTX_CALLS_PER_CYCLE = 20   # attack-tx breakdown: receipts + block time + token symbol/decimals (receipts never change)
    ATTACKTX_PRICE_CALLS_PER_CYCLE = 5   # ★2 one DefiLlama request per tx (all its tokens + native); prices at a past block never change
    PRICE_MIN_CONFIDENCE = 0.9       # DefiLlama's own confidence; below it (thin pools, a just-exploited token) no dollar figure
    ATTACKTX_MAX_TOKENS = 12        # tokens shown per attack tx (most transfers first); tokens_total states the rest
    # one attack tx's stored Transfer logs (live 12-21: a 951-log BSC receipt = 342 KB of its event's 400 KB row). Over it
    # the receipt keeps only what the breakdown reads (attacktx.compact): per token its count and top gainer / loser
    ATTACKTX_LOGS_MAX_BYTES = 32_000    # ≈ 90 Transfer logs
    ATTACKTX_SUMMARY_TOKENS = 100       # tokens kept in a compacted receipt (most transfers first; ≥ ATTACKTX_MAX_TOKENS)
    ATTACKTX_TOKEN_LEDGER_MAX = 3000  # shared token symbol/decimals ledger, newest kept (~100 B each; one DynamoDB item ≤ 400 KB)
    HTTP_MAX_BYTES = 20_000_000
    # oss-security post pages read per run (collect._list_posts; decision 2026-12-21). The list carries ~10–30 posts a day
    # and the source runs every 15 min, so a run sees 0–3 new ones; more wait a run. A post page is ~15 KB (a long one with
    # a patch inline a few hundred KB); the body kept is ITEM_TEXT_MAX characters
    LIST_POST_FETCHES = 10
    LIST_POST_MAX_BYTES = 1_000_000
    # cvelistV5's deltaLog.json (30 days of deltas) outgrew HTTP_MAX_BYTES between 11-10 and 11-11: every gap backfill
    # since failed ("too_large", 1,358 windows in 30 days; ~3% of 2026 CVEs never arrived). This one URL gets more room;
    # parsers.cvelist_delta reads it delta by delta and keeps only the window, so memory follows what is kept
    CVE_DELTALOG_MAX_BYTES = 48_000_000
    PUBLISH_RESERVE_S = 45           # publish stops building event pages with this much left (S3 writes of ~370 docs ≈ 15 s)
    CVE_META_CALLS_PER_RUN = 60      # CVE Services record lookups per publish (112 CVEs live 2026-11-02 ⇒ backfill in 2 runs)
    CVE_META_BUDGET_S = 60           # … and wall time for them, of the publish station's 300 s
    LATE_DETECTION_HOURS = 72        # #/ops late_detection: first seen this long after the CVE record was published …
    LATE_DETECTION_MIN_CVSS = 9.0    # … for a critical CVE …
    LATE_DETECTION_RECENT_DAYS = 14  # … among events first seen this recently (a review queue, not an archive)
    RESURFACED_DAYS = 30             # CVE published this long before the radar's first report ⇒ resurfaced, not missed
    CVE_META_RESCORE_HOURS = 24
    EPSS_MISSING_RECHECK_HOURS = 6   # a CVE FIRST does not score yet (published today) is asked again this often      # an unscored record is re-read this often (CVE-2026-98432: published 10-15, scored 10-24)
    SOURCE_FAILING_AFTER = 3        # consecutive failures ⇒ status "failing"
    # radar.latency — published → held, measured every cycle
    LATENCY_MAX_HOURS = 48          # older when first seen ⇒ a backfill, not a latency sample
    LATENCY_SAMPLES_MAX = 3000      # 24 h of samples (~35 B each; 650 a day measured 2026-11-12)
    LATENCY_WARN_P50_MIN = 60       # #/ops warns above this median (measured 48 on 2026-11-12; R2 targets ≤ 20)
    LATENCY_MIN_SAMPLES = 20        # fewer in 24 h ⇒ stated, not judged
    # #/ops source_stalled (publish.stalled_sources): not collected / gone quiet
    SOURCE_OVERDUE_CADENCES = 3     # no run for this many cadences …
    SOURCE_OVERDUE_MIN_MINUTES = 30 # … and at least this long (cycles are skipped under load: gaps reach 17.5 min)
    SOURCE_SILENT_DAYS = 3          # nothing handed over for this many days …
    SOURCE_SILENT_BASELINE_DAYS = 14  # … by a source whose median over the days before was ≥ 1 a day
    SOURCE_DAYS_KEPT = 30           # per-day counts kept in the source state (~15 B a day)
    # … quiet days are the source's own publishing weekdays (live 12-21: 28 weekday publishers "silent" every Monday)
    SOURCE_RHYTHM_MIN_SAMPLES = 3   # a weekday with fewer stored dates (before today) than this counts as a publishing day
    SOURCE_RHYTHM_SHARE = 0.5       # … else it is one when the source handed over something on ≥ this share of them
    SOURCE_DEAD_DAYS = 7            # failing (SOURCE_FAILING_AFTER) and no success for this long ⇒ dead: one #/ops item,
                                    # announced once per failure streak (live 12-21: six feeds failing 17–37 days, unmarked)
    TWITTERAPI_MIN_INTERVAL_S = 5.5  # never-topped-up key: 1 request / 5 s
    TWITTERAPI_RETRIES = 2
    X_WINDOW_MAX_H = 24              # R2.4: an X search reaches back to the last success, at most this far
    OWN_NAME_BONUS = 4              # once per event: the report names the event's own victim (pipeline._names_event)
    REMOVED_EVENTS_MAX = 2000       # radar.removals ledgers (~80 B a row): what publish must still prune from the site
    # radar.anomaly — an event that changes shape in one cycle (live 2026-11-12: 2 → 703 reports, web3 into vuln)
    ANOMALY_ABSORBED_ITEMS = 20     # absorbing an event this established is reported
    ANOMALY_ITEMS_ADDED = 50        # reports gained in one cycle …
    ANOMALY_GROWTH_MIN_ITEMS = 20   # … or doubling, for an event at least this big
    ANOMALY_CVES_ADDED = 5
    ANOMALY_LOSS_RATIO = 10         # headline loss ×10 either way
    ANOMALY_SHOW_HOURS = 48         # how long a row stays on #/ops
    ANOMALY_MAX = 200               # ledger rows (~300 B each)
    # … what raises the alarm (anomaly.record): 12-07..21, 29 alarmed cycles, 5 of them an event re-reporting itself
    ANOMALY_KNOWN_RATIO = 2         # a loss within ×2 of one this event already alarmed on is a known value
    ANOMALY_MEMORY_DAYS = 14        # per-event memory of alarmed losses / days (UXLINK flipped back after 47 h)
    ANOMALY_MEMORY_MAX = 300        # events remembered (~120 B each)
    ANOMALY_LOSSES_KEPT = 6         # known losses per event
    HEADLINE_VICTIM_MIN_REPORTS = 3  # an event's headlines must name its exchange this often to make it the victim
    MERGE_MAX_FIRST_GAP_DAYS = 180   # two events first reported further apart are never merged by one report
    MERGE_MAX_CHAIN_GAP_DAYS = 60    # …nor two with no CVE in common: a chain is disclosed together, or confirmed weeks later
    MERGE_NAMELESS_GAP_DAYS = 14     # …nor two web3 events this far apart when one names no victim (unless the attack tx
                                     # ties them): no-victim events' coverage spans p95 5.9 d; all 8 of 389 past 14 d are
                                     # buckets or non-incidents (12-21 cache)
    AUDIT_SPLIT_MIN_ITEMS = 3        # recluster --audit: a replay of one event into ≥ 2 parts this big is a split to review
    GENERIC_NAME_EVENTS = 3         # a name key held by this many events names none of them (pipeline.find_events)
    ADVISORY_MAX_CVES = 12          # an advisory source's entry lists ≤ this many CVEs to key them all (registry.ONE_ADVISORY_SOURCES)
    DOMINANT_MIN_MENTIONS = 3       # a report naming > 3 CVEs still keys the one it is about: ≥ this many mentions …
    DOMINANT_RATIO = 2              # … and ≥ this many times the next CVE's (keys.dominant)
    MERGE_MAX_CVE_YEARS = 2         # two events whose CVEs are this many years apart are never proved one by a report naming both
    MERGE_BRIDGE_MAX_CVES = 3      # more CVEs than this make an item a list: it attaches but lends none and merges none
                                  # a bug chain names 2–3; a re-shipping advisory lists dozens (live 11-18: Siemens, 23 PAN-OS CVEs)
    MERGE_MAX_LINKS = 8             # an item citing more pages than this is a newsletter: it attaches, merges nothing
    MERGE_MAX_EVENTS_PER_ITEM = 3   # an item proving more events "the same story" is a digest (it links to all of them)
    SURGE_HOURS = 6                  # R2.3: a P0 updated within this many hours puts the radar in surge …
    SOURCE_IDLE_DAYS = 7             # … a source that handed over nothing for this many days (with ≥ 14 days of
    SOURCE_IDLE_MAX_MIN = 120        #     history) runs at twice its cadence, never slower than this
    HOST_BREAKER_AFTER = 3           # R2.5: this many failures in a row on one host ⇒ its other sources wait for the next cycle
    SOURCE_BACKOFF_AFTER = 3         # R2.5: from the 3rd failure in a row the cadence doubles per failure …
    SOURCE_BACKOFF_MAX_MIN = 360     # … up to 6 h; a success resets it (consecutive_failures = 0)
    RETRY_AFTER_MAX_S = 6 * 3600     # a server's Retry-After is honoured up to 6 h (a longer one is not taken as given)
    FEED_RELAY_FALLBACKS_PER_DAY = 24     # relay retries per source per day, spaced across the day (collect._fallback_ok)
    RELAY_TIMEOUT_S = 35             # one relay invoke (the relay answers within its 30 s Lambda timeout: RELAY_FETCH_BUDGET_S)
    RELAY_FETCH_BUDGET_S = 24        # the relay's whole fetch (connect + TLS + body), below the 30 s Lambda timeout
    RELAY_INVOKE_CONNECT_S = 2       # connect to the Lambda API (same AWS backbone; a cold client is ~0.3 s)
    RELAY_MIN_SHARE_S = 8            # a relay's slice of the source budget is never below this (a 1 s fetch + invoke)
    RELAY_ANSWER_MARGIN_S = 2        # the handler answers relay_timeout this long before Lambda would kill it
    RELAY_MAX_BYTES = 4_000_000      # relay body cap: base64 (×4/3) must stay under the 6 MB synchronous-invoke response

    # --- respond (AWS Security Agent + AWS Continuum) ---
    RESPOND_WINDOW_DAYS = 7          # only events updated within this window are (re)considered
    RESPOND_MAX_EVENTS = 8           # per cycle; bounds station time (each op is one or two API calls)
    RESPOND_OPEN_JOBS_BOOTSTRAP_DAYS = 30  # one-off look-back for events with open jobs, before the ledger listed them
    SA_REVIEWS_PER_DAY = 6           # paid Security Agent code reviews (≈27 min, $10/CIU) per rolling 24 h
    CONTINUUM_DAILY_USD_CAP = 500    # R10 budget line: a billed day above is flagged (ledger + log), never blocks a scan
    CONTINUUM_SCHEDULED_SCAN = "PT0H"   # no scheduled scans (API allows only PT0H / P1D / P2D / P7D): the radar triggers the scans it needs
    # new issues a validation scan may start for the SCANNER's own findings (API: 1–1000, 0 = no cap; never applies to the
    # findings the radar submits). Cost follows those issues, not ours (live 10-30 → 12-08, 10 scans, same repo, 2 findings
    # each): 0 issues $4.66 · 1 $8.92 · 4 $35 · 8–9 $49–66 · 11–17 $77–83 ⇒ 1 = the cheapest a scan can be (≈ $5 + 1 issue)
    CONTINUUM_ISSUE_BUDGET = 1
    COST_REFRESH_H = 6               # Cost Explorer read for the ledger ($0.01/request; CE data lags ~24 h anyway)
    NOTIFY_MAX_PER_CYCLE = 10        # messages per subscription per cycle; the rest go next cycle (C3 / P3)
    AMOUNT_REFINE_RATIO = 0.05      # a body figure within 5% of the headline's loss refines it (signals.loss_amount)
    AMOUNT_ATTRIBUTED_RATIO = 0.01  # a stored figure is the one a comparison gives another victim within 1% (pipeline._elsewhere)
    NOTIFY_HEADLINE_MIN_CHARS = 4   # a P0 notice's cleaned headline (notify.gate G4)
    NOTIFY_P0_MAX_CHARS = 900       # … and the whole plain-text notice
    AWS_FIX_CALLS_PER_RUN = 12      # Amazon Linux Security Center pages read per publish (P0 / P1 vulnerability CVEs only)
    AWS_FIX_BUDGET_S = 20           # … within this many seconds
    AWS_FIX_RECHECK_HOURS = 2       # an open page (absent, no table, pending) is re-read this often …
    AWS_FIX_FOLLOW_DAYS = 3         # … for this many days after its first read (Neo 2026-11-18: 「跟踪 3 天」)
    NOTIFY_LATE_P0_HOURS = 24       # a P0 this long after its first report says why it is pushed now (notify.why_now)
    NOTIFY_EDIT_DAYS = 7            # a sent P0 notice is kept current (edited in place) this many days after the send
    NOTIFY_P0_DEDUP_HOURS = 72      # the same CVE / victim again within this window is not a new P0 (gate G3)
    NOTIFY_P0_LEDGER_MAX = 200      # sent P0s remembered per subscription for G3 (a row, bounded)
    # decision 2026-12-21 (a 52-day-old theft re-announced after a merge): a P0 reached this long after the event's first
    # report through a merge, a repair or a recompute — no new report raised it — is not announced as new (gate G11)
    NOTIFY_OLD_STORY_DAYS = 7
    NOTIFY_FRESH_EVIDENCE_HOURS = 48   # … unless the raising report itself says exploited / KEV and is this fresh (G11)
    NOTIFY_HOLD_MAX_HOURS = 6        # a P0 held for a day-only first report goes out this long after it became P0 (G9)
    NOTIFY_NO_CVE_MIN_SOURCES = 2    # an exploited CVE-less flaw this well reported is pushed without a CVE (G10)
    # Two relaxations of the 2026-11-19 holds (G9 / G10), built 12-21 and NOT yet decided by the owner: off = the 11-19
    # behaviour (held until a report gives a time / a CVE). On, they release ~7 day-only web3 P0s and 2–3 CVE-less
    # exploited vulnerability P0s per 45 days (replay 12-21). Turn on only with the owner's decision, one at a time
    NOTIFY_DAY_ONLY_HOLD_BOUNDED = False   # on: a day-only first report holds a P0 at most NOTIFY_HOLD_MAX_HOURS (G9)
    NOTIFY_NO_CVE_RELIEF = False           # on: an exploited CVE-less flaw from ≥ NOTIFY_NO_CVE_MIN_SOURCES sources or a
                                           # vendor / agency confirmation goes out saying 「尚无 CVE 编号」 (G10)
    SELF_SUBSCRIPTIONS_PER_CLIENT = 3   # self-service webhooks one token client may hold (radar.subscribe_api)
    SELF_SUBSCRIPTIONS_MAX = 20         # … and in all; with the operator's own they stay under NOTIFY_SUBSCRIPTIONS_MAX
    NOTIFY_SUBSCRIPTIONS_MAX = 50    # subscriptions read from the NotifyConfig secret; more are reported, not used
    NOTIFY_STATE_ROW_MAX_BYTES = 200_000   # one push-state row (DynamoDB item limit 400 KB): refused above, never truncated
    NOTIFY_FOLLOW_HOURS = 72         # a removed event's subscribers are corrected within this long after the removal
    NOTIFY_RESERVE_S = 30            # the notify station stops sending with this many seconds left (one send ≤ 2 × HTTP timeout)
    WEBHOOK_SECRET_MIN_CHARS = 32    # per-subscription HMAC key length (≈ 192 bits as base64)
    FEED_MAX_ITEMS = 50              # newest events per data/feeds/<name> document
    PR_SYNC_H = 1                    # demo-fleet PR list → event pages (C2c); the PR schedule is hourly too
    COST_WINDOW_DAYS = 14            # days of per-service spend shown on #/continuum
    REQUIREMENT_TTL_DAYS = 14        # R6: a radar-* rule not re-asserted for this long leaves the Security Agent pack
    # requirement pack at its cap (live 12-21: 30/30, 3 events refused every 5-min cycle for up to 17 days, 7,303 warnings
    # in 14 d; 16 of the 30 rules had not been re-asserted for ≥ 2 days — their events left the 7-day window or cooled)
    SA_PACK_MAX_REQUIREMENTS = 30    # Security Agent's per-pack limit, as its refusal states it ("limit of 30 per pack")
    SA_PACK_FREE_SLOTS = 5           # the daily prune keeps this many slots free by releasing idle rules, oldest first
    REQUIREMENT_IDLE_DAYS = 2        # a rule not re-asserted this many days: its event is no longer evaluated (it re-asserts daily)
    REQUIREMENT_RETRY_HOUR_UTC = 1   # a refused event retries once a day at this hour — after the day's prune (first cycle ≥ 00:00Z)
    REQUIREMENT_WAIT_FORGET_H = 24   # a waiting event not evaluated this long leaves the queue (it left the window)
    INSPECTOR_SCANS_PER_DAY = 5      # M3: ScanSbom calls per day ($0.03 each, first 25 free); one per target with lockfiles
    MITIGATE_WINDOW_DAYS = 30        # M3: a mitigation stays planned/checked while the event is this fresh (patch windows run long)
    MITIGATE_FULL_PASS_MIN = 60      # R12.2: Mitigate re-reads every windowed event this often; between, only changed ones
    REVIEW_LIST_MAX_PAGES = 20             # ListCodeReviews pages read for an unstarted review to reuse (audit 04 6.6)
    CONTINUUM_SCAN_MIN_INTERVAL_H = 24     # ≤ 1 paid environment scan per day per environment (≈ $10 a hit since issueBudget = 1, 12-12)

    # --- P2 WAF rule pack (radar.pocs / radar.wafmatch / radar.rulepack; docs/research/action/01-waf.md, 08-poc-sources.md) ---
    POC_LOOKUPS_PER_HOUR = 30        # GitHub commits-API calls (unauthenticated limit 60/h per IP; the Lambda's IP may be shared)
    POC_LOOKUPS_PER_RUN = 10         # … and per run, so one cycle cannot spend the hour
    POC_BUDGET_S = 30                # wall time for template lookups, of the mitigate station's timeout
    POC_RECHECK_DAYS = 7             # a pinned template's newest commit is re-read this often (templates change: 7–59 commits each)
    POC_INDEX_SHARDS = 32            # cves.json index {cve: path}: 4,585 rows ≈ 10 KB a shard; 40k rows still < POC_ROW_MAX_BYTES
    POC_TEMPLATE_MAX_BYTES = 100_000 # a template larger than this is not stored (state too_large) — real ones are 1–10 KB
    POC_ROW_MAX_BYTES = 200_000      # no ledger row the radar writes for PoCs exceeds this (DynamoDB item limit 400 KB)
    WAF_CHANGELOG_REFRESH_H = 3      # R4.5: AWS managed-rule changelog re-read this often (was once a day)
    WAF_BODY_INSPECT_BYTES = 8_192   # AWS WAF body inspection limit (ALB / AppSync; CloudFront default 16 KB) — the matcher uses the smaller
    WAF_SEARCH_STRING_MAX = 200      # ByteMatchStatement.SearchString max length (API reference)
    WAF_QUERY_ARG_NAME_MAX = 30      # SingleQueryArgument.Name: the API rejects > 30 (the API reference says 64; live CheckCapacity 12-13)
    RULEPACK_MIN_TOKEN = 3           # a verbatim match string shorter than this is never a rule ("/", "a", "..")
    RULEPACK_MIN_PATH = 8           # an endpoint path shorter than this is too generic to be a rule (/xmlrpc.php is 11)
    RULEPACK_MAX_RULES = 20          # custom + template rules per pack (the rest listed as rejected, reason given)
    RULEPACK_MAX_WCU = 500           # a pack above this would take a third of a default web ACL's 1,500 WCU ⇒ capacity over_budget
    RULEPACK_CAPACITY_CHECKS_PER_RUN = 20   # CheckCapacity calls per run (free, read-only); a pack is re-checked only when it changes
    RULEPACK_RATE_LIMIT = 300        # rate template default: requests per IP per 5-minute window (a template value, not evidence)

    # --- C4 v2 cluster judge (radar.cluster_judge; Neo 2026-11-17: evidence candidates, grounded verdicts, shadow merge) ---
    CLUSTER_WINDOW_H = 48            # web3 pairs first seen this close are candidates (Lighter 11-16: the two halves were hours apart)
    CLUSTER_LOSS_TOLERANCE = 0.15    # two headline loss figures within ±15 % of the larger one count as "the same loss"
    CLUSTER_HEADLINES = 5            # report headlines per side in the prompt (and the grounding check's corpus)
    CLUSTER_ITEMS_READ = 20          # reports read per candidate event to pick them (first 10 + last 10: bounded store reads)
    CLUSTER_MERGE_TIME_H = 24        # code evidence "first seen close together" (tighter than the candidate window)
    CLUSTER_MIN_EVIDENCE = 2         # code evidences a grounded 'same' needs before it would merge
    CLUSTER_AUTO_MERGE = False       # SHADOW: would_merge is computed and shown on #/ops; nothing merges until this is True
    CLUSTER_MERGES_PER_CYCLE = 2     # with auto-merge on: pairs merged per analyze run (each one is undoable, see merge())
    # verdict ledger bound (live 12-21: 8,014 rows, 16 shards 262–308 KB, ERROR row_near_limit every cycle, +~1 KB/day)
    CLUSTER_LEDGER_COMPACT_DAYS = 7  # a verdict older than this keeps only what its readers use (cluster_judge.compact_row)
    CLUSTER_SHARD_TARGET_BYTES = 200_000   # a shard above this is compacted whole, then its oldest non-'same' rows dropped
    CLUSTER_SHARD_WARN_BYTES = 180_000     # one WARN line per save when a shard ends above this, or rows were dropped
