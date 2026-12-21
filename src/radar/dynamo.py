"""DynamoDB single-table Store. Values are JSON strings in attribute `d` (no Decimal conversion bugs); a large event
row keeps the same JSON zlib-compressed in `dz` instead (row_doc reads both).

  ITEM#<id>  META        item
  EVENT#<id> META        event        gsi1pk="EVENT", gsi1sk=last_updated
  KEY#<key>  EVENT#<id>  key index
  SRC#<id>   STATE       source state
  RAW#<s3key> DONE       raw batch fully ingested (resume marker)
"""

from __future__ import annotations

import json
import logging
import zlib
from dataclasses import replace
from typing import Any

from boto3.dynamodb.conditions import Key

from radar.limits import Limits
from radar.model import Event, Item

log = logging.getLogger(__name__)

def _expires(days: int) -> int:
    """DynamoDB TTL value (epoch seconds) `days` from now — the table's TTL attribute is `ttl` (infra/stack.py)."""
    import time
    return int(time.time()) + days * 86_400


ROW_SIZES_KEY = "__row_sizes__"   # {row key: {bytes, station, at}} — the newest 50 rows that crossed ROW_WARN_BYTES


class RowTooLarge(ValueError):
    """A row DynamoDB would reject (400 KB). Raised before the call so the error names the row (§5: code, message,
    actual, limit) — a ValidationException from put_item says neither which row nor how big."""

    def __init__(self, key: str, actual: int) -> None:
        self.detail = {"error": "row_too_large", "message": f"row {key} is {actual} bytes", "key": key,
                       "actual_bytes": actual, "max_bytes": Limits.ROW_MAX_BYTES}
        super().__init__(json.dumps(self.detail))


def compact_event(event: Event) -> Event:
    """Drop repeated timeline entries (same kind / from / to / item) and repeated amount points (same value / source /
    kind), keeping the first of each — a flip-flop collapses to its two states; the audit trail keeps every distinct
    transition. Pure; the caller logs that it happened."""
    seen_t, tl = set(), []
    for x in event.timeline:
        k = (x.get("kind"), x.get("from"), x.get("to"), x.get("item_id"))
        if k not in seen_t:
            seen_t.add(k)
            tl.append(x)
    seen_a, ah = set(), []
    for x in event.amount_history:
        k = (x.get("value"), x.get("source_id"), x.get("kind"))
        if k not in seen_a:
            seen_a.add(k)
            ah.append(x)
    out = replace(event, timeline=tl, amount_history=ah)
    if len(json.dumps(out.to_dict()).encode()) <= Limits.EVENT_ROW_COMPACT_BYTES:
        return out
    # still too big with every entry distinct (a Binance-sized story: 448 reports, 177 KB at 28 sources): keep every
    # state change and the newest stream entries. Nothing is lost — item_ids lists every report and each item keeps its
    # own amount; only the derived "report added" / "amount changed" stream is shortened (logged by the caller).
    keep = Limits.EVENT_STREAM_KEEP
    stream = [x for x in tl if x.get("kind") in ("item_added", "amount_change")]
    tail = {id(x) for x in stream[-keep:]}
    tl = [x for x in tl if x.get("kind") not in ("item_added", "amount_change") or id(x) in tail]
    ah = ah[:1] + ah[1:][-keep:]
    return replace(out, timeline=tl, amount_history=ah)


def row_doc(row: dict[str, Any]) -> dict[str, Any]:
    """The JSON document of a table row: `d` (a string), or `dz` (zlib of it) for a large event row — put_event."""
    if "dz" in row:
        z = row["dz"]
        return json.loads(zlib.decompress(bytes(getattr(z, "value", z))).decode())
    return json.loads(row["d"])


class DynamoStore:
    def __init__(self, table: Any) -> None:
        self.t = table
        self.begin_run()

    def begin_run(self) -> None:
        """Forget the event window (a station run starts here: Lambda containers outlive one invocation)."""
        self._win_since: str | None = None
        self._win: dict[str, dict[str, Any]] = {}
        # per-run caches (research/19 B3 / live 2026-11-11: Publish made 3,458 serial reads and timed out at 300 s);
        # written through on put_*, so a station reads its own writes. Fresh objects per call.
        self._items: dict[str, dict[str, Any] | None] = {}
        self._resp: dict[str, dict[str, Any] | None] = {}
        self._ev: dict[str, dict[str, Any] | None] = {}
        self._keyidx: dict[str, list[str]] = {}
        # source-state rows as raw JSON (ledgers run to 300 KB; Publish read triage/retitle/duplabels once per page)
        self._src: dict[str, str | None] = {}
        self.window_queries = 0
        self.window_hits = 0
        # read units this run, by read kind (R12.1, 12-14: a round read ~98k units and only ~30k could be placed);
        # from DynamoDB's own ConsumedCapacity, so it is what the bill counts, not an estimate
        self.rcu: dict[str, float] = {}
        self.near_limit: dict[str, int] = {}     # row key → bytes, this run (flushed by handlers._timed)

    def _sized_bytes(self, key: str, b: bytes) -> bytes:
        self._size_gate(key, len(b))
        return b

    def _sized(self, key: str, d: str) -> str:
        """The one size gate every row write passes (R5.3): above ROW_MAX_BYTES refused, above ROW_WARN_BYTES noted."""
        self._size_gate(key, len(d.encode()))
        return d

    def _size_gate(self, key: str, n: int) -> None:
        if n > Limits.ROW_MAX_BYTES:
            raise RowTooLarge(key, n)
        if n > Limits.ROW_WARN_BYTES:
            self.near_limit[key] = n
            log.error(json.dumps({"store": "put", "degraded": "row_near_limit", "key": key, "bytes": n,
                                  "limit": 400_000}))

    def _meter(self, kind: str, resp: dict[str, Any]) -> None:
        """Add one response's ConsumedCapacity (a dict, or a list for BatchGetItem) to this run's read units. A fake
        or older client without it adds nothing — metering never changes what a read returns."""
        cc = resp.get("ConsumedCapacity")
        units = sum(c.get("CapacityUnits", 0) for c in (cc if isinstance(cc, list) else [cc] if cc else []))
        if units:
            self.rcu[kind] = self.rcu.get(kind, 0.0) + float(units)

    def _get(self, pk: str, sk: str) -> dict[str, Any] | None:
        # read-after-write inside one ingest run: eventual consistency would drop just-written rows
        resp = self.t.get_item(Key={"pk": pk, "sk": sk}, ConsistentRead=True, ReturnConsumedCapacity="TOTAL")
        self._meter("get:" + pk.split("#", 1)[0], resp)
        r = resp.get("Item")
        return row_doc(r) if r else None

    def _batch(self, keys: list[tuple[str, str]], consistent: bool = True) -> dict[tuple[str, str], dict[str, Any]]:
        """BatchGetItem in chunks of 100, chunks fetched concurrently (the low-level client is thread-safe).
        consistent=False halves the price (0.5 read unit per 4 KB, not 1) — only where a lag of < 1 s is harmless."""
        from concurrent.futures import ThreadPoolExecutor
        client = self.t.meta.client

        def chunk(part: list[tuple[str, str]]) -> dict[tuple[str, str], dict[str, Any]]:
            got: dict[tuple[str, str], dict[str, Any]] = {}
            req: dict[str, Any] = {self.t.name: {"Keys": [{"pk": pk, "sk": sk} for pk, sk in part], "ConsistentRead": consistent}}
            while req:
                r = client.batch_get_item(RequestItems=req, ReturnConsumedCapacity="TOTAL")
                self._meter("batch:" + part[0][0].split("#", 1)[0], r)
                for row in r["Responses"].get(self.t.name, []):
                    got[(row["pk"], row["sk"])] = row_doc(row)
                req = r.get("UnprocessedKeys") or {}
            return got
        parts = [keys[i:i + 100] for i in range(0, len(keys), 100)]
        out: dict[tuple[str, str], dict[str, Any]] = {}
        if len(parts) <= 1:
            for p in parts:
                out.update(chunk(p))
            return out
        with ThreadPoolExecutor(min(8, len(parts))) as ex:
            for got in ex.map(chunk, parts):
                out.update(got)
        return out

    def get_item(self, item_id: str) -> Item | None:
        if item_id not in self._items:
            self._items[item_id] = self._get(f"ITEM#{item_id}", "META")
        d = self._items[item_id]
        return Item.from_dict(d) if d else None

    def put_item(self, item: Item) -> None:
        d = item.to_dict()
        self.t.put_item(Item={"pk": f"ITEM#{item.item_id}", "sk": "META", "d": self._sized(f"ITEM#{item.item_id}", json.dumps(d))})
        self._items[item.item_id] = json.loads(json.dumps(d))

    def get_items(self, item_ids: list[str]) -> list[Item]:
        ids = list(dict.fromkeys(item_ids))
        missing = [x for x in ids if x not in self._items]
        if missing:
            # R12.2: reports are read eventually consistent (half the price; live 12-14 item reads were 46 % of all
            # read units). A missing row can mean "written a second ago by Process" ⇒ re-read strongly, so no station
            # works from fewer reports than the event lists. A rewritten one (Process adding a key or a move marker,
            # in the run that also moves the event) can lag by < 1 s ⇒ one round on the old version, re-read next round
            got = self._batch([(f"ITEM#{x}", "META") for x in missing], consistent=False)
            if absent := [x for x in missing if (f"ITEM#{x}", "META") not in got]:
                got.update(self._batch([(f"ITEM#{x}", "META") for x in absent]))
            for x in missing:
                self._items[x] = got.get((f"ITEM#{x}", "META"))
        return [Item.from_dict(self._items[x]) for x in ids if self._items.get(x)]

    def get_event(self, event_id: str) -> Event | None:
        d = self._win.get(event_id)
        if d is None:
            if event_id not in self._ev:
                self._ev[event_id] = self._get(f"EVENT#{event_id}", "META")
            d = self._ev[event_id]
        return Event.from_dict(d) if d else None

    def put_event(self, event: Event) -> None:
        key = f"EVENT#{event.event_id}"
        d = json.dumps(event.to_dict())
        if len(d.encode()) > Limits.EVENT_ROW_COMPACT_BYTES:
            # Process is the single writer: one oversized event fails every cycle. Live 2026-11-10: Gamma / OcelotDex
            # reached 396 / 394 KB from a flip-flopping amount (DeFiLlama guid clash). Compaction shortens only the
            # derived stream (timeline / amount history) — it bounds the event page as well as the row
            d = json.dumps(compact_event(event).to_dict())
            log.error(json.dumps({"store": "put_event", "degraded": "event_row_compacted", "event_id": event.event_id,
                                  "bytes_after": len(d.encode())}))
        row: dict[str, Any] = {"pk": key, "sk": "META", "gsi1pk": "EVENT", "gsi1sk": event.last_updated}
        if len(d.encode()) <= Limits.EVENT_ROW_ZIP_BYTES:
            row["d"] = self._sized(key, d)
        else:
            # … and a large row is stored compressed (row_doc reads both): compaction never shortens the report list or
            # the keys. Live 2026-12-16: the Binance event's compacted row was 316 KB of DynamoDB's 400 KB — 181 KB of it
            # its 1,099 reports' url: keys; zlib takes it to ~125 KB, and each cycle's window read of it costs that less
            row["dz"] = self._sized_bytes(key, zlib.compress(d.encode(), 6))
        self.t.put_item(Item=row)
        self._ev[event.event_id] = json.loads(d)
        if self._win_since is not None:            # write-through: the run reads its own writes from the window
            if event.last_updated >= self._win_since:
                self._win[event.event_id] = json.loads(d)
            else:
                self._win.pop(event.event_id, None)

    def delete_event(self, event_id: str) -> None:
        self.t.delete_item(Key={"pk": f"EVENT#{event_id}", "sk": "META"})
        self._win.pop(event_id, None)
        self._ev[event_id] = None

    def event_ids_for_key(self, key: str) -> list[str]:
        """Every event under a key (all pages — a single Query page stops at 1 MB), memoised for the run."""
        if key not in self._keyidx:
            ids, kw = [], {"KeyConditionExpression": Key("pk").eq(f"KEY#{key}"), "ConsistentRead": True}
            kw["ReturnConsumedCapacity"] = "TOTAL"
            while True:
                r = self.t.query(**kw)
                self._meter("query:KEY", r)
                ids += [row["sk"][6:] for row in r["Items"]]
                if "LastEvaluatedKey" not in r:
                    break
                kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
            self._keyidx[key] = ids
        return list(self._keyidx[key])

    def add_keys(self, event_id: str, keys: list[str]) -> None:
        with self.t.batch_writer(overwrite_by_pkeys=["pk", "sk"]) as w:
            for k in set(keys):
                w.put_item(Item={"pk": f"KEY#{k}", "sk": f"EVENT#{event_id}"})
        for k in set(keys):
            if k in self._keyidx and event_id not in self._keyidx[k]:
                self._keyidx[k].append(event_id)

    def remove_keys(self, event_id: str, keys: list[str]) -> None:
        with self.t.batch_writer(overwrite_by_pkeys=["pk", "sk"]) as w:
            for k in set(keys):
                w.delete_item(Key={"pk": f"KEY#{k}", "sk": f"EVENT#{event_id}"})
        for k in set(keys):
            if k in self._keyidx:
                self._keyidx[k] = [x for x in self._keyidx[k] if x != event_id]

    def events_updated_since(self, iso: str) -> list[Event]:
        """The window of events updated since `iso`. Within one station run the GSI is queried once for the widest
        window asked; narrower or equal windows are served from it, writes go through it (research/19 B3: 17 call
        sites, ≥ 5 full-window reads per cycle, 3.7k RCU/cycle at 28 sources). Fresh Event objects each call —
        a caller mutating one never changes another's."""
        if self._win_since is None or iso < self._win_since:
            rows, kw = {}, {"IndexName": "gsi1", "KeyConditionExpression": Key("gsi1pk").eq("EVENT") & Key("gsi1sk").gte(iso),
                            "ReturnConsumedCapacity": "TOTAL"}
            while True:
                r = self.t.query(**kw)
                self._meter("window", r)
                for row in r["Items"]:
                    d = row_doc(row)
                    rows[d["event_id"]] = d
                if "LastEvaluatedKey" not in r:
                    break
                kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
            self._win_since, self._win = iso, rows
            self.window_queries += 1
        else:
            self.window_hits += 1
        return [Event.from_dict(d) for d in sorted(self._win.values(), key=lambda d: d["last_updated"])
                if d["last_updated"] >= iso]

    def is_raw_processed(self, key: str) -> bool:
        return self._get(f"RAW#{key}", "DONE") is not None

    def mark_raw_processed(self, key: str, at: str) -> None:
        self.t.put_item(Item={"pk": f"RAW#{key}", "sk": "DONE", "d": json.dumps({"at": at}),
                              "ttl": _expires(Limits.RAW_MARKER_TTL_DAYS)})   # Process lists only today + yesterday

    def get_source_state(self, source_id: str) -> dict[str, Any]:
        if source_id not in self._src:
            resp = self.t.get_item(Key={"pk": f"SRC#{source_id}", "sk": "STATE"}, ConsistentRead=True,
                                   ReturnConsumedCapacity="TOTAL")
            self._meter("get:SRC", resp)
            r = resp.get("Item")
            self._src[source_id] = r["d"] if r else None
        d = self._src[source_id]
        return json.loads(d) if d else {}       # a fresh object per call: callers mutate and put it back

    def put_source_state(self, source_id: str, state: dict[str, Any]) -> None:
        # every 413 so far came from a ledger that only grew (__cve_meta__, the event rows, __cluster_judge__): noted
        # while there is still headroom, with the key, so the next one is fixed before it fails a cycle
        d = self._sized(f"SRC#{source_id}", json.dumps(state))
        self.t.put_item(Item={"pk": f"SRC#{source_id}", "sk": "STATE", "d": d})
        self._src[source_id] = d

    def add_count(self, day: str, kind: str, n: int = 1) -> int:
        """Atomic per-day counter (paid calls, R5.6): ADD on one item per (day, kind), so parallel invocations — six
        Collect lambdas at once — never lose an increment the way read-modify-write of a ledger row would."""
        r = self.t.update_item(Key={"pk": f"SPEND#{day}", "sk": kind}, UpdateExpression="ADD n :n SET #t = if_not_exists(#t, :t)",
                               ExpressionAttributeNames={"#t": "ttl"},
                               ExpressionAttributeValues={":n": n, ":t": _expires(Limits.SPEND_TTL_DAYS)},
                               ReturnValues="UPDATED_NEW")
        return int(r["Attributes"]["n"])

    def counts(self, day: str) -> dict[str, int]:
        r = self.t.query(KeyConditionExpression=Key("pk").eq(f"SPEND#{day}"))
        return {it["sk"]: int(it["n"]) for it in r.get("Items", [])}

    def delete_source_state(self, source_id: str) -> None:
        self.t.delete_item(Key={"pk": f"SRC#{source_id}", "sk": "STATE"})
        self._src[source_id] = None         # the run cache must not resurrect the deleted row

    def get_source_states(self, source_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Plan reads every source's state each cycle: one BatchGetItem per 100 instead of N serial GetItems
        (167 sources ≈ 1–1.5 s serial, research/17 §0)."""
        out: dict[str, dict[str, Any]] = {}
        ids, client = list(dict.fromkeys(source_ids)), self.t.meta.client
        for i in range(0, len(ids), 100):
            req: dict[str, Any] = {self.t.name: {"Keys": [{"pk": f"SRC#{x}", "sk": "STATE"} for x in ids[i:i + 100]],
                                                 "ConsistentRead": True}}
            while req:
                r = client.batch_get_item(RequestItems=req, ReturnConsumedCapacity="TOTAL")
                self._meter("batch:SRC", r)
                for row in r["Responses"].get(self.t.name, []):
                    out[row["pk"][4:]] = json.loads(row["d"])
                    self._src[row["pk"][4:]] = row["d"]
                req = r.get("UnprocessedKeys") or {}
        for x in ids:
            self._src.setdefault(x, None)
        return {x: out.get(x, {}) for x in ids}

    def get_response(self, event_id: str) -> dict[str, Any] | None:
        if event_id not in self._resp:
            self._resp[event_id] = self._get(f"EVENT#{event_id}", "RESPONSE")
        d = self._resp[event_id]
        return json.loads(json.dumps(d)) if d is not None else None

    def get_responses(self, event_ids: list[str]) -> None:
        """Warm the response cache for many events in one batched read (Publish: 500 pages)."""
        missing = [x for x in dict.fromkeys(event_ids) if x not in self._resp]
        got = self._batch([(f"EVENT#{x}", "RESPONSE") for x in missing]) if missing else {}
        for x in missing:
            self._resp[x] = got.get((f"EVENT#{x}", "RESPONSE"))

    def put_response(self, event_id: str, state: dict[str, Any]) -> None:
        self.t.put_item(Item={"pk": f"EVENT#{event_id}", "sk": "RESPONSE", "d": self._sized(f"EVENT#{event_id}/RESPONSE", json.dumps(state))})
        self._resp[event_id] = json.loads(json.dumps(state))

    def delete_response(self, event_id: str) -> None:
        self.t.delete_item(Key={"pk": f"EVENT#{event_id}", "sk": "RESPONSE"})
        self._resp[event_id] = None
