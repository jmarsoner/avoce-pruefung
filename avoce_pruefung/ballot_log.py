"""Öffentliches Abstimmungsprotokoll: Hash-Kette, Prüfung und Zählung.

Reine Funktionen ohne Datenbank. Der Server zählt damit die Ergebnisse, und
das öffentliche Nachzählprogramm (scripts/recount.py) benutzt genau denselben
Code. Protokoll und Zählregel: docs/abstimmung-protokoll.md.

Ein Eintrag ist ein JSON-Objekt in kanonischer Form (Schlüssel sortiert, keine
Leerzeichen, UTF-8). Sein Hash ist SHA-256(Hash des Vorgängers ‖ Eintrag).
Arten von Einträgen:
- "poll": Frage und Antwortmöglichkeiten (erster Eintrag, danach unveränderlich)
- "key": ein Stempel-Schlüssel (Gemeinde, Stufe, öffentlicher Schlüssel)
- "ballot": eine geheime Stimme

Haushaltsrunden (Art "budget", Phase 8): Der erste Eintrag enthält unter "budget" die
änderbaren Posten und die erlaubten Merkmale. Ein Stimmzettel trägt seinen Vorschlag
unter "data" ({"changes": {Posten: Prozent}, "features": {Merkmal: Wert}}); als "choice"
steht der Fingerabdruck von "data" darin, und genau den unterschreibt die App. So
gelten Stempel, Unterschrift, Zähler und Quittung unverändert.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import date

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import blind_rsa

GENESIS = "0" * 64
BALLOT_CONTEXT = "avoce-ballot-v1"
ANCHOR_CONTEXT = "avoce-anchor-v1"
TIERS = ("unverified", "verified")
# Änderung je Haushaltsposten in Prozent (eigene plus gleichmäßige Änderung)
BUDGET_MIN, BUDGET_MAX = -100, 200


class LogError(Exception):
    """Protokoll ist beschädigt oder ein Eintrag ist ungültig (kurzer Fehlercode)."""


def canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def entry_hash(prev_hash: str, body: dict) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hash) + canonical(body)).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def ballot_id(body: dict) -> str:
    """Fingerabdruck eines Stimmzettels: die Quittung. Die App kennt ihn sofort, auch
    wenn die Stimme erst mit der nächsten Sammelveröffentlichung ins Protokoll kommt."""
    return hashlib.sha256(canonical(body)).hexdigest()


def publish_order(bodies: list[dict], tiers: dict[int, str], rng) -> list[dict]:
    """Zufällige Reihenfolge für eine Sammelveröffentlichung.

    Mischt alle Stimmzettel. Stehen mehrere desselben Pseudonyms darin (Stimme
    geändert oder hochgestuft), bekommen sie dessen Plätze in ihrer gültigen
    Reihenfolge: aufsteigender Zähler, bei gleichem Zähler die verifizierte zuletzt.
    `tiers`: Stufe je Schlüssel-ID; `rng`: z. B. secrets.SystemRandom()."""
    order = list(bodies)
    rng.shuffle(order)
    slots: dict[str, list[int]] = {}
    for i, body in enumerate(order):
        slots.setdefault(body["pseudonym"], []).append(i)
    result = list(order)
    for positions in slots.values():
        group = sorted((order[i] for i in positions),
                       key=lambda b: (b["counter"], tiers.get(b["key_id"]) == "verified"))
        for i, body in zip(positions, group, strict=True):
            result[i] = body
    return result


def ballot_message(poll_id: str, choice: str, counter: int) -> bytes:
    """Text, den die App mit dem geheimen Pseudonym-Schlüssel unterschreibt."""
    return f"{BALLOT_CONTEXT}|{poll_id}|{choice}|{counter}".encode()


def budget_choice(data: dict) -> str:
    """Fingerabdruck eines Haushaltsvorschlags (passt in das Feld "choice")."""
    return "h" + hashlib.sha256(canonical(data)).hexdigest()[:31]


def check_budget_data(data: object, budget: dict) -> None:
    """Prüft einen Haushaltsvorschlag gegen die Posten und Merkmale der Runde."""
    if not isinstance(data, dict) or set(data) - {"changes", "features"}:
        raise LogError("invalid_budget")
    changes, features = data.get("changes", {}), data.get("features", {})
    if not isinstance(changes, dict) or not isinstance(features, dict):
        raise LogError("invalid_budget")
    lines = {line["key"] for line in budget["lines"]}
    for key, value in changes.items():
        if key not in lines or not isinstance(value, int) or isinstance(value, bool):
            raise LogError("invalid_budget")
        if not BUDGET_MIN <= value <= BUDGET_MAX:
            raise LogError("invalid_budget")
    allowed = budget.get("features", {})
    for key, value in features.items():
        if value not in allowed.get(key, ()):
            raise LogError("invalid_budget")


@dataclass
class StampKey:
    key_id: int
    region_id: int
    tier: str
    public: blind_rsa.PublicKey


def key_from_body(body: dict) -> StampKey:
    return StampKey(
        key_id=body["key_id"],
        region_id=body["region_id"],
        tier=body["tier"],
        public=blind_rsa.PublicKey(n=int(body["n"], 16), e=int(body["e"], 16)),
    )


def check_ballot(
    poll_id: str, body: dict, keys: dict[int, StampKey], choices: set[str],
    budget: dict | None = None,
) -> None:
    """Prüft Stempel, Unterschrift und Antwort einer Stimme. Wirft LogError.

    `budget`: Abschnitt "budget" des ersten Eintrags bei Haushaltsrunden, sonst None."""
    key = keys.get(body.get("key_id"))
    if key is None:
        raise LogError("unknown_key")
    if budget is not None:
        check_budget_data(body.get("data"), budget)
        if body.get("choice") != budget_choice(body["data"]):
            raise LogError("invalid_choice")
    elif "data" in body or body.get("choice") not in choices:
        raise LogError("invalid_choice")
    counter = body.get("counter")
    if not isinstance(counter, int) or isinstance(counter, bool) or not 1 <= counter < 2**31:
        raise LogError("invalid_counter")
    try:
        prefix = unb64(body["prefix"])
        pseudonym = unb64(body["pseudonym"])
        stamp = unb64(body["stamp"])
        signature = unb64(body["sig"])
    except (KeyError, ValueError):
        raise LogError("invalid_encoding") from None
    if len(prefix) != blind_rsa.PREFIX_LEN or len(pseudonym) != 32:
        raise LogError("invalid_encoding")
    if not blind_rsa.verify(key.public, prefix + pseudonym, stamp):
        raise LogError("invalid_stamp")
    try:
        Ed25519PublicKey.from_public_bytes(pseudonym).verify(
            signature, ballot_message(poll_id, body["choice"], counter)
        )
    except InvalidSignature:
        raise LogError("invalid_signature") from None


@dataclass
class Voter:
    """Stand eines Pseudonyms nach dem Durchgehen des Protokolls."""

    counter: int = 0
    choice: str = ""
    verified: bool = False
    region_id: int | None = None
    verified_region_id: int | None = None
    data: dict | None = None  # Haushaltsvorschlag


@dataclass
class Tally:
    poll: dict
    voters: dict[str, Voter] = field(default_factory=dict)
    keys: dict[int, StampKey] = field(default_factory=dict)
    head: str = GENESIS
    entries: int = 0

    def counts(self, verified_only: bool, region_ids: set[int] | None = None) -> dict[str, int]:
        result = Counter({o["id"]: 0 for o in self.poll["options"]})
        for v in self.voters.values():
            if verified_only and not v.verified:
                continue
            region = v.verified_region_id if v.verified else v.region_id
            if region_ids is not None and region not in region_ids:
                continue
            result[v.choice] += 1
        return dict(result)

    def pseudonyms_per_tier(self) -> dict[str, int]:
        verified = sum(1 for v in self.voters.values() if v.verified)
        return {"verified": verified, "unverified": len(self.voters) - verified}

    def by_region(self, verified_only: bool, min_group: int) -> dict[int, dict[str, int] | None]:
        """Teilergebnis je Gemeinde; None, wenn weniger als min_group Stimmen."""
        regions = {
            (v.verified_region_id if v.verified else v.region_id)
            for v in self.voters.values()
            if v.verified or not verified_only
        }
        out: dict[int, dict[str, int] | None] = {}
        for region in sorted(r for r in regions if r is not None):
            counts = self.counts(verified_only, {region})
            out[region] = counts if sum(counts.values()) >= min_group else None
        return out


def replay(poll_id: str, entries: list[dict]) -> Tally:
    """Geht das Protokoll von vorn durch, prüft Kette und Einträge und zählt.

    `entries`: [{"seq": 0, "body": {...}, "prev_hash": "...", "hash": "..."}, ...]
    Wirft LogError, wenn die Kette gebrochen oder ein Eintrag ungültig ist.
    """
    if not entries or entries[0]["body"].get("type") != "poll":
        raise LogError("missing_poll_entry")
    tally = Tally(poll=entries[0]["body"])
    if tally.poll.get("poll_id") != poll_id:
        raise LogError("wrong_poll")
    choices = {o["id"] for o in tally.poll["options"]}
    budget = tally.poll.get("budget") if tally.poll.get("kind") == "budget" else None

    for expected_seq, entry in enumerate(entries):
        body = entry["body"]
        if entry["seq"] != expected_seq:
            raise LogError("sequence_gap")
        if entry["prev_hash"] != tally.head:
            raise LogError("broken_chain")
        if entry_hash(tally.head, body) != entry["hash"]:
            raise LogError("hash_mismatch")
        tally.head = entry["hash"]
        tally.entries += 1

        kind = body.get("type")
        if kind == "poll":
            if expected_seq != 0:
                raise LogError("duplicate_poll_entry")
        elif kind == "key":
            key = key_from_body(body)
            if key.key_id in tally.keys or key.tier not in TIERS:
                raise LogError("invalid_key_entry")
            if any(
                k.region_id == key.region_id and k.tier == key.tier for k in tally.keys.values()
            ):
                # Genau ein Schlüssel je Gemeinde und Stufe (Schutz vor Markierung)
                raise LogError("duplicate_key")
            tally.keys[key.key_id] = key
        elif kind == "ballot":
            check_ballot(poll_id, body, tally.keys, choices, budget)
            key = tally.keys[body["key_id"]]
            voter = tally.voters.setdefault(body["pseudonym"], Voter())
            # Hochstufen darf den Zähler wiederholen (gleiche Stimme, neuer
            # Stempel); sonst muss er steigen, damit alte Stimmen nicht erneut
            # eingespielt werden können.
            is_upgrade = key.tier == "verified" and not voter.verified
            if body["counter"] < voter.counter or (
                body["counter"] == voter.counter and not is_upgrade
            ):
                raise LogError("stale_counter")
            voter.counter = body["counter"]
            voter.choice = body["choice"]
            voter.data = body.get("data")
            if key.tier == "verified":
                voter.verified = True
                voter.verified_region_id = key.region_id
            elif voter.region_id is None:
                voter.region_id = key.region_id
        else:
            raise LogError("unknown_entry_type")
    return tally


# ---- Tagesanker (app/anchor.py) -------------------------------------------


def anchor_body(day: date, heads: dict) -> dict:
    return {"type": ANCHOR_CONTEXT, "day": day.isoformat(), "heads": heads}


def anchor_digest(day: date, heads: dict) -> str:
    return hashlib.sha256(canonical(anchor_body(day, heads))).hexdigest()


def check_anchor(anchor: dict, poll_id: str, entries: list[dict]) -> bool | None:
    """Prüft einen veröffentlichten Anker gegen ein Protokoll.

    None: Abstimmung kommt im Anker nicht vor. True: Fingerabdruck stimmt und
    das Protokoll enthält an der verankerten Stelle genau dieses Kettenende.
    """
    day = date.fromisoformat(anchor["day"])
    if anchor_digest(day, anchor["heads"]) != anchor["digest"]:
        return False
    head = anchor["heads"].get(poll_id)
    if head is None:
        return None
    seq = head["seq"]
    return 0 <= seq < len(entries) and entries[seq]["hash"] == head["hash"]
