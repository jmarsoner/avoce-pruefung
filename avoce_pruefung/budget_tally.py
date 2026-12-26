"""Auswertung von Haushaltsrunden aus dem öffentlichen Protokoll (ohne Datenbank).

Server und öffentliches Prüfprogramm nutzen genau diesen Code, damit beide gleich
rechnen. Er hängt nur von der Standardbibliothek ab: `tally` ist das Ergebnis von
`ballot_log.replay`, `budget` der Abschnitt "budget" aus dem ersten Protokolleintrag.

Gruppen erscheinen erst ab MIN_GROUP Vorschlägen, Zahlen werden auf Fünfer
abgerundet, damit sich kleine Gruppen nicht als Differenz erschließen lassen.
"""

from __future__ import annotations

import statistics

MIN_GROUP = 10
ROUND_TO = 5
NONE = "none"  # keine Angabe
# „Ausgeglichen“: Saldo innerhalb ± dieses Anteils der offiziellen Ausgaben
BALANCED_SHARE = 0.005


def rounded(n: int) -> int:
    return n - n % ROUND_TO


def proposals(tally, verified_only: bool) -> list[dict]:
    return [v.data or {} for v in tally.voters.values()
            if v.data is not None and (v.verified or not verified_only)]


def matches(proposal: dict, filters: dict[str, str]) -> bool:
    features = proposal.get("features", {})
    return all(features.get(k, NONE) == v for k, v in filters.items())


def line_stats(items: list[dict], key: str) -> dict:
    values = [p.get("changes", {}).get(key, 0) for p in items]
    n = len(values)
    return {
        "key": key,
        "median": statistics.median(values) if values else 0,
        "more": round(sum(1 for v in values if v > 0) / n, 3) if n else 0,
        "same": round(sum(1 for v in values if v == 0) / n, 3) if n else 0,
        "less": round(sum(1 for v in values if v < 0) / n, 3) if n else 0,
    }


def proposal_balance(proposal: dict, budget: dict) -> float:
    """Saldo (Einnahmen − Ausgaben) des Haushalts mit den Änderungen des Vorschlags."""
    totals = budget["totals"]
    changes = proposal.get("changes", {})
    delta = {"revenue": 0.0, "expenditure": 0.0}
    for line in budget["lines"]:
        delta[line["side"]] += line["amount"] * changes.get(line["key"], 0) / 100
    return (totals["revenue"] + delta["revenue"]) - (totals["expenditure"] + delta["expenditure"])


def classify_balance(balance: float, budget: dict) -> str:
    tolerance = budget["totals"]["expenditure"] * BALANCED_SHARE
    if balance < -tolerance:
        return "deficit"
    return "surplus" if balance > tolerance else "balanced"


def balance_stats(items: list[dict], budget: dict) -> dict | None:
    """Anteile der Vorschläge mit Schulden, ausgeglichenem Haushalt oder Überschuss.
    Ältere Runden ohne Summen im Protokoll liefern nichts."""
    if "totals" not in budget or not items:
        return None
    kinds = [classify_balance(proposal_balance(p, budget), budget) for p in items]
    official = budget["totals"]["revenue"] - budget["totals"]["expenditure"]
    return {
        **{k: round(kinds.count(k) / len(kinds), 3) for k in ("deficit", "balanced", "surplus")},
        "official": round(official, 2),
        "official_kind": classify_balance(official, budget),
        "median": statistics.median(proposal_balance(p, budget) for p in items),
    }


def results(tally, budget: dict, *, verified_only: bool = True) -> dict:
    """Median und Verteilung je Posten, Anteile beim Saldo; erst ab MIN_GROUP Vorschlägen."""
    items = proposals(tally, verified_only)
    shown = len(items) >= MIN_GROUP
    return {
        "count": rounded(len(items)) if shown else None,
        "verified_only": verified_only,
        "shown": shown,
        "min_group": MIN_GROUP,
        "lines": [line_stats(items, line["key"]) for line in budget["lines"]] if shown else [],
        "balance": balance_stats(items, budget) if shown else None,
    }
