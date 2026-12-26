"""Öffentliches Nachzählprogramm: prüft das Protokoll einer Abstimmung und zählt nach.

Jeder kann es ausführen, ohne Zugang zur Datenbank:

    python recount.py https://SERVER/polls/<ID>
    python recount.py <ID> --file protokoll.json
    python recount.py https://SERVER/polls/<ID> --quittung <Quittung aus der App>

Geprüft werden: lückenlose Laufnummern, Hash-Kette, genau ein Stempel-Schlüssel
je Teilgebiet und Stufe, jeder Stempel (RSA-Blindsignatur nach RFC 9474), jede
Unterschrift (Ed25519) und die Zähler. Danach wird nach der Zählregel aus
PROTOKOLL.md gezählt und mit dem veröffentlichten Ergebnis
verglichen (nur mit URL). Mit URL werden auch die Tagesanker geprüft: Steht der
verankerte Stand noch unverändert im Protokoll? (Den Bitcoin-Nachweis der
.ots-Dateien prüft das OpenTimestamps-Programm: `ots verify`.)

Bei Haushaltsrunden (Bürgerhaushalt) rechnet es außerdem Median und Anteile je Posten
sowie den Anteil „mit Schulden / ausgeglichen / mit Überschuss“ aus den Vorschlägen im
Protokoll nach und vergleicht sie mit dem veröffentlichten Ergebnis.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from collections import Counter
from pathlib import Path

from avoce_pruefung.ballot_log import LogError, ballot_id, check_anchor, replay
from avoce_pruefung.budget_tally import results as budget_results


def fetch(url: str) -> object:
    if not url.startswith(("https://", "http://")):
        raise SystemExit("Nur http(s)-Adressen")
    with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 - Schema geprüft
        return json.load(response)


def compare(tally, published: dict, public_votes: list[dict]) -> list[str]:
    """Abweichungen zum veröffentlichten Ergebnis (leer = stimmt überein).

    Gleiche Regeln wie der Prüfung in der App.
    """
    secret_all = tally.counts(verified_only=False)
    secret_verified = tally.counts(verified_only=True)
    public = published["public"]
    listed = Counter(v["choice"] for v in public_votes)
    out = []
    if published["log_head"] != tally.head:
        out.append("log_head")
    if published["log_entries"] != tally.entries:
        out.append("log_entries")
    # Bürgerhaushalt: Jeder Vorschlag hat einen eigenen Fingerabdruck, das allgemeine
    # Ergebnis enthält keine Antworten. Median und Anteile lassen sich aus dem Protokoll
    # selbst berechnen (data jedes Stimmzettels); geprüft werden Kette, Stempel,
    # Unterschriften und die Zahl der Pseudonyme.
    budget = tally.poll.get("kind") == "budget"
    for o in [] if budget else secret_all:
        pub = public.get(o, 0)
        if published["all"].get(o) != secret_all[o] + pub:
            out.append(f"all:{o}")
        # Hauptergebnis: verifizierte geheime + offene Stimmen verifizierter Konten
        if not secret_verified[o] <= published["verified"].get(o, -1) <= secret_verified[o] + pub:
            out.append(f"verified:{o}")
        if pub != listed.get(o, 0):
            out.append(f"public:{o}")
    for t in ("verified", "unverified"):
        if published["pseudonyms"].get(t, 0) > published["stamps_issued"].get(t, 0):
            out.append(f"stamps:{t}")
    if sum(published["pseudonyms"].values()) != len(tally.voters):
        out.append("pseudonyms")
    return out


def find_receipt(entries: list[dict], receipt: str) -> tuple[str, bool]:
    """Sucht eine Quittung (Fingerabdruck des Stimmzettels oder, bei älteren Quittungen,
    Hashwert des Eintrags) und sagt, ob diese Stimme zählt oder später ersetzt wurde."""
    ballots = [e for e in entries if e["body"].get("type") == "ballot"]
    mine = next((e for e in ballots
                 if receipt in (ballot_id(e["body"]), e["hash"])), None)
    if mine is None:
        return ("nicht im Protokoll. Im Betrieb erscheinen Stimmen gesammelt alle 15 Minuten; "
                "später noch einmal prüfen.", False)
    last = [e for e in ballots if e["body"]["pseudonym"] == mine["body"]["pseudonym"]][-1]
    if last is mine:
        return (f"Eintrag {mine['seq']}, diese Stimme wird gezählt.", True)
    return (f"Eintrag {mine['seq']}, ersetzt durch Eintrag {last['seq']} (spätere Stimme oder "
            "Hochstufung desselben Pseudonyms).", True)


def main() -> int:
    # Umlaute auch in der Windows-Konsole und bei Umleitung in eine Datei
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("poll", help="URL der Abstimmung (…/polls/<ID>) oder nur die ID")
    parser.add_argument("--file", help="Protokoll aus einer Datei statt vom Server")
    parser.add_argument("--quittung", help="eigene Quittung aus der App: wurde die Stimme gezählt?")
    args = parser.parse_args()

    if args.file:
        poll_id = args.poll.rstrip("/").rsplit("/", 1)[-1]
        entries = json.loads(Path(args.file).read_text(encoding="utf-8"))
        published = None
    else:
        base = args.poll.rstrip("/")
        poll_id = base.rsplit("/", 1)[-1]
        entries = fetch(f"{base}/log")
        published = fetch(f"{base}/results")
        public_votes = fetch(f"{base}/public-votes")
        anchors = fetch(f"{base.rsplit('/polls/', 1)[0]}/anchors")

    try:
        tally = replay(poll_id, entries)
    except LogError as e:
        print(f"PROTOKOLL UNGÜLTIG: {e}")
        return 2

    verified = tally.counts(verified_only=True)
    everyone = tally.counts(verified_only=False)
    print(f"Abstimmung {poll_id}: {tally.entries} Einträge, Kette in Ordnung")
    print(f"Ende der Kette: {tally.head}")
    print(f"Geheime Stimmen, verifiziert: {verified}")
    print(f"Geheime Stimmen, alle:        {everyone}")
    if tally.poll.get("kind") == "budget":
        summary = budget_results(tally, tally.poll["budget"], verified_only=True)
        if not summary["shown"]:
            print(f"Bürgerhaushalt: weniger als {summary['min_group']} verifizierte Vorschläge, "
                  "kein Ergebnis veröffentlicht")
        else:
            print(f"Bürgerhaushalt, verifiziert (rund {summary['count']} Vorschläge):")
            for line in summary["lines"]:
                print(f"  {line['key']}: Median {line['median']:+} %")
            if summary["balance"]:
                b = summary["balance"]
                print(f"  mit Schulden {b['deficit']:.0%}, ausgeglichen {b['balanced']:.0%}, "
                      f"mit Überschuss {b['surplus']:.0%}")

    if args.quittung:
        found = find_receipt(entries, args.quittung.strip().lower())
        print(f"Quittung: {found[0]}")
        if not found[1]:
            return 3

    if published is not None:
        anchors_ok = True
        for anchor in anchors:
            state = check_anchor(anchor, poll_id, entries)
            if state is not None:
                print(f"Tagesanker {anchor['day']}: {'in Ordnung' if state else 'WIDERSPRUCH'}")
                anchors_ok = anchors_ok and state
        if not anchors_ok:
            print("PROTOKOLL WURDE NACH DER VERANKERUNG UMGESCHRIEBEN!")
            return 1
        mismatches = compare(tally, published, public_votes)
        if tally.poll.get("kind") == "budget":
            for verified_only in (True, False):
                mine = budget_results(tally, tally.poll["budget"], verified_only=verified_only)
                theirs = fetch(f"{base}/budget-results?verified_only={str(verified_only).lower()}")
                # Wie über die Leitung: gleiche Zahlendarstellung auf beiden Seiten
                if json.loads(json.dumps(mine)) != theirs:
                    mismatches.append(f"budget:{'verified' if verified_only else 'all'}")
        if mismatches:
            print(f"ABWEICHUNG zum veröffentlichten Ergebnis: {', '.join(mismatches)}")
            return 1
        print("Veröffentlichtes Ergebnis stimmt überein.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
