# Avoce – Protokoll der geheimen Abstimmung (Version 1)

Stand: 12.12.2026 · Grundlage: Sicherheitskonzept in `plan.md`
Status: Prototyp. Vor dem öffentlichen Start von einer externen Fachstelle prüfen lassen (Phase 11).

## Ziel in einem Satz

Der Server weiß, **dass** jemand berechtigt ist und nur einmal abstimmt, aber nicht, **wie** diese Person abgestimmt hat. Jeder kann das Ergebnis nachzählen.

## Bausteine

| Baustein | Verfahren | Zweck |
|---|---|---|
| Stimmzettel-Pseudonym | Ed25519-Schlüsselpaar, von der App pro Abstimmung neu erzeugt | Nur die App kennt den geheimen Teil. Damit unterschreibt sie ihre Stimme und kann sie später ändern. |
| Blindstempel | RSA-Blindsignatur nach RFC 9474, Variante RSABSSA-SHA384-PSS-Randomized, 3072 Bit | Der Server bestätigt die Berechtigung, ohne das Pseudonym zu sehen. |
| Stempel-Schlüssel | ein RSA-Schlüssel pro Abstimmung × Teilgebiet × Stufe (verifiziert / unverifiziert) | Der Stempel verrät nur Teilgebiet und Stufe, nicht die Person. Teilgebiet = Gebiet der vom Ersteller gewählten Ebene für Teilergebnisse (z. B. Provinz bei einer staatsweiten Abstimmung), sonst das Gebiet der Abstimmung. **Nicht** die Wohnsitzgemeinde: Das Protokoll ist öffentlich, kleine Gemeinden wären sonst erkennbar, die Mindestgröße von 20 ließe sich umgehen. |
| Protokoll | Hash-Kette (SHA-256) pro Abstimmung | Nachträgliche Änderungen fallen auf. |
| Zeitstempel | täglich die Kettenenden zu einem Fingerabdruck zusammenfassen und über OpenTimestamps verankern | Beweist, dass das Protokoll zu einem Zeitpunkt so bestand. |

## Ablauf

1. **Pseudonym erzeugen.** Die App erzeugt ein Ed25519-Schlüsselpaar. Die Nachricht für den Stempel ist der öffentliche Schlüssel (32 Byte); davor kommt ein zufälliges Präfix von 32 Byte (RFC 9474, PrepareRandomize).
2. **Stempel-Schlüssel holen.** Die App fragt angemeldet nach dem Schlüssel für ihr Teilgebiet und ihre Stufe. Gibt es noch keinen, erzeugt der Server ihn und schreibt ihn als Eintrag ins öffentliche Protokoll.
3. **Gegenprobe gegen Markierung.** Die App lädt ohne Anmeldung die öffentliche Schlüsselliste der Abstimmung und prüft: Es gibt genau einen Schlüssel für ihr Teilgebiet und ihre Stufe, und es ist derselbe. So kann der Server niemandem einen persönlichen Schlüssel unterschieben, der ihn später verraten würde.
4. **Blind stempeln lassen.** Die App verblendet die Nachricht und schickt sie angemeldet an den Server. Der Server prüft: Abstimmung offen, Wohnsitzgemeinde liegt im Gebiet der Abstimmung, Stufe passt zum Konto, für diese Stufe noch kein Stempel ausgegeben. Er vermerkt „Konto X hat für Abstimmung Y in Stufe Z einen Stempel erhalten“ (nur mit Tagesdatum) und unterschreibt blind.
5. **Abstimmen ohne Anmeldung.** Nach einer zufälligen Wartezeit schickt die App ohne Anmeldung: Schlüssel-Kennung, Präfix, Pseudonym, Stempel, Antwort, einen Zähler und die Ed25519-Unterschrift über `avoce-ballot-v1|<Abstimmung>|<Antwort>|<Zähler>`.
6. **Prüfen und eintragen.** Der Server prüft Stempel (RSA-PSS über Präfix und Pseudonym) und Unterschrift (Ed25519), dass der Zähler größer ist als bei der letzten Stimme dieses Pseudonyms und dass die Antwort gültig ist. Die App erhält als **Quittung** den Fingerabdruck des Stimmzettels (SHA-256 über den Eintrag in kanonischer Form); jeder kann ihn aus dem Protokoll nachrechnen. Ältere Quittungen (Hashwert des Eintrags) gelten weiter.
6a. **Gesammelt veröffentlichen.** Im Betrieb kommt die Stimme nicht sofort in die Hash-Kette, sondern in eine Warteschlange ohne Uhrzeit und ohne Laufnummer. Alle 15 Minuten (Einstellung `BALLOT_BATCH_MINUTES`) hängt der Server alle wartenden Stimmen in zufälliger Reihenfolge an die Kette; mehrere Stimmen desselben Pseudonyms behalten ihre gültige Reihenfolge (`ballot_log.publish_order`). Am öffentlichen Protokoll lässt sich so nicht ablesen, wann genau eine Stimme kam, also auch nicht, ob sie zu einem Kommentar passt, der kurz danach erschien. Ergebnis und Quittungsprüfung zeigen die Zahl der wartenden Stimmen. Nach dem Ende einer Abstimmung wird die Warteschlange sofort veröffentlicht. In Entwicklung und Vorführung (keine echten Personen) gilt 0 = sofort.
7. **Stimme ändern.** Neue Stimme mit demselben Pseudonym und höherem Zähler. Nur die App kann sie unterschreiben; das Protokoll zeigt die Änderung offen.
8. **Hochstufen nach Verifizierung.** Wer sich später mit eID verifiziert, holt für **dasselbe** Pseudonym einen Stempel der Stufe „verifiziert“ und schickt die Stimme erneut. Ab dann zählt das Pseudonym als verifiziert.

## Zählregel (für jeden nachprüfbar)

- Pro Pseudonym zählt die Stimme mit dem höchsten Zähler.
- Ein Pseudonym ist verifiziert, wenn irgendein Eintrag von ihm einen Stempel der Stufe „verifiziert“ trägt. Sein Teilgebiet ist dann das des verifizierten Stempels.
- Veröffentlicht werden: Ergebnis der verifizierten Stimmen (Hauptergebnis), Ergebnis aller Stimmen, Zahl der ausgegebenen Stempel je Stufe, Teilergebnisse je Teilgebiet erst ab 20 Stimmen.
- Prüfbar: Es gibt nie mehr Pseudonyme einer Stufe als ausgegebene Stempel dieser Stufe.

## Selbst prüfen

- **In der App:** Jede Abstimmung hat eine öffentliche Prüfseite (`/p/<Kennung>/check`, auch ohne Anmeldung). Das Gerät prüft das ganze Protokoll selbst (Hash-Kette, ein Schlüssel je Teilgebiet und Stufe, jeden Stempel, jede Unterschrift, die Zähler), zählt nach und vergleicht mit dem veröffentlichten Ergebnis. Eine Vorführung fälscht eine Kopie im Gerät (Stimme umschreiben, erfinden, löschen) und zeigt, dass die Prüfung anschlägt.
- **Am Computer:** `server/scripts/recount.py <Adresse>/polls/<Kennung>` prüft dasselbe und zusätzlich die Tagesanker. App und Nachzählprogramm prüfen in den Tests dieselbe Protokolldatei eines echten Servers (`app/test/data/sample_log.json`).
- Verglichen werden: gleiches Kettenende und gleiche Zahl von Einträgen; „alle Stimmen“ = geheime + offene; Hauptergebnis zwischen den verifizierten geheimen Stimmen und diesen plus allen offenen; offene Stimmen = öffentliche Namensliste; Pseudonyme = veröffentlichte Zahl, je Stufe höchstens so viele wie ausgegebene Stempel.

## Bürgerhaushalt (Phase 8)

Eine Haushaltsrunde ist eine Abstimmung der Art `budget`. Ablauf, Stempel, Pseudonym und Zähler sind dieselben; nur die Antwort ist ein Vorschlag:

- **Erster Eintrag** (`type: poll`) enthält zusätzlich `budget`: `budget_id`, `year`, `kind`, die Posten (`lines`: `key` = `r:<Code>` für Einnahmen bzw. `e:<Code>` für Ausgaben, `side`, `code`, `label`, `amount`) und die erlaubten freiwilligen Merkmale (`features`). Posten und Merkmale sind damit für die ganze Runde festgeschrieben.
- **Stimmzettel** tragen ein Feld `data` = `{"changes": {"<key>": <ganze Zahl −100 … 200>}, "features": {"g"|"a"|"k": "<Wert>"}}`; fehlende Posten bedeuten 0 %. Die Antwort ist der Fingerabdruck `choice = "h" + SHA-256(kanonisch(data))[:31]` (hex). Die Ed25519-Unterschrift läuft wie immer über `avoce-ballot-v1|<Abstimmung>|<choice>|<Zähler>`; damit ist auch der Vorschlag unterschrieben.
- **Prüfung:** Nur bekannte Posten, ganze Zahlen im Bereich, nur erlaubte Merkmalswerte, Fingerabdruck passt zu `data`. Normale Abstimmungen lehnen ein Feld `data` ab.
- **Auswertung** (für jeden nachrechenbar aus dem Protokoll): je Posten Median der Änderung und Anteile weniger / gleich / mehr, erst ab 10 Vorschlägen; Zahlen auf Fünfer abgerundet. Statistik nach Merkmalen zeigt Gruppen erst ab 10 Vorschlägen.
- **Merkmale** (Geschlecht, Altersgruppe, Kinder im Haushalt) sind Selbstangaben und werden nur in Gebieten ab 10.000 Einwohnern angeboten. Sie stehen nur im anonymen Stimmzettel, nie beim Konto. **Das öffentliche Protokoll enthält jeden Vorschlag samt Merkmalen pseudonym**; deshalb die Gebietsgröße und die Mindestgruppe.
- **Vergleich mit dem veröffentlichten Ergebnis:** Das allgemeine Ergebnis (`/results`) enthält bei Haushaltsrunden keine Antworten (jeder Fingerabdruck ist einzeln). App und `recount.py` prüfen Kette, Schlüssel, Stempel, Unterschriften, Fingerabdrücke und die Zahl der Pseudonyme; die Prüfseite der App rechnet den Median je Posten selbst nach. Prüfdatei für beide: `app/test/data/sample_budget_log.json`.
- **Nur geheim:** Offene Stimmen gibt es bei Haushaltsrunden nicht, auch nicht für Politiker (offener Punkt, siehe `parteien-institutionen.md`).

## Tagesanker (OpenTimestamps)

- Einmal am Tag (`python -m app.anchor`) entsteht ein Fingerabdruck: SHA-256 der kanonischen Form von `{"type": "avoce-anchor-v1", "day": "<Tag>", "heads": {"<Abstimmung>": {"seq": <letzte Laufnummer>, "hash": "<Kettenende>"}}}`. Er ist unter `/anchors` und `/anchors/<Tag>` öffentlich.
- Ist `OTS_CALENDARS` gesetzt, wird der Fingerabdruck bei diesen OpenTimestamps-Kalendern eingereicht; die Antwort wird als `.ots`-Datei gespeichert (`/anchors/<Tag>/proofs/<Nr>`). Nach einigen Stunden steht er in der Bitcoin-Blockchain; prüfen mit dem OpenTimestamps-Programm (`ots upgrade`, dann `ots verify`).
- Wirkung: Wer das Protokoll nach der Verankerung bis zum verankerten Stand umschreibt, fällt auf, auch wenn er alle Hashes neu berechnet. Damit ist auch Restrisiko 3 (unterschiedliche Sicht) begrenzt: Alle sehen denselben verankerten Stand.
- Den Server verlässt dabei nur der Fingerabdruck (32 Bytes über öffentliche Daten).

## Was im Protokoll steht und was nicht

Im Protokoll: Schlüssel (Teilgebiet, Stufe, öffentlicher Schlüssel), Stimmen (Pseudonym, Stempel, Antwort, Zähler, Unterschrift; beim Bürgerhaushalt zusätzlich der Vorschlag mit freiwilligen Merkmalen), Laufnummer, Hash des Vorgängers.
Nicht im Protokoll und nirgends neben einer geheimen Stimme gespeichert: Konto, IP-Adresse, Uhrzeit.

## Bekannte Restrisiken (offen benannt)

1. **Zeitliche Zuordnung:** Wer als Betreiber Stempelausgabe und Stimmabgabe in Echtzeit beobachtet, könnte sie über die Reihenfolge zuordnen. Gegenmittel: zufällige Wartezeit in der App, keine Uhrzeiten, keine IP-Protokolle; später ein getrennter Weiterleitungsdienst. Gegenüber Außenstehenden hilft zusätzlich die Sammelveröffentlichung (Schritt 6a). Grenze: Kommt in 15 Minuten nur eine einzige Stimme, ist der Zeitraum zwar ungenau, die Stimme aber trotzdem allein in ihrer Gruppe.
2. **Doppelte Zählung im Gesamtergebnis:** Eine manipulierte App könnte für die verifizierte Stufe ein neues Pseudonym verwenden und so im Ergebnis „alle Stimmen“ doppelt erscheinen. Die offizielle App verwendet immer dasselbe Pseudonym. Das **Hauptergebnis (verifiziert) ist davon nicht betroffen**. Die mögliche Abweichung ist begrenzt durch die Zahl der Konten mit Stempeln beider Stufen; diese Zahl wird veröffentlicht.
3. **Unterschiedliche Sicht:** Der Server könnte verschiedenen Personen verschiedene Schlüssellisten zeigen. Gegenmittel: Die Schlüssel stehen in der Hash-Kette, deren Ende täglich öffentlich verankert wird.
4. **Unverifizierte Konten** kann ein Betreiber in beliebiger Zahl anlegen. Deshalb ist das verifizierte Ergebnis das Hauptergebnis.
5. **Gerät verloren:** Ohne den geheimen Pseudonym-Schlüssel lässt sich die Stimme nicht mehr ändern; sie bleibt aber gezählt.
6. **Python-Rechenzeit:** Die RSA-Rechnung auf dem Server läuft nicht in konstanter Zeit. Prüfen in Phase 11.

## Offene Stimmen

Politiker stimmen immer offen ab, Bürger auf Wunsch. Eine offene Stimme ist mit dem Profil verknüpft und öffentlich. Wer offen abstimmt, erhält für diese Abstimmung keinen Blindstempel (und umgekehrt), damit niemand doppelt zählt.
