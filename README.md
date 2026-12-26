# Avoce – Prüfprogramm / Verification tool

**Deutsch:** Mit diesem Programm kann jeder selbst nachzählen, ob das Ergebnis
einer Abstimmung in der App Avoce stimmt. Es lädt das öffentliche Protokoll,
prüft jeden Eintrag (Hash-Kette, blinde Signaturen nach RFC 9474,
Ed25519-Unterschriften), zählt neu und vergleicht mit dem veröffentlichten
Ergebnis. Außerdem prüft es, ob das Protokoll seit der täglichen Verankerung
(OpenTimestamps) unverändert ist. Nicht einmal der Betreiber kann ein Ergebnis
fälschen, ohne dass dieses Programm es bemerkt.

**English:** This program lets anyone recount a poll in the Avoce app. It
downloads the public log, checks every entry (hash chain, RFC 9474 blind
signatures, Ed25519 signatures), recounts and compares with the published
result. It also checks that the log has not changed since its daily anchor
(OpenTimestamps). Not even the operator can falsify a result without this
program noticing.

## Benutzung / Usage

```
pip install -r requirements.txt
python recount.py https://SERVER/polls/<ID>
python recount.py demo-bozen --file beispiel/demo-bozen.json
python recount.py AnQHZEC_sf8 --file beispiel/haushalt.json   # Bürgerhaushalt
python recount.py https://SERVER/polls/<ID> --quittung <QUITTUNG>
```

`--quittung`: Die App zeigt nach der Abgabe eine Quittung (Fingerabdruck des
Stimmzettels). Damit sieht man, ob die eigene Stimme im Protokoll steht und
gezählt wird. / The app shows a receipt after voting; `--quittung` checks that
your ballot is in the log and counted.

Den Bitcoin-Nachweis der Tagesanker (`/anchors/<Tag>/proofs/<Nr>`, `.ots`)
prüft das offizielle OpenTimestamps-Programm: `ots verify`.

## Protokoll / Protocol

Siehe [PROTOKOLL.md](PROTOKOLL.md).

## Lizenz / License

Apache License 2.0, siehe [LICENSE](LICENSE) und [NOTICE](NOTICE).
