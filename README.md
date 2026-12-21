# MLP Versicherungen — MoneyMoney-Erweiterung

MLP-Versicherungsverträge (Kundenportal) in MoneyMoney.

Version: **1.0**
Repository: https://github.com/rosch100/MLP-Versicherungen-MoneyMoney
Gemeinsame Infos: https://github.com/rosch100/moneymoney-extensions

Das ist nicht das FinTS-Giro der MLP Bank, sondern nur die Versicherungen
im Kundenportal.

## Installation

Website-Download (signiert, Version **1.0**):
[moneymoney.app/extensions](https://moneymoney.app/extensions/)

Die Datei im Repository ist inhaltlich gleich, trägt aber keine Signaturzeile:
[MLP Versicherungen.lua](https://raw.githubusercontent.com/rosch100/MLP-Versicherungen-MoneyMoney/main/MLP%20Versicherungen.lua)

Datei nach
`~/Library/Containers/com.moneymoney-app.retail/Data/Library/Application Support/MoneyMoney/Extensions`
kopieren, oder im Klon `./link_ext.sh` ausführen.

Unsignierte Erweiterungen laufen nur, wenn die Signaturprüfung unter
*MoneyMoney → Einstellungen → Erweiterungen* ausgeschaltet ist.

## Einrichten

*Konto hinzufügen* → *Andere* → **MLP Versicherungen**.

Anmelden mit Benutzername und Passwort des MLP-Kundenportals. Danach bestätigen
Sie den Login in der **SecureGo-Plus-App**. MoneyMoney wartet dort bis zu zwei
Minuten auf Ihre Freigabe. Danach lädt die Erweiterung die Verträge.

Cookie-Import (`COOKIE:…`) gibt es in Version 1.0 nicht.

## Nutzung

Nach dem Einrichten den Zugang aktualisieren.

- Jeder Versicherungsvertrag mit Anteilswert erscheint als eigenes Konto. Der
  Kontoname enthält Versicherer, Vertragsnummer, Tarif und, falls vorhanden, das
  Datum „Beitrag bis“. Verträge ohne Anteilswert werden nicht angelegt.
- Solange die gespeicherte Sitzung gilt, ist keine neue SecureGo-Freigabe nötig.
- Ein Abruf ohne Ihre Eingabe, etwa eine Hintergrund-Aktualisierung, startet
  keine Freigabe. Ist die Sitzung abgelaufen, bricht der Abruf mit der Meldung
  ab, den Login in MoneyMoney manuell zu starten. Dann den Zugang aktualisieren
  und die Freigabe in der App bestätigen.

## Fehler & Ideen

Issues bitte über GitHub melden:
[Neues Issue](https://github.com/rosch100/MLP-Versicherungen-MoneyMoney/issues/new/choose).
Keine MoneyMoney-Logdateien anhängen — Details stehen im Bug-Formular.

## Buy me a coffee

Gefällt dir diese Erweiterung? Dann lade mich gerne auf einen Kaffee ein! ☕ Deine Unterstützung hilft mir dabei, weiter an coolen Features zu arbeiten.

[![Buy Me A Coffee](https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20coffee&emoji=&slug=rosch100&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff)](https://buymeacoffee.com/rosch100)

## Lizenz

MIT — siehe [LICENSE](LICENSE).
