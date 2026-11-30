# Bedienung und Fallworkflow / Operation

## Grundsatz

TRIAGE//BOX unterstützt die Grobsichtung. Es entscheidet nicht, ob ein Medium rechtlich oder fachlich sicherzustellen ist. Fallstart, Sichtungsreservierung, Scanergebnisse/-fehler und Entscheidungen werden der lokalen Fallakte zugeordnet. Fallende ist derzeit kein eigenes Audit-Ereignis; Navigation und Filter erzeugen ebenfalls keines. Besonders Entscheidungen dürfen nur bewusst und mit dem richtigen Bearbeiterkürzel gespeichert werden.

## 1. System starten

Im Fenster `UPDATES` kann ein aktiver Fall über `FALL … BEENDEN` direkt beendet werden. Während eines laufenden Scans ist dies gesperrt. Nach bestätigtem Fallende bleibt das Updatefenster offen; eine verfügbare Online-Installation oder ein ausgewähltes signiertes Offline-Paket muss anschließend separat gestartet werden. Fallunterlagen bleiben gespeichert.

1. Scanner-System starten.
2. Webdienststatus prüfen.
3. Lokalen Bildschirm oder freigegebene Netzwerkverbindung verwenden.
4. Dashboard öffnen und mit der Geräte-Passphrase **entsperren** (ab Alpha 87).

Ohne Entsperrung zeigt die Oberfläche keine Falldaten, Dateinamen, Gerätekennungen oder Einstellungen. Nach 30 Minuten ohne Bedienung oder spätestens nach 12 Stunden erscheint „Sitzung abgelaufen.“; danach erneut entsperren. Das Schloss-Symbol neben dem Power-Symbol sperrt sofort und leert die Seite. Nach mehreren Fehlversuchen wartet die Box zunehmend länger. Meldet die Oberfläche „Web-Entsperrung ist am Gerät noch nicht eingerichtet“, muss die Passphrase zuerst am Gerät gesetzt werden ([Installation](installation.md)).

Neue Sicherheitsmeldungen:

- **„Datenträgeridentität hat sich geändert.“** Das ausgewählte Medium ist nicht mehr dasselbe (getauscht, neu angesteckt oder anderes Medium am gleichen Anschluss). Es wird keine Sichtung registriert und das Gerät gesperrt. Medium abziehen, neu verbinden und erneut auswählen. Der Fehlversuch steht im Fallprotokoll.
- **„Dateizugriff aus Sicherheitsgründen verweigert.“** Ein Archiv war kein reguläres Objekt auf dem Medium, zum Beispiel ein Symlink. Es wird nicht geöffnet. Symlinks werden in der Sichtung gezählt und mit ihrem Ziel dokumentiert, aber nie verfolgt.
- **„Archivsuche unvollständig: …“** Mindestens ein Archiv wurde nicht oder nur teilweise durchsucht. Die Liste steht darunter. Bei einem Softwarefehler gilt die Sichtung als unvollständig.
- **Namenstreffer in Symlinks/Sonderobjekten** werden gesondert angezeigt. Diese Objekte werden nie verfolgt und nicht als Dateien gezählt.
- **„Aktion während laufender Sichtung nicht zulässig.“** Löschen, Herunterfahren und Updates sind während eines Scans serverseitig gesperrt.

Nach einem Pi-/Webdienst-Neustart ist **kein Fall aktiv**. Der Systemstatus zeigt „Gesperrt“ und es darf kein Scan beginnen. Beim Neuladen oder erneuten Öffnen des Browsers wird dagegen die noch aktive Sitzung des Geräts übernommen. Browser schließen oder WLAN trennen ersetzt deshalb nicht „Fall beenden“.

Der Blitz wird links in der oberen Werkzeuggruppe nur eingeblendet, wenn aktuell eine Unterspannung/Drosselung anliegt oder seit dem Systemstart ein entsprechendes Ereignis registriert wurde. Farbe und Tooltip unterscheiden den aktuellen Warnzustand vom bloß gespeicherten Ereignis. Ein vergangenes Ereignis bleibt entsprechend der Raspberry-Pi-Firmware bis zum nächsten Neustart sichtbar; es ist nicht mit einer aktuell anliegenden Unterspannung gleichzusetzen. Bei unauffälliger oder nicht unterstützter Stromüberwachung bleibt das Symbol ausgeblendet.

Das separate Power-Symbol öffnet ausschließlich `NEUSTART` und `HERUNTERFAHREN`. Beide Aktionen benötigen immer eine zweite ausdrückliche Bestätigung und sind bei aktivem Fall, laufendem Scan oder Update serverseitig gesperrt. Herunterfahren beendet das Betriebssystem sicher, trennt beim Raspberry Pi 3B+ aber nicht physisch die Stromversorgung. Erst nach beendetem System die Versorgung abziehen.

## 2. Neuen Fall vorbereiten

1. Links „Fall verwalten“ wählen.
2. Neue Fallnummer eingeben.
3. Bearbeiter-/Kürzel eintragen.
4. Mindestens ein Suchprofil auswählen. Mehrere Profile werden zusammengeführt; doppelte Begriffe werden nur einmal gesucht.
5. Offene Voraussetzungen in der unteren Statuszeile prüfen.
6. „Fall starten“ wählen.

Das bloße Eingeben einer anderen Fallnummer wechselt den aktiven Fall nicht. Der Wechsel wird erst durch „Fall starten“ wirksam. Dadurch soll verhindert werden, dass neue Medien versehentlich einem alten Einsatz zugeordnet werden.

## 3. Vorhandenen Fall öffnen

1. „Fall verwalten“ und anschließend „Fallarchiv öffnen“ wählen.
2. Beim gewünschten Fall „Öffnen“ wählen.
3. Bearbeiterkürzel eintragen beziehungsweise prüfen.
4. Suchprofile prüfen.
5. „Fall starten“ ausdrücklich bestätigen.

## 4. Datenträger oder Telefon sichten

Ein iPhone oder Android-Telefon erscheint automatisch als eigene Kachel; eine manuelle Betriebssystemauswahl gibt es nicht. Der normale Telefonlauf ist ausschließlich ein Krypto-Schnellscan aus Geräte- und App-Metadaten. Er durchsucht keine Fotos, Dateien, Ordner, Messengerinhalte, Wallet-Inhalte, Schlüssel oder Seeds. `ERFASSUNG UNVOLLSTÄNDIG` beziehungsweise `BEREICH NICHT PRÜFBAR` bedeutet ausdrücklich, dass die App-Liste oder ein Profil nicht zuverlässig verfügbar war; es bedeutet nicht „keine Treffer“.

- **iPhone:** entsperren und „Diesem Computer vertrauen“ am Telefon bestätigen. TRIAGE//BOX fragt den Gerätecode nicht in der Weboberfläche ab.
- **Android mit vorbereitetem USB-Debugging:** Telefon entsperren und die angezeigte Computer-/RSA-Freigabe bestätigen. Danach startet die App-Prüfung automatisch.
- **Android ohne USB-Debugging:** Die Box erkennt verbreitete Hersteller bereits am USB-Anschluss und zeigt konkrete Samsung-, Pixel-, Xiaomi-, Motorola-, OnePlus- oder allgemeine Schritte. Nach Aktivierung und Bestätigung wird keine manuelle Aktualisierung benötigt.
- **Fehlendes `adb`:** Die Kachel meldet eine unvollständige Android-Installation. Ein bestehender Pi benötigt einmal online `sudo apt-get update && sudo apt-get install -y adb` oder einen erneuten Lauf des aktuellen Installers; ein `.tbu` kann Debian-Pakete nicht nachladen.

Android fragt alle über die autorisierte Schnittstelle sichtbaren Benutzer-/Arbeitsprofile ab. Secure Folder, Knox oder andere geschützte Bereiche können unsichtbar bleiben; die Oberfläche kennzeichnet das als unbekannt statt als negativen Befund. Vollständige Grenzen: [iPhone-Triage](iphone-triage.md) und [Android-Triage](android-triage.md).

1. Berechtigung und physische Identität des Mediums außerhalb des Tools klären.
2. Medium anschließen.
3. Geräteangaben wie Typ, Größe, Modell und Seriennummer prüfen.
4. Bei aktivem Auto-Scan beginnt ein geeignetes Medium automatisch, sobald alle erforderlichen Freigaben vorliegen. Mehrere geeignete Sichtungen können parallel laufen.
5. Fortschritt und Abschlussstatus je Kachel beobachten.
6. Bei Dateimedien Kategorien, Stichworttreffer, Größen und Verzeichnisbaum prüfen. Bei Telefonen Krypto-Kategorien, konkrete App-Treffer und Erfassungsstatus der App-Liste/Profile prüfen.

„Nachweis anzeigen“ nennt die beim Scan gespeicherten Geräteangaben (Modell, Seriennummer, Kapazität, Medientyp und Gerätepfad) sowie den verifizierten Schreibschutz. Diese Angaben stammen aus der Sichtungsakte und bleiben deshalb auch nach dem Abziehen des Mediums verfügbar.

Dateikategorien und Stichwortzeilen sind anklickbar. Die passende Dateiliste öffnet sich darunter automatisch; der aktive Filter wird direkt über der Liste angezeigt. Bei Stichworttreffern zeigt „Treffer in“, ob der Begriff aus dem Dateinamen oder einem Ordnerpfad stammt. „Weitere Dateien laden“ ergänzt große Trefferlisten. Der nur bei aktiver Filterung direkt neben „Suchen“ eingeblendete Befehl „Filter aufheben“ führt eindeutig zum vollständigen Verzeichnisbaum zurück.

Die freie Suche ist davon getrennt: Suchbegriff in „Dateiname oder Pfad filtern“ eingeben und „Suchen“ wählen oder die Eingabetaste drücken. Ein leerer Suchbegriff verändert die aktuelle Ansicht nicht. Dateiinhalte werden dabei nicht durchsucht.

Regulär vorhandene versteckte Dateien und Ordner erscheinen im Metadateninventar ebenfalls. Gelöschte Dateien, bewusst ausgefilterte interne Dateisystemeinträge und wegen Beschädigung nicht lesbare Einträge gehören nicht zu dieser Grobsichtung.

„Online“ bedeutet, dass das Medium gegenwärtig erkannt wird. Wird ein vollständig gesichtetes Medium ohne Entscheidung abgezogen, öffnet sich nach bestätigter Geräteerkennung eine gemeinsame **Entscheidungszentrale**. Sie ordnet jede offene Sichtung anhand von Sichtungsnummer, Modell, vollständiger Seriennummer, Kapazität sowie Datei- und Trefferzahl zu. Werden mehrere Medien gleichzeitig oder kurz nacheinander entfernt, entstehen keine gestapelten Fenster; alle offenen Sichtungen stehen in derselben Liste.

„Sichtung & Entscheidung öffnen“ führt in die zugehörige Detailansicht. Nach dem Speichern wird die nächste offene Sichtung angeboten. Führt das TRIAGE//BOX-Logo vorher zurück zum Dashboard, erscheint die noch offene Liste erneut. Mit „Später“ kann sie bewusst geschlossen werden; ein amberfarbener Dashboard-Hinweis bleibt bis zur Abarbeitung sichtbar. Bereits entschiedene Offline-Medien bleiben getrennt in der Fallhistorie. Ein fehlgeschlagener Geräteabruf gilt ausdrücklich nicht als Abziehen und löst die Entscheidungszentrale nicht aus.

## Unterbrochene Sichtungen (ab Alpha 89)

Eine laufende Sichtung lässt sich an der Medienkarte mit **SICHTUNG ABBRECHEN** und anschließender Bestätigung beenden. Bereits gespeicherte Datensätze erscheinen als unvollständige Sichtung. Nach Zeitlimit, Absturz, Neustart oder gezogenem Stick gilt dasselbe; nach einem Neustart wird das Teilergebnis beim Dienststart ergänzt. Die Anzeige nennt Grund, erfasste Anzahl und welche Auswertungen fehlen. Für „Nicht sichern“ bleiben Bestätigung und Begründung nötig. Eine erneute Untersuchung ist immer eine neue Sichtung. Während nach einer Unterbrechung gespeichert wird, zeigt die Medienkarte **TEILERGEBNIS WIRD GESPEICHERT**; das kann bei großen Beständen mehrere Minuten dauern. Update, Neustart und Fallentfernen bleiben so lange gesperrt.

## 5. Entscheidung dokumentieren

- **Sichern:** Medium soll in den nachfolgenden Sicherungs-/Laborprozess überführt werden. Erst jetzt ist eine offizielle Beweismittel-/Asservatennummer Pflicht.
- **Nicht sichern:** Medium wird nach der Grobsichtung nicht ausgewählt. Eine strukturierte Begründung ist Pflicht, damit später nachvollziehbar bleibt, warum es nicht mitgenommen wurde.

Einen eigenen Zustand „Weitere Prüfung“ gibt es nicht mehr. Bestehen nach der Grobsichtung noch Zweifel, wird das Medium zur Sicherung ausgewählt und erhält eine Beweismittel-/Asservatennummer. Historische Protokolle mit dem früheren Status bleiben unverändert nachvollziehbar, der Status kann aber nicht erneut vergeben werden.

Das Speichern einer Entscheidung erzeugt einen dauerhaften Protokolleintrag. Deshalb Auswahl, Fall, Medium und Bearbeiter vor dem Speichern kontrollieren.

## Einstellungen verwalten

**Einstellungen** in der oberen Leiste öffnet **Stichwortprofile**, **Dateitypen**, **Erkennungsregeln**, **Updates** und **Diagnose** außerhalb des Fallfensters. Dort lassen sich Profile bearbeiten/duplizieren, Endungen einer Kategorie zuordnen, verifizierte iOS-/Android-App-Kennungen pflegen, Updates verwalten oder Diagnoseereignisse lesen. Im Fallfenster bleibt die Auswahl der Profile für Dateimedien. Änderungen gelten für neue Scans; alte Ergebnisse behalten ihren gespeicherten Regel-/Katalogstand. Siehe [ausführliche Bedienung](settings.md).

## 6. Auswerfen und Aktualisieren

TRIAGE//BOX schreibt keine Nutzdaten auf das Medium. Der Software-Auswurf kann dennoch verwendet werden, damit das Betriebssystem das Gerät kontrolliert freigibt. Bei einem softwareseitig ausgeworfenen, weiterhin eingesteckten USB-Gerät versucht „Aktualisieren“, das Medium erneut zu erkennen. Ein physisches Ab- und Anstecken soll normalerweise nicht nötig sein.

Bei einem externen USB-CD/DVD-Laufwerk erscheint direkt in der Laufwerkskachel `CD/DVD AUSWERFEN`. Dieser Befehl ist auch ohne aktiven Fall und bei leerem Laufwerk verfügbar, damit sich eine Schublade ohne physischen Knopf öffnen lässt. Während eines Scans oder solange das Medium anderweitig gemountet ist, bleibt der Auswurf gesperrt. Nach einer protokollierten Sichtung steht derselbe Befehl zusätzlich an der Medienkachel.

## 7. Fall exportieren

„PDF-Bericht“ lädt eine kurze, druckbare Fallübersicht im A4-Querformat. Pro Datenträger enthält sie eine Zeile mit Seriennummer, technischen Dateikategorien, Entscheidung und gegebenenfalls der Begründung für „Nicht sichern“. „Falldaten ZIP“ erzeugt zusätzlich den vollständigen Export der lokalen Fallakte. Beide Exporte enthalten keine kopierten Dateiinhalte des gesichteten Mediums. Exporte aus echten Fällen müssen wie Fallunterlagen geschützt und dürfen nicht in Git gespeichert werden.

Im Datei-Explorer können erkannte ZIP-, ISO-, 7Z- und RAR-Dateien wie ein Ordner aufgeklappt werden – auch in der nach `ARCHIVE` gefilterten Tabelle. Das Format ergibt sich aus dem Dateinamen; eine zusätzliche Plakette wird bewusst nicht wiederholt. Angezeigt und durchsucht werden ausschließlich katalogisierte Namen und Verzeichniswege. `LIMIT` bedeutet, dass das kurze Zeit- oder Mengenbudget erreicht wurde und die virtuelle Liste bewusst unvollständig ist. `NAMEN VERSCHLÜSSELT`, `UNVOLLSTÄNDIG` und `NICHT LESBAR` sind keine Beweise für einen leeren Container; der Datenträger muss bei Relevanz einer professionellen Folgeprüfung zugeführt werden.

Unter der Dateitypenliste stehen unter dem Label `ARCHIVE` zwei kompakte Filter, beispielsweise `4 verschlüsselt` und `2 ungeprüft`. Anklicken zeigt die passenden Archivdateien im unteren Verzeichnis; erneutes Anklicken oder `Filter aufheben` stellt den Explorer wieder her. Bei null Treffern ist der jeweilige Filter deaktiviert. Die Dateitypzeile `ARCHIVE` behält ihre äußere Dateianzahl und den ausgerichteten Balken. Eine Verschlüsselungserkennung für andere Dateitypen, etwa PDFs oder Office-Dokumente, ist bisher nicht implementiert.

Verschlüsselte Archive werden im Explorer und in Suchergebnissen mit einem kleinen Amber-Hinweis `VERSCHLÜSSELT` gekennzeichnet, ungeprüfte mit einem neutralen, gepunkteten `UNGEPRÜFT`. Der Verschlüsselungswert stammt aus eindeutig erkannten ZIP-, 7Z- oder RAR-Merkmalen. `Ungeprüft` umfasst insbesondere noch nicht unterstützte Formate sowie beschädigte, unvollständige oder nur teilweise katalogisierte Archive und ist ausdrücklich kein Entwarnungsstatus. Die Filter beziehen sich ausschließlich auf Archivdateien auf dem Medium, nicht auf verschachtelte Archivnamen. Sie nutzen gespeicherte Metadaten, ohne neu zu scannen oder Fallprotokolle zu ändern.

Bei `GRÖSSTE DATEIEN` steht die Größe fest links, daneben der Dateiname und darunter der Ordner. Lange Namen werden in der Kachel abgekürzt; der vollständige Pfad bleibt im Tooltip und nach Auswahl im Dateiverzeichnis verfügbar. Ein Klick zeigt exakt diesen gespeicherten Pfad im unteren Metadatenverzeichnis. Er öffnet keine Nutzdatei und liest den Datenträger nicht erneut. `Filter aufheben` führt zurück zum vollständigen Explorer.

## 8. Fall entfernen

1. Aktiven Fall gegebenenfalls zuerst beenden.
2. Fallarchiv öffnen.
3. Beim gewünschten Fall „Löschen“ wählen.
4. Fallnummer in der Warnung prüfen.
5. Die fallbezogene Bestätigung aktivieren.
6. „Diesen Fall aus dem Archiv entfernen“ bewusst auslösen.

Der Fall muss dafür nicht zuerst geöffnet oder gestartet werden. Das Archiv bleibt während des Vorgangs geöffnet. Das Dashboard sperrt das Entfernen des aktiven Falls; der DELETE-Endpunkt hat diese zusätzliche Fall-/Scanprüfung noch nicht. Die lokale Fallakte wird in einen internen Papierkorb verschoben. Die Dateien bleiben erhalten; ein fertiger Wiederimport in die Fallliste fehlt noch. Das Zurückverschieben des Ordners allein stellt den SQLite-Eintrag nicht wieder her. Dies ist keine sichere Datenlöschung.

## 9. Fall beenden

„Fall beenden“ sperrt neue Scans und entfernt die aktive Sitzung aus dem Webdienst sowie der Oberfläche. Die gespeicherte Fallakte bleibt im Archiv. Auch unter „Updates“ ist Fallende möglich; die Updateinstallation wird danach separat gestartet. Vor Standort- oder Fallwechsel immer den alten Fall beenden. Ein Fall kann nicht beendet werden, solange ein Scan läuft.

## Störungen

- **Oberfläche nicht erreichbar:** Scanner, Netzwerkverbindung, konfigurierte Adresse/Port und Webdienst prüfen.
- **Medium nicht erkannt:** „Aktualisieren“ wählen, Kabel/Hub/Stromversorgung prüfen und Geräteinformationen kontrollieren.
- **Scan bleibt gesperrt:** Fallnummer, Bearbeiterkürzel und Suchprofil in der Statusmeldung prüfen.
- **Medium ist gemountet:** Nicht scannen; Mount außerhalb des Tools kontrolliert lösen und Gerät erneut identifizieren.
- **Fehlerstatus:** Medium nicht voreilig abziehen; Fehlermeldung und Protokoll sichern.

## English workflow summary

A service/device restart clears the active case; a browser reload resumes the active device session. Enter or select a case, provide operator initials, select at least one search profile, and explicitly start the case. Eligible USB media may then scan automatically and in parallel. Review the metadata-only result and record either “Secure” or reasoned “Do not secure”. An evidence number is required only for “Secure”. End the case before changing locations or deleting it. The top bar distinguishes current and since-boot Pi undervoltage; reboot and poweroff require a second confirmation and are server-side blocked during a case, scan or update. Cases can be opened or removed directly from the archive; active-case deletion is blocked in the dashboard, while the additional server-side deletion guard is still pending.

## Scanqualität vor der Entscheidung prüfen

Seit Alpha 85 zeigen Kacheln, Fallprotokoll, Ergebnis- und Nachweisansicht die Scanqualität und vorhandene Fehlerzähler. „Vollständig“ gilt für den vorgesehenen Metadatenumfang. „Unvollständig“, „Fehlgeschlagen“ und „Nicht bewertbar“ erlauben keinen Negativbefund aus null Dateien oder fehlenden Treffern. Fehlversuche ohne Dateiinventar bleiben im Register sichtbar. Bei „Nicht sichern“ nach einer solchen USB-Sichtung sind eine zusätzliche ausdrückliche Bestätigung und eine sachliche Begründung nötig; die API prüft beides. Telefon-Fachpersonenentscheidungen bleiben getrennt. [Details und Grenzen](scan-quality.md).
