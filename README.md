# Veilpath

Eigenständiger Tor-Client in Rust mit nativer GUI, Headless-Betrieb und einem
gemeinsamen HTTP-Proxy für voneinander getrennte Routing-Instanzen.

**Experimenteller Stand 0.1.0:** Gewöhnlicher HTTP-/HTTPS-Exit-Verkehr funktioniert
mit dem öffentlichen Tor-Netz. Onion-Services, moderne optionale Tor-Protokolle
und ein unabhängiges Sicherheits-Audit fehlen noch. Dies ist kein vollständiger
Ersatz für den etablierten Tor-Client. Details: [STATUS.md](STATUS.md).

## Starten

Voraussetzungen zum Bauen: Rust 1.88 oder neuer, Cargo und der native C/C++-Linker
des Systems. Getestet: Windows x64, Rust 1.97.1. Linux/macOS sind noch nicht
praktisch validiert.

```powershell
cargo build --release
.\target\release\veilpath.exe
```

Die GUI startet Directory-Bootstrap und beide Listener. Unter **Instances** eine
Instanz erstellen; **Relay Explorer** erlaubt feste Entry-/Exit-Pins. Der
API-Token ist im Bereich **API** sichtbar bzw. kopierbar. Er wird nicht geloggt.

Headless in einem separaten Terminal:

```powershell
$env:VEILPATH_API_TOKEN = python -c "import secrets; print(secrets.token_hex(32))"
.\target\release\veilpath.exe --headless
```

Standardadressen:

| Dienst | Adresse |
| --- | --- |
| Gemeinsamer HTTP-Forward-Proxy | `127.0.0.1:8118` |
| Authentifizierte Control-API | `127.0.0.1:8181` |

Ein Binary enthält GUI und Headless-Modus. Optional lässt sich mit
`cargo build --release --no-default-features` eine kleinere Headless-Variante
bauen. Diese benötigt beim Start `--headless`.

## Erste Anfrage

In einem Terminal mit demselben API-Token:

```powershell
$headers = @{ Authorization = "Bearer $env:VEILPATH_API_TOKEN" }
Invoke-RestMethod http://127.0.0.1:8181/v1/status -Headers $headers
$instance = Invoke-RestMethod http://127.0.0.1:8181/v1/instances `
  -Method Post -Headers $headers -ContentType application/json `
  -Body '{"label":"Meine Route","min_ready_circuits":0}'

curl.exe --proxy http://127.0.0.1:8118 `
  --proxy-header "X-Route-Instance-ID: $($instance.id)" https://example.com/
```

Eine Proxy-Anfrage beim Start wartet bis zu 30 Sekunden auf das nutzbare
Directory. Danach folgt der Circuit-Aufbau. Für einen expliziten Build zeigt
`directory_usable: true` die Bereitschaft an. Für gewöhnliches HTTP funktioniert dieselbe
Proxy-Konfiguration mit `http://example.com/`.

## Routing-Regeln

- **Jede Proxy-Anfrage** braucht genau einen `X-Route-Instance-ID`-Header mit der
  positiven dezimalen Instanz-ID. Es gibt keine Standardinstanz.
- Bei HTTP-Keep-Alive wird jede neue Anfrage separat ausgewertet. Bei CONNECT
  gilt die ausgewählte Instanz für die gesamte Lebensdauer des Tunnels.
- Der Proxy entfernt diesen Header, weitere `X-Route-*`-/`X-Veilpath-*`-Header,
  Proxy-Anmeldedaten und Hop-by-Hop-Header vor gewöhnlicher HTTP-Weiterleitung.
- CONNECT liefert erst nach Tor `CONNECTED` den Status 200. TLS bleibt zwischen
  Anwendung und Zielserver; Veilpath entschlüsselt den TLS-Inhalt nicht.
- Zielnamen werden als Tor `BEGIN` an den Exit übergeben. Nur Directory- und
  Relay-IP-Adressen werden direkt kontaktiert. `.onion` wird ausdrücklich
  abgewiesen.
- Jede Instanz besitzt eigene Circuits, Schlüsselzustände und Streams. Ein
  fehlgeschlagener Pin löst keinen Wechsel auf eine andere Instanz oder ein
  anderes Relay aus. Nur verifizierte Directory-Snapshots werden geteilt.

Die Anwendung stellt keinen SOCKS-Listener bereit. Proxy-Header steuern die
Routenwahl; der Bearer-Token authentifiziert ausschließlich die Control-API.

## Dokumentation

- [Architektur und Protokollprofil](ARCHITECTURE.md)
- [Control-API und Beispiele](API.md), [OpenAPI](docs/openapi.json)
- [Sicherheit und RAM-Grenzen](SECURITY.md)
- [Tests und reproduzierbare Abnahme](TESTING.md)
- [Performance und Ressourcenlimits](PERFORMANCE.md)
- [Implementierungsstand](STATUS.md), [Referenzentscheidungen](IMPLEMENTATION.md)

Die bereitgestellte `TOR_CLIENT_IMPLEMENTATION_GUIDE.md` ist die primäre
technische Spezifikation. `tor-source/tor-main/` wurde direkt zur Verifikation
von Kryptografie, Wire-Formaten, Zertifikaten, Zuständen und Fehlerfällen
herangezogen. Die Rust-Architektur ist eigenständig; kein Tor-/Arti-Prozess oder
Tor-Client-Crate übernimmt den Protokollstack.

## Prüfen

```powershell
cargo test --all-targets
cargo fmt -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo check --no-default-features --all-targets
cargo build --release
```

Explizite Tests mit öffentlichem Netzwerkzugriff:

```powershell
cargo test --test live -- --ignored --nocapture
python tools/headless_acceptance.py
```

## Betrieb

`--help` zeigt Bind-Adressen, Verbindungsgrenze und Logging-Optionen. Der Proxy
darf nur auf Loopback lauschen. Eine externe API-Bind-Adresse verlangt
`--allow-remote-api` und einen expliziten Token; die API selbst hat kein TLS.
Für Zugriff über andere Rechner ist ein geschützter Transport erforderlich.

Directory-Daten, Instanzen, Guards und Schlüssel bleiben prozesslokal. Jeder
Neustart beginnt mit einem neuen Bootstrap. Betriebssystem-Swap, Hibernation,
Crash-Dumps und die Zwischenablage sind davon nicht automatisch ausgeschlossen.
Der Status zeigt den tatsächlichen Best-Effort-Speicherschutz an.

Beenden über GUI, Strg+C im Headless-Terminal oder `POST /v1/shutdown`. Dabei
werden aktive Tunnel geschlossen. CLI-Fehler und belegte Ports führen zu einem
Startfehler, bevor Directory-Netzwerkzugriff beginnt.
