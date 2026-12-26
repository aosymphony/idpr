---
translated_from: {source: ../README.md, sha256: 45c3ff2231cc6e9b75301ae4983154c3dffbbb07c947ca80fa9298a735a7d661, lang: de}
---

# idpr — Identität

**Jeder AO-Dienst authentifiziert auf dieselbe Weise, welchen Identity-Provider der Bestand auch betreibt.**

- Ein AO-Dienst spricht nie selbst mit dem Identity-Provider: idpr macht aus einer AO-Sitzung oder dem Token eines Providers einen AO-Prinzipal.
- Jede Provider-Art, der AO begegnet, hat ihren Treiber: Keycloak, ZITADEL, Microsoft Entra ID, idra (der eigene Provider von AO), jeder OpenID-Connect-Provider und ein SAML-2.0-Provider (AO als Service-Provider).
- Die Angabe des Providers zur Stärke (`acr`, `amr`, die Authentifizierungskontexte von Entra, AuthnContextClassRef von SAML) wird zu einer AO-Vertrauensstufe, AAL1 bis AAL3; eine unbekannte Stärke ist AAL1, nie nach oben geraten.
- Jede AO-Aktion nennt die Mindeststufe und die längste Zeit seit der Anmeldung; eine Sitzung, die nicht reicht, erhält die Step-up-Antwort nach RFC 9470.
- Eine Anmeldung fordert beim Provider den Step-up in dessen eigenen Begriffen an; eine, die zu schwach zurückkommt, wird abgelehnt.
- Die Kommandozeile meldet sich beim Provider mit einem Browser an (Code + PKCE an eine Loopback-Adresse) oder auf jedem Gerät (der Device Grant, RFC 8628).
- Der Fußabdruck von AO im Provider (Clients, Rollen, Gruppen, Claim-Mapper, Step-up-Stufen) ist ein Manifest: als YAML oder Terraform für das Team des Providers gerendert, mit dem Provider verglichen (die Abweichung), angewendet — standardmäßig als Probelauf, mit Vier-Augen-Prinzip auf einem Produktionsbestand.
- Die Konten, die Subjekt-Verknüpfungen und die eigenen Sitzungen von AO bleiben bei op/usrm; idpr liest sie.

> **Substrat · Plattform** · Oberflächen: **CLI** (`aoex-idpr`) + **Bibliotheken** (`idpr-core`, `idpr-oidc`, `idpr-axum`, `idpr-tower`, `idpr-user`, `idpr-entra`, `idpr-saml`, `idpr-mgmt`)

## Die Crates

| Crate | was es enthält |
|---|---|
| `idpr-core` (lib/core) | der AO-Prinzipal, Vertrauensstufen und Methoden, die Traits für Treiber/Mapper/Manager, der Trait für die Verknüpfungstabelle, Mapping-Profile, Anforderungen und Step-up pro Aktion, die sechs Treiberprofile, das Manifestmodell und der Fußabdruck von AO pro Art, die Abweichung |
| `idpr-oidc` (lib/oidc) | die OpenID-Connect-Relying-Party: Discovery (Issuer exakt), die Schlüssel des Providers, zwischengespeichert nach ihren Cache-Headern, mit einer ratenbegrenzten Auffrischung bei einer unbekannten Schlüssel-ID, die Token-Regeln (`rules`, ohne Transport: auch die Provider von op/usrm prüfen über sie), die Code-Anmeldung mit PKCE, der Device Grant, ein Token → der Prinzipal |
| `idpr-entra` (lib/entra) | Microsoft Entra ID: Objekt-IDs von Gruppen benannt, der Gruppen-Überlauf über Microsoft Graph (ein Client-Credentials-Token einer App), der Tenant geprüft |
| `idpr-saml` (lib/saml) | AO als SAML-Service-Provider: der AuthnRequest, die geprüfte Antwort (XML-Signatur durch bergshamra gegen die konfigurierten Zertifikate des Providers, die verarbeitete Assertion abgedeckt, jede Protokollregel), die SP-Metadaten, der Schutz gegen Wiedereinspielen |
| `idpr-mgmt` (lib/mgmt) | die Management-Ebene: Keycloak (Admin REST), ZITADEL (Management API) und idra (die API von Rauthy) in das Modell des Manifests eingelesen, das Anwenden, das Terraform-Rendering, das hash-verkettete Audit |
| `idpr-axum` (lib/axum) | die Extraktoren der AO-Dienste: `Principal`, `RequireAssurance<Action>` |
| `idpr-tower` (lib/tower) | eine tower-Schicht für die Dienste von AO, die nicht auf axum laufen: der Aufrufer (`Authenticated`) in den Extensions der Anfrage, sonst 401 mit der Challenge |
| `idpr-user` (lib/user) | idpr über op/usrm: eine AO-Sitzung → der Prinzipal, die Subjekt-Verknüpfungen von op/usrm als Verknüpfungstabelle, die Provider der Identitätsdatei (Keycloak, die Voreinstellungen, einfaches OIDC) |
| `aoex-idpr` (cli) | das Kommando |

## Das Kommando

```
aoex idpr show principal [--token-file F | --token-env V | --cached true] [--provider P] [--output json]   # the caller as AO services see them
aoex idpr show assurance [--token-file F | --token-env V | --cached true] [--output json]                  # the level, the methods, when
aoex idpr check token [--token-file F | --token-env V | --cached true] [--issuer URL --audience A]   # the token rules; exit 1 when refused
aoex idpr check assurance --action A [--token-file F | --cached true] [--output json]                       # exit 1 with the step-up answer
aoex idpr check assertion --response-file F [--request-id ID] [--output json]                          # a SAML response, checked
aoex idpr login code|device [--provider P] [--min aal2] [--max-age 15m] [--url-file F]          # the command line's logins
aoex idpr login saml [--min aal2] [--force true]                                                     # SP-initiated SAML to a loopback consumer
aoex idpr logout [--provider P] [--revoke false]                                                # revoke (RFC 7009) and drop the kept tokens
aoex idpr request token [--audience A] [--actor-token-file F] --out F                          # the token exchange (RFC 8693); the token goes to the file only
aoex idpr revoke session --logout-token-file F | --sub S | --sid S                              # refuse a person's or a session's tokens before they expire
aoex idpr list revocations [--output json]
aoex idpr list requirements | profiles [--output json]
aoex idpr show profile --profile <kind> [--output json]
aoex idpr render manifest [--profile P] [--realm R] [--client C] [--redirect URI]… [--cli-client C] [--format yaml|terraform|metadata] [--out F]
aoex idpr diff manifest [same] [--fail-on-drift true] [--output json]                                       # the drift (Keycloak, ZITADEL, idra)
aoex idpr apply manifest [same] [--dry-run false] [--output json]                                      # a dry run by default; four eyes in production
aoex idpr show config [--output json]
```

- Ein Token wird aus einer Datei, einer Umgebungsvariablen oder der gehaltenen Anmeldung (`--cached true`) gelesen, nie von der Kommandozeile; ein Token wird nie ausgegeben.
- Exit-Codes: 0 erledigt; 1 abgelehnt (ein ungültiges Token, ein nötiger Step-up, eine abgelehnte Anmeldung, Abweichung mit `--fail-on-drift true`, Vier-Augen-Prinzip); 2 ein nicht gebauter Teil (Diff und Anwenden für Entra ID, Terraform für idra und generische Provider).

## Beispiele

- `specs/example/wf/` enthält 20 ausführbare Beispiele: Token und der Prinzipal pro Provider-Form (Keycloak, Entra-artig, generisches OIDC), die Ablehnungen der Token-Regeln, Vertrauensstufe und Step-up, die Anforderungen, die Profile, die Konfiguration, das Manifest jeder Art mit Terraform, die Geräte-Anmeldung und Abmeldung, die Policies.
- Jedes läuft in seiner eigenen Sandbox gegen einen Nachbau-Provider auf `127.0.0.1`, mit einem Schlüssel und Token, die für den Lauf erzeugt wurden: `scripts/aoex.sh idpr example all` (eines: `scripts/aoex.sh idpr example check-token-negative-cases`).
- Was jedes zeigt: [specs/example/README.md](specs/example/README.md).

## Stand

Der Entwurf ist [docs/md/design.md](docs/md/design.md); was gebaut ist und wo es vom Entwurf abweicht, steht in [docs/md/architecture.md](docs/md/architecture.md); die Nachweise stehen in [docs/md/tests.md](docs/md/tests.md).

**Gebaut:** die sechs Treiber und jedes Kommando oben.

| Teil | Nachweis |
|---|---|
| Keycloak-Treiber (Profil, Anmeldungen, Diff, Anwenden, Terraform) | live: Keycloak 26.8.2 in einem Container — `live-keycloak-logins`, `live-keycloak-manifest`, `live-keycloak-terraform` (OpenTofu wendet das Rendering an, der Diff von idpr stimmt zu) |
| ZITADEL-Treiber (Profil, Anmeldungen, Diff, Anwenden, Terraform) | live: ZITADEL v4.20.6 mit PostgreSQL 17 in Containern — `live-zitadel` |
| idra-Treiber (Profil, Anmeldungen, Diff, Anwenden) | die Anmeldungen live: Rauthy 0.37.2 lokal ausgeführt — `live-idra`; Diff und Anwenden gegen einen Nachbau seiner API, der Live-Lauf vorbereitet (`live-idra-manifest`), nicht aufgezeichnet |
| generischer OIDC-Treiber (Discovery, PKCE, Claims-Mapping, acr/amr → AAL) | Tests gegen Nachbauten (`lib/oidc/tests/login.rs`, `logins-stand-in`); derselbe Code führt jede Live-Anmeldung oben aus |
| Entra-ID-Treiber (v2-Endpunkte, Groups-Claim, Graph-Überlauf, Authentifizierungskontexte) | getestet gegen einen Nachbau, der aus der öffentlichen Dokumentation von Microsoft gebaut wurde (`lib/entra/tests`) — kein Tenant wurde befragt |
| SAML-Service-Provider (SP-initiiert, signierte Assertions) | live: Keycloak 26.8.2 als SAML-Provider — `live-keycloak-saml`; Referenztests auf seiner echten Ausgabe, einschließlich Signature Wrapping (`lib/saml/tests`); `saml-stand-in` |
| Device Authorization Grant (RFC 8628, mit PKCE) | live bei Keycloak, ZITADEL und idra; Tests gegen Nachbauten |
| Abweichungsbericht und Anwenden (Probelauf als Standard, Vier-Augen-Prinzip in Produktion, Audit) | live bei Keycloak und ZITADEL |
| Terraform-Rendering (keycloak/keycloak, zitadel/zitadel, hashicorp/azuread) | Unit-Tests; das Keycloak-Rendering live von OpenTofu angewendet |

**Später** (nicht Teil dieses Stands; jeweils mit Grund — [docs/md/plans.md](docs/md/plans.md)):

- ein Lauf gegen einen echten Entra-ID-Tenant — braucht einen Microsoft-Tenant und eine App-Registrierung, die AO nicht hat;
- Diff und Anwenden für Entra ID (Exit 2) — die App-Registrierungen von Entra bleiben beim Tenant (Manifest-Modus: YAML oder Terraform);
- die aufgezeichneten Live-Läufe der neueren Teile: Diff und Anwenden bei idra, die Token-Härtung, der Token-Austausch und verschlüsselte Assertions bei Keycloak;
- der Wechsel des Providers eines Bestands mit neu hergestellten Verknüpfungen.

Eine AO-Sitzung aus einer Provider-Anmeldung auf einem anderen Gerät ist die von op/usrm: `aoex usrm login --provider <name> --device-code true`; `aoex idpr login` behält nur das Token des Providers.
