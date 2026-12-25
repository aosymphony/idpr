---
kind: architecture
translated_from: {source: md/architecture.md, sha256: e7488c58746ed32fcc137dc1b524c59000488376a8d3d37590aa54222b4c5f12, lang: de}
---

# idpr-Architektur

*Wie [der Entwurf](design.md) gebaut ist: die Crates, der Weg einer Anfrage, wo der Zustand liegt und wo der Bau vom Entwurf abweicht.*

## Platz in AO

Der Anmeldeweg auf ao01–ao03, wie er heute ausgerollt ist — Pomerium und Keycloak vor der GUI (die geplanten Teile gestrichelt):

<!-- diag:view flow_platform_login -->
![Der Anmeldeweg — vom Browser zur GUI](../diagrams/likec4/flow_platform_login.svg)

- idpr ist der Authentifizierungsteil des Identitäts- und Zugriffsmanagements von AO; die Rechte (Rollen, Freigaben, Vier-Augen-Prinzip) bleiben bei op/usrm und clap.
- op/usrm hält die Konten, die Provider-Anmeldungen (LDAP, OIDC, Keycloak und seine Voreinstellungen), die Subjekt-Verknüpfungen, die signierten Sitzungen von AO und die Dienstkonten.
- idpr liest op/usrm und fügt hinzu, was op/usrm nicht hat: Vertrauensstufen, Anforderungen pro Aktion mit Step-up, einen Token-Prüfer mit Cache für Dienste, die Extraktoren der AO-Dienste, die Treiberprofile und das Provider-Manifest.
- Der Name der Familie steht einmal, `idpr_core::FAMILY`; das Binary, der Konfigurationspfad und die Meldungen leiten sich davon ab.

## Die Crates

| Crate | hängt ab von | enthält |
|---|---|---|
| `idpr-core` | serde, regex, time, sha2 | `AoPrincipal`, `Assurance`, `AssuranceLevel`, `AuthMethod`; die Traits `IdpDriver`, `ClaimMapper`, `AssuranceMapper`, `IdpManager`, `LinkStore`, `PrincipalResolver`; `MappingProfile` + `ClaimPathMapper`; `AssurancePolicy` + `TableAssuranceMapper`; `ActionPolicy` + `StepUp`; die sechs Profile (`profile`); das Manifestmodell, der Fußabdruck von AO pro Art (`footprint`) und die Abweichung; die Konfiguration |
| `idpr-oidc` | idpr-core, jsonwebtoken; Feature `http` (Standard): reqwest (rustls auf fndn-tls), tokio | `rules` (ohne Transport: `check_with_key`, `check_id_token`, `find_key`, `pkce_challenge` — was usrl-lib von op/usrm linkt, ohne `http`), `discover`, `JwksCache` + `HttpJwks`, `TokenValidator`, `OidcAuthenticator` (mit einer `GroupSource`), `OidcClient` (die Code-Anmeldung mit PKCE, der Device Grant mit PKCE), `verify_id_token`, `OidcDriver` |
| `idpr-entra` | idpr-core, idpr-oidc, reqwest | `Graph` (das Client-Credentials-Token der App, `getMemberGroups`, `getByIds`) als `GroupSource` von Entra-Token |
| `idpr-saml` | idpr-core, bergshamra (aws-lc, keine Altalgorithmen), uppsala, flate2 | `SpConfig` (AuthnRequest, `consume`, Metadaten), `read_idp_metadata`, `SamlIdentity`, `consume_once` |
| `idpr-mgmt` | idpr-core, reqwest, sha2 | `Manager` mit `keycloak::Keycloak` und `zitadel::Zitadel`, `diff`, `apply`, `terraform::render`, `audit` |
| `idpr-axum` | idpr-core, axum | `Idpr` (der Zustand), `Principal`, `RequireAssurance<A>`, `action!` |
| `idpr-user` | idpr-core, usrl-lib | `AoSessionResolver`, `UserLinkStore`, `estate_provider` (Keycloak, die Voreinstellungen, einfaches OIDC) |
| `aoex-idpr` | alle oben genannten, command-spec | das Kommando |

## Die Anmeldungen der Kommandozeile

1. `login code`: idpr bindet den Port der Loopback-Weiterleitung, gibt die Autorisierungsadresse aus (State, Nonce, S256-Challenge, der Step-up in den Begriffen des Providers), nimmt den einen Callback an, dessen State sein eigener ist, tauscht den Code ein, prüft das ID-Token (der Client als Audience, die Nonce) und baut den Prinzipal aus dem Access-Token, wenn es ein JWT für die Audience von AO ist und den Namen trägt, sonst aus dem ID-Token.
2. `login device`: die Geräte-Autorisierung mit einer PKCE-Challenge (Keycloak verlangt sie), Code und Adresse werden ausgegeben, die Abfrage im Intervall des Providers (+5 s bei `slow_down`), derselbe Prinzipal.
3. Eine Anmeldung, die eine Stufe verlangt und sie nicht erhält, wird abgelehnt (nie ein zweiter Versuch); die Token werden für die Person gehalten (0600), für `--cached true`.
4. `login saml`: der AuthnRequest (HTTP-Redirect, `RequestedAuthnContext` minimum mit den Klassen der Stufe), der POST an den Loopback-Consumer, `consume` (unten), der Schutz gegen Wiedereinspielen.

## Eine SAML-Antwort

1. Keine DTD; höchstens 512 KB; eine `samlp:Response` mit Erfolgsstatus und genau einer Assertion als Kind der Antwort; eine verschlüsselte Assertion wird namentlich abgelehnt.
2. bergshamra prüft jede Signatur nur mit den konfigurierten Zertifikaten (`trusted_keys_only`, `strict_verification`, jeder Referenz-Digest hier berechnet).
3. Die Assertion, die idpr liest, muss das Element sein, auf das eine gültige Signatur verweist — sie selbst oder die Antwort, die sie enthält —, verglichen über die Knotenidentität in genau dem Dokument, das idpr liest (Signature Wrapping).
4. Der Issuer exakt, Destination und Recipient der Consumer dieses SP, `InResponseTo` die Anfrage dieses SP, die Audience dieser SP, das Zeitfenster ±60 s, eine Bearer-Bestätigung, die Sitzung des Providers nicht beendet.

## Die Management-Ebene

1. Die App-Spezifikation (Realm, der GUI-Client, seine Weiterleitungen, der Client der Kommandozeile) rendert das Manifest der Provider-Art.
2. Der Treiber des Providers liest nur das, was das Manifest nennt, in dasselbe Modell; die Abweichung ist der Unterschied (Listen als Mengen; alles jenseits des Fußabdrucks von AO wird nie gemeldet).
3. Das Anwenden berührt nur die Objekte, die abgewichen sind — anlegen, was fehlt, ändern, was sich unterscheidet, nie löschen —, liest dann erneut und meldet die verbleibende Abweichung.
4. Jeder Diff, Probelauf, jede Ablehnung und jedes Anwenden ist eine verkettete Zeile des Audits mit dem Hash des Manifests und dem Aufrufer.

## Eine Anfrage durch einen AO-Dienst

1. Der Handler nimmt `Principal` oder `RequireAssurance<A>`; der Zustand des Routers ist ein `Idpr` (ein Resolver und die Anforderungen pro Aktion).
2. Der Extraktor liest `Authorization: Bearer`; keiner → 401 `Bearer realm="ao"`.
3. Ein `ChainResolver` versucht jeden Resolver: Eine AO-Sitzung (`<payload>.<signature>`) geht an `AoSessionResolver`, ein JWT (drei Teile) an `OidcAuthenticator`; „nicht meins“ geht an den nächsten weiter.
4. `TokenValidator` prüft das Token:
   - das `alg` des Headers auf der Erlaubnisliste nach seinem exakten Namen (RS256, PS256, ES256, EdDSA; HMAC lässt sich nicht konfigurieren), bevor irgendein Schlüssel abgerufen wird;
   - `crit` abgelehnt; `jwk`, `jku`, `x5u` im Header ignoriert;
   - der Schlüssel: der veröffentlichte Schlüssel des Providers nach `kid` (ohne `kid`: nur, wenn genau ein Schlüssel veröffentlicht ist); sein `alg` muss das des Tokens sein;
   - Signatur, `iss` exakt, `aud` unter denen des Tokens, `exp` und `nbf` mit ±60 s, `iat` nicht mehr als 60 s voraus, `sub` nicht leer.
5. `JwksCache` hält die Schlüssel:
   - frisch für das `Cache-Control: max-age` des Providers (Standard 5 min, höchstens 24 h);
   - eine unbekannte `kid` frischt einmal auf, und nur, wenn der letzte Abruf 30 s oder älter ist — ein Sturm erfundener Schlüssel-IDs kostet nichts;
   - ein Abruf zur Zeit (gleichzeitige Token warten auf den laufenden);
   - ist der Provider nicht erreichbar, dienen die veralteten Schlüssel weiter.
6. `ClaimPathMapper` bildet die Claims nach dem Profil ab (Name, E-Mail, Gruppen mit abgeschnittenem Präfix und dem Filter, die Rollen des Providers).
7. `TableAssuranceMapper` bewertet: `acr` über die Tabelle des Bestands; `amr` (RFC 8176) auf Methoden und deren eigene Stufe; beide → die niedrigere; `acr` allein auf AAL3 → AAL2, sofern der Bestand die Regel zur Phishing-Resistenz nicht fallen lässt; keines → AAL1.
8. `LinkStore` löst (Issuer, sub) → das AO-Konto auf: verknüpft, oder das Konto, das eine erste Anmeldung bindet.
9. `RequireAssurance` prüft die Anforderung der Aktion; reicht es nicht → 401 mit `WWW-Authenticate: Bearer error="insufficient_user_authentication", …, acr_values="urn:ao:acr:aalN", max_age=S` und einem JSON-Body, der den Grund nennt (`level`, `age`, `unknown-auth-time`).

## Wo der Zustand liegt

| Zustand | wo | geschrieben von |
|---|---|---|
| die Tabelle der Identitätsverknüpfungen | der Kontospeicher von op/usrm `$AO_DATA/ao/users.toml`, Tabelle `external` (Konto → Provider + Subjekt) | op/usrm, bei der ersten Anmeldung und bei einem Verzeichnisabgleich; idpr liest sie (`UserLinkStore`) |
| der Provider (Issuer, Client, Secrets) | die Identitätsdatei von op/usrm `$AO_HOME/config/identity.yaml` | der Operator, `aoex usrm` |
| die Bestandskonfiguration von idpr | `$AO_HOME/config/idpr/idpr.yaml` (`AO_IDPR_CONFIG`) | der Operator |
| die Provider-Token einer Person | `$HOME/.ao/idpr/<provider>.json` (0600) | `aoex idpr login` |
| das Management-Audit | `$AO_DATA/idpr/audit.jsonl` (0600, verkettet) | `diff`, `apply manifest` |
| der SAML-Schutz gegen Wiedereinspielen | `$AO_DATA/idpr/saml-seen` | `login saml`, `check assertion` |
| die Schlüssel des Providers | Speicher des Prozesses (`JwksCache`) | idpr-oidc |
| AO-Sitzungen | op/usrm (`session.key`, Sitzungsdatensätze) | op/usrm |

## Abweichungen vom Entwurf

| Entwurf | gebaut | warum |
|---|---|---|
| die Tabelle der Identitätsverknüpfungen in PostgreSQL | die Tabelle `external` von op/usrm in `users.toml`, gelesen über `LinkStore` | der dauerhafte Kontozustand von AO ist der Dateispeicher von op/usrm; AO betreibt kein eigenes PostgreSQL; eine Kontoebene |
| `AoUserId` eine eigene ID | der Name des AO-Kontos | op/usrm identifiziert Konten über den Namen; eine Verknüpfung bindet das Subjekt des Providers daran |
| die erste Anmeldung legt die Verknüpfung in ao-gate an | op/usrm legt sie bei seiner Anmeldung an; idpr meldet `first login` und bindet nichts | idpr schreibt nicht in den Speicher von op/usrm (Vorschlag P2 in [plans.md](plans.md)) |
| Abschnitte `[tenant.x]`, TOML | ein Bestand = ein Tenant; YAML unter `$AO_HOME/config/idpr/` | AO betreibt einen Bestand pro Kunde; die Konfiguration von AO ist YAML |
| `auth_time: OffsetDateTime` | `Option<OffsetDateTime>`; unbekannt scheitert an jedem Höchstalter | ein Token aus dem Password Grant von Keycloak trägt kein `auth_time` |
| Extraktor `AoPrincipal` | `Principal(AoPrincipal)` | der Extraktor-Trait (axum) und das Modell (idpr-core) liegen in verschiedenen Crates |
| `RequireAssurance<"action">` | `RequireAssurance<A>` mit `action!(Name = "action")` | String-Const-Generics sind in Rust nicht stabil |
| Crates `drv-keycloak`, `drv-zitadel`, `drv-idra`, `drv-generic`, `policy` | die Profile (Daten) und die Policy in `idpr-core`; die OIDC-Treiber sind ein `OidcDriver` über einem Profil; Graph von Entra in `idpr-entra`; die Management-Ebene in `idpr-mgmt` | die OIDC-Provider unterscheiden sich in Daten (Claim-Pfade, Tabellen, Step-up-Begriffe), nicht im Code |
| der Token-Cache im Schlüsselbund des Betriebssystems | eine 0600-Datei in einem 0700-Verzeichnis im Home der Person, wie die Sitzung von op/usrm | kein Schlüsselbund auf den Servern, auf denen AO läuft |
| SAML teilt das Crate von idra (saml-rs) | bergshamra + uppsala | saml-rs signiert, es prüft nichts, was ein SP braucht; bergshamra wird gepflegt, ist reines Rust und für SAML gehärtet |
| der Step-up bei SAML: ein neuer AuthnRequest | gebaut: `login saml --min` | — |
| eine AO-Sitzung trägt ihre Methoden | eine AO-Sitzung trägt die Methoden, die Klasse und die Stufe, die der Sitzungsdatensatz von op/usrm hält; eine Break-Glass-Sitzung, in op/usrm eine eigene Stufe, ist hier die niedrigste Stufe | die Leiter von idpr hat drei Stufen; op/usrm entscheidet, was eine Break-Glass-Sitzung darf |
| Toolchain 1.94.1 | die Festlegung der Flotte, 1.100.0 | Toolchain der Flotte |

## Keycloak, wie geprüft (26.8.2, `scripts/test/keycloak-it.sh`)

- Mit dem Realm-Attribut `acr.loa.map`, das die URNs von AO nennt, ist das `acr` der Token die URN (`urn:ao:acr:aal1` für eine Anmeldung mit Passwort).
- Der AMR-Mapper meldet `amr: []`, bis jede Authenticator-Ausführung ihren Referenzwert nennt; idpr bewertet dann allein aus `acr`.
- Das Token einer Browser-Anmeldung trägt `auth_time` (der Standard-Scope `basic`); ein Token aus dem Password Grant nicht.
- Die Audience des Access-Tokens enthält den Client nur mit einem Audience-Mapper (die Standard-Audience von Keycloak ist `account`); das Manifest fügt ihn hinzu.
- Der Gruppen-Mapper mit vollen Pfaden liefert `/ao-users`; das Profil schneidet den `/` ab.
- Die Admin-REST-API nimmt nur Token an, deren Audience die Admin-API ist (`<base>/admin/realms/<realm>`, der Client-Scope `kc-admin-api`, ein Standard-Scope von `admin-cli`): Ein Dienstkonto-Token ohne ihn erhält 401 — der Management-Client von idpr bekommt diesen Scope.
- Der Device Grant eines Clients mit PKCE verlangt auch bei der Geräte-Autorisierung eine `code_challenge` (sonst `Missing parameter: code_challenge_method`): idpr sendet bei jeder Geräte-Anmeldung eine.
- Eine SAML-Antwort eines Clients mit signierten Dokumenten und Assertions trägt zwei eingebettete Signaturen (Antwort, Assertion), RSA-SHA256, exklusive C14N; xmlsec1 und bergshamra stimmen darin überein.

## Diagramme

- Jedes Bild unten wird von `aoex diag` aus einer Quelle erzeugt, die AO hält — nie von Hand gezeichnet; `aoex diag export --docs` auf dieser Seite zeichnet sie neu, und die Flotten-Prüfung check-doc-diagrams schlägt bei einem veralteten Bild fehl.
- Die Begriffe: Ein DAG (gerichteter azyklischer Graph) hat Pfeile in nur eine Richtung und keinen Pfad, der zurückkommt — eine Karte, eine Bau-Reihenfolge, eine Kette; ein DG (gerichteter Graph) darf einen haben — die Bedürfnisse der Familien, ein Netzwerk, ein Zustandsautomat.

- Als UML-Komponente: was es nutzt, wer es nutzt, die Daemons, die es liefert.

<!-- diag:view uml_component_idpr -->
![UML: idpr — Komponenten](../diagrams/types/uml_component_idpr.svg)

- Die Anforderungen der Standards, denen seine Features dienen (SysML-Anforderungsdiagramm).

<!-- diag:view sysml_requirement_idpr -->
![SysML: idpr — die Anforderungen, denen es dient](../diagrams/types/sysml_requirement_idpr.svg)
