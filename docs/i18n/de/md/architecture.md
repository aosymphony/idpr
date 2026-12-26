---
kind: architecture
translated_from: {source: md/architecture.md, sha256: 3ff73acbaedb2d33e51bd0f1adad29489374c4d8e47b3120835cfcdaf85c4578, lang: de}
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
| `idpr-mgmt` | idpr-core, reqwest, sha2 | `Manager` mit `keycloak::Keycloak`, `zitadel::Zitadel` und `idra::Idra`, `diff`, `apply`, `terraform::render`, `audit` |
| `idpr-axum` | idpr-core, idpr-tower, axum | `Idpr` (der Zustand), `Principal`, `RequireAssurance<A>`, `action!`, `ClientCertificate` |
| `idpr-tower` | idpr-core, http, tower-layer, tower-service | `IdprLayer` (jeder http-Dienst, der nicht auf axum läuft: hyper, tonic, tower-http-Stapel — der Aufrufer als `Authenticated` in den Extensions der Anfrage, sonst 401 mit `WWW-Authenticate`, 503, wenn der Provider nicht erreichbar ist; `optional()` lässt den Anonymen durch, nie den Abgelehnten), `presented` (die eine Stelle, die die Zugangsdaten einer Anfrage liest, auch von idpr-axum genutzt) |
| `idpr-user` | idpr-core, usrl-lib | `AoSessionResolver`, `UserLinkStore`, `estate_provider` (Keycloak, die Voreinstellungen, einfaches OIDC) |
| `aoex-idpr` | alle oben genannten, command-spec | das Kommando |

## Die Anmeldungen der Kommandozeile

1. `login code`: idpr bindet den Port der Loopback-Weiterleitung, gibt die Autorisierungsadresse aus (State, Nonce, S256-Challenge, der Step-up in den Begriffen des Providers), nimmt den einen Callback an, dessen State sein eigener ist, tauscht den Code ein, prüft das ID-Token (der Client als Audience, die Nonce) und baut den Prinzipal aus dem Access-Token, wenn es ein JWT für die Audience von AO ist und den Namen trägt, sonst aus dem ID-Token.
2. `login device`: die Geräte-Autorisierung mit einer PKCE-Challenge (Keycloak verlangt sie), Code und Adresse werden ausgegeben, die Abfrage im Intervall des Providers (+5 s bei `slow_down`), derselbe Prinzipal.
3. Eine Anmeldung, die eine Stufe verlangt und sie nicht erhält, wird abgelehnt (nie ein zweiter Versuch); die Token werden für die Person gehalten (0600), für `--cached true`, das Refresh-Token und der Client mit ihnen.
4. `--cached true` mit abgelaufenem Access-Token: der Refresh Grant mit dem gehaltenen Refresh-Token am selben Client; das vom Provider erneuerte Refresh-Token ersetzt das alte; die Erneuerung wird auf der Standardfehlerausgabe genannt.
5. Die Authentifizierung des Clients: ein Secret (basic oder post), `tls_client_auth` (RFC 8705: das TLS-Client-Zertifikat aus `cli.tls_client_cert_file`, aufgerufen werden die `mtls_endpoint_aliases` des Providers, die Token sind an das Zertifikat gebunden) oder `private_key_jwt` (RFC 7523) — eine frische Assertion je Anfrage, `iss` = `sub` = der Client, `aud` der Issuer, 60 s; `cli.par` reicht die Autorisierungsanfrage vorab ein (RFC 9126: der Browser trägt nur `client_id` und `request_uri`); eine Antwort, die einen anderen Issuer nennt, wird abgelehnt, eine ohne Issuer ebenfalls, wenn der Provider sagt, dass er ihn sendet, oder unter FAPI 2.0 (RFC 9207); `cli.fapi2` prüft den Client vor der Anmeldung gegen das Sicherheitsprofil FAPI 2.0.
6. Mit `cli.dpop: true` trägt jede Token-Anfrage einen DPoP-Nachweis eines flüchtigen P-256-Schlüssels (ein Provider, der `use_dpop_nonce` verlangt, wird einmal mit seiner Nonce beantwortet); ein Provider, der mit einem Bearer-Token antwortet, wird abgelehnt; der Schlüssel wird mit den Token gehalten und weist die Erneuerung nach.
7. `logout`: das Refresh-Token, dann das Access-Token, am `revocation_endpoint` des Providers widerrufen (RFC 7009, mit der eigenen Authentifizierung des Clients); ein Provider ohne diesen Endpunkt oder ein nicht erreichbarer wird genannt — die Datei wird in jedem Fall gelöscht.
8. `login saml`: der AuthnRequest (HTTP-Redirect, `RequestedAuthnContext` minimum mit den Klassen der Stufe; mit `saml.sign_requests` ist die Query signiert, `SigAlg` RSA-SHA256 oder ECDSA-SHA256), der POST an den Loopback-Consumer, `consume` (unten), der Schutz gegen Wiedereinspielen.
9. `request token` (RFC 8693): das Subjekt-Token (eine Datei, eine Variable, die gehaltene Anmeldung) und bei Delegation das eines Akteurs, am Token-Endpunkt mit der eigenen Authentifizierung des Kommandozeilen-Clients gegen die verlangte Audience, Ressource, den Scope und die Art getauscht; die Antwort muss `issued_token_type` nennen; das ausgestellte Token wird nur nach `--out` (0600) geschrieben; `check token` zeigt, wer laut `act` eines Tokens für dessen Subjekt handelt.

## Eine SAML-Antwort

1. Keine DTD; höchstens 512 KB; eine `samlp:Response` mit Erfolgsstatus und genau einer Assertion als Kind der Antwort — oder genau einer `EncryptedAssertion` und nichts daneben, entschlüsselt mit dem Schlüssel von AO (`saml.sp_key_file`, 0600): der Schlüsseltransport nur RSA-OAEP, der Inhalt AES-GCM (AES-CBC nur mit `saml.allow_cbc_encryption`), keine Cipher-Referenz, jeder Fehler beim Entschlüsseln in denselben Worten; die entschlüsselte Assertion muss ihre eigene gültige Signatur tragen.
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
2. Der Extraktor liest `Authorization: Bearer` oder `Authorization: DPoP` mit genau einem `DPoP`-Header (RFC 9449) und die Anfrage, die ein Nachweis nennen muss (die Methode; die öffentliche Adresse des Dienstes `Idpr::with_public_url` mit dem Pfad, sonst die des `Host`-Headers mit https); keiner → 401 `Bearer realm="ao"` und `DPoP algs="…"`.
3. Ein `ChainResolver` versucht jeden Resolver: Eine AO-Sitzung (`<payload>.<signature>`) geht an `AoSessionResolver`, ein JWT (drei Teile) an `OidcAuthenticator`; „nicht meins“ geht an den nächsten weiter. Mit eingeschalteter Introspektion nimmt `OidcAuthenticator` auch ein opakes Token: Es steht als letztes in der Kette, nach der AO-Sitzung.
4. `TokenValidator` prüft das Token:
   - das `alg` des Headers auf der Erlaubnisliste nach seinem exakten Namen (RS256, PS256, ES256, EdDSA; HMAC lässt sich nicht konfigurieren), bevor irgendein Schlüssel abgerufen wird;
   - `crit` abgelehnt; `jwk`, `jku`, `x5u` im Header ignoriert;
   - der Schlüssel: der veröffentlichte Schlüssel des Providers nach `kid` (ohne `kid`: nur, wenn genau ein Schlüssel veröffentlicht ist); sein `alg` muss das des Tokens sein;
   - Signatur, `iss` exakt, `aud` unter denen des Tokens, `exp` und `nbf` mit ±60 s, `iat` nicht mehr als 60 s voraus, `sub` nicht leer;
   - die Art (`validate_access`, RFC 9068 §4, RFC 8725 §3.11): `typ` `at+jwt` geht durch; eine andere ausdrückliche Art (`logout+jwt`, `dpop+jwt` …) wird abgelehnt; ein Token, das sich als ID-Token liest (der `typ`-Claim `ID` von Keycloak, `nonce`, `at_hash`, `c_hash`, `s_hash`), wird abgelehnt; `tokens.access_profile: rfc9068` lässt nur `at+jwt` durch. Ein ID-Token bei einer Anmeldung wird umgekehrt geprüft (`at+jwt` oder `Bearer` von Keycloak ist kein ID-Token).
   - ein opakes Token (`tokens.introspection: true`): `Introspector` fragt den Introspektions-Endpunkt des Providers (RFC 7662) mit dem Anmelde-Client des Providers — `active`, der Issuer exakt, wenn genannt, `aud` eine des Dienstes (keine genannt: abgelehnt, außer mit `introspection_requires_audience: false`), `exp`, `nbf`, `sub`; eine aktive Antwort wird unter dem SHA-256 des Tokens für `introspection_ttl` zwischengespeichert, nie über `exp` hinaus; eine inaktive nie.
5. `JwksCache` hält die Schlüssel:
   - frisch für das `Cache-Control: max-age` des Providers (Standard 5 min, höchstens 24 h);
   - eine unbekannte `kid` frischt einmal auf, und nur, wenn der letzte Abruf 30 s oder älter ist — ein Sturm erfundener Schlüssel-IDs kostet nichts;
   - ein Abruf zur Zeit (gleichzeitige Token warten auf den laufenden);
   - ist der Provider nicht erreichbar, dienen die veralteten Schlüssel weiter.
6. Die Bindung (`OidcAuthenticator::resolve_presented`): Ein Token mit `cnf.jkt` geht nur mit dem DPoP-Schema und einem Nachweis durch, den `DpopVerifier` annimmt — `typ` `dpop+jwt`, ein asymmetrischer Algorithmus auf der Erlaubnisliste, der öffentliche Schlüssel im Header (ein privater Teil führt zur Ablehnung), der die Signatur bestätigt, `jti`, `htm` die Methode, `htu` die Adresse (ohne Query, ohne Fragment, Schema und Host ohne Groß- und Kleinschreibung), `iat` höchstens 5 Minuten zurück und 60 s voraus, `ath` der SHA-256 des Tokens, eine erste Nutzung von `jti` für diesen Schlüssel (der Schutz gegen Wiedereinspielen) — und der Fingerabdruck seines Schlüssels (RFC 7638) ist `cnf.jkt`; ein gebundenes Token als Bearer-Token wird abgelehnt; ein nicht gebundenes Token wird mit dem DPoP-Schema abgelehnt. Ein abgelehnter Nachweis antwortet 401 `DPoP error="invalid_dpop_proof"`. Ein Token mit `cnf.x5t#S256` (RFC 8705) geht nur durch, wenn das TLS-Client-Zertifikat der Anfrage diesen SHA-256-Fingerabdruck hat — das Zertifikat aus der eigenen TLS-Schicht des Dienstes (`ClientCertificate` in den Extensions der Anfrage) oder, hinter einem TLS-beendenden Proxy, der der einzige Weg hinein ist, aus dessen Header (`Idpr::with_client_cert_header`: URL-codiertes PEM, PEM oder base64-DER).
7. Die Widerrufe (`RevocationList`, `$AO_DATA/idpr/revoked.jsonl`): Ein Token einer beendeten Sitzung (`sid`) oder eines beendeten Subjekts, das zum Zeitpunkt des Endes oder davor ausgestellt wurde, wird abgelehnt, obwohl sein `exp` noch nicht erreicht ist; die Liste wird neu gelesen, wenn sich ihre Datei ändert. Sie wird vom Back-Channel-Logout-Handler von op/usrm und von `aoex idpr revoke session` geschrieben — ein Logout-Token wird vorher geprüft (der Schlüssel des Providers, der Client als Audience, das Back-Channel-Logout-Ereignis, `sub` oder `sid`, keine `nonce`, `iat`, ein `jti`).
8. `ClaimPathMapper` bildet die Claims nach dem Profil ab (Name, E-Mail, Gruppen mit abgeschnittenem Präfix und dem Filter, die Rollen des Providers).
9. `TableAssuranceMapper` bewertet: `acr` über die Tabelle des Bestands; `amr` (RFC 8176) auf Methoden und deren eigene Stufe; beide → die niedrigere; `acr` allein auf AAL3 → AAL2, sofern der Bestand die Regel zur Phishing-Resistenz nicht fallen lässt; keines → AAL1.
10. `LinkStore` löst (Issuer, sub) → das AO-Konto auf: verknüpft, oder das Konto, das eine erste Anmeldung bindet.
11. `RequireAssurance` prüft die Anforderung der Aktion; reicht es nicht → 401 mit `WWW-Authenticate: Bearer error="insufficient_user_authentication", …, acr_values="urn:ao:acr:aalN", max_age=S` und einem JSON-Body, der den Grund nennt (`level`, `age`, `unknown-auth-time`).

## Wo der Zustand liegt

| Zustand | wo | geschrieben von |
|---|---|---|
| die Tabelle der Identitätsverknüpfungen | der Kontospeicher von op/usrm `$AO_DATA/ao/users.toml`, Tabelle `external` (Konto → Provider + Subjekt) | op/usrm, bei der ersten Anmeldung und bei einem Verzeichnisabgleich; idpr liest sie (`UserLinkStore`) |
| der Provider (Issuer, Client, Secrets) | die Identitätsdatei von op/usrm `$AO_HOME/config/identity.yaml` | der Operator, `aoex usrm` |
| die Bestandskonfiguration von idpr | `$AO_HOME/config/idpr/idpr.yaml` (`AO_IDPR_CONFIG`) | der Operator |
| die Provider-Token einer Person (Access, ID, Refresh) und ihr DPoP-Schlüssel | `$HOME/.ao/idpr/<provider>.json` (0600) | `aoex idpr login`, die Erneuerung durch `--cached true` |
| das Management-Audit | `$AO_DATA/idpr/audit.jsonl` (0600, verkettet) | `diff`, `apply manifest` |
| die Widerrufe auf dem Token-Weg | `$AO_DATA/idpr/revoked.jsonl` (0600) | die Route des Bestands für den Back-Channel-Logout (op/usrl), `aoex idpr revoke session` |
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
