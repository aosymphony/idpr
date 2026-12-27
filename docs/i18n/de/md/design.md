---
kind: design
topic: identity
translated_from: {source: md/design.md, sha256: 52f504927fa8c6fc3c322748c2d58db2384cde60f0e97d9d815444f17e4bb21b, lang: de}
---

# idpr – Designdokument

*Das Design, nach dem idpr gebaut wurde. Was gebaut ist und wo es von dieser Seite abweicht, steht in [architecture.md](architecture.md); was nicht gebaut ist, steht in [plans.md](plans.md). Wo sich beide unterscheiden, gilt architecture.md.*

**Status:** gebaut, mit den dort genannten Abweichungen · **Eigentümer:** aomation GmbH
**Zielgruppe:** AO-Maintainer
**Verwandt:** `idra.md`, der mit AO ausgelieferte Identity-Provider und einer der Treiber von idpr.

---

## 1. Zweck

`idpr` ist die **Identitäts-Abstraktionsschicht** der AO-Plattform. AO-Dienste sprechen nie direkt mit einem Identity-Provider (IdP). Sie sprechen mit idpr, und jeder Mandant konfiguriert, welcher IdP dahinter sitzt: idra, Keycloak, ZITADEL, Entra ID, ein generischer OIDC-Provider oder ein reiner SAML-IdP.

idpr erfüllt drei Aufgaben:
1. **Authentifizierungsebene:** Anmeldungen und Tokens von dem IdP prüfen, den der Mandant nutzt, und daraus eine AO-Identität machen, den `AoPrincipal`.
2. **Vertrauensstufe:** die Art, wie jeder IdP die Stärke der Authentifizierung meldet (Passwort, Passkey, Hardware-Schlüssel, Smartcard), in AO-Vertrauensstufen übersetzen und einen Step-up auslösen, wenn eine Aktion mehr braucht.
3. **Verwaltungsebene (optional):** die Konfiguration, die AO im IdP braucht (Clients, Redirect-URLs, Rollen, Gruppenzuordnungen), erzeugen, prüfen oder anwenden.

```
AO services (prot, migr, disc, proj, aoex, guip GUIs …)
        │  AoPrincipal { id, tenant, subject, groups, roles, assurance, auth_time }
        ▼
idpr
   ├── authentication plane   (every request)
   ├── assurance + step-up    (per action)
   ├── management plane       (manifest | assisted | managed)
   └── drivers:  idra │ Keycloak │ ZITADEL │ Entra ID │ generic OIDC │ SAML SP
        │
        ▼
AO authorisation: RBAC / ABAC (always inside AO)
```

Position in der AO-Architektur: idpr ist der **AM**-Teil (Authentifizierungsmanagement) von AO IAM (IAM → AM + AC). Die Autorisierung (**AC**: RBAC/ABAC) bleibt in AO. Das Design legte Mandantenkonfiguration, Tabelle der Identitätsverknüpfungen und Audit-Datensätze in PostgreSQL; gebaut sind Dateien: die Konfiguration von idpr, der Kontospeicher von op/usrm und eine verkettete Audit-Datei.

### Ziele
- Jeder AO-Dienst authentifiziert auf dieselbe Weise, egal welchen IdP der Mandant nutzt.
- Gruppen, Rollen und Authentifizierungsstärke sehen für AO-Dienste über alle IdPs gleich aus.
- Sensible Aktionen können phishing-resistente Authentifizierung (Passkey, Hardware-Schlüssel, Smartcard) und eine kürzlich erfolgte Authentifizierung verlangen.
- Banken können die volle Kontrolle über ihren IdP behalten: Der Standard-Verwaltungsmodus ändert darin nichts.
- Ein neuer IdP bedeutet einen neuen Treiber und ein Zuordnungsprofil, ohne Änderung an AO-Diensten.

### Nicht-Ziele
- Ein IdP sein. idpr hält nie Passwörter oder Passkeys; das tut idra, wenn ein Mandant keinen IdP hat.
- Automatisches Failover zwischen IdPs.
- Autorisierungsentscheidungen. idpr liefert Fakten (Gruppen, Vertrauensstufe); AO RBAC/ABAC entscheidet.
- Benutzer oder Gruppen im IdP verwalten. Für die Verwaltungsebene zählt nur die eigene Anwendungskonfiguration von AO.

---

## 2. Kernmodell (`idpr-core`)

```rust
pub struct AoPrincipal {
    pub id: AoUserId,              // stable AO-internal ID (from the identity link table)
    pub tenant: TenantId,
    pub subject: ExternalSubject,  // (issuer, sub) as delivered by the IdP
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,       // normalised names, filtered per tenant
    pub idp_roles: Vec<String>,    // roles as delivered by the IdP, normalised
    pub assurance: Assurance,
    pub session: SessionRef,       // for logout and audit
}

pub struct Assurance {
    pub level: AssuranceLevel,     // derived by idpr, see §5
    pub methods: Vec<AuthMethod>,  // normalised from amr / AuthnContext / IdP-specific claims
    pub auth_time: OffsetDateTime,
    pub raw: RawAssurance,         // original acr/amr/AuthnContext, kept for audit
}

pub enum AssuranceLevel { Aal1, Aal2, Aal3 }

pub enum AuthMethod {
    Password, Otp, Sms, Push,
    PasskeySynced, PasskeyDeviceBound, HardwareKey,   // FIDO2 / WebAuthn
    SmartCard, Kerberos, Certificate, Unknown(String),
}
```

### Traits
```rust
#[async_trait]
pub trait IdpDriver: Send + Sync {
    fn kind(&self) -> IdpKind;
    fn capabilities(&self) -> Capabilities;               // step-up method, mgmt support, group overage …
    async fn validate_token(&self, token: &str, aud: &Audience) -> Result<RawIdentity>;
    async fn complete_login(&self, cb: LoginCallback) -> Result<RawIdentity>;   // code exchange or SAML response
    fn login_request(&self, req: LoginRequirements) -> Result<Redirect>;       // incl. step-up parameters
    async fn resolve_groups(&self, id: &RawIdentity) -> Result<Vec<String>>;   // e.g. Entra group overage
}

pub trait ClaimMapper {           // one per driver, configured per tenant
    fn map(&self, raw: &RawIdentity, profile: &MappingProfile) -> Result<MappedIdentity>;
}

pub trait AssuranceMapper {
    fn assess(&self, raw: &RawIdentity, policy: &TenantAssurancePolicy) -> Assurance;
}

#[async_trait]
pub trait IdpManager: Send + Sync {          // management plane, optional per driver
    fn manifest(&self, app: &AoAppSpec) -> Result<Manifest>;
    async fn diff(&self, m: &Manifest) -> Result<Drift>;
    async fn apply(&self, m: &Manifest) -> Result<ApplyReport>;
}
```

---

## 3. Crates

| Crate | Verantwortung |
|---|---|
| `idpr-core` | Modell, Traits, Fehler, Typen der Mandantenkonfiguration |
| `idpr-oidc` | Generische OIDC Relying Party: Discovery, JWKS-Cache, Token-Prüfung, Authorization Code + PKCE, Device Flow, Client Credentials, Back-Channel-Logout |
| `idpr-saml` | SAML-Service-Provider für reine SAML-IdPs (ADFS, ältere Keycloak-Setups, Shibboleth); teilt das SAML-Crate mit idra |
| `idpr-drv-idra` | idra-Profil (AO-URNs für `acr`, Gruppen nach Name) und Verwaltung über die Admin-API von idra |
| `idpr-drv-keycloak` | Keycloak-Profil (Realm-/Client-Rollen, LoA-Zuordnung) und Verwaltung über Admin REST |
| `idpr-drv-zitadel` | ZITADEL-Profil (Projektrollen-Claims) und Management API |
| `idpr-drv-entra` | Entra-ID-Profil (`groups`/`roles`, Group Overage über Microsoft Graph, Authentifizierungskontext) und Verwaltung über Graph |
| `idpr-drv-generic` | Jeder standardkonforme OIDC-Provider, Zuordnung vollständig aus der Konfiguration; dynamische Registrierung nach RFC 7591, wenn unterstützt |
| `idpr-policy` | Vertrauensstufen, Anforderungen pro Aktion, Step-up-Entscheidungen |
| `idpr-mgmt` | Manifest-Modell, Renderer (YAML, Terraform), Abweichungsberichte, Steuerung von apply, Audit |
| `idpr-axum` | Axum-Middleware und Extraktoren (`AoPrincipal`, `RequireAssurance`), Sitzungsbehandlung nach Backend-for-Frontend |
| `aoex-idpr` | Integration in `aoex`: Anmeldung per Device Flow (`aoex usrm login`), Token-Cache im Schlüsselbund des Betriebssystems, Step-up-Abfragen |

Toolchain: Rust **1.100.0** (der Pin der Flotte in `rust-toolchain.toml` jedes Repos, gesetzt von `op/ao/fleet/sync-toolchain.sh`).

---

## 4. Authentifizierungsebene

### 4.1 Abläufe
| Client | Ablauf | Hinweise |
|---|---|---|
| AO-Web-GUIs | Authorization Code + PKCE über ein **Backend-for-Frontend**; der Browser hält nur ein HttpOnly-Sitzungscookie | Tokens erreichen nie JavaScript im Browser |
| AO-APIs (Dienst zu Dienst im Auftrag eines Benutzers) | Bearer-Access-Token, von idpr geprüft; Zielgruppe pro AO-Dienst | Token Exchange (RFC 8693), wo der IdP es unterstützt, sonst von idpr ausgestellte interne Tokens (nicht gebaut) |
| `aoex` | Device Authorization Grant (RFC 8628) | Freigabe im Browser beim IdP des Mandanten |
| Automatisierung, Agenten, Workflows (`wfen`, `wlen`) | Client Credentials | keine Identität einer Person; getrennte Service-Principals |
| Reine SAML-IdPs | SAML SP (`idpr-saml`) → idpr-Sitzung | AO-Dienste sehen trotzdem einen `AoPrincipal` |

### 4.2 Regeln der Token-Prüfung
- Der Aussteller muss exakt dem konfigurierten Aussteller des Mandanten entsprechen. Die Zielgruppe muss die Zielgruppe des AO-Dienstes enthalten.
- Signaturalgorithmen aus einer Allowlist (RS256, PS256, ES256, EdDSA). `none` und HMAC werden für externe IdPs abgelehnt.
- JWKS wird mit seinen HTTP-Cache-Headern zwischengespeichert. Bei einem unbekannten `kid` einmal aktualisieren, mit Ratenbegrenzung.
- `exp`, `nbf` und `iat` werden mit ±60 s Toleranz geprüft. `nonce`, `state` und PKCE werden bei jeder Anmeldung geprüft.
- Back-Channel-Logout (OIDC Back-Channel Logout) wird unterstützt, wo der IdP ihn anbietet. Sonst enden Sitzungen mit Ablauf des Tokens plus einem kurzen Sitzungs-Timeout.

### 4.3 Tabelle der Identitätsverknüpfungen
- AO identifiziert Benutzer über `AoUserId`, nicht über `sub` des IdP. Die Verknüpfungstabelle bildet `(tenant, issuer, sub)` → `AoUserId` ab.
- Die erste Anmeldung legt die Verknüpfung an (Just-in-Time).
- **Der Wechsel des IdP eines Mandanten** ist eine ausdrückliche, auditierte Migration: Verknüpfungen werden über ein stabiles Attribut neu hergestellt, das der Admin wählt (Personalnummer, E-Mail), mit Freigabe durch den Admin. Die Audit-Historie bleibt an derselben `AoUserId`.

### 4.4 Normalisierung der Claims (Zuordnungsprofile)
Jeder Treiber bringt ein Standardprofil mit; Mandanten können es überschreiben.

| IdP | Gruppen aus | Rollen aus | Hinweise |
|---|---|---|---|
| idra | `groups` (Namen) | `roles` | |
| Keycloak | `groups` (braucht einen Group-Membership-Mapper; voller Pfad oder Name) | `realm_access.roles`, `resource_access.<client>.roles` | das Manifest (§6) enthält die nötigen Mapper |
| ZITADEL | — | `urn:zitadel:iam:org:project:<id>:roles` | Rollen mit Rollenname als Schlüssel |
| Entra ID | `groups` (Objekt-IDs) | `roles` (App-Rollen) | Gruppen-IDs → Namen über Graph oder eine Zuordnung des Mandanten; **Group Overage**: Trägt das Token nur einen Verweis, Mitgliedschaften über Graph holen |
| Generisches OIDC | konfigurierbarer JSON-Pfad | konfigurierbarer JSON-Pfad | |
| SAML | konfigurierbares Attribut | konfigurierbares Attribut | |

```toml
[tenant.acme.mapping]
groups_path   = "groups"
roles_path    = ["realm_access.roles", "resource_access.ao-fleet.roles"]
group_filter  = "^ao-"            # only AO-relevant groups reach AO
strip_prefix  = "/"               # Keycloak full-path groups
email_path    = "email"
username_path = "preferred_username"
```

---

## 5. Vertrauensstufe und passwortlos

### 5.1 Stufen

| Stufe | Bedeutung | Typische Methoden |
|---|---|---|
| **AAL1** | ein Faktor | Passwort; Kerberos-Ticket aus einer Passwort-Anmeldung |
| **AAL2** | mehrere Faktoren oder Passkey ohne Hardware-Nachweis | Passwort + TOTP/Push; synchronisierter Passkey; gerätegebundener Plattform-Passkey ohne geprüfte Attestierung |
| **AAL3** | phishing-resistent **und** hardwaregebunden | FIDO2-Hardware-Schlüssel auf der Liste zugelassener Modelle (zum Beispiel YubiKey 5); Smartcard / PIV; Kerberos-Ticket mit FreeIPA-Indikator `passkey` oder `pkinit`; Windows Hello for Business oder ein gerätegebundener Plattform-Passkey mit geprüfter Attestierung |

SMS- und E-Mail-Codes zählen in der AO-Richtlinie als zweiter Faktor nie über AAL1, weil sie abgefangen und abgephisht werden können. Push-Freigabe zählt nur mit Number Matching als AAL2.

**Regel:** Kann ein Treiber die Methode nicht zuverlässig feststellen, ist die Stufe AAL1. idpr rät nie nach oben.

### 5.2 Zuordnung pro IdP

| IdP | Wie die Stärke gemeldet wird | Zuordnung durch idpr |
|---|---|---|
| idra | nur `amr` (`pwd`, `otp`, `mfa`), die Faktoren des Kontos; Rauthy stellt kein `acr` aus | `mfa` → AAL2; `pwd`, `otp` allein → AAL1 |
| Keycloak | `acr` = Level of Authentication aus der Zuordnung „ACR to LoA“ des Authentifizierungsablaufs | Tabelle des Mandanten: LoA → AAL; das Manifest legt fest, welcher Ablaufschritt (WebAuthn passwortlos, X.509-Client-Zertifikat) welche LoA ergibt |
| Entra ID | `amr`-Werte (zum Beispiel `pwd`, `mfa`, `rsa`, `fido`, `wia`) und `acrs` (Authentifizierungskontexte) | `fido` / zertifikatsbasiert → AAL3 nur, wenn ein Authentifizierungskontext vorliegt, der an eine phishing-resistente Authentifizierungsstärke gebunden ist; `mfa` → AAL2; sonst AAL1 |
| ZITADEL | `amr` (zum Beispiel `user`, `mfa`, `hwk`, `swk`) | `hwk` → AAL3, wenn der Mandant der Schlüsselrichtlinie von ZITADEL vertraut, sonst AAL2; `mfa`/`swk` → AAL2 |
| Generisches OIDC | `acr`/`amr` | Tabelle des Mandanten, Standard AAL1 |
| SAML | `AuthnContextClassRef` | Tabelle des Mandanten; zum Beispiel Klassen X.509 / Smartcard → AAL3, PasswordProtectedTransport → AAL1 |

*Die Tabelle ist der Ausgangspunkt des Designs, nicht der Vertrag; die gebauten und geprüften Werte stehen in [providers.md](providers.md).*

### 5.3 Anforderungen pro Aktion
AO-Berechtigungen tragen eine Anforderung an die Vertrauensstufe und ein Höchstalter der Authentifizierung:

```toml
[policy.actions]
"prot.restore.execute"         = { min = "aal3", max_age = "15m" }
"prot.backup.delete"           = { min = "aal3", max_age = "15m" }
"prot.keys.rotate"             = { min = "aal3", max_age = "5m" }
"migr.cutover.execute"         = { min = "aal3", max_age = "30m" }
"proj.read"                    = { min = "aal1" }
"*.admin.*"                    = { min = "aal3", max_age = "1h" }
default                        = { min = "aal2" }
```

`idpr-axum` stellt dies als Extraktor bereit:

```rust
async fn delete_backup(
    principal: RequireAssurance<"prot.backup.delete">,
    /* … */
) -> Result<…> { /* … */ }
```

### 5.4 Step-up
Erfüllt die Sitzung die Anforderung nicht, antwortet idpr mit einer Step-up-Challenge (HTTP 401 mit `WWW-Authenticate: Bearer error="insufficient_user_authentication"`, wie in RFC 9470). Die GUI oder `aoex` startet dann die Anmeldung mit stärkeren Parametern neu:

| IdP | Wie idpr mehr verlangt |
|---|---|
| idra | `acr_values` + `max_age`; Rauthy liest nur `max_age`, daher wird eine Anmeldung, die nicht reicht, abgelehnt |
| Keycloak | `acr_values` mit der LoA, die der verlangten Stufe zugeordnet ist, + `max_age` |
| Entra ID | `claims`-Anfrage nach dem Authentifizierungskontext (`acrs`), den der Mandant in Conditional Access an eine phishing-resistente Authentifizierungsstärke gebunden hat |
| ZITADEL / generisch | `acr_values`, wenn unterstützt, sonst `prompt=login` + `max_age`, dann `amr` erneut prüfen |
| SAML | neuer AuthnRequest mit `RequestedAuthnContext` (Vergleich `minimum` oder `exact`) |

Erfüllt das zurückgegebene Token die Anforderung immer noch nicht, wird die Aktion abgelehnt und auditiert. idpr wiederholt pro Aktion höchstens einmal.

### 5.5 Unterstützte passwortlose Verfahren (über den IdP des Mandanten)

| Verfahren | Typischer IdP | Hinweise für Banken |
|---|---|---|
| FIDO2-Hardware-Schlüssel (YubiKey 5, Nitrokey 3, Token2, Feitian …) | idra, Keycloak (WebAuthn Passwordless), Entra ID, ZITADEL | die beste Option für AAL3; erfordert eine Liste zugelassener Modelle (AAGUID) im IdP |
| Smartcards / PIV (PKI-Karten der Bank, YubiKey PIV) | idra über FreeIPA PKINIT + SPNEGO; Keycloak X.509 Authenticator; zertifikatsbasierte Authentifizierung von Entra; ADFS | in Banken oft schon im Einsatz; AAL3 |
| Windows Hello for Business | Entra ID, ADFS | gerätegebunden, AAL3, wenn Entra es innerhalb einer phishing-resistenten Authentifizierungsstärke meldet |
| Kerberos / integrierte Windows-Authentifizierung | idra (FreeIPA), Keycloak, ADFS | die Stärke hängt davon ab, wie das Ticket erlangt wurde; nur die FreeIPA-Indikatoren machen das sichtbar |
| Synchronisierte Passkeys | die meisten modernen IdPs | phishing-resistent, aber nicht nachweisbar gerätegebunden → AAL2 |
| Push mit Number Matching (zum Beispiel Microsoft Authenticator) | Entra ID | AAL2, nicht phishing-resistent |
| Magic Links, SMS-/E-Mail-Codes | — | über AAL1 nicht akzeptiert |

---

## 6. Verwaltungsebene (`idpr-mgmt`)

### 6.1 Was sie verwaltet
Nur den eigenen Fußabdruck von AO im IdP:
- OIDC-Clients (oder SAML-SP-Einträge) für jede AO-Komponente, mit Redirect-URLs, Logout-URLs und erlaubten Abläufen;
- AO-Rollen (Client-Rollen in Keycloak, App-Rollen in Entra ID, Projektrollen in ZITADEL);
- Zuordnungen von Gruppen zu Rollen, die der Mandant wählt;
- Claim-Mapper, die für §4.4 nötig sind (zum Beispiel der Group-Membership-Mapper von Keycloak);
- Step-up-Konfiguration (LoA-Abläufe in Keycloak, Authentifizierungskontexte in Entra).

Sie legt nie Benutzer, Gruppen, Zugangsdaten oder Authentifizierungsrichtlinien außerhalb des Fußabdrucks von AO an, ändert oder löscht sie.

### 6.2 Modi (pro Mandant)

| Modus | Was geschieht | Braucht IdP-Zugangsdaten |
|---|---|---|
| **manifest** (Standard für Banken) | idpr erzeugt die nötige Konfiguration als YAML und als Terraform (für Keycloak und Entra ID gibt es Community- bzw. offizielle Terraform-Provider) für das Identitätsteam des Kunden | nein |
| **assisted** | wie manifest, zusätzlich liest idpr den IdP und meldet Abweichungen vom Manifest | nur lesend |
| **managed** | idpr wendet das Manifest selbst an | schreibend, eingegrenzt |

### 6.3 Minimale Rechte pro Treiber
| IdP | Umfang für `managed` |
|---|---|
| idra | Admin-API-Token, beschränkt auf AO-Clients und SAML-SPs |
| Keycloak | ein Service-Account-Client mit feingranularen Admin-Berechtigungen, beschränkt auf die AO-Clients (oder ein eigener AO-Realm) |
| Entra ID | eine App mit der Berechtigung, nur Anwendungen zu verwalten, die ihr gehören |
| ZITADEL | ein Maschinenbenutzer mit der Rolle Project Owner nur für das AO-Projekt |

Alle Verwaltungs-Zugangsdaten werden pro Mandant im Secret-Speicher von AO abgelegt (safe, `safe.md`). Jedes diff und apply wird mit dem Hash des Manifests in den Audit-Trail von AO geschrieben.

---

## 7. Mandantenkonfiguration

```toml
[tenant.acme]
idp           = "keycloak"
issuer        = "https://sso.acme-bank.example/realms/staff"
mgmt_mode     = "manifest"
saml          = false

[tenant.acme.clients]
gui = { client_id = "ao-fleet", redirect = ["https://ao.acme-bank.example/api/v1/auth/sso/callback"] }
cli = { client_id = "aoex", device_flow = true }

[tenant.acme.assurance]
# Keycloak LoA → AO level
loa = { "1" = "aal1", "2" = "aal2", "3" = "aal3" }
require_phishing_resistant_for_aal3 = true

[tenant.aomation]
idp       = "idra"
issuer    = "https://idra.aomation.net"
mgmt_mode = "managed"
```

---

## 8. Regeln

1. **Genau ein IdP pro Mandant.** Kein automatisches Failover zwischen IdPs, weil sich Identitäten und Audit-Trails aufspalten würden.
2. **Die Autorisierung bleibt in AO.** IdPs liefern Identität, Gruppen und Stärke; AO RBAC/ABAC entscheidet.
3. **Die Vertrauensstufe nie nach oben raten.** Unbekannt oder nicht prüfbar → AAL1.
4. **Der Standard-Verwaltungsmodus ändert nichts** im IdP eines Kunden.
5. **Tokens erreichen nie JavaScript im Browser** (Muster Backend-for-Frontend).
6. **Menschen und Maschinen sind getrennt.** Automatisierung nutzt Client Credentials, nie das Token einer Person.

---

## 9. Phasen und Abnahmekriterien

*Die Phasen, wie sie entworfen wurden. Gebaut: die Crates und die sechs Treiber, der Step-up an der Kommandozeile, das Manifest mit Abweichung und Anwenden für Keycloak, ZITADEL und idra. Nicht gebaut oder nicht gelaufen: der Wechsel des Providers eines Bestands, diff und apply für Entra ID, ein Lauf gegen einen Entra-ID-Mandanten, ADFS und SimpleSAMLphp, der Penetrationstest.*

### Phase 0: Kern
- `idpr-core`, `idpr-oidc` und `idpr-axum` existieren; ein AO-Dienst authentifiziert darüber.
- Die Tabelle der Identitätsverknüpfungen liegt in PostgreSQL (gebaut: stattdessen der Kontospeicher von op/usrm).
- Der idra-Treiber funktioniert.

### Phase 1: Enterprise-IdPs und Vertrauensstufe
- Treiber für Keycloak und Entra ID, einschließlich Group Overage von Entra.
- Zuordnung der Vertrauensstufe nach §5.2, geprüft gegen aktuelle IdP-Versionen, mit Referenztests.
- Anforderungen pro Aktion und Step-up (§5.3–5.4) funktionieren für idra, Keycloak und Entra ID.
- `aoex usrm login` mit Device Flow und Step-up-Abfragen.

### Phase 2: Verwaltungsebene
- Erzeugung von Manifesten (YAML + Terraform) für idra, Keycloak und Entra ID.
- Modus assisted (Abweichungsberichte) für Keycloak und Entra ID.
- Modus managed für idra.

### Phase 3: Breite
- Treiber für ZITADEL und generisches OIDC.
- SAML-Service-Provider (`idpr-saml`), getestet gegen ADFS und SimpleSAMLphp.
- Modus managed für Keycloak.
- Verfahren zur IdP-Migration eines Mandanten (§4.3), getestet.

### Release idpr
- Externer Penetrationstest für Token-Prüfung, Backend-for-Frontend, Step-up und Verwaltungsebene.
- Tests gegen mindestens ein echtes bankähnliches Setup: Keycloak mit LDAP/AD-Backend und Entra ID mit Authentifizierungskontexten in Conditional Access.

---

## 10. Testplan

| Ebene | Was |
|---|---|
| Unit | Claim-Zuordnung pro Treiber (Referenzdateien); Zuordnungstabellen der Vertrauensstufe; Auswertung der Richtlinie; Darstellung des Manifests |
| Integration | Container für Keycloak, ZITADEL, idra und ein FreeIPA-Backend in CI; vollständige Anmeldung, Token-Prüfung, Step-up |
| Entra ID | ein eigener Test-Mandant; aufgezeichnete Fixtures für CI; Live-Läufe nächtlich |
| Negativ / Sicherheit | falscher Aussteller, falsche Zielgruppe, `alg=none`, HMAC mit öffentlichem Schlüssel, abgelaufenes Token, Sturm unbekannter `kid`, wiederholtes `state`, Step-up, den der IdP nicht erfüllen kann, Group Overage ohne Graph-Berechtigung |
| WebAuthn / Smartcard | virtuelle Authenticators gegen idra und Keycloak; X.509-Client-Zertifikate gegen Keycloak; resultierende Stufen prüfen |
| Verwaltung | Manifest → apply → diff zeigt keine Abweichung; Zugangsdaten mit minimalen Rechten können nichts außerhalb des Fußabdrucks von AO berühren |

---

## 11. Offene Fragen

1. **Interne Tokens:** Sollen AO-Dienste das Access-Token des IdP erhalten, oder soll idpr nach der Prüfung kurzlebige interne Tokens ausstellen? (Interne Tokens machen jeden Dienst unabhängig von den Token-Formaten der IdPs; empfohlen.)
2. **Gruppennamen in Entra:** Objekt-IDs bei der Anmeldung über Graph auflösen oder von Mandanten eine Zuordnung ID → Name verlangen? (Graph braucht eine Leseberechtigung für das Verzeichnis, die viele Banken einschränken.)
3. **Liste zugelassener Authenticators:** nur im IdP durchgesetzt oder auch von idpr geprüft, wo der IdP die AAGUID übergibt?
4. **Richtlinien-Überschreibungen pro Mandant:** entschieden: Ein Bestand darf eine Anforderung erhöhen, nie senken.
