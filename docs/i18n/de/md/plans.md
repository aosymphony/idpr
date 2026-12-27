---
kind: reference
topic: plans
translated_from: {source: md/plans.md, sha256: 99fd77420427d228081ad59e0a17d30cd007591be3c0dec07594a73215e1a841, lang: de}
---

# IDPR-Pläne

*Was die Identitätsfamilie idpr ausführen wird und wann – so, wie die Workflow-Engine es plant; und die Arbeit, die nicht gebaut ist. idpr liefert keinen Plan: Ihre Kommandos laufen, wenn sie angefordert werden, und ein geplantes steht im Plan der Engine neben denen jeder anderen Familie ([`../../../wfen/docs/md/plans.md`](../../../wfen/docs/md/plans.md)).*

## Der Plan

- `aoex wfen plan`, was ein geplanter Lauf zeigt, und die Plans-Fenster: [der Plan](../../../ao/docs/md/plans.md#the-plan).

## Nicht gebaut

| Teil | warum nicht gebaut |
|---|---|
| der aufgezeichnete Lauf der Token-Härtung bei Keycloak (die Auffrischung, der Widerruf beim Abmelden, PAR, eine an DPoP gebundene Anmeldung) | für die Live-Stufe des Gates vorbereitet (`specs/test/cli/wf/live-keycloak-tokens.yaml`), dort noch nicht aufgezeichnet |
| der aufgezeichnete Lauf von `private_key_jwt` und dem Token-Austausch bei Keycloak | für die Live-Stufe des Gates vorbereitet (`specs/test/cli/wf/live-keycloak-clients.yaml`: der Client und der Dienst, die die Fixture im Realm anlegt), dort noch nicht aufgezeichnet |
| der aufgezeichnete Lauf verschlüsselter Assertions und signierter AuthnRequests bei Keycloak | für die Live-Stufe des Gates vorbereitet (`specs/test/cli/wf/live-keycloak-saml-encrypted.yaml`: Keycloak verschlüsselt mit AES-256-GCM und RSA-OAEP und lehnt eine unsignierte Anfrage ab), dort noch nicht aufgezeichnet |
| der aufgezeichnete Lauf der Introspektion opaker Tokens | Keycloak stellt keine opaken Access-Tokens aus: Der Lauf gehört zu einem Provider, der es tut (ZITADEL); nur gegen den Stellvertreter nachgewiesen |
| der aufgezeichnete Lauf zertifikatsgebundener Tokens (Mutual TLS) | braucht einen Provider-Container, der TLS spricht und nach dem Client-Zertifikat fragt; die Live-Fixture von Keycloak läuft über einfaches http; nur gegen den Stellvertreter nachgewiesen |
| ein Live-Lauf gegen einen Microsoft-Entra-ID-Mandanten | braucht einen Mandanten und eine App-Registrierung mit GroupMember.Read.All; der Treiber ist gegen einen Stellvertreter getestet, der aus der öffentlichen Dokumentation von Microsoft gebaut ist; der aufgezeichnete Lauf ist bereit (`specs/test/cli/wf/live-entra.yaml`, SKIP 77, bis die Umgebung `ENTRA_*` gegeben ist) |
| diff und apply für Entra ID | die App-Registrierungen von AO bleiben beim Team des Mandanten (Manifest-Modus: YAML oder Terraform für den Provider azuread); eine Graph-Berechtigung zur Anwendungsverwaltung ist die Entscheidung einer Bank |
| der aufgezeichnete Lauf von diff und apply bei idra | für die Live-Stufe des Gates vorbereitet (`specs/test/cli/wf/live-idra-manifest.yaml`), dort noch nicht aufgezeichnet; gegen einen Stellvertreter der API-Formen von idra nachgewiesen |
| die Migration des Providers eines Bestands (Verknüpfungen über ein stabiles Attribut neu hergestellt, genehmigt) | braucht die Schreibzugriffe auf Verknüpfungen von op/usrm (P2) |

## Vorschläge für op/usrm

- **P1** – von op/usrm übernommen: Sein Sitzungsdatensatz behält `acr`, `amr`, Authentifizierungszeit und Stufe der Anmeldung; idpr liest sie (`session_assurance`), also ist die Vertrauensstufe einer AO-Sitzung das, was ihre Anmeldung bewiesen hat.
- **P2** – op/usrm bietet die Verknüpfung des Bearer-Subjekts eines Providers bei dessen erster Nutzung an (heute verknüpfen nur eine Anmeldung oder eine Verzeichnissynchronisation), sodass aus `first login` von idpr `linked` wird.
- **P3** – op/usrm prüft seine Tokens über `idpr_oidc::rules` (eine Implementierung); es übergibt noch eine breitere asymmetrische Allowlist als der Standard von idpr (RS256, PS256, ES256, EdDSA) und holt die Schlüssel mit eigenem blockierendem Client und Cache, nicht mit `JwksCache`.
- **P4** – von op/usrm übernommen: Sein Start der Step-up-Umleitung übergibt `acr_values` und `max_age` und lehnt eine Anmeldung ab, die mit weniger zurückkommt (einmal, auditiert); der Neustart einer Anmeldung durch die GUI ist P5.
- **P5** – der guip-Daemon beantwortet Step-up-Challenges nach RFC 9470 von einem Dienst, indem er die Anmeldung mit den Parametern der Challenge neu startet.
- **P7** – erledigt: Die Route des Bestands für den Back-Channel-Logout (die Kontoebene von op/usrl) trägt ein, was sie geprüft hat, in die Widerrufsliste von idpr (`$AO_DATA/idpr/revoked.jsonl`, dieselbe Form und Sperre; `logout-backchannel-recorded` im Anmelde-Audit), sodass die Abmeldung des Providers die Tokens der Person bei jedem AO-Dienst beendet und nicht nur die AO-Sitzungen; `aoex idpr revoke session --logout-token-file` bleibt für eine Abmeldung, die keine AO-Route erreicht hat.
- **P6** – erledigt: Eine Provider-Anmeldung auf einem anderen Gerät ist eine AO-Sitzung – `aoex usrm login --provider <name> --device-code true` funktioniert über jeden OpenID-Connect-Provider, der seinen Client für die Kommandozeile nennt (`cli_client_id`; op/usrl), mit denselben Prüfungen wie eine Browser-Anmeldung; `aoex idpr login` behält weiterhin nur das Token des Providers.
