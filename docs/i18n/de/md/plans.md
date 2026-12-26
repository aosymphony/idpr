---
kind: reference
topic: plans
translated_from: {source: md/plans.md, sha256: 5cd25ccdeae9f986673119ae54f01765ba2d4ef81028e1bce8cf27a8920d5d68, lang: de}
---

# IDPR-Pläne

*Was die Identitätsfamilie idpr ausführen wird und wann – so, wie die Workflow-Engine es plant; und die Arbeit, die nicht gebaut ist. idpr liefert keinen Plan: Ihre Kommandos laufen, wenn sie angefordert werden, und ein geplantes steht im Plan der Engine neben denen jeder anderen Familie ([`../../../wfen/docs/md/plans.md`](../../../wfen/docs/md/plans.md)).*

## Der Plan

- `aoex wfen plan`, was ein geplanter Lauf zeigt, und die Plans-Fenster: [der Plan](../../../ao/docs/md/plans.md#the-plan).

## Nicht gebaut

| Teil | warum nicht gebaut |
|---|---|
| ein Live-Lauf gegen einen Microsoft-Entra-ID-Mandanten | braucht einen Mandanten und eine App-Registrierung mit GroupMember.Read.All; der Treiber ist gegen einen Stellvertreter getestet, der aus der öffentlichen Dokumentation von Microsoft gebaut ist |
| diff und apply für Entra ID | die App-Registrierungen von AO bleiben beim Team des Mandanten (Manifest-Modus); eine Graph-Berechtigung zur Anwendungsverwaltung ist die Entscheidung einer Bank |
| diff und apply für idra | braucht die Management-API von idra (die API-Schlüssel von Rauthy über den Fußabdruck von AO) |
| die Terraform-Darstellung für Entra ID (Provider azuread) | folgt auf diff und apply für Entra; bis dahin dient das YAML-Manifest dem Team des Mandanten |
| eine AO-Sitzung aus einer Provider-Anmeldung | `aoex idpr login` behält das Token des Providers (`--cached true`); dass op/usrm daraus eine AO-Sitzung macht, ist Vorschlag P6 |
| eine verschlüsselte SAML-Assertion, ein signierter AuthnRequest | ausdrücklich abgelehnt; die erprobten Provider signieren die Assertion und akzeptieren unsignierte Anfragen |
| die Migration des Providers eines Bestands (Verknüpfungen über ein stabiles Attribut neu hergestellt, genehmigt) | braucht die Schreibzugriffe auf Verknüpfungen von op/usrm (P2) |

## Vorschläge für op/usrm

- **P1** – von op/usrm übernommen: Sein Sitzungsdatensatz behält `acr`, `amr`, Authentifizierungszeit und Stufe der Anmeldung; idpr liest sie (`session_assurance`), also ist die Vertrauensstufe einer AO-Sitzung das, was ihre Anmeldung bewiesen hat.
- **P2** – op/usrm bietet die Verknüpfung des Bearer-Subjekts eines Providers bei dessen erster Nutzung an (heute verknüpfen nur eine Anmeldung oder eine Verzeichnissynchronisation), sodass aus `first login` von idpr `linked` wird.
- **P3** – op/usrm prüft seine Tokens über `idpr_oidc::rules` (eine Implementierung); es übergibt noch eine breitere asymmetrische Allowlist als der Standard von idpr (RS256, PS256, ES256, EdDSA) und holt die Schlüssel mit eigenem blockierendem Client und Cache, nicht mit `JwksCache`.
- **P4** – von op/usrm übernommen: Sein Start der Step-up-Umleitung übergibt `acr_values` und `max_age` und lehnt eine Anmeldung ab, die mit weniger zurückkommt (einmal, auditiert); der Neustart einer Anmeldung durch die GUI ist P5.
- **P5** – der guip-Daemon beantwortet Step-up-Challenges nach RFC 9470 von einem Dienst, indem er die Anmeldung mit den Parametern der Challenge neu startet.
- **P6** – op/usrm lässt eine geprüfte Provider-Anmeldung, die idpr übergibt (das ID-Token des Device Grant oder des Loopback-Codes), als AO-Sitzung zu, sodass `aoex idpr login device` für `aoex usrm login` stehen kann, wo kein Browser läuft.
