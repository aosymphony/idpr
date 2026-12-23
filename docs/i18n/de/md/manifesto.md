---
kind: manifesto
area: common
translated_from: {source: md/manifesto.md, sha256: e1fca45add4f7458216779d8843eb4a4df8c8b46b0cf6dd79f7ab58781934a79, lang: de}
---

# Das Identitäts-Manifest

*Ein Principal, wie auch immer er nachgewiesen wurde.*

`idpr` ist das Substrat zwischen den Diensten von AO und dem Identity-Provider, den ein Bestand betreibt. Es steht unter dem AO-Manifest und dem Substrat-Credo. Bei dieser Arbeit haben wir zu schätzen gelernt:

- **Einen Principal** mehr als einen Principal je Provider
- **Nachgewiesene Stärke** mehr als angenommene Stärke
- **Die Anforderung, die die Aktion nennt,** mehr als eine überall verlangte Stärke
- **Das Team des Providers am Steuer** mehr als Änderungen hinter seinem Rücken

## Thesen

- **1** Jeder AO-Dienst sieht denselben Principal, welcher Provider ihn auch nachgewiesen hat.
  - **1.1** Konto, Subjekt, Gruppen, die Rollen des Providers, Vertrauensstufe und Sitzung haben eine Form.
  - **1.2** Ein neuer Provider bringt einen Treiber und ein Profil; kein AO-Dienst ändert sich.
- **2** Eine Stärke, die sich nicht feststellen lässt, ist die niedrigste Stufe.
  - **2.1** idpr rät nie eine Stufe nach oben; eine unbekannte Authentifizierungszeit verfehlt jedes Höchstalter.
  - **2.2** SMS- und E-Mail-Codes heben ein Passwort nie über die niedrigste Stufe.
- **3** Jedes Token wird nach denselben Regeln geprüft.
  - **3.1** Ein asymmetrischer Algorithmus auf der Erlaubnisliste, ein Schlüssel, den der Provider veröffentlicht hat, Aussteller und Zielgruppe exakt, das Zeitfenster mit fester Abweichung.
  - **3.2** Ein Schlüssel, den das Token selbst mitbringt, wird nie benutzt.
  - **3.3** Eine unbekannte Schlüssel-ID kostet höchstens einen Abruf der Schlüssel je Intervall.
- **4** Eine Aktion nennt, was sie braucht; eine Sitzung, die nicht genügt, wird einmal zur Höherstufung aufgefordert.
  - **4.1** Ein Bestand darf eine Anforderung anheben, nie senken.
- **5** Der Standard-Verwaltungsmodus ändert nichts im Provider.
- **6** Die Autorisierung bleibt in AO: idpr liefert Fakten, die Rechte von AO entscheiden.
- **7** Menschen und Maschinen sind getrennte Principals.
- **8** idpr hält kein Passwort, keinen Passkey und kein Secret des Providers.

## Maximen

- Unbekannt ist niedrig.
- Prüfen Sie das Token, nicht seine Aussagen über sich selbst.
- Eine Kontenebene: idpr liest op/usrm, es wiederholt es nicht.
