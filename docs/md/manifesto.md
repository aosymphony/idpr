---
kind: manifesto
area: common
---

# The Identity Manifesto

*One principal, however it was proven.*

`idnt` is the substrate between AO's services and the identity provider an estate runs. It answers to the AO manifesto and to the substrate creed. Doing its work, we have come to value:

- **One principal** over a principal per provider
- **Strength proven** over strength assumed
- **The requirement named by the action** over a strength demanded everywhere
- **The provider's team in control** over changes made behind its back

## Propositions

- **1** Every AO service sees the same principal, whatever provider proved it.
  - **1.1** Account, subject, groups, the provider's roles, assurance and session have one shape.
  - **1.2** Adding a provider adds a driver and a profile; no AO service changes.
- **2** A strength that cannot be established is the lowest level.
  - **2.1** idnt never guesses a level upwards; an unknown authentication time fails every maximum age.
  - **2.2** SMS and e-mail codes never lift a password above the lowest level.
- **3** Every token is checked by the same rules.
  - **3.1** An asymmetric algorithm on the allowlist, a key the provider published, the issuer and the audience exact, the time window with a fixed skew.
  - **3.2** A key the token brings along is never used.
  - **3.3** An unknown key id costs at most one fetch of the keys per interval.
- **4** An action names what it needs; a session that falls short is asked to step up once.
  - **4.1** An estate may raise a requirement, never lower it.
- **5** The default management mode changes nothing in the provider.
- **6** Authorisation stays in AO: idnt supplies facts, AO's rights decide.
- **7** People and machines are separate principals.
- **8** idnt holds no password, no passkey and no secret of the provider.

## Maxims

- Unknown is low.
- Check the token, not its claims about itself.
- One account plane: idnt reads op/user, it does not repeat it.
