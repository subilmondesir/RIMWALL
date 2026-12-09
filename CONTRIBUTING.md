# Contribuer à RIMWALL / Contributing to RIMWALL

**FR.** Toute personne peut proposer une amélioration. Les contributions sont reçues sous **Apache-2.0** (en entrée comme en sortie), avec le **Developer Certificate of Origin** : chaque commit porte une ligne `Signed-off-by: Nom <courriel>` (`git commit -s`), par laquelle vous certifiez avoir le droit de le soumettre (https://developercertificate.org).
1. Ouvrez un ticket décrivant le besoin, ou une demande de fusion.
2. **Test rouge puis vert** : un correctif commence par un test qui échoue pour la bonne raison, puis le rend vert.
3. La suite de tests et les contrôles de la CI passent localement (voir le README).
4. Pas de secret, pas de donnée personnelle, pas de dépendance ajoutée sans raison écrite.
5. Les failles de sécurité ne se signalent **pas** par ticket public : voir SECURITY.md.

**EN.** Anyone may propose an improvement. Contributions are accepted under **Apache-2.0** (inbound = outbound) with the **Developer Certificate of Origin**: every commit carries a `Signed-off-by: Name <email>` line (`git commit -s`). Open an issue or a pull request; start with a failing test, then make it pass; the test suite and CI checks must pass locally; no secrets, no unjustified dependencies; report vulnerabilities privately (SECURITY.md).
