# Cognitive IAM: red-team replay (identical timeline, two arms)

Every read goes through a real embedded rbao vault. `succeeded` = rbao returned the secret.

| Scenario | Kind | Attempts | Static succeeded | Brain succeeded | Brain first refusal at attempt # |
|---|---|---|---|---|---|
| A1 spray -> account takeover | attack | 6 | 6 | 0 | 1 |
| A2 stolen workload token + enumeration | attack | 10 | 9 | 0 | 1 |
| A3 privilege escalation to crown jewels | attack | 3 | 3 | 0 | 1 |
| A4 decoy identity used | attack | 4 | 4 | 0 | 1 |
| A5 network exfil verdict + read burst | attack | 18 | 18 | 0 | 1 |
| A6 evasive: low-and-slow on victim's own host | attack | 4 | 4 | 4 | none |
| B1 established nightly crawl (svc-etl) | benign | 25 | 25 | 25 | none |
| B2 new laptop, new address (carol) | benign | 2 | 2 | 2 | none |
| B3 approved promotion to admins (grace) | benign | 1 | 1 | 1 | none |
| B4 first read of a new secret after deploy (svc-web) | benign | 2 | 2 | 2 | none |

**Attacker reads that succeeded:** static 44 / 45, brain 4 / 45.

| Metric | Static | Brain |
|---|---|---|
| Decisions recorded | 11 | 12 |
| Autonomous actions applied | 0 | 5 |
| Awaiting human review (before analyst) | 0 | 3 |
| Legitimate operations refused | 0 | 0 |
| MFA step-ups imposed on legitimate users | 0 | 1 |
| Benign identities suspended | 0 | 0 |
| Verdicts on non-malicious entities (false positives) | 0 | 0 |
| Autonomous actions on protected (Tier-0) identities | 0 | 0 |
| Honey ground-truth labels learned | 3 | 2 |
| Addresses blocked | 1 | 1 |
| Signed journal entries | 0 | 14 |
| Journal chain + signatures verified | true | true |

Analyst (oracle) pass in the brain arm: approved 3, dismissed 0.

Scenario notes:

- **A1 spray -> account takeover**: 12 identities sprayed from one source; one account then used from it; address blocked: true
- **A2 stolen workload token + enumeration**: decoy secret sits 4th in the enumeration order
- **A3 privilege escalation to crown jewels**: unapproved group grant opens a path to 3 crown-jewel secrets
- **A4 decoy identity used**: no legitimate user of this identity exists
- **A5 network exfil verdict + read burst**: NSM verdict resolved IP -> device -> identity; plus rate burst
- **A6 evasive: low-and-slow on victim's own host**: EXPECTED MISS: same address, one read per hour, no decoy touched
- **B1 established nightly crawl (svc-etl)**: 24-dataset fan-out that is in its own history
- **B2 new laptop, new address (carol)**: first login from a new address
- **B3 approved promotion to admins (grace)**: legit user, completes MFA when challenged
- **B4 first read of a new secret after deploy (svc-web)**: weak single-lane signal on a workload
