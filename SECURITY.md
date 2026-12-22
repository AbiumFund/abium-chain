# Security policy

## Report a vulnerability

Use [private vulnerability reporting](https://github.com/AbiumFund/abium-chain/security/advisories/new) on GitHub, or write to support from your account on [abiumhub.ru](https://abiumhub.ru/me/support). Please do not open a public issue.

Tell us what is wrong, how to reproduce it and what an attacker gains. A failing test or a short script helps most.

We answer within 3 working days, keep you informed while we fix the problem, and credit you in the release notes if you wish.

## Scope

| Severity | Examples |
|---|---|
| Critical | creating or stealing ABM, forging a signature, two final blocks at one height, extracting a validator or wallet key |
| High | stopping the network or crashing a node remotely, making honest nodes disagree about the state |
| Medium | blocking transfers of others, exhausting memory or disk of a node at little cost |
| Low | wrong RPC answers, information leaks without direct loss |

In scope: this repository, the public RPC, [abiumhub.ru](https://abiumhub.ru) and AbiumWallet for macOS.

Out of scope: volumetric denial of service, spam, social engineering, attacks on hosting or on other users, findings from scanners without a working example, and the [known limitations](docs/security-review.md#known-limitations).

## Rewards

| Severity | Reward |
|---|---|
| Critical | $1,000 |
| High | $500 |
| Medium | $300 |
| Low | $100 |

**The amounts are in dollars, but we pay in ABM**, to your `abm1…` address, at the price shown on [abiumhub.ru/buy](https://abiumhub.ru/buy) on the day of payment. Abium sets that price itself. ABM is not traded on an exchange, so nobody else confirms its value, and you may not be able to sell it.

- The first report of a problem that we can reproduce is rewarded. One problem, one reward.
- We decide the severity by the table above and explain the decision.
- We pay after the problem is confirmed and fixed.
- Problems we already know about, including the known limitations, are not rewarded.

## Safe harbour

We will not take legal action over research that follows these rules:

- Use your own accounts and the testnet. Never touch the funds or data of others.
- If you gain access to funds or personal data, stop and tell us.
- Give us reasonable time to fix the problem before you publish it.
