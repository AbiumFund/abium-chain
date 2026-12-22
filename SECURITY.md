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

Out of scope: volumetric denial of service, spam, social engineering, attacks on hosting or on other users, findings from scanners without a working example, and the [known limitations](https://github.com/AbiumFund/abium-chain/blob/master/docs/security-review.md#known-limitations).

## Rewards

Reward amounts are not set yet. They will be published in this file before any paid programme starts. Until then we offer credit only, and we say so in advance to avoid disappointment.

## Safe harbour

We will not take legal action over research that follows these rules:

- Use your own accounts and the testnet. Never touch the funds or data of others.
- If you gain access to funds or personal data, stop and tell us.
- Give us reasonable time to fix the problem before you publish it.
