---
title: What gets detected
weight: 5
description: The personal data and secrets vartio finds, and their limits
---

Audits report these types, and the proxy masks them according to your [policy](policies.md). The name is what goes in the policy's `type` field.

| Type | What it covers | Checked by |
|---|---|---|
| `hetu` | Finnish personal identity codes (*henkilötunnus*) | Check character |
| `ytunnus` | Finnish business IDs (*Y-tunnus*) | Check digit |
| `se_personnummer` | Swedish personal identity numbers | Check digit and birth date |
| `no_fodselsnummer` | Norwegian national identity numbers | Both check digits and birth date |
| `iban` | Bank account numbers from Finland, Sweden, Norway, Denmark, Estonia, and Germany | Check digits |
| `credit_card` | Card numbers | Prefix, length, and check digit |
| `email` | Email addresses | Format |
| `ipv4`, `ipv6` | Public IP addresses | Format and range |
| `internal_ip` | Private and other internal IP addresses. Left alone by default | Format and range |
| `jwt` | JSON Web Tokens | Format |
| `secret` | Passwords, API keys, and other credentials | Field names and known formats |

Detection is a safety net, not a guarantee. It can miss data in unusual formats, so keep personal data out of logs at the source where you can.

## Secrets

The `secret` type covers credentials, found in three ways:

- **Field names:** `password`, `client_secret`, `x-api-key`, `github_token`, `Authorization`, `Cookie`, and similar, including nested fields.
- **Text:** the same names as `key=value`, `key: value`, or embedded JSON, plus `Bearer`/`Basic` credentials and passwords in URLs such as `postgres://user:password@host`.
- **Known formats:** private keys, and AWS, GitHub, GitLab, Slack, Stripe, Google, npm, SendGrid, Hugging Face, OpenAI, and Anthropic keys.

Detection relies on names and formats, so treat it as a safety net. It can't recognise a secret with neither (`tried hunter2`), and skips an unquoted, letters-only value after a colon and a space (`password: letmein`), because messages like `password: incorrect` look the same. A private key split over several log lines is only masked on its first line.

Policies exported by v0.0.1 or earlier have no `secret` rule. The proxy and `vartio validate` warn about any type a policy doesn't cover; re-export the policy, or add:

```yaml
pii_rules:
  - type: secret
    action: redact
```

## Card numbers

Long IDs can look like card numbers, so a number must have a known card prefix, a valid Luhn check digit, and the network's usual length (16 digits for Visa and Mastercard, for example). Rarer lengths, such as 19-digit V PAY and old 13-digit Visa numbers, only count when a card word like `card`, `pan`, `visa`, or `kort` names the field or comes just before the number.

About 3% of random 16-digit numbers still pass every check. They're masked, because a missed card is worse than a masked ID.

## Swedish and Norwegian IDs

A *personnummer* or *fødselsnummer* must have valid check digits and a possible birth date: a real day, not in the future, and within the last 120 years. Coordination numbers and D-numbers count too.

Some long numbers pass by chance, so those that are clearly something else are skipped: sizes and durations (`15078512323 bytes`, `free=`), decimals, phone numbers starting with `+`, and item IDs in links such as `/itm/` or `-198112189876.html`. IDs in paths such as `/users/198112189876` are still masked.

## IP addresses

Public addresses are reported and hashed as `ipv4` or `ipv6`. Internal ones, such as private (`10.x`, `192.168.x`), loopback, link-local, and Kubernetes pod addresses, rarely identify anyone, so they're left alone and not reported. If yours do, for example on an office network, mask them with a rule:

```yaml
pii_rules:
  - type: internal_ip
    action: hash
```

If the policy already has an `internal_ip` rule, as exported ones do, change its action instead: the first matching rule wins.

Browser and software versions such as `Chrome/120.0.6099.71` or `version=1.2.8.57` look like addresses and are skipped.

Up to v0.0.2, internal addresses were covered by the `ipv4` and `ipv6` rules. Policies from those versions now leave them unmasked unless you add the rule above.
