---
title: "Give an app a domain"
---

Three ways. Pick one.

## A. You own a domain

1. At your DNS provider, add **two `A` records** that point to your server's address: `@` (or the name you want) and `*` (or the sub-names you want). `firstboot domain add example.com` prints the exact values.
2. Run `firstboot domain check example.com`. It resolves the names through a public resolver and tells you when they are right.
3. Attach it: `firstboot domain attach myapp www.example.com`. FirstBoot issues the HTTPS certificate by itself and renews it.

## B. You have no domain: a free deSEC name

1. Sign up at deSEC (free, non-profit) and create an API token.
2. Give the token to the installer in its answers file (`"desec_token"`, see [Install on a VPS](../../getting-started/install/)). FirstBoot then creates the records itself.

## C. Just testing

Use an `sslip.io` name: `203-0-113-10.sslip.io` points to `203.0.113.10` with no account. Good for a first try, not for production.

## If it fails

`[FAIL] The name points to another server`: wait a few minutes (DNS takes time), then run `firstboot domain check` again. Port 80 must stay open: the certificate is checked through it.

## Undo

`firstboot domain remove www.example.com`.
