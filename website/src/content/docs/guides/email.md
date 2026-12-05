---
title: "Send e-mail from an app"
---

**The problem:** almost every hosting provider blocks outgoing port 25, so an app cannot send mail directly.

## The simple way

Use an **SMTP relay** on port **587** (any transactional e-mail service). Give your app its settings as secrets ([Variables and secrets](../secrets/)):

```bash
firstboot app env myapp set SMTP_HOST=smtp.relay.example
firstboot app env myapp set SMTP_PORT=587
firstboot app env myapp set SMTP_USER=myuser
firstboot app env myapp set SMTP_PASSWORD
```

## Good to know

- Add the relay's SPF and DKIM records at your DNS provider, or your mail goes to spam.
- FirstBoot's own alerts by e-mail use the same kind of relay: `firstboot alert test`.
