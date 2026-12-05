---
title: "Variables and secrets"
---

**You want:** to give an app a setting, or a password, without writing it in a file.

## Steps

```bash
firstboot app env myapp set API_KEY          # asks for the value, nothing is shown
firstboot app env myapp set LOG_LEVEL=info   # a plain, non-secret setting
firstboot app env myapp set --from-file .env # import a whole file
firstboot app env myapp list                 # names only; secret values are never printed
```

The app restarts to pick up the change.

## Good to know

- A name that looks secret (`KEY`, `TOKEN`, `PASSWORD`, `SECRET`) is treated as a secret: stored with restricted rights, hidden in the panel, left out of logs and of `firstboot doctor --bundle`.
- Secrets are part of the encrypted backup.

## Undo

`firstboot app env myapp unset API_KEY`.
