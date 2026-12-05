# Deploy an app, step by step

Every guide has the same shape: what you want, what you need, the steps (panel and terminal side by side), what you should see, what to do if it fails, how to undo.

**Rule of this project:** FirstBoot only runs **containers** (Docker images and Compose files). It never installs an app directly on the server.

Read them in this order the first time:

1. [Your first app from the catalog](01-first-app.md): Uptime Kuma in two minutes. Start here.
2. [A Compose file you already have](02-compose-file.md)
3. [An image from a registry](03-image.md)
4. [An app built on your laptop](04-push-from-laptop.md)
5. [Deploy on every push to GitHub](05-github-actions.md)
6. [Add a database](06-database.md)
7. [Variables and secrets](07-secrets.md)
8. [Give an app a domain](08-domain.md)
9. [Update and roll back](09-update-rollback.md)
10. [Keep an app private (VPN only)](10-private-app.md)
11. [A port that is not web](11-non-web-port.md)
12. [Remove an app](12-remove.md)
13. [Send e-mail from an app](13-email.md)

Other guides: [Connect ChatGPT or Claude](mcp.md), [Try FirstBoot on your computer](../TRY.md).

Tip: `firstboot help deploy` prints the short version of these pages in your terminal.
