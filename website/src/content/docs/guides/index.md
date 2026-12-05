---
title: "Deploy an app, step by step"
---

Every guide has the same shape: what you want, what you need, the steps (panel and terminal side by side), what you should see, what to do if it fails, how to undo.

**Rule of this project:** FirstBoot only runs **containers** (Docker images and Compose files). It never installs an app directly on the server.

Read them in this order the first time:

1. [Your first app from the catalog](first-app/): Uptime Kuma in two minutes. Start here.
2. [A Compose file you already have](compose-file/)
3. [An image from a registry](image/)
4. [An app built on your laptop](push-from-laptop/)
5. [Deploy on every push to GitHub](github-actions/)
6. [Add a database](database/)
7. [Variables and secrets](secrets/)
8. [Give an app a domain](domain/)
9. [Update and roll back](update-rollback/)
10. [Keep an app private (VPN only)](private-app/)
11. [A port that is not web](non-web-port/)
12. [Remove an app](remove/)
13. [Send e-mail from an app](email/)

Other guides: [Connect ChatGPT or Claude](../operate/mcp/), [Try FirstBoot on your computer](../getting-started/try-it/).

Tip: `firstboot help deploy` prints the short version of these pages in your terminal.
