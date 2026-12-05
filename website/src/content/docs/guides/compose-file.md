---
title: "A Compose file you already have"
---

**You want:** to run the `compose.yaml` you already use.

**You need:** the file, and a domain (see [Give an app a domain](../domain/)).

## Steps

| In the panel | In a terminal |
|---|---|
| **Apps**, **Deploy an app**, **Compose**. Paste the file. | `firstboot app deploy ./compose.yaml --name blog` |

FirstBoot reads the file and tells you what it found:

- which service should be public, and on which port (you choose);
- ports the file publishes on the server (it refuses to expose them; it will use the proxy instead);
- anything that reaches the host (`privileged`, the Docker socket, `network_mode: host`, mounts outside the app folder, extra capabilities, devices) or that FirstBoot does not know: it refuses, naming the key. See the [safety analysis](../../reference/stack-yml/#safety-analysis).

Pick the public service and its port, then press **Deploy**.

## What you should see

`[ OK ] Healthy`, then `[ OK ] https://blog.example.com`.

## If it fails

`firstboot app logs blog`. A `[FAIL] Port` means two services want the same port: change one in your file.

## Undo

`firstboot app rollback blog` goes back to the previous version. `firstboot app remove blog` removes the app and keeps its data.
