---
title: "Remove an app"
---

```bash
firstboot app remove myapp           # stops it, keeps its data
firstboot app remove myapp --purge   # also deletes its data, after one last backup
```

In the panel: **Apps**, the app, **Remove**. You have a few minutes to press **Undo**.

## What you should see

`[ OK ] Stopped`, `[ OK ] Name released`. `firstboot app list` no longer shows it.

The domain and its certificate are kept, so you can use the name again. Remove them with `firstboot domain remove`.
