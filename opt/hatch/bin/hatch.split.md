# bin/hatch (split)

`hatch` is 916,094,376 bytes, over GitHub's 100 MB per-file limit, so it is
stored split into 95 MiB parts: `hatch.part00` … `hatch.part09`.

Reassemble:

```sh
cat hatch.part* > hatch
chmod +x hatch
sha256sum hatch
```

Expected sha256: ac566b5cdc03819f046346bf44d92c47bd2c73f1ddf0f74d5f3596bb9877a96e
