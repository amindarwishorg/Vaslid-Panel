# UI smoke tests (Playwright)

Run against a real panel binary with the embedded UI:

```bash
make web build
export VASLID_ETC=$PWD/.tmp/etc VASLID_DATA=$PWD/.tmp/data VASLID_TLS=off VASLID_LISTEN=127.0.0.1:18080
VASLID_OWNER_PASSWORD=Test-Pass-123 bin/vaslid-panel admin create-owner admin
bin/vaslid-panel run &
node tests/ui/smoke.js     # desktop flow: node, cores, inbound, host, group, users, popups, settings, fa/en
node tests/ui/mobile.js    # iPhone 13: every page, asserts no horizontal overflow
```
