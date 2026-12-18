# Spider-Crack 1.2.0 — client verification

Executed in the local Linux build environment:

- `PYTHONPATH=. pytest -q --disable-warnings`: 49 passed (40 existing, 9 new Cloudflare tests).
- Cloudflare requests tested through HTTPX mock transport: origin binding, permission checks, no redirect/retry, service authorization confirmation, safe errors.
- Real Cloudflare, Kali Linux installation, VPS routing and actual service credentials have not been tested.
