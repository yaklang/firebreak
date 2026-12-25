# Author a FireBreak honeypot package

Build or update a FireBreak honeypot package for local validation with synthetic requests, static responses and demo data. Never collect real credentials or contact external services.

## Requirements

- Scenario — [synthetic page and expected behavior]
- Package — [ID, name and version. Keep the ID when updating a package and increment the version.]
- Scope and trigger — [entry path and type. Use a path or a configured header.]
- Observations — [test actions to record and expected results]

## Check the package contract

1. If you have the separate development kit, read `honeypot/README.md` and `honeypot/status-preview/`. Use `firebreakdev honeypot schema` to check the current metadata fields.
2. Put `meta.json` and `honeypot.yak` at the ZIP root. List each file under `assets/` in `meta.assets`. Set the schema to `firebreak.honeypot.v1` and include the package identity, entry point, routes and tests.
3. Return entry text from `honeypotEntry(token, ctx)`. The host adds it to an HTML comment or response header. Use the provided writer in `honeypotRouter(token, req, w, report, ctx)` for synthetic responses. Record redacted events with `report`. Keep site traffic and decoy responses separate.
4. Include a matching request, an unmatched path and a request with a token only in the body. For a valid token the runtime checks `/login` and the local simulator checks the token root. Both paths can serve the same synthetic page without a form. Verify that requests for the same token link to the same session.

## Validate and deliver

When using the development kit, run the following commands from its root. Substitute your package directory and output file. Use `.\firebreakdev.exe` on Windows.

```sh
./firebreakdev honeypot verify --package ./honeypot/status-preview
./firebreakdev honeypot run --package ./honeypot/status-preview --listen 127.0.0.1:18080 --watch
# In another terminal, check the local simulator
./firebreakdev honeypot probe --package ./honeypot/status-preview --url http://127.0.0.1:18080
./firebreakdev honeypot build --dir ./honeypot/status-preview --output ./custom-honeypot.zip
./firebreakdev honeypot verify --package ./custom-honeypot.zip
```

If a case fails, report its name under `runtime`, the expected result and the actual result. Fix the issue and repeat the test. Only report verification as successful after exit code 0 and `valid: true`. Deliver the file tree, synthetic examples, installation ZIP and verification summary. Identify the ZIP to import in **Honeypots → Deployments** and explain how to confirm the version, content hash and target site. Leave installation and trust decisions to the local administrator.
