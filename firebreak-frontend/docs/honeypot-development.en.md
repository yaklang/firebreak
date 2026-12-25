# Build and test a honeypot

The separate development kit includes `firebreakdev`, which uses the same honeypot runtime as Edge. Run the commands below from the extracted kit directory. On Windows use `.\firebreakdev.exe`. In the Community Edition console, you can also start from a built-in package in **Honeypots → Deployments → Import ZIP**.

## Package layout

The kit includes a runnable example in `honeypot/status-preview`. Change `name` and `version` first. Give a new honeypot its own `id` and `router.basePath`.

| File | Purpose |
| --- | --- |
| `meta.json` | Package identity, scope, triggers, assets and tests. |
| `honeypot.yak` | `honeypotEntry` builds entry text with a token. `honeypotRouter` returns synthetic responses and records the declared events. |
| `assets/` | Static files. List each one in `meta.assets`. |

The runtime checks `/login` with a valid token. The local simulator also visits the token root. The example serves the same plain-text status page at both paths. When you change a response, update the expected status, body and event type in `meta.tests`. Keep a negative test for an unmatched path. Use `honeypot schema` to see the current metadata schema.

## Validate locally

Start with the in-process tests for entry creation, triggers, events and observe mode. They use synthetic requests.

```sh
./firebreakdev honeypot verify --package ./honeypot/status-preview
```

Exit code 0 with `valid: true` means the checks passed. For exit code 1, find the first `pass: false` case under `runtime` and read its `detail`. For exit code 2, check standard error for file or argument problems. The `packageSha256` field identifies the package content.

To inspect complete responses while editing, run the local simulator with automatic reload.

```sh
./firebreakdev honeypot run --package ./honeypot/status-preview --listen 127.0.0.1:18080 --watch
```

In another terminal, check the entry point, matching requests and session records on the simulator. Local status is available at `http://127.0.0.1:18080/__firebreak/honeypot/status`.

```sh
./firebreakdev honeypot probe --package ./honeypot/status-preview --url http://127.0.0.1:18080
```

## Package and import

```sh
./firebreakdev honeypot build --dir ./honeypot/status-preview --output ./status-preview.zip
./firebreakdev honeypot verify --package ./status-preview.zip
```

Both `.zip` and `.fbh` are ZIP archives. Put `meta.json` and exactly one script, `honeypot.yak` or `honeypot.yakc`, at the root. Upload the generated installation package. Keep the development kit separate.

Go to **Honeypots → Deployments → Import ZIP**. Check the package name, version, content hash and target site. Review the script before granting trust. Validate the scenario on the local Edge. Installing a package and mounting it are separate steps.
