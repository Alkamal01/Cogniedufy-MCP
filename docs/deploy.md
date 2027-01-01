# Deploying CogniEdufy personal mode

The connector stores nothing, so it runs on any host that can serve HTTPS:
a small VM, a container platform, or your own computer behind a tunnel.
Learner data stays in each learner's Google Drive, Dropbox or OneDrive.

## 1. Build

```bash
docker build --build-arg BIN=cogniedufy-connector -t cogniedufy-connector .
```

Or without Docker: `cargo build --release --bin cogniedufy-connector`.

## 2. Register storage apps

Register one app per provider you want to offer. The redirect URI is always
`<public URL>/callback/<provider>`.

| Provider | Where | Settings |
| --- | --- | --- |
| Google Drive | Google Cloud console, OAuth client (web application) | Scopes `drive.appdata`, `openid`, `email`. Redirect `https://<host>/callback/google`. The `drive.appdata` scope needs Google's app verification before the consent screen is public. |
| Dropbox | Dropbox App Console | Access type "App folder". Permissions `files.metadata.read`, `files.content.read`, `files.content.write`. Redirect `https://<host>/callback/dropbox`. |
| OneDrive | Microsoft Entra app registration, personal and work accounts | Delegated permissions `Files.ReadWrite.AppFolder`, `offline_access`, `openid`, `email`. Redirect `https://<host>/callback/microsoft`. |

## 3. Configure

| Variable | Required | Meaning |
| --- | --- | --- |
| `COGNIEDUFY_PUBLIC_URL` | yes | Public origin, for example `https://connector.example.org` (no path). |
| `COGNIEDUFY_SEALING_KEYS` | yes | `kid:base64` from `cogniedufy-connector generate-key`. To rotate, put the new key first and the old one second: `new:…,old:…`. |
| `COGNIEDUFY_GOOGLE_CLIENT_ID`, `COGNIEDUFY_GOOGLE_CLIENT_SECRET` | per provider | Google app credentials. |
| `COGNIEDUFY_DROPBOX_CLIENT_ID`, `COGNIEDUFY_DROPBOX_CLIENT_SECRET` | per provider | Dropbox app key and secret. |
| `COGNIEDUFY_MICROSOFT_CLIENT_ID`, `COGNIEDUFY_MICROSOFT_CLIENT_SECRET` | per provider | Entra app credentials. |
| `COGNIEDUFY_PROVIDERS` | no | Limit to some providers, for example `google,dropbox`. |
| `COGNIEDUFY_CONNECTOR_KEY` | no | Turns on institution features. Create it with `cogniedufy-connector generate-connector-key`, which also prints the key id institutions add to their trusted keys. |
| `COGNIEDUFY_ALLOW_PRIVATE_HUBS` | no | `1` lets the connector reach hubs over plain HTTP or on private addresses. For local testing only. |
| `PORT` | no | Listening port, default 8080. |
| `RUST_LOG` | no | Log level, for example `info`. Logs never contain learner data or tokens. |

Keep the sealing key secret: anyone with it can open the tokens chatbots hold.
Losing it signs every learner out, but no data is lost; they reconnect.

## 4. Run

```bash
docker run -p 8080:8080 --env-file connector.env cogniedufy-connector
```

Put it behind HTTPS (a reverse proxy or the platform's TLS). Check
`https://<host>/healthz` and `https://<host>/.well-known/oauth-protected-resource/mcp`.

## 5. Add it to a chatbot

The connector address is `https://<host>/mcp`. Add it as a custom connector in
ChatGPT, Claude or another MCP client. The chatbot opens the sign-in page, the
learner picks a storage provider, and the connector is ready.

## Desktop use without a server

An MCP client on a computer can run the connector over stdio with a local
folder as storage:

```bash
cogniedufy-connector stdio --data-dir ~/CogniEdufy
```

Point the folder at a synced Drive, Dropbox or OneDrive folder to share progress
with the phone connector.

## Institution hub

```bash
docker build --build-arg BIN=cogniedufy-hub -t cogniedufy-hub .
docker run -p 8081:8080 -v hub-data:/data \
  -e COGNIEDUFY_HUB_DATA_DIR=/data \
  -e COGNIEDUFY_HUB_SIGNING_KEY=<from cogniedufy-hub --generate-key> \
  -e COGNIEDUFY_HUB_INSTITUTION_ID=<id> \
  -e COGNIEDUFY_HUB_OWNER=email:owner@example.org \
  cogniedufy-hub
```

The hub holds only institution data: members, catalogue, seats, inbox and the
progress summaries learners choose to share.

To let learners join from the connector, add the connector's key id to the hub's
trusted keys (`PUT /v1/admin/trusted-keys`), invite learners by email or storage
account, and give them the hub address and cohort id. Email invitations work for
Google sign-ins, where Google verifies the address; Dropbox and OneDrive learners
are invited by storage account.
