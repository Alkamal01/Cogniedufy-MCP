# Deploying CogniEdufy personal mode

The connector stores nothing, so it runs on any host that can serve HTTPS:
a small VM, a container platform, or your own computer behind a tunnel.
Learner data stays in each learner's Google Drive, Dropbox or OneDrive.

## Free hosting with Cloudflare Tunnel

This runs the connector on any machine you keep switched on (a spare computer, a
Raspberry Pi, or a free cloud VM such as Oracle Cloud's Always Free tier) and
uses a free Cloudflare Tunnel for HTTPS. No port is opened on the machine.

You need a domain on Cloudflare (the free plan is enough) and Docker with Compose.

1. **Create the tunnel.** In the Cloudflare dashboard open Zero Trust, then
   Networks, Tunnels, and create a tunnel of type Cloudflared. Copy its token.
2. **Add a public hostname** to the tunnel: subdomain `connect`, your domain,
   service type `HTTP`, URL `connector:8080`.
3. **Register the storage apps** (see step 2 below) with redirect URIs on
   `https://connect.<your domain>/callback/<provider>`.
4. **Configure.** On the machine, in a clone of this repository:

   ```bash
   cp connector.env.example connector.env
   cp .env.example .env
   docker compose run --rm --no-deps connector generate-key
   ```

   Put the printed key in `COGNIEDUFY_SEALING_KEYS`, set
   `COGNIEDUFY_PUBLIC_URL=https://connect.<your domain>`, fill in the storage app
   credentials, and put the tunnel token in `.env`.
5. **Start it.**

   ```bash
   docker compose up -d --build
   ```

   Check `https://connect.<your domain>/healthz`. It answers `ok`.
6. **Add it to a chatbot** with the address `https://connect.<your domain>/mcp`.

To update: `git pull && docker compose up -d --build`. Logs:
`docker compose logs -f connector`.

Cloudflare settings to check for the connector hostname:

- Turn off Bot Fight Mode, or add a WAF rule that skips bot checks for
  `connect.<your domain>`. Chatbot providers call the connector from their
  servers, and bot challenges block them.
- Leave caching at its default. Cloudflare does not cache the MCP requests
  (they are POSTs), and the sign-in pages are sent with `no-store`.

The rest of this guide covers the same steps without Cloudflare.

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
