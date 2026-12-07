# Keeper Zoom Team Chat App – Integration Setup Guide

Step-by-step guide to create, configure, and add (install) the Keeper Security chatbot in **Zoom Team Chat** as a **private, self-hosted app**.

> **Status:** Draft for internal development and testing. Steps marked **🔎 Verify** are not yet confirmed on a live Zoom account and should be validated during first setup.

---

## Contents

1. [How it works](#1-how-it-works)
2. [Prerequisites](#2-prerequisites)
3. [Step 1 – Get Zoom developer access](#step-1--get-zoom-developer-access)
4. [Step 2 – Enable required Zoom account settings](#step-2--enable-required-zoom-account-settings)
5. [Step 3 – Prepare a public HTTPS endpoint](#step-3--prepare-a-public-https-endpoint)
6. [Step 4 – Create the Zoom app](#step-4--create-the-zoom-app)
7. [Step 5 – Basic Information](#step-5--basic-information)
8. [Step 6 – Features → Access (Secret Token)](#step-6--features--access-secret-token)
9. [Step 7 – Features → Surface (Team Chat / Chatbot)](#step-7--features--surface-team-chat--chatbot)
10. [Step 8 – Scopes](#step-8--scopes)
11. [Step 9 – Add (install) the app to your account](#step-9--add-install-the-app-to-your-account)
12. [Step 10 – Create the approvals channel and add the app](#step-10--create-the-approvals-channel-and-add-the-app)
13. [Step 11 – Collect credentials](#step-11--collect-credentials)
14. [Step 12 – Verify the setup (smoke tests)](#step-12--verify-the-setup-smoke-tests)
15. [Step 13 – Deploy with Commander (`zoom-app-setup`)](#step-13--deploy-with-commander-zoom-app-setup)
16. [Optional – Create the app from a manifest](#optional--create-the-app-from-a-manifest)
17. [Troubleshooting](#troubleshooting)
18. [References](#references)

---

## 1. How it works

```
 Zoom Team Chat (cloud)
        │  HTTPS POST (slash commands, button clicks)   ▲  Chatbot API (send / edit messages)
        ▼                                               │
 ┌──────────────── Customer-hosted Linux VM (Docker) ───────────────────┐
 │  cloudflared tunnel  ──►  keeper-zoom-app  ──►  keeper-service       │
 │  (public HTTPS URL)       (webhook server)      (Commander Service   │
 │                                                  Mode, /api/v2)      │
 └──────────────────────────────────────────────────────────────────────┘
                                  │
                         Keeper Secrets Manager (stores all config/credentials)
```

Key points:

| | Zoom App |
|---|---|
| Event delivery | **HTTPS webhook** to a "Bot Endpoint URL" (public URL required, e.g. via a Cloudflare Tunnel) |
| Commands | **1 slash command** with sub-commands: `/keeper request-record …` |
| Bot token | Short-lived (1 hour) token requested with Client ID + Secret (`client_credentials`) |
| Request verification | **Secret Token**: HMAC-SHA256 `x-zm-signature` header |
| Distribution | **Private app** created in the customer's Zoom account and left in **Development**: added with **Local Test → Add App Now**, never submitted for review or published to the Marketplace (see [App status](#app-status-development-not-production)) |
| Zoom clients | Zoom **desktop** app (Windows, macOS, Linux) and Zoom **mobile** app (Android, iOS). The Zoom web client (app.zoom.us) doesn't show chatbot apps or their slash commands. |

---

## 2. Prerequisites

| Requirement | Details |
|---|---|
| Zoom account | Paid Zoom Workplace account with **Team Chat** enabled |
| Zoom role | Account **Owner**, **Admin**, or a role with **Zoom for developers** (View + Edit). See Step 1. |
| Zoom admin | Someone who can change account Chat settings (Step 2). **Admin-managed** app (recommended): an account admin adds the app (Step 9). **User-managed** app (single-user testing): any developer-enabled user can add it. |
| Zoom client | Zoom desktop app (Windows, macOS, Linux) or Zoom mobile app (Android, iOS). Zoom documents chatbot apps and slash commands for these clients only; the web client (app.zoom.us) doesn't show the app or `/keeper`. |
| Linux VM + Docker | Outbound HTTPS/443 to Zoom and Keeper |
| Public HTTPS URL | Cloudflare Tunnel (recommended) or ngrok, pointing to the Zoom app container. TLS 1.2+. |
| Keeper Commander | Logged in as the Keeper service account |
| Keeper Secrets Manager | KSM or KeeperPAM license (stores the configuration) |
| Matching emails | Users' Zoom email must match their Keeper email (used for permissions and folder visibility) |

---

## Step 1 – Get Zoom developer access

The user who creates the app needs developer permissions on the Zoom account.

**Done by a Zoom account admin:**

1. Sign in to the Zoom web portal (<https://zoom.us>) as an admin.
2. Go to **User Management → Roles**.
3. Either:
   - assign the user the **Admin** role, **or**
   - edit an existing role (or create a new one, e.g. `Keeper App Developer`):
     **Role Settings → Advanced features →** check **View** and **Edit** for **Zoom for developers**, then assign that role to the user.
4. Save.

> The legacy permissions **OAuth**, **Chatbot**, and **Meeting SDK** are deprecated. Only **Zoom for developers** is needed now.

**Check:** sign in to <https://marketplace.zoom.us>. A **Developer** link should appear in the lower-left navigation. If it doesn't, the role has not taken effect.

---

## Step 2 – Enable required Zoom account settings

**Done by a Zoom account admin** in the Zoom web portal:

1. **Account Management → Account Settings → Chat**
   - Enable **Allow users to add apps to channels** (needed so the bot can be added to the approvals channel).
2. **🔎 Verify:** If the account restricts Marketplace apps (**Account Management → Account Settings → Zoom App Marketplace**, e.g. *pre-approval required*), make sure the Keeper app is allowed or pre-approved after it's created.

---

## Step 3 – Prepare a public HTTPS endpoint

Zoom must be able to POST events to the app. The URL must be up **before** you save the Bot Endpoint URL in Step 7, because Zoom validates it.

**Option A – Cloudflare Tunnel (recommended for production)**

1. In Cloudflare Zero Trust → **Networks → Tunnels**, create a tunnel and copy its **tunnel token**.
2. Add a public hostname, e.g. `keeper-zoom.company.com` → `http://keeper-zoom-app:3000`.
3. Run `cloudflared` as a container next to the app, pointed at the app's port 3000 (see Step 13).

**Option B – ngrok (development / testing)**

```bash
ngrok http 3000 --domain=<your-static-domain>.ngrok.app
```

Endpoint paths used by the app:

| Purpose | URL |
|---|---|
| Bot Endpoint URL (slash commands, button clicks, dropdowns, form submits) | `https://<public-host>/zoom/webhook` |
| OAuth redirect URL | `https://<public-host>/zoom/oauth/callback` |

> The webhook server must answer Zoom's `endpoint.url_validation` challenge (HMAC-SHA256 of `plainToken` using the Secret Token) or Zoom will not save the URL. For early manual testing before the app code exists, see Step 12.

---

## Step 4 – Create the Zoom app

1. Sign in to <https://marketplace.zoom.us> with the developer-enabled account.
2. Click **Developer** (lower-left) → **Created Apps** page.
3. Click **Develop → Build App** (or the **+** next to *Developer* → **Build an app**).
4. Select **General App** → **Create**.

> Alternative: **Develop → Build from an app manifest**. See [Optional – Create the app from a manifest](#optional--create-the-app-from-a-manifest).

---

## Step 5 – Basic Information

1. **App name:** click the pencil icon and rename it to `Keeper Security`.
2. **Select how the app is managed.** Choose this first: it decides which scopes Zoom offers in Step 8.

   | | **Admin-managed** (recommended) | **User-managed** (single-user testing) |
   |---|---|---|
   | Who adds the app | An account admin, once for the whole account | Each user adds it for themselves |
   | Requester email lookup | Any user in the account (`GET /users/{id}`, scope `user:read:user:admin`) | Only the user who added the app (`GET /users/me`); map everyone else in `zoom.user_emails` |
   | Private replies | DM from the bot | DM from the bot |
   | Role needed to add it | Admin (with the app's scope privileges) | Developer role |

3. **App Credentials:** note the **Client ID** and **Client Secret**. Keep them secret; they are equivalent to a password.
4. **OAuth Information:**
   - **OAuth Redirect URL:** `https://<public-host>/zoom/oauth/callback`. When the app is added, Zoom redirects
     here and the app stores the OAuth token it uses for email lookups.
   - **OAuth Allow List:** add `https://<public-host>` and the redirect URL.
5. Save.

> Leave the app **private**. Do **not** click *Enable Publishing / Change Now* under **Activation**, and do not submit for review. Private apps can only be used inside your own Zoom account, which is what we want.

### App status: Development, not Production

The app stays in **Development** for its whole life, including production use. The account admin adds it once
for the whole account through **Local Test → Add App Now** (Step 9).

| | **Development** (use this) | **Production** |
|---|---|---|
| Who can add the app | Only your own Zoom account | Any Zoom account, once Zoom approves it |
| Getting started | Add it the same day (Step 9) | Submit it to Zoom's app review and wait for approval |
| Zoom review | None | Privacy policy, security questionnaire, demo video and test access for Zoom's reviewers; repeated for every change |
| Requests reaching your server | Only from your own users | Also from any other account that adds the app; the server would run them against your Commander |
| Zero knowledge | Everything stays on your infrastructure | Zoom's reviewers need access to a working Keeper environment |
| Zoom web client | Not supported | Not supported either (Zoom documents chatbots for desktop and mobile only) |

Production only lets *other* Zoom accounts add the app. A self-hosted app needs nothing from it, and moving to
Production makes the setup larger and less secure.

---

## Step 6 – Features → Access (Secret Token)

1. Open **Features → Access**.
2. Copy the **Secret Token** (used to verify every request from Zoom and to answer URL validation).
   Do not use the deprecated *Verification Token*.
3. **Event Subscription:** leave it **off** (both management models). Every event the app uses (slash commands,
   button clicks, dropdown choices, form submits such as *Search Records* and *Create New Record*, and the
   welcome event) is delivered to the **Bot Endpoint URL** in Step 7. Verified on the admin-managed app:
   `chat_message.submit` arrives with event subscription off.

---

## Step 7 – Features → Surface (Team Chat / Chatbot)

1. Open **Features → Surface**.
2. **Select where to use your app:** check **Team Chat**.
3. Under **Team Chat Subscription** (Chat Subscription), toggle it **on** and fill in:

   | Field | Value |
   |---|---|
   | **Slash Command** | `keeper` (a dev app can use another name, e.g. `keeperdemo`; the server ignores it) |
   | **Command hints** (command → description) | `request-record` → *Request access to a record: "Record UID or description" justification*<br>`request-folder` → *Request access to a folder: "Folder UID or description" justification*<br>`one-time-share` → *Request a one-time share link: "Record UID or description" justification*<br>`create-secret` → *Create a new secret in a shared folder*<br>`help` → *Show available commands* |
   | **Bot Endpoint URL** | `https://<public-host>/zoom/webhook` |
   | **Welcome message** | Sender: **Zoom**, with a title (e.g. *Welcome to Keeper Security*). With Sender *Your app* and no title, the client showed the bot as "Unknown app – DELETED" with disabled card buttons. The app also DMs a usage card on `bot_installed`. |
   | **Add this app to Chat channels** | **Enabled** |
   | **App supports @mention** | Optional (enable if we support `@Keeper Security help`) |
   | **Trusted domain list** | Your Keeper domain(s), e.g. `keepersecurity.com`, so one-time share links render as trusted. Leave **unfurling** off. |

4. Click **Save**.
5. Copy the **Bot JID** shown on this page (format `xxxxxxxx@xmpp.zoom.us`). It's needed to send, edit, and delete messages.
6. Leave **App Shortcuts** and **Home URL / Zoom Apps SDK** **off** for Phase 1 (no web-view modals).

---

## Step 8 – Scopes

1. Open **Scopes → Add Scopes**.
2. Keep only the scopes for your management model:

   | Scope | Admin-managed | User-managed | Why |
   |---|---|---|---|
   | `imchat:bot` | ✅ | | Chatbot: slash commands, cards, button clicks, form submits. Added automatically with Team Chat on an admin-managed app |
   | `imchat:userapp` | | ✅ | The same for a user-managed app (added automatically) |
   | `user:read:user:admin` | ✅ | | Look up the requester's email (`GET /users/{id}`) |
   | `user:read:user` | | ✅ | Look up the email of the user who added the app (`GET /users/me`). Without it Zoom answers `does not contain scopes:[user:read:user:admin, user:read:user]` |

   Don't add chat message scopes (`team_chat:read:user_message` / `…:admin`): the app never reads chat messages, and
   with event subscription off (Step 6) Zoom doesn't require them. They also need extra role privileges
   (**API Features → View "Chat messages"**, **Team Chat Management → Edit "Chat messages"**) to add the app.
   If Zoom locks a scope as required, a feature that needs it is turned on. For example, the Team Chat events
   `team_chat.channel_app_added` / `team_chat.channel_app_removed` require the chat message scope; the app doesn't use
   them. Turn off Event Subscription and any Surface option not listed in Step 7.
3. Fill in **Scope Description** for each (e.g. *"Reads the requesting user's email to match their Keeper account for access approval workflows."*).
4. Save. Every time scopes change, **re-authorize (re-add)** the app (Step 9).

---

## Step 9 – Add (install) the app to your account

In Zoom terminology, apps are **added**, not installed. Make sure the app is running behind the public URL first,
so the OAuth redirect can store the token.

1. In a **browser** (not the Zoom client), open the app → **Local Test** → **Add App Now** → review the permissions → **Allow**.
   - **Admin-managed:** sign in as an **account admin**. The app is added for the whole account; other users
     don't add it. The admin's role needs the privileges for the app's scopes; if Zoom lists missing privileges,
     ask the account owner to add them to the role.
   - **User-managed:** any developer-enabled user adds it for themselves.
2. Zoom redirects to the OAuth Redirect URL (`?code=…`). The app exchanges the code and stores the token in
   `data/zoom_oauth_token.json`. The log shows `Stored Zoom OAuth token`.
   - **Admin-managed:** this is the admin's token, used to look up **any** requester's email. If that user later
     loses the admin role, lookups for other users stop working: have a permanent admin add the app.
3. Open the Zoom desktop client → **Team Chat → Apps**. **Keeper Security** should appear, and the app receives a `bot_installed` event (welcome message).
   It doesn't appear in the Zoom web client (app.zoom.us); use the desktop or mobile app.
   - Direct link to the bot chat: `https://zoom.us/launch/chat?jid=robot_<BOT_JID>`
4. Add the app again whenever the scopes change, or the stored token is lost (e.g. `data/` deleted, or a container
   recreated without a data volume).
5. **Check the email lookup** (admin-managed): have another user run `/keeper request-record …` and approve it.
   The log shows `Resolved Zoom user <id> to email: <email>`.

---

## Step 10 – Create the approvals channel and add the app

1. In the Zoom client: **Team Chat → + → Create a channel**
   - Name: `keeper-vault-approvers`
   - Type: **Private**
   - Add the approvers as members.
2. Add the bot: open the channel → **members icon** (top right) → **Integrations → Add apps** → select **Keeper Security** → choose the access level → **Add**.
3. Get the **Channel ID**:
   - Copy the channel link (`https://<host>/launch/chat/v2/<base64>`); the base64 part decodes to `{"sid":"<channel JID>"}`, **or**
   - Zoom web portal → **Account Management → Team Chat Management → Channels** (or `https://zoom.us/account/imchannel`) → open the channel and copy its ID, **or**
   - From any event payload the bot receives in that channel (`toJid`).
4. Build the **Channel JID**: `<CHANNEL_ID>@conference.xmpp.zoom.us`

> This is the **default / fallback** approvals channel. EPM (PEDM) and SSO device approvals always go here. Multi-channel approver channels (one per Keeper team) are created the same way; that feature is excluded from the current SOW milestone.

---

## Step 11 – Collect credentials

Store these in a password manager until you run the setup command (Step 13). Never commit them to source control.

| Value | Where to find it |
|---|---|
| **Account ID** | Not needed in the config: the app uses the `accountId` Zoom sends with every event. Only needed for the manual curl test in 12.2 (take it from any event payload). |
| **Client ID** | Basic Information → App Credentials |
| **Client Secret** | Basic Information → App Credentials |
| **Bot JID** | Features → Surface → Team Chat Subscription |
| **Secret Token** | Features → Access |
| **Approvals Channel JID** | Step 10 |
| **Public endpoint URL** | Step 3 |
| **Cloudflare tunnel token** (if used) | Cloudflare Zero Trust |

---

## Step 12 – Verify the setup (smoke tests)

### 12.1 Request a chatbot token

```bash
curl -s -X POST "https://zoom.us/oauth/token?grant_type=client_credentials" \
  -H "Authorization: Basic $(printf '%s:%s' "$ZOOM_CLIENT_ID" "$ZOOM_CLIENT_SECRET" | base64)"
```

Expected: `{"access_token":"…","token_type":"bearer","expires_in":3600,"scope":"imchat:bot", …}`
Tokens expire after 1 hour. Request a new one; there's no refresh flow.

### 12.2 Send a test message to the approvals channel

```bash
curl -s -X POST "https://api.zoom.us/v2/im/chat/messages" \
  -H "Authorization: Bearer $ZOOM_BOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "robot_jid":  "'"$ZOOM_BOT_JID"'",
        "to_jid":     "'"$APPROVALS_CHANNEL_JID"'",
        "account_id": "'"$ZOOM_ACCOUNT_ID"'",
        "content": {
          "head": { "text": "Keeper Security" },
          "body": [ { "type": "message", "text": "Test message from the Keeper Zoom app setup." } ]
        }
      }'
```

Expected: the response includes `message_id`, and the message appears in the channel.

### 12.3 Slash command and webhook

1. With the webhook server running behind the public URL, type `/keeper help` in any chat.
2. The server should receive a `bot_notification` event with `cmd: "help"` and a valid `x-zm-signature` header.

Signature check (what the server does):

```
message   = "v0:" + <x-zm-request-timestamp header> + ":" + <raw request body>
signature = "v0=" + HMAC_SHA256_hex(SECRET_TOKEN, message)
valid if signature == <x-zm-signature header>
```

---

## Step 13 – Deploy with Commander (`zoom-app-setup`)

1. Log in to Commander as the Keeper service account:
   ```
   keeper shell
   My Vault> login serviceuser@company.com
   ```
2. Run:
   ```
   My Vault> zoom-app-setup
   ```
   - **Phase 1 – Commander Service Mode**: shared folder *Commander Service Mode - Zoom Chat App*, the Commander
     config record, a KSM app and client device (base64 KSM config). Service Mode writes `service_url` and
     `api_key` to the Commander record when it starts.
   - **Phase 2 – Zoom app configuration** prompts: Client ID, Client Secret, Bot JID, Secret Token, Approvals
     Channel JID, the public HTTPS endpoint URL (e.g. `https://xyz.ngrok.app/zoom/webhook`), four chat command IDs, and
     optional EPM and SSO Cloud Device Approval (enable + polling interval). They are saved to the
     **"Commander Service Mode Zoom Chat App Config"** vault record, never to plaintext files.
   - **Chat command IDs:** press Enter to keep the defaults (`1`–`4`). The Zoom app has one slash command (`/keeper`)
     with sub-commands and doesn't read these fields.
   - **Service Mode tunnel (ngrok / Cloudflare / Tailscale):** answer **No**. These expose Commander Service Mode; the
     public URL Zoom needs is for the Zoom app on port 3000 (Step 3).
3. Quit Commander and remove the local config to avoid device-token conflicts:
   ```
   My Vault> quit
   $ rm ~/.keeper/config.json
   ```
4. Start the generated `docker-compose.yml` from its directory:
   ```bash
   docker compose up -d
   docker compose logs -f zoom-app
   ```
   Generated layout:
   ```yaml
   services:
     commander-zoom:
       container_name: keeper-service-zoom
       image: keeper/commander:latest
       # service-create ... -ur <COMMANDER_RECORD_UID>
     zoom-app:
       container_name: keeper-zoom-app
       image: keeper/zoom-app:latest
       ports: ["3000:3000"]
       environment:
         KSM_CONFIG: <KSM_CONFIG_BASE64_VALUE>
         COMMANDER_RECORD: <COMMANDER_RECORD_UID>
         ZOOM_RECORD: <ZOOM_CONFIG_RECORD_UID>
       depends_on:
         commander-zoom:
           condition: service_healthy
       restart: unless-stopped
   ```
   The app reads its configuration from the two records through KSM. On startup the log shows
   `Loaded configuration from KSM records`.
5. Go back to the Zoom app (Step 7) and confirm the **Bot Endpoint URL** validates against the live URL.
6. Test in Zoom: `/keeper request-record "prod db" Need to run migration` → the card appears in the approvals channel → approve → the requester gets a DM.

---

## Optional – Create the app from a manifest

Zoom supports creating and updating a General App from a JSON manifest. Use it to skip most of Steps 5–8.

1. Marketplace → **Developer → Develop → Build from an app manifest**.
2. Download the **manifest template** from that screen (always use the latest template; old ones fail validation).
3. Fill in the Keeper values (see below), upload → **Create**.
4. Then complete the parts that differ per customer: endpoint URLs, the Secret Token copy, scopes review, and **Add App** (Step 9).

The two manifests differ only in `oauth_information.usage` and `scopes`. Other features stay disabled, as in the template.

**Admin-managed** (recommended; verified on a live app):

```json
{
  "oauth_information": {
    "usage": "ADMIN_MANAGEMENT",
    "development_redirect_uri": "https://<public-host>/zoom/oauth/callback",
    "oauth_allow_list": ["https://<public-host>/zoom/oauth/callback", "https://<public-host>"],
    "scopes": [
      { "scope": "imchat:bot", "optional": false },
      { "scope": "user:read:user:admin", "optional": false }
    ]
  },
  "features": {
    "products": ["ZOOM_CHAT"],
    "team_chat_subscription": {
      "enable": true,
      "slash_command": {
        "command": "keeper",
        "command_hints": [
          { "usage_hint": "request-record", "description": "Request access to a record: \"Record UID or description\" justification" },
          { "usage_hint": "request-folder", "description": "Request access to a folder: \"Folder UID or description\" justification" },
          { "usage_hint": "one-time-share", "description": "Request a one-time share link: \"Record UID or description\" justification" },
          { "usage_hint": "create-secret",  "description": "Create a new secret in a shared folder" },
          { "usage_hint": "help",           "description": "Show available commands" }
        ],
        "enable_mention": false,
        "development_message_url": "https://<public-host>/zoom/webhook",
        "production_message_url":  "https://<public-host>/zoom/webhook",
        "sender_type": "zoom",
        "welcome_msg": { "title": "Welcome to Keeper Security", "body": "" },
        "trust_domain_list": [ { "domain": "keepersecurity.com", "unfurling": false } ]
      }
    },
    "event_subscription": { "enable": false, "events": [] }
  }
}
```

**User-managed** (single-user testing). The `features` section is the same as above; only `oauth_information` changes:

```json
{
  "oauth_information": {
    "usage": "USER_OPERATION",
    "development_redirect_uri": "https://<public-host>/zoom/oauth/callback",
    "oauth_allow_list": ["https://<public-host>/zoom/oauth/callback", "https://<public-host>"],
    "scopes": [
      { "scope": "imchat:userapp", "optional": false },
      { "scope": "user:read:user", "optional": false }
    ]
  }
}
```

`usage` values are taken from downloaded manifests of working apps. An older user-managed dev app also had
`team_chat:read:user_message` and an event subscription for `team_chat.channel_app_added` / `team_chat.channel_app_removed`.
The app doesn't use those events, so leave both out (`"event_subscription": { "enable": false, "events": [] }`).

To update an existing app later (e.g. a new sub-command): app → **Basic Information → Manage manifest** → download → edit → **Upload new manifest** → re-add the app if scopes changed.

---

## Troubleshooting

| Problem | Likely cause | Fix |
|---|---|---|
| No **Developer** link in Marketplace | Missing role permission | Step 1: role needs **Zoom for developers** View + Edit (or Admin) |
| Bot endpoint won't validate | Server not reachable or wrong Secret Token | Make sure the tunnel and app are up, and the `endpoint.url_validation` response uses the current Secret Token |
| `401 / invalid signature` in app logs | Secret Token regenerated or wrong | Copy the current Secret Token from Features → Access into the KSM config record and restart |
| Token request returns `invalid_client` | Wrong Client ID/Secret | Re-copy from Basic Information. Secrets stay valid for 30 days after regeneration. |
| Can't add the app to a channel | Account setting off | Step 2 (*Allow users to add apps to channels*), then re-add the app |
| *"You cannot install the app because you don't have the required permissions"* | Admin-managed app added by a user whose role lacks the privileges for its scopes (e.g. "Chat messages" for a chat message scope) | Remove scopes the app doesn't need (Step 8), or ask the account owner to add the listed privileges. Add the app from the browser (Step 9) |
| A scope can't be removed ("required") | A feature that needs it is on, e.g. the `team_chat.channel_app_added` / `…_removed` events need the chat message scope | Step 6: Event Subscription off; Step 7: only the listed Surface options |
| Bot can't post to the channel | App not added to the channel, or wrong JID | Step 10. JID must end in `@conference.xmpp.zoom.us`. |
| Slash command does nothing, no log line | Typing an old/deleted app's command, or the app isn't added to that chat | Use `/keeper …`; remove the old app from the channel |
| App shows **DELETED** in Team Chat, card buttons disabled | Welcome message Sender set to *Your app* with no title, or the app it was installed from was deleted | Step 7: set the Welcome message Sender to **Zoom** with a title, then re-add the app. Otherwise re-add the current app (Step 9) and update every value in `zoom_config.yaml` from it. |
| `Event is for bot … but zoom.bot_jid is …` warning | `bot_jid` is from another app or environment | Set `zoom.bot_jid` to the JID in the warning |
| `/users/me returned HTTP 400 … does not contain scopes:[user:read:user:admin, user:read:user]` | The app's token has no user read scope | Add `user:read:user` (user-managed) or `user:read:user:admin` (admin-managed) in Step 8, then add the app again (Step 9) so a new token is issued |
| Requester email lookup fails (`Could not resolve email`) | User-managed: the token can only read the user who added the app. Admin-managed: no stored token, or the user who added the app is no longer an admin | User-managed: add the requester's Zoom user ID (from the log) to `zoom.user_emails`. Admin-managed: an account admin adds the app again (Step 9) |
| Changes not taking effect | Scopes changed without re-authorizing | Re-add the app (Step 9) |
| App and `/keeper` show in the desktop app but not in the web browser | The Zoom web client (app.zoom.us) doesn't show chatbot apps or their slash commands. Moving the app to Production doesn't change this | Use the Zoom desktop or mobile app |

---

## References

- Zoom – Before you start (roles, app types): <https://developers.zoom.us/docs/build-flow/before-you-build/>
- Zoom – Quick start guide (General App): <https://developers.zoom.us/docs/build-flow/quick-start-guide/>
- Zoom – App manifests: <https://developers.zoom.us/docs/build-flow/manifests/>
- Zoom – Team Chat get credentials: <https://developers.zoom.us/docs/chat/get-credentials/>
- Zoom – Authorize / chatbot token: <https://developers.zoom.us/docs/chat/installation-and-authentication/>
- Zoom – Send, edit, delete messages: <https://developers.zoom.us/docs/chat/send-edit-and-delete-messages/>
- Zoom – Add app to channel: <https://developers.zoom.us/docs/chat/tutorial/add-app-to-channel/>
- Zoom – Private and beta apps: <https://developers.zoom.us/docs/distribute/sharing-private-and-beta-apps/>
- Zoom Support – Using slash commands in Zoom Chat (desktop app only): <https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0066954>
- Zoom Support – Installing a Zoom App for Zoom Chat (requirements: desktop and mobile apps)
