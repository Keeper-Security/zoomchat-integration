# Keeper Zoom Team Chat App

Keeper Security chatbot for Zoom Team Chat.
This version implements **`/keeper request-record`**, **`/keeper request-folder`**, **`/keeper one-time-share`**,
**`/keeper create-secret`**, **`/keeper help`**, **PEDM approval cards** and **Cloud SSO device approval cards**,
as an **admin-managed** Zoom app. The remaining SOW command,
`request-pamworkflow`, replies "not available yet"; unknown sub-commands show help.

Configuration (Zoom credentials, Commander Service Mode URL and API key) comes from **Keeper Secrets Manager**
records created by Commander's `zoom-app-setup` (Docker / production), or from a **YAML file** for local
development. KSM values take precedence over the file.

To create and add the Zoom app itself, see [integrationsetup.md](integrationsetup.md).

---

## What the commands do

```
/keeper request-record <Record UID>           <justification>
/keeper request-record "<record description>" <justification>
/keeper request-folder <Folder UID>           <justification>
/keeper request-folder "<folder description>" <justification>
/keeper one-time-share <Record UID>           <justification>
/keeper one-time-share "<record description>" <justification>
```

Leave out the UID / description or the justification and the bot sends a form card to your 1:1 chat with it,
pre-filled with what you typed. *Submit Request* posts the request; *Cancel* closes the form.

`one-time-share` supports Classic records only (PAM and Nested Share Folder records are
rejected and left out of search results). The approver picks *View Only* or *Can Edit* and how long the
link is valid (5 minutes, 10 minutes, 30 minutes, 1 hour, 4 hours, 8 hours, 24 hours,
7 days, 30 days) without "No Expiration", defaulting to 5 minutes. Approve runs `one-time-share create [--editable] <uid> -e <duration>`
and DMs the link with a security notice to the requester. The link is never posted to the channel or
stored in `data/approvals.json`.

`/keeper create-secret` uses two form cards in the user's 1:1 chat with the bot:
1. Pick one of the shared folders the user can **add records to** (`share-report -f -tu`: their own or a team's
   *Can Manage Records* / *Can Manage Users & Records*, or NSF *Content Manager* and above) from a dropdown, with a
   *Find shared folder* search box; *Next* loads the subfolders. View-only folders aren't offered.
2. Choose where to save it (optional subfolder dropdown of one-line paths, with a *Find folder* box; `tree -s -v`),
   then fill in Title (required), Login, Password, Website Address and Notes.
   With **Auto-generate password** checked, Keeper generates the password (`password=$GEN`); unchecked, a blank Password creates the record without one (checked with a typed password keeps the form open with a warning). A typed password passes through Zoom, and the card says so.
3. `record-add` (Classic) or `nsf-record-add` (Nested Share Folder) creates the record. The user sees the new
   record UID, and a notice (user, title, UID, folder; no secrets) is posted to the approvals channel.
   Card values come from the client, so before each step the folder is checked again against Commander: the shared
   folder must still be writable, a Classic subfolder must be inside it (`get <uid> --format=json`), and a Nested Share
   subfolder needs its own write access. Website Address must be `http://` or `https://`. A record the enterprise role
   policy refuses (record type, password rules) keeps the form open with the reason and the password cleared.

Nothing is stored on the server for this flow, and submitted values are never logged.

`request-folder` works like `request-record` (below) with these differences:

| | Record | Folder |
|---|---|---|
| Search | `search -c r` | `search -c s,d` (Classic shared folders and Nested Share Folders) |
| Classic permissions | View Only … Change Owner (Can Share, Edit & Share, Change Owner are permanent) | No User Permissions, Can Manage Users, Can Manage Records, Can Manage Records and Users (Manage Users and Manage All are permanent) |
| Nested Share Folder | NSF roles incl. Transfer Ownership (`nsf-share-record`) | NSF roles without Transfer Ownership (`nsf-share-folder`) |
| PAM rotate-on-expire | PAM User records | Shared folders with eligible PAM User records (`list-sf <uid> --roe-eligible`) |
| Grant | Revoke, then `share-record` (owner check first) | `share-folder -a grant -o/-p … -f` |
| Vault link in the DM | `#detail/<uid>` | `#shared_folder/<uid>` |

1. **Requester** runs the command in any chat or in the bot's 1:1 chat.
   - Input is validated and sanitized (length limits, `@all` and
     shell-character stripping, quoted descriptions).
   - **UID:** the record is looked up in Commander (`search <uid>`). Unknown UIDs and folder UIDs are rejected.
   - The requester gets a private confirmation as a DM from the bot.
2. An **approval card** is posted to the approvals channel. With multi-channel approvers enabled (excluded
   from the current SOW milestone), it goes
   to the channel of the requester's Keeper team instead.
   - **UID request:** record details, a *Permission Level* dropdown, *Grant Access For* (duration),
     and **Approve** / **Deny** buttons.
   - **Description request:** **Search Records** / **Re-Sync Vault** / **Deny**. *Search* runs `search -c r "<description>"` against Commander's
     vault cache; *Re-Sync Vault* runs `sync-down` first, for records created or shared since the last sync (create-secret has the same button),
     and lists up to 20 results (with the real total shown) in a dropdown (Classic / NSF badge, title, UID) in a Zoom form card.
     A *Search records* box above it starts with the requester's description; the approver can edit it and search again;
     *Use Selected Record* submits the choice (`chat_message.submit`), and *Change Record* goes back to the list. After a record is picked, the permission and
     duration controls appear.
   - **Create New Record** (record requests by description only): from the results
     or "no results", the approver fills a form on the card: *Permission model* (Nested Share Folder record
     by default, or Classic record), Title (pre-filled with the search), Login (required), Password (blank = none; check **Auto-generate password** to generate one),
     Website Address, Notes, and *Self-destruct* (Classic only). There is no folder choice:
     `record-add` / `nsf-record-add` runs without `--folder`. The card then shows the new record selected,
     ready to approve. A self-destruct record is shared View Only for the self-destruct duration.
   - **Nested Share Folder records** get the NSF roles (Viewer … Transfer Ownership) and are shared with
     `nsf-share-record`. **Classic records** use `share-record` flags.
   - **PAM User records** don't offer *No Expiration*, and get a *PAM credential rotation* dropdown
     (`--rotate-on-expiration`).
3. **Approver** clicks **Approve**:
   - Self-approval is blocked. The requester also can't change the dropdowns or run Search on their own request.
   - `sync-down` runs, then a record-owner check, then revoke and re-grant with the chosen permission and
     `--expire-in`. Can Share, Edit & Share, Change Owner and NSF Transfer Ownership are always permanent.
   - The card changes to *Approved* and the requester gets a DM with a vault link and the expiry time.
   - **Invitation sent** (requester has no Keeper account): the card and the DM explain the next steps.
   - **Owner / failure:** the card is closed with the reason.
   - **Permission conflict, PAM rotation not configured, Commander 401/403:** the request stays open with
     a warning on the card, so it can be fixed and approved again.
4. **Deny** closes the card and sends the requester a DM.

Every outcome is written to the audit log. Each approval is one line, e.g.
`Approval APR-…: Granted record access (UID: …) for user a@x.com, approved by b@x.com, with View Only permission for
1 hour, having auto-rotate enabled.` Log messages are kept to one line (line breaks and control characters in user
text become spaces).

Text from users and from the vault (justifications, search terms, record titles, notes, folder names) is shown on
cards with `:` and `/` removed and a zero-width space after each `.`, so it can't become a link. Words starting with
`-` are removed from search terms and command input, and `record-add` values are passed as `--title=…`, so they can't
become Commander options.

### PEDM (Keeper Endpoint Privilege Manager) approvals

With `pedm.enabled: true` the app polls Commander every `pedm.polling_interval_in_sec` (default 120):
`epm sync-down`, then `epm approval list --type pending --format=json`.

1. Each request without a card gets a **Privilege Elevation Approval Request** card in the approvals channel
   (`zoom.approvals_channel_jid`; multi-channel routing does not apply): user, request ID, type, expiry, created,
   agent UID, command details (CommandLine: executable, path, command; PrivilegeElevation: executable, path,
   full path) with description and justification, and **Approve** / **Deny**.
2. A click runs `epm approval action --approve|--deny <uid>`. The buttons are replaced with *Approved by* /
   *Denied by*, *Already processed (approved/denied elsewhere)* when Commander no longer has the request, or
   *Approval/Denial failed* with the error. A second click on the same card gets a DM that it was already processed.
3. There is no self-approval check and no requester DM: the requester is an endpoint account, not a Zoom user,
   and the PEDM agent shows them the outcome.

Cards are stored in `data/pedm_approvals.json`, so a restart doesn't post them again. A card is removed
7 days after it was resolved or Commander stopped listing it (record and folder requests in
`data/approvals.json` are kept 30 days). A failed poll doesn't
stop polling: the wait doubles after each failure in a row (at most 30 minutes) and goes back to the
interval after a good poll. Cards are sent as the user who added the app (`GET /v2/users/me` with the
stored OAuth token gives the account ID and user JID), because no Zoom event triggers them.

### Cloud SSO device approvals

With `device_approval.enabled: true` the app polls `device-approve --reload --format=json` every
`device_approval.polling_interval_in_sec` (default 120; when PEDM polling is on too, the first device poll comes half an
interval after the first PEDM poll, so their Commander commands don't queue up together) and works like the PEDM cards above
(same storage in `data/device_approvals.json`, clean-up, back-off and outcomes):

1. Each device waiting for admin approval gets a **Cloud SSO Device Approval Request** card: user email,
   device ID, name, type, client version, IP address, location (when Commander has it) and request time (UTC),
   with **Approve Device** / **Deny Device**.
2. A click runs `device-approve --reload --approve|--deny <device ID>`, then lists the pending devices again to confirm
   the device is gone. Commander skips a device it can't approve (for example, the user's encryption key isn't
   available to the enterprise) without an error, so a device that is still waiting is shown as *Approval failed*
   with the reason instead of *Approved*.
3. *Already processed* is shown when Commander reports "There are no pending devices" or "No matching devices
   found". With nothing pending, `device-approve` only logs a line, which Service Mode reports as
   `Invalid JSON response`; the app reads that as "no devices", and any other error as a failed poll.
4. A device keeps its device ID when it asks again (for example after a denial). A listed device whose request
   time differs from its stored card gets a new card.

### Implementation notes

| Area | How it works |
|---|---|
| Events | HTTPS webhook `POST /zoom/webhook`, verified with the Secret Token (`x-zm-signature`, 5-minute replay window) and acknowledged immediately; work runs on a thread pool |
| Request state | Zoom sends only the clicked value, so requests and approver choices are stored in `data/approvals.json` ([src/approval_store.py](src/approval_store.py)) and survive restarts |
| Search results | Form card in the channel: editable search box + dropdown of results + submit button (`chat_message.submit` event); Zoom dropdowns can't be filtered by typing |
| Missing input | `request-record` / `request-folder` / `one-time-share` without a UID / description or justification open a form card in the user's 1:1 chat (chatbots can't open modals). Submit runs the same checks as the command; errors such as *Record Not Found* are shown on the form, keeping what was typed. `/keeper` alone shows help |
| Commander down | Before `request-record`, `request-folder`, `one-time-share` and `create-secret` (and on the request form's *Submit*), the app checks that Commander Service Mode answers. If it can't be reached (e.g. its container is stopped), the user gets *Keeper service unavailable* and nothing is posted to the approvals channel. `help` still works |
| User email | Email in the event (if any), `zoom.user_emails`, `GET /v2/users/me`, then `GET /v2/users/{id}` with the OAuth token stored at `/zoom/oauth/callback` when the app is added. The account admin's token reads any user in the account (`user:read:user:admin`) |
| Private replies | DM from the bot |
| Times | Expiry times in the requester's DMs (access granted, one-time share link) use the requester's Zoom profile timezone. Everything else, including channel cards, uses the server timezone (UTC in Docker unless `TZ` is set on the container, e.g. `TZ: Asia/Kolkata`) |
| UID requests for NSF records | Use the NSF roles and `nsf-share-record` |
| PEDM / device approval | [src/background/approval_poller.py](src/background/approval_poller.py) is the shared poller; [pedm_poller.py](src/background/pedm_poller.py) and [device_poller.py](src/background/device_poller.py) list the requests; [src/handlers/polled_approvals.py](src/handlers/polled_approvals.py) handles Approve / Deny |

---

## Project layout

```
run_zoom.py                     entry point
zoom_config.example.yaml        configuration template (copy to zoom_config.yaml)
src/
  app.py                        Flask webhook server, signature check, event routing
  config.py                     config loader (YAML file, then KSM records) and validation
  ksm_utils.py                  reads the zoom-app-setup KSM records
  zoom_client.py                Zoom API: chatbot token, send/edit message, user email, OAuth
  keeper_client.py              Commander Service Mode: search, get, share-record, nsf-share-record, ...
  approval_store.py             persisted approval requests
  views.py                      Zoom message cards (approval card, DMs)
  commands/router.py            /keeper sub-command routing and help
  commands/request_access.py    request-record / request-folder validation and card posting
  handlers/approvals.py         Approve / Deny buttons and dropdown selections
  handlers/search.py            Search Records / Search Folders button
  handlers/create_record.py     approver Create New Record form on the approval card
  handlers/polled_approvals.py  Approve / Deny on poller cards (PEDM, device approval)
  handlers/pedm_approvals.py    PEDM Approve / Deny buttons
  handlers/device_approvals.py  Cloud SSO Approve Device / Deny Device buttons
  background/approval_poller.py shared poller: posting, storage, clean-up, back-off
  background/pedm_poller.py     polls Commander for pending PEDM requests
  background/device_poller.py   polls Commander for devices waiting for approval
  models.py, utils.py, logger.py, commander_errors.py
tests/                          end-to-end tests through the webhook with fake Zoom and Commander
```

---

## Setup

### 1. Zoom app

Follow [integrationsetup.md](integrationsetup.md), with these values:

| Setting | Value |
|---|---|
| Features → Surface → Team Chat → **Slash Command** | `keeper` in production (one app per tenant). A dev app can use another name, e.g. `keeperdemo`; the server ignores the command name. |
| **Bot Endpoint URL** | `https://<public-host>/zoom/webhook` |
| Event Subscription | **Off** (all events, including form submits, go to the Bot Endpoint URL) |
| **OAuth Redirect URL** | `https://<public-host>/zoom/oauth/callback` |
| App management | **Admin-managed** |
| App status | **Development**, permanently: added with **Local Test → Add App Now**, never submitted for review or published |
| Zoom client | Desktop or mobile app. The web client (app.zoom.us) doesn't show chatbot apps or their slash commands |
| Scopes | `imchat:bot`, `user:read:user:admin`. No chat message scopes |

After the app is running behind the public URL, add (or re-add) the app from the browser (**Local test → Add app**).
Zoom redirects to `/zoom/oauth/callback`, which stores the token in `data/zoom_oauth_token.json`, and the token
is refreshed automatically.

An account admin adds the app once for the whole account. Their token resolves the email of **any** requester.
If that user loses the admin role, add the app again as a permanent admin.

Add the app to the approvals channel and use the channel's JID for `zoom.approvals_channel_jid`. A channel
link `https://<host>/launch/chat/v2/<base64>` decodes to `{"sid":"<channel JID>"}`.

After creating a new app, update all of `client_id`, `client_secret`, `bot_jid` and
`secret_token` in `zoom_config.yaml`, restart, and add the new app so its token replaces the old one.

**A user's Zoom email must match their Keeper email.**

### 2. Commander Service Mode

Run Service Mode as the Keeper service account. The command allowlist
must include:

```
search, get, share-record, nsf-share-record, share-folder, nsf-share-folder, list-sf, one-time-share, share-report, tree, record-add, nsf-record-add, sync-down, server, list-team, epm, device-approve
```

`epm` is needed only for PEDM approvals (`pedm.enabled: true`) and `device-approve` only for Cloud SSO
device approvals (`device_approval.enabled: true`).

### 3. Configuration

**Docker / production (KSM):** run `zoom-app-setup` in Commander (see Step 13 of
[integrationsetup.md](integrationsetup.md)). It stores the configuration in two vault records and writes a
`docker-compose.yml` that passes the app `KSM_CONFIG`, `COMMANDER_RECORD` and `ZOOM_RECORD`. No config file is used.

| Record | Fields read by the app |
|---|---|
| `COMMANDER_RECORD` (default title *Commander Service Mode Docker Config*) | `service_url`, `api_key` (written by Service Mode) |
| `ZOOM_RECORD` (default title *Commander Service Mode Zoom Chat App Config*) | `zoom_client_id`, `zoom_client_secret`, `zoom_bot_jid`, `zoom_secret_token`, `zoom_approvals_channel_jid`, `zoom_public_endpoint_url` (the OAuth Redirect URL is `https://<same host>/zoom/oauth/callback`); optional `pedm_enabled`, `pedm_polling_interval`, `device_approval_enabled`, `device_approval_polling_interval` |

The KSM config and record UIDs (or titles) are read from the Docker secret files `/run/secrets/ksm-config`,
`/run/secrets/commander-record` and `/run/secrets/zoom-record`, then from the environment variables. A JSON object
in a record's notes, keyed by the field names, overrides the fields.

**Local development (YAML):**

```bash
cp zoom_config.example.yaml zoom_config.yaml
chmod 600 zoom_config.yaml
# fill in zoom.* and keeper.*
```

The config file is found in this order: `$ZOOM_CONFIG_PATH`, `./zoom_config.yaml`, `./config/zoom_config.yaml`,
`~/.keeper/zoom_config.yaml`. Settings that are not in the KSM records (`zoom.user_emails`,
`multichannel_approver`, `approvals`, `server`, `storage`) come from this file when it is present.

### 4. Run

**Local (development):**

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python run_zoom.py                 # listens on :3000
ngrok http 3000 --domain=<your-static-domain>.ngrok.app
```

**Docker:**

```bash
# edit the commander-zoom placeholders in docker-compose.yml first
export CLOUDFLARE_TUNNEL_TOKEN=...           # or remove the cloudflared service
docker compose up -d --build
docker logs -f keeper-zoom-app
```

**Logs:** stdout (Docker keeps it) and `logs/keeper_zoom.log`, rotated by size: at `LOG_MAX_BYTES`
(default 10 MB) the file moves to `keeper_zoom.log.1` and so on, keeping `LOG_BACKUP_COUNT` files (default 5).
`LOG_LEVEL` sets the level (default `DEBUG`; use `INFO` in production).

**Rate limits:** Commander Service Mode allows 60 requests a minute, 600 an hour and 6000 a day per client by
default, and every command is one submit plus a few result polls. On HTTP 429 the app waits (`Retry-After`, at most
10 s) and retries a submit up to twice; an approval that still can't run stays open with the reason, and the PEDM /
device pollers back off. If you run both pollers with short intervals, raise the limit with `KEEPER_RATE_LIMIT`
(e.g. `120/minute`) on the Commander Service Mode container. Zoom API 429s are retried once.

`keeper.service_url` inside Docker: `http://commander-zoom:8900/api/v2` (`localhost` is rewritten to this
automatically).

### 5. Test

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Then in Zoom: `/keeper request-record "prod db" Need to run migration` → the card appears in the approvals
channel → Search Records → select a record → Approve → the requester gets a DM.
