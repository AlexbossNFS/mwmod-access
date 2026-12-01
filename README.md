# mwmod-access

Access list for MW-Mod. A GitHub Action (no server) runs every 10 minutes:

- reads who has the **mod early access** role on the Discord server;
- reads the launch lines the mod posts to the log channel;
- applies the **one-device rule**: a second device is on probation. If the old device
  stops launching the game, it was a PC change and the new device takes over
  (after `SWITCH_IDLE_DAYS`, default 7). If both devices launch the game, the second
  device is banned for that account;
- writes `allow.json` (signed; the mod downloads it) and `state.enc` (encrypted history);
- posts first launches, new devices, PC changes and bans to the log channel and keeps
  a pinned **stats** message up to date.

## Setup (once)
1. Settings → Secrets and variables → Actions → New repository secret:
   - `BOT_TOKEN` – Discord Developer Portal → your app → **Bot** → Reset Token.
   - `ACCESS_SALT` – the salt built into the mod (hashes of accounts/devices).
   - `SIGN_KEY` – the private signing key (PEM). The mod holds only the public key.
2. Developer Portal → **Bot** → turn on **Server Members Intent** and **Message Content Intent**.
3. The bot must be on the server and, in the log channel, have: View Channel,
   Send Messages, Read Message History, Manage Messages (to pin the stats).
4. Actions tab → **mwmod-access** → Run workflow. `allow.json` appears in the repo.

## Owner controls (`overrides.json`)
- `allow_devices`: `["<account>:<device>"]` – unban / allow a 2nd device for good.
- `block_accounts`: `["<account>"]` – no access even with the role.
- `reset_accounts`: `["<account>"]` – forget the account's devices (applied once).

`allow.json` holds only salted hashes; nothing personal is stored in clear in this repo.
