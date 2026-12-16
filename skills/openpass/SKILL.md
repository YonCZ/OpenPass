---
name: openpass
description: Use the OpenPass MCP server whenever a task needs external service credentials or API keys (Cloudflare, Supabase, GitHub, Vercel, Stripe, Fly, Figma, Pixabay, Unsplash, Hetzner, Slack, Discord, Postmark, Sentry, OpenAI, Anthropic, Linear, Resend, any custom HTTPS API or CLI), a local loopback HTTP auth proxy for Python/Node scripts, SSH access (key or password login, Kerberos kinit auto-refresh for HPC clusters, sudo, single-file upload/download with secret templating, whole-directory tar sync, or one-shot SSH key bootstrap), when the user asks to save, store, rotate, or use a token or password, when the user asks to rename a credential or edit its metadata, or when the user asks to find or see one of their own passwords. Covers openpass_list, openpass_presets, openpass_http, openpass_proxy_start, openpass_proxy_stop, openpass_run, openpass_ssh, openpass_ssh_upload, openpass_ssh_download, openpass_ssh_sync, openpass_ssh_bootstrap, openpass_save_from_file, openpass_update, openpass_reveal, and the request_secret save-vs-use-once flow.
---

# OpenPass

OpenPass is the user's local encrypted vault and secret proxy. You get full use of a credential without ever seeing its value. Secrets are injected inside OpenPass and scrubbed from all output.

## Hard rules

- Never ask the user to paste a token into chat, a `.env` file, or a command line.
- Call `openpass_list` before asking for any credential. It may already be saved.
- Never open a secret temp file with `read_file`, `cat`, or any other reader. Only pass its path to an OpenPass tool.
- Never print, echo, or log a secret, even when debugging.
- Never include a "Sign-in page" or website URL field in a login `request_secret` card — only ask for Name, Description, Email/username, and Password.
- Never overwrite or delete an existing credential without first asking the user a clear Yes/No confirmation question naming the exact entry (and email/username if present).
- Use `openpass_http` for HTTPS, `openpass_run` for allowlisted CLIs, and `openpass_ssh` for remote commands with a saved SSH private key. Do not hand-roll requests or shells around a secret.
- Never write a private key to a file yourself. `openpass_ssh` materializes it inside OpenPass for one command and deletes it afterwards.
- Never try to read a password yourself. Use `openpass_reveal`, which puts it on the user's screen only.

## 1. Check what exists

```
openpass_list()
```

Optional filters: `tag` (project scope, `global` entries always included) and `query` (substring over name, description, username, url, preset, tags, origins).

Each entry gives a `name`, `description`, `username`, `url`, `tags`, `origins`, `allowed_clis`, `env_var`, `ssh`, and `has_sudo_password`. No secret values are returned.

Also useful before saving:

```
openpass_presets()
```

## 2. Use a saved credential

### HTTPS API

```
openpass_http({
  "credential": "cloudflare-personal",
  "url_or_path": "/client/v4/zones",
  "method": "GET"
})
```

- `url_or_path` is a path relative to one of the credential's allowed origins, or a full `https://` URL on an allowed origin.
- `method`: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, or `HEAD`. Defaults to `GET`.
- `headers`: extra non-auth headers such as `Content-Type`.
- `body`: UTF-8 request body.
- Auth is added from the stored header template. Redirects are refused.

### Local loopback HTTP auth proxy (for Python/Node eval or distillation scripts)

When a local script or SDK (such as an OpenAI/Anthropic client or evaluation harness) needs to call an API credential directly without reading plaintext keys from disk:

```
openpass_proxy_start({
  "credential": "einfra-llm",
  "idle_timeout_secs": 1800
})
```

- Binds strictly to `127.0.0.1` and returns `{ proxy_id, base_url, token, origin, idle_timeout_secs }`.
- Pass `base_url` and the throwaway `token` to the local script (e.g. `OPENAI_BASE_URL=<base_url>/v1 OPENAI_API_KEY=<token> python3 script.py`).
- OpenPass verifies the throwaway token, injects the real credential headers/query params only to the allowed HTTPS origin, refuses redirects, and scrubs all responses.
- Call `openpass_proxy_stop({"proxy_id": "..."})` when finished (or let `idle_timeout_secs` stop it automatically).

### Allowlisted CLI

```
openpass_run({
  "credential": "cloudflare-personal",
  "binary": "wrangler",
  "args": ["deploy"],
  "cwd": "/Users/me/project",
  "timeout_secs": 120
})
```

- `binary` must be in that credential's `allowed_clis`. Otherwise the call fails with `cli_not_allowed`.
- Pass `credentials: ["cred-a", "cred-b"]` instead of `credential` to inject multiple vault secrets into one CLI call (every listed credential must allow `binary` and use distinct `env_var` names).
- The secret arrives in the credential's `env_var`, plus any saved `extra_env` values.
- `timeout_secs` is 1 to 300.
- Shells and general-purpose interpreters are blocked from env injection, so `sh`, `bash`, `curl`, `cat`, `node`, and `python` cannot be used as `binary`.
- Output is scrubbed. Report `exit_code` and quote stdout/stderr as needed.

A login password has no origins and no allowed CLIs, so all three calls fail for it. Use `openpass_reveal` instead.

### SSH commands (key or password auth, Kerberos auto-refresh, sudo, ControlMaster)

```
openpass_ssh({
  "credential": "vps-deploy",
  "command": "docker ps",
  "timeout_secs": 30
})
```

For root commands on a host with `has_sudo_password: true`:

```
openpass_ssh({
  "credential": "vps-deploy",
  "command": "nginx -t && systemctl reload nginx",
  "sudo": true,
  "timeout_secs": 30
})
```

- The credential needs an `ssh` config: `host`, `user`, and optional `port`, `auth` (`"key"` default, or `"password"` via `SSH_ASKPASS`), `known_hosts`, `host_key`, `allowed_commands`, `kerberos`, and `control_persist_secs` (default `300`, `0` disables ControlMaster reuse).
- **Password SSH:** You can promote an existing saved login password (such as `einfra cz`) into a host-pinned SSH password credential via `openpass_update({"name": "einfra cz", "ssh": {"host": "skirit.metacentrum.cz", "user": "yoncz", "auth": "password"}})` (Touch ID approves the exact host once). Or better yet, use `openpass_ssh_bootstrap` below to mint a vault-managed ed25519 key automatically.
- **Kerberos (`kinit`) auto-refresh for HPC clusters:** Set `ssh.kerberos`: `{"principal": "yoncz@META", "password_credential": "einfra cz", "renewable": "7d"}` (or store a dedicated `kinit_password_file` on the SSH entry). Every `openpass_ssh` call (and `openpass ssh` CLI call in background monitor scripts) exports `KRB5CCNAME`, checks `klist -s`, tries `kinit -R`, and transparently re-runs `kinit -f -r <renewable> <principal>` using the vault password if expired — so PBS `qsub`/`qstat` jobs stay authenticated indefinitely. Pass `"kerberos": false` to skip refresh for a single call.
- `command` is one remote shell command. When `allowed_commands` is set, the command must equal an entry or start with an entry followed by a space or tab.
- Set `"sudo": true` when `has_sudo_password: true` is shown in `openpass_list` (runs unattended with no Touch ID prompt). OpenPass pipes the saved sudo password directly to `sudo -S` and closes stdin before the command runs, and scrubs it from all output.
- If `has_sudo_password` is `false` and the task needs remote `sudo`, offer the user the same save-vs-use-once choice:
  - **Save to the SSH credential:** collect the sudo password via `request_secret(delivery: "file")`, then call `openpass_update({"name": "<ssh cred>", "sudo_password_file": files.secret})`.
  - **Use once:** collect via `request_secret(delivery: "file")`, then pass `"one_time_sudo_file": files.secret` to `openpass_ssh` (implies `sudo: true` and deletes the file immediately).
- `timeout_secs` is 1 to 300 and defaults to 30.
- OpenPass writes private keys to a private temp file (or serves passwords over a private Unix socket for `SSH_ASKPASS`), runs the command, then wipes and deletes everything. Host key checking is strict.
- On `host_key_mismatch`, stop and ask the user to verify the host key and add it to `~/.ssh/known_hosts`, or save `ssh.host_key` on the credential. Never suggest `StrictHostKeyChecking=no`.
- `ssh`, `scp`, and `rsync` are blocked in `openpass_run`. Use `openpass_ssh`, `openpass_ssh_upload`, `openpass_ssh_download`, `openpass_ssh_sync`, and `openpass_ssh_bootstrap` for remote work.

### One-shot SSH key bootstrap

When you have a saved login password (like `einfra cz`) or a one-time password and want clean key-based SSH access without generating keys in `~/.ssh/` or asking the user to paste `authorized_keys`:

```
openpass_ssh_bootstrap({
  "name": "metacentrum-skirit",
  "description": "MetaCentrum skirit frontend (ed25519 key + Kerberos)",
  "host": "skirit.metacentrum.cz",
  "user": "yoncz",
  "password_credential": "einfra cz",
  "kerberos": {
    "principal": "yoncz@META",
    "password_credential": "einfra cz"
  }
})
```

- OpenPass scans the host key (if not provided), shows the target + SHA256 fingerprint in one Touch ID prompt, generates a fresh ed25519 keypair inside the vault, installs its public key into `~/.ssh/authorized_keys` over password SSH, pins `host_key`, and saves the new key-based SSH credential. No private key is ever left on disk.

### SSH file upload, download, & directory sync

File and directory transfers require an SSH credential with empty `allowed_commands`. Check `openpass_list` for an unrestricted credential on the intended host. All three tools support `sudo: true`.

For whole directories (e.g. syncing a repo folder up to a cluster or pulling back run directories):

```
openpass_ssh_sync({
  "credential": "metacentrum-skirit",
  "direction": "upload",
  "local_dir": "/Users/me/project/track_d",
  "remote_dir": "~/runs/track_d",
  "excludes": [".git", "__pycache__", "*.sif"]
})
```

- Streams a gzipped tar archive over OpenPass's SSH transport (default 50 MiB limit, max 100 MiB).
- Downloads strictly reject absolute paths, `..` traversal, device nodes, and escaping symlinks before extracting.

For single files (up to 20 MiB) with optional `.env` secret templating:

API, CLI, and env-var credentials (anything with a preset, origin, CLI, query param, or env var) are automatically eligible for `{{cred:Name}}` rendering to any saved SSH server. Personal reveal-only login passwords are excluded by default, and SSH/PEM private keys can never be rendered. To opt a plain secret in, pass `render_targets: ["*"]` (any saved SSH server) or exact `user@host:port` destinations via `openpass_save_from_file` / `openpass_update` (Touch ID approves once). Pass `render_targets: ["none"]` to explicitly block rendering. Leading `~/` in `remote_path` expands to the remote user's home directory.

Use `render_secrets: true` to fill placeholders on upload. The remote file defaults to mode `0600`.

```
openpass_ssh_upload({
  "credential": "vps-deploy",
  "remote_path": "/home/servis/.env",
  "content": "APP_ENV=prod\nGOOGLE_OAUTH_CLIENT_SECRET={{cred:Google OAuth Secret}}\n",
  "render_secrets": true,
  "mode": "0600"
})
```

Downloads use mode `0600`. Choose a fresh local path or set `overwrite: true` for an intended replacement of a regular file. OpenPass refuses symlink destinations.

```
openpass_ssh_download({
  "credential": "vps-deploy",
  "remote_path": "/etc/nginx/sites-available/app",
  "local_path": "/tmp/app.nginx.conf",
  "sudo": true
})
```

Check `isError`, `exit_code` and `timed_out` before proceeding. When a remote operation times out, check the remote state before retrying.

## 3. Find or show a password

Always start with `openpass_list`, using a `query` when the user named the service or account:

```
openpass_list({"query": "google"})
```

If exactly one entry matches, reveal it:

```
openpass_reveal({"name": "google-personal"})
```

For an SSH credential's saved remote `sudo` password (instead of its SSH private key), pass `"field": "sudo_password"`:

```
openpass_reveal({"name": "vps-deploy", "field": "sudo_password"})
```

If several entries match, do not guess. List the candidates with their `name`, `description`, `username`, and `url`, then ask which one to show. Call `openpass_reveal` only after the user picks.

`openpass_reveal` asks the user for Touch ID, then opens a floating macOS window on their screen with a Show/Hide toggle and copy buttons for the username and the password. A copied password is marked concealed and the clipboard clears after 30 seconds; the window closes itself after 90 seconds. The password never comes back to you. Never ask the user to read it out or paste it into chat.

## 4. Missing credential, or the user asks to save a token or password

Offer the two choices, plainly:

1. **Save to the OpenPass vault.** Reusable in every project and thread.
2. **Use once.** This task only, nothing stored.

Do not pick for the user. Wait for the answer.

### Choice 1: save to the vault

Step one, collect the values in one private card:

```
request_secret({
  "label": "Save Cloudflare token to OpenPass",
  "reason": "Save Cloudflare API token to OpenPass",
  "delivery": "file",
  "fields": [
    {"name": "name", "label": "Credential name", "placeholder": "Acme Cloudflare", "secret": false},
    {"name": "description", "label": "Description", "placeholder": "Personal Cloudflare account - full Workers, Pages, DNS access", "secret": false},
    {"name": "secret", "label": "API token", "secret": true}
  ]
})
```

`label` and `reason` are both required in every `request_secret` call.

This returns `files` keyed by field name: `files.name`, `files.description`, `files.secret`. For a login password, add one non-secret field, `username`, so the entry is easy to find and identify later.

Step two, save:

```
openpass_save_from_file({
  "name_file": files.name,
  "description_file": files.description,
  "secret_file": files.secret,
  "preset": "cloudflare"
})
```

- Always pass a `preset` when one matches, so origins, auth headers, env var, and CLIs are correct. Check `openpass_presets`.
- For `supabase-project` or `custom`, add `origins`, e.g. `["https://abcdefg.supabase.co"]`.
- `username_file` carries the optional login metadata from the card. A plain `username` argument works the same way. A legacy `url` / `url_file` is still accepted for older entries.
- Override with `headers`, `env_var`, `allowed_clis`, `tags`, or `extra_env` only when the preset does not fit.
- For an SSH key, pass `"preset": "ssh"` with an `ssh` object (and optional `sudo_password_file` to enable unattended `sudo: true`):

  ```
  openpass_save_from_file({
    "name_file": files.name,
    "description_file": files.description,
    "secret_file": files.secret,
    "sudo_password_file": files.sudo_password,
    "preset": "ssh",
    "ssh": {
      "host": "185.32.162.110",
      "user": "deploy",
      "port": 22,
      "host_key": "185.32.162.110 ssh-ed25519 AAAAC3Nza...",
      "allowed_commands": ["uptime", "docker ps"]
    }
  })
  ```

  The secret file must hold the private key in PEM format (`-----BEGIN ... PRIVATE KEY-----`). An `ssh` object, `sudo_password_file`, or `clear_sudo_password: true` are also accepted by `openpass_update` without re-entering the key.
- `extra_env` holds non-secret companions such as `CLOUDFLARE_ACCOUNT_ID` or `SUPABASE_URL`.
- The user confirms with Touch ID. OpenPass encrypts the secret and deletes every temp file, including on failure.
- **Overwrite protection & retry tokens:** `openpass_save_from_file` refuses to replace an existing credential with the same name unless `"overwrite": true` is passed. Before replacing an existing entry, ALWAYS ask the user a clear Yes/No question naming the exact entry (and email/username if present): *"An entry named `'X'` (`user@example.com`) already exists. Are you sure you want to replace its password with a new one? (Yes / No)"*. On duplicate names or validation errors, use `structuredContent.retry_token` within two minutes. Send only the token and changed fields. Never resend deleted file paths. Set `overwrite: true` only after confirmation.
- **Query-param APIs & multiline JSON:** Pass `"query_params": {"key": "{{secret}}"}` (or use `"preset": "pixabay"`) for query-string API keys. Multiline JSON secrets (e.g. GCP service account keys) are stored intact without needing to be flattened.

For a plain login password, such as a Google or bank account, leave out `preset`, `origins`, `allowed_clis`, and `env_var`:

```
request_secret({
  "label": "Save Google password to OpenPass",
  "reason": "Store the personal Google account password",
  "delivery": "file",
  "fields": [
    {"name": "name", "label": "Credential name", "placeholder": "Acme Gmail", "secret": false},
    {"name": "description", "label": "Description", "placeholder": "Personal Google account", "secret": false},
    {"name": "username", "label": "Email or username", "placeholder": "me@example.com", "secret": false},
    {"name": "secret", "label": "Password", "secret": true}
  ]
})
```

```
openpass_save_from_file({
  "name_file": files.name,
  "description_file": files.description,
  "username_file": files.username,
  "secret_file": files.secret
})
```

Such an entry has no origins and no allowed CLIs, so `openpass_http` and `openpass_run` cannot use it. It exists for `openpass_reveal`. Login passwords and API tokens share one vault; there is no separate category.

If `name`, `description`, or `username` are already known, pass them directly instead of the file paths. `secret_file` is always required.

### Choice 2: use once

```
request_secret({
  "label": "One-time Cloudflare API token",
  "reason": "Cloudflare API token for this task only",
  "delivery": "file",
  "fields": [
    {"name": "secret", "label": "API token", "secret": true}
  ]
})
```

Then pass `files.secret` as `one_time_secret_file`. The file is deleted immediately after the call.

HTTPS, with a preset:

```
openpass_http({
  "one_time_secret_file": files.secret,
  "preset": "cloudflare",
  "url_or_path": "/client/v4/zones"
})
```

HTTPS, custom origin:

```
openpass_http({
  "one_time_secret_file": files.secret,
  "origin": "https://api.example.com",
  "auth_headers": {"Authorization": "Bearer {{secret}}"},
  "url_or_path": "/v1/things"
})
```

CLI, with a preset:

```
openpass_run({
  "one_time_secret_file": files.secret,
  "preset": "cloudflare",
  "extra_env": {"CLOUDFLARE_ACCOUNT_ID": "abc123"},
  "binary": "wrangler",
  "args": ["whoami"]
})
```

One-time mode needs an `origin` or a preset that supplies one, and an `env_var` or a preset that supplies one. A one-time secret is consumed by the first call, so request a fresh one for each use.

## 5. Rename, edit metadata, or rotate a password

`openpass_update` renames an entry, edits metadata/SSH/Kerberos/CLIs, OR rotates just the password/secret via `secret_file` without re-entering metadata. It asks for Touch ID.

```
openpass_update({
  "name": "Cloudlare Full Access Token",
  "new_name": "Cloudflare Full Access Token",
  "description": "Personal Cloudflare account - full access",
  "username": "me@example.com",
  "tags": ["personal", "infra"],
  "extra_env": {"CLOUDFLARE_ACCOUNT_ID": "abc123"}
})
```

To update ONLY the password on an existing entry (e.g. when the user says "change my einfra password in OpenPass"):
1. Confirm Yes/No naming the exact entry (and username if present).
2. Request ONLY the new password via a single-field `request_secret(delivery: "file", fields: [{"name": "secret", "label": "New password", "secret": true}])`.
3. Call `openpass_update({"name": "einfra cz", "secret_file": files.secret})`. All existing metadata (`description`, `username`, `tags`, `ssh`, `origins`, `allowed_clis`) stays intact.

- `name` is the current exact name. Pass at least one of `new_name`, `description`, `username`, `tags`, `extra_env`, `allowed_clis`, `render_targets`, `ssh`, `clear_ssh`, `secret_file`, `sudo_password_file`, `clear_sudo_password`, `kinit_password_file`, or `clear_kinit_password`.
- `new_name` renames the entry and keeps its secret (and automatically updates any Kerberos `password_credential` links pointing to it). It fails with `already_exists` rather than overwrite another entry.
- `description`, `username`, `tags`, `extra_env`, and `allowed_clis` replace the stored values. An empty `username` clears it. Empty `tags` fall back to `global`.
- `ssh` replaces the stored SSH config (host and user required; supports `auth: "password"` on an existing login password entry and `kerberos` auto-refresh). Pass `clear_ssh: true` to detach SSH.
- `sudo_password_file` / `kinit_password_file` set or replace companion SSH passwords without re-entering the primary secret; `clear_sudo_password: true` / `clear_kinit_password: true` remove them.
- Origins and auth headers are not editable here; to change those, save the credential again with `openpass_save_from_file`.

## 6. Deleting

```
openpass_delete({"name": "cloudflare-personal"})
```

Always ask the user a clear Yes/No confirmation question naming the exact entry (and email/username if present) before calling `openpass_delete`. Never delete an existing entry just to add a different account. It prompts Touch ID.

## Writing style for these flows

Say what you are about to do in one short line, then call the tool. After a save, confirm the name and what it can reach. After a use, report the result, not the secret. After a reveal, say the window is open on the user's screen and leave the value alone.
