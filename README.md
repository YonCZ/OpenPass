# OpenPass

OpenPass is a local credential vault for coding agents. You save API tokens and passwords once, encrypted on your Mac. Your agent uses tokens to call APIs and CLIs at full access without ever seeing the value, and can show a saved password on your screen without receiving it.

It runs as one Rust binary with two jobs. `openpass` manages the vault from the terminal. `openpass mcp` exposes the vault to an agent over the Model Context Protocol, so the agent can list what is available, make HTTPS requests, run allowlisted CLIs, and run SSH commands with a stored private key on your behalf.

## Quick start

Download `openpass-v1.4.0-aarch64-apple-darwin.tar.gz` from [Releases](../../releases/latest), then:

```sh
tar -xzf openpass-v1.4.0-aarch64-apple-darwin.tar.gz
install -m 755 openpass ~/.local/bin/openpass
openpass init
```

When upgrading, run `openpass stop` and reconnect your agent to load the new binary. Existing credentials start with no approved destinations for secret rendering.

Add a stdio MCP server in your agent with command `openpass` and argument `mcp`. The agent can then save tokens with `openpass_save_from_file` and use them with `openpass_http`, `openpass_run`, or `openpass_ssh`.

The release binary is built for Apple Silicon and is not notarized. If macOS blocks the first run, clear the quarantine flag:

```sh
xattr -d com.apple.quarantine ~/.local/bin/openpass
```

On an Intel Mac, build from source with the steps below.

## How it works

- **One binary.** `openpass` is a single executable. The vault lives at `~/.openpass/vault.enc`, or wherever `--home` or `$OPENPASS_HOME` points.
- **Encrypted at rest.** The vault file is sealed with ChaCha20-Poly1305. Its master key sits in the macOS Keychain and never leaves it.
- **Local only.** A background daemon listens on a private Unix socket inside the vault directory. Nothing is exposed over the network.
- **Touch ID for changes and reveals.** Saving, editing, deleting, exporting, importing, or revealing a password triggers Touch ID or your macOS password. Using a saved credential needs no prompt, so an agent can work while you are away from the keyboard.
- **Secrets stay inside.** Agents pass a credential name; OpenPass injects the real value into the request or the child process environment and scrubs it from every response, log, and error. An SSH private key exists on disk only as a private temp file while a remote command runs, then OpenPass overwrites it and deletes the file.
- **Auto-start.** `openpass mcp` starts the daemon if it is down, so a fresh agent session never fails on a cold machine.

## Build and install

Requires macOS and Rust 1.85 or newer.

```sh
cargo build --release
mkdir -p ~/.local/bin
install -m 755 target/release/openpass ~/.local/bin/openpass
openpass init
```

`init` creates the vault and its Keychain key without a prompt. Touch ID starts being asked for on the first save.

Confirm the install:

```sh
openpass status     # daemon is stopped until an agent connects
openpass presets    # built-in service defaults
```

### Register with T3 Code

Add a stdio MCP server named `openpass`:

- Command: `openpass`
- Arguments: `mcp`

The agent then gets `openpass_list`, `openpass_presets`, `openpass_http`, `openpass_proxy_start`, `openpass_proxy_stop`, `openpass_run`, `openpass_ssh`, `openpass_ssh_upload`, `openpass_ssh_download`, `openpass_ssh_sync`, `openpass_ssh_bootstrap`, `openpass_save_from_file`, `openpass_update`, `openpass_reveal`, and `openpass_delete`.

## CLI

| Command | What it does |
| --- | --- |
| `openpass init` | Create the vault and Keychain master key. |
| `openpass status` | Show daemon state, vault path, and credential count. |
| `openpass stop` | Stop the background daemon. |
| `openpass list [--tag <tag>] [--query <text>]` | List credential metadata. Never prints secrets. |
| `openpass presets` | Show built-in service presets. |
| `openpass add <name> -d <description> [options]` | Add or update a credential. Prompts for the secret with echo off. |
| `openpass ssh <credential> <command> [--sudo] [--no-kerberos] [--timeout <secs>]` | Run a remote command over SSH (key or password auth, automatic Kerberos `kinit` refresh, optional `sudo`, ControlMaster reuse). |
| `openpass ssh-upload <credential> <local_path> <remote_path> [--render-secrets] [--mode <octal>] [--sudo]` | Upload a file over SSH (optionally rendering `{{cred:Name}}` placeholders and installing with `sudo`). |
| `openpass ssh-download <credential> <remote_path> <local_path> [--sudo] [--overwrite]` | Download a remote file over SSH (optionally reading as root with `sudo`). |
| `openpass ssh-sync <credential> <upload\|download> <local_dir> <remote_dir> [--exclude <pat>...] [--sudo]` | Synchronize a whole directory tree over SSH via compressed tar streaming (up to 100 MiB). |
| `openpass ssh-bootstrap <name> -d <desc> --host <host> --user <user> [--password-cred <name>] [--kerberos-principal <p>]` | Generate a vault-managed ed25519 keypair, install its public key over password SSH, pin the host key, and save the SSH credential. |
| `openpass proxy <credential> [--origin <url>] [--port <port>] [--idle-timeout <secs>] [--json]` | Run a local `127.0.0.1` HTTP auth proxy so local scripts/SDKs can call an API using a throwaway dummy token without seeing the real key. |
| `openpass update <name> [--new-name <name>] [-d <text>] [-u <email>] [--tag <tag>] [--cli <bin>] [--secret \| --secret-file <path>] [--sudo-password \| --clear-sudo-password] [--kinit-password \| --clear-kinit-password]` | Rename a credential, edit metadata/CLIs, rotate only the secret, or manage SSH sudo/Kerberos passwords. |
| `openpass reveal <name>` | Show a saved password to you in a native macOS window. |
| `openpass delete <name>` | Delete a credential. |
| `openpass export-backup <path>` | Write a passphrase-encrypted portable backup. |
| `openpass import-backup <path>` | Restore credentials from a backup. |

`add` options:

| Flag | Meaning |
| --- | --- |
| `-d, --description <text>` | What the credential is for. Shown to agents. |
| `-u, --username <value>` | Username or login email. Non-secret metadata. |
| `--url <url>` | Login website URL. Non-secret metadata. |
| `-p, --preset <id>` | Start from a built-in preset. |
| `--origin <url>` | Extra allowed HTTPS origin. Repeatable. |
| `--query-param KEY=TEMPLATE` | Auth query-parameter template (e.g. `key={{secret}}`). Repeatable. |
| `--tag <tag>` | Project or scope tag. Repeatable, defaults to `global`. |
| `--env-var <name>` | Env var used when running a CLI. |
| `--cli <binary>` | Allowlisted CLI for this credential. Repeatable. |
| `--extra-env KEY=VALUE` | Non-secret companion value, such as an account ID. Repeatable. |
| `--secret-file <path>` | Read the secret or SSH private key from a file. The file is never modified or deleted. |
| `--render-target <user@host:port>` | Allow this deployment secret in SSH uploads to the specified account and host. Repeat for each destination. |
| `--ssh-host <host>` | SSH host for `openpass_ssh`. Switches to the `ssh` preset. |
| `--ssh-user <user>` | SSH username. Required with `--ssh-host`. |
| `--ssh-port <port>` | SSH port. Defaults to 22. |
| `--ssh-auth <key\|password>` | SSH authentication mode: `key` (default) or `password` (via `SSH_ASKPASS`). |
| `--ssh-known-hosts <path>` | known_hosts file used to verify the host key. |
| `--ssh-host-key <line>` | Pinned known_hosts line for the host. |
| `--ssh-allowed-cmd <prefix>` | Allowed remote command prefix. Repeatable. Empty allows any command. |
| `--ssh-kerberos-principal <user@REALM>` | Enable automatic remote Kerberos (`kinit`) ticket refresh on `openpass_ssh`. |
| `--ssh-kerberos-password-cred <name>` | Existing saved login credential in OpenPass supplying the Kerberos password. |
| `--ssh-control-persist <secs>` | OpenSSH `ControlPersist` reuse duration (`0` disables multiplexing; default `300`). |
| `--sudo-password` | Prompt interactively for a remote sudo password (requires `--ssh-host`). |
| `--sudo-password-file <path>` | Read a remote sudo password from a file without deleting it (requires `--ssh-host`). |
| `--kinit-password` / `--kinit-password-file <path>` | Set a dedicated Kerberos `kinit` password on the SSH credential (requires `--ssh-host`). |

```sh
openpass add cloudflare-personal \
  -d "Personal Cloudflare account" \
  -p cloudflare \
  --extra-env CLOUDFLARE_ACCOUNT_ID=abc123
```

A plain login password, such as a Google or bank account, lives in the same vault. Leave out the preset, origin, and CLI flags:

```sh
openpass add google-personal \
  -d "Personal Google account" \
  -u me@example.com \
  --url https://accounts.google.com
```

With no origins and no allowed CLIs, an agent cannot use that entry through `openpass_http`, `openpass_run`, or `openpass_ssh`. It can still find it and show it on your screen.

`add` reads the secret from `/dev/tty` by default and refuses piped input, so a token cannot land in shell history by accident. Use `--secret-file` for a secret or private key that already lives in a file.

## SSH commands

Store a private key once, then let the agent run commands on that server:

```sh
openpass add vps-deploy \
  -d "Deploy user on the Hetzner VPS" \
  --ssh-host 185.32.162.110 \
  --ssh-user deploy \
  --ssh-port 22 \
  --ssh-host-key "185.32.162.110 ssh-ed25519 AAAAC3Nza..." \
  --secret-file ~/.ssh/id_ed25519
```

`--secret-file` reads `~/.ssh/id_ed25519` without changing or deleting it. `add` requires the flag for a key add because the terminal prompt reads a single line and a PEM key has several.

The agent calls `openpass_ssh({"credential": "vps-deploy", "command": "uptime"})`. From the terminal, run `openpass ssh vps-deploy uptime`.

To let agents run `sudo` commands on that host unattended, store a sudo password on the SSH credential (via `--sudo-password` / `--sudo-password-file` on `openpass add` or `openpass update`, or via `sudo_password_file` in `openpass_save_from_file` / `openpass_update`). Saving or updating the sudo password requires Touch ID; running `openpass_ssh({"credential": "vps-deploy", "command": "nginx -t && systemctl reload nginx", "sudo": true})` or `openpass ssh vps-deploy --sudo "nginx -t"` needs no prompt. OpenPass pipes the password directly into `sudo -S` and closes stdin before the remote command runs, so neither the command nor the agent can read it. You can also pass `one_time_sudo_file` on `openpass_ssh` for one-time root commands without saving the password.

### SSH file transfers

Use `openpass_ssh_upload` and `openpass_ssh_download` for files up to 20 MiB. Both support `sudo: true`. Setting any `--ssh-allowed-cmd` limits the credential to matching commands and disables transfers, including transfers with sudo. If you change the SSH target, the Touch ID prompt warns you when the new target will receive the saved sudo password.

API, CLI, and env-var credentials (anything with a preset, origin, CLI, query param, or env var) can be rendered with `{{cred:Name}}` onto any saved SSH server automatically. Personal login passwords and SSH/PEM private keys are excluded by default.

To opt a plain secret into rendering, pass `render_targets: ["*"]` (any saved SSH server) or exact `user@host:port` strings via `openpass_save_from_file` / `openpass_update` (or `--render-target` in the CLI). Pass `render_targets: ["none"]` to disable rendering on an API credential, or `render_targets: []` to restore defaults:

```sh
openpass update "Google OAuth Secret" --render-target '*'
openpass ssh-upload vps-deploy app.env.template ~/app/.env --render-secrets
```

OpenPass replaces `{{cred:Google OAuth Secret}}` in the template during upload (and expands leading `~/` on the remote host). SSH credentials and PEM private keys can never be rendered. Anyone with access to the remote file can read the deployed values.

Downloads use mode `0600` and refuse existing paths by default. Set `overwrite: true` or pass `--overwrite` to atomically replace a regular file. OpenPass refuses symlink destinations. SSH commands and transfers return a nonzero exit status on failure and 124 on timeout. MCP results mark failures with `isError` and include `exit_code` and `timed_out` when a remote process ran.

OpenPass writes the key to a private temp directory (mode 0700, key file 0600), runs one command, then overwrites the key, unlinks every temp file, and removes the directory. Host key checking is always strict. Pin one known_hosts line with `--ssh-host-key`, or pass your own file with `--ssh-known-hosts`, or add the host to `~/.ssh/known_hosts` first. Without a matching host key the call fails with `host_key_mismatch`.

`ssh`, `scp`, and `rsync` stay blocked in `openpass_run`. Remote commands go through `openpass_ssh` only.

## Showing a password

```sh
openpass reveal google-personal
openpass reveal vps-deploy --sudo-password
```

An agent uses `openpass_reveal({"name": "google-personal"})` (or `openpass_reveal({"name": "vps-deploy", "field": "sudo_password"})` for an SSH credential's saved sudo password). Either way OpenPass asks for Touch ID, then opens a floating macOS window on your screen:

- a Show/Hide toggle for the password,
- buttons to copy the username and the password,
- Copy Password marks the value concealed and clears the clipboard after 30 seconds unless you copy something else first,
- the window closes itself after 90 seconds.

The password is never returned to the agent. No agent, log, or transcript sees it.

## Presets

A preset fills in the allowed origin, the auth header, the env var name, and the allowlisted CLIs. Every value can be overridden. `supabase-project` and `custom` need an explicit `--origin` or `origins` argument. The `ssh` preset stores a private key for `openpass_ssh` and sets no origin, header, env var, or CLI.

| Preset | Covers | Origin | Env var | CLI |
| --- | --- | --- | --- | --- |
| `cloudflare` | Workers, Pages, DNS, R2, D1, KV | `https://api.cloudflare.com` | `CLOUDFLARE_API_TOKEN` | `wrangler` |
| `supabase-project` | Project REST, Auth, Storage, Functions | your project URL | `SUPABASE_SERVICE_ROLE_KEY` | none |
| `supabase-account` | Management API and CLI | `https://api.supabase.com` | `SUPABASE_ACCESS_TOKEN` | `supabase` |
| `github` | REST and GraphQL API | `https://api.github.com` | `GH_TOKEN` | `gh` |
| `vercel` | REST API | `https://api.vercel.com` | `VERCEL_TOKEN` | `vercel` |
| `stripe` | Stripe API | `https://api.stripe.com` | `STRIPE_API_KEY` | `stripe` |
| `openai` | OpenAI API | `https://api.openai.com` | `OPENAI_API_KEY` | none |
| `anthropic` | Anthropic API | `https://api.anthropic.com` | `ANTHROPIC_API_KEY` | none |
| `linear` | GraphQL API | `https://api.linear.app` | `LINEAR_API_KEY` | none |
| `resend` | Email API | `https://api.resend.com` | `RESEND_API_KEY` | none |
| `fly` | Machines API | `https://api.machines.dev` | `FLY_API_TOKEN` | `flyctl`, `fly` |
| `figma` | Figma REST API | `https://api.figma.com` | `FIGMA_TOKEN` | none |
| `pixabay` | Pixabay API (`?key={{secret}}`) | `https://pixabay.com` | `PIXABAY_API_KEY` | none |
| `unsplash` | Unsplash API | `https://api.unsplash.com` | `UNSPLASH_ACCESS_KEY` | none |
| `hetzner` | Hetzner Cloud API & CLI | `https://api.hetzner.cloud` | `HCLOUD_TOKEN` | `hcloud` |
| `slack` | Slack Web API | `https://slack.com` | `SLACK_BOT_TOKEN` | none |
| `discord` | Discord Bot API | `https://discord.com` | `DISCORD_BOT_TOKEN` | none |
| `postmark` | Postmark Email API | `https://api.postmarkapp.com` | `POSTMARK_SERVER_TOKEN` | none |
| `sentry` | Sentry API & CLI | `https://sentry.io` | `SENTRY_AUTH_TOKEN` | `sentry-cli` |
| `ssh` | Private key for `openpass_ssh*` | none | none | none |
| `custom` | Any HTTPS API or CLI | required | none | optional |

## Using it from T3 Code

When a task needs a credential, the agent calls `openpass_list` first. If the credential is there, it calls `openpass_http`, `openpass_run`, or `openpass_ssh` with the name and gets on with the work.

If it is missing, or you ask the agent to save a token, the agent offers two choices:

**Save to the vault.** The agent calls `request_secret` with `delivery: "file"`, a `label` and `reason` (both required), and fields for `name`, `description`, the optional `username`, and `secret`. Names can be human-readable, such as `Acme Gmail` or `Personal Google`. You type the values into a private T3 card. The agent then calls `openpass_save_from_file` with `name_file`, `description_file`, `secret_file`, and a preset. For a plain login password it omits the preset and passes `username_file`. OpenPass refuses to overwrite an existing credential unless `overwrite: true` is passed after you confirm Yes/No, and Touch ID clearly shows `REPLACE existing credential` when replacing one. OpenPass then encrypts the value and deletes the temp files. That credential is now reusable in every project and thread.

If the name already exists or a field fails validation, the agent can retry within two minutes using `structuredContent.retry_token` and only the corrected fields. OpenPass retains the pending values in memory and deletes the original files. Overwriting still requires explicit confirmation and `overwrite: true`.

**Use once.** The agent calls `request_secret` with `delivery: "file"` for the token only, then passes that path as `one_time_secret_file` to `openpass_http` or `openpass_run`. The file is deleted after the call. Nothing is stored.

Either way, the token never passes through the chat transcript.

To see a saved password, ask in plain words, for example "show my Google password". The agent searches with `openpass_list`, which matches name, description, username, URL, preset, tags, and origins. If several entries match, it lists them with their name, description, username, and URL, and asks which one to show. It then calls `openpass_reveal`, which asks for Touch ID and opens the window on your screen. The agent never receives the password.

## Moving to another Mac or PC

The master key is bound to this Mac's Keychain, so copy the credentials to another Mac, Linux, or Windows machine with a backup instead of the raw vault file:

```sh
openpass export-backup ~/Desktop/openpass-backup.enc
```

On the new machine, after building and running `openpass init`:

```sh
openpass import-backup ~/Desktop/openpass-backup.enc
```

The backup is encrypted with a passphrase you choose, at least 8 characters, and asks for Touch ID on both ends. Keep the passphrase somewhere other than the backup file.
