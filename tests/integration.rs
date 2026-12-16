use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use openpass::auth::{FileKeyStore, StaticAuthenticator};
use openpass::broker::{Broker, CliProxyRequest, SaveFromFilesRequest, SshExecRequest};
use openpass::daemon::{DaemonClient, RpcRequest, RpcResponse, run_daemon, socket_path};
use openpass::error::OpenPassError;
use openpass::http::{apply_query_params, resolve_and_check_url};
use openpass::mcp::McpServer;
use openpass::presets::{
    find_preset, normalize_origin, validate_cli_name, validate_credential_name,
};
use openpass::reveal::NoopRevealer;
use openpass::scrub::scrub_text;
use openpass::ssh::{
    SshDownloadInput, SshExecInput, SshUploadInput, execute_credential_ssh_download_with_bin,
    execute_credential_ssh_upload_with_bin, execute_credential_ssh_with_bin,
};
use openpass::vault::{CredentialEntry, SaveCredentialInput, SshConfig, VaultManager};
use serde_json::json;
use tempfile::TempDir;
use zeroize::Zeroizing;

fn make_vault(dir: &Path, allow_auth: bool) -> VaultManager {
    let ks = Box::new(FileKeyStore::new(dir.join("test-master.key")));
    let auth = Box::new(StaticAuthenticator { allow: allow_auth });
    VaultManager::new(dir.to_path_buf(), ks, auth).expect("vault init")
}

fn write_secret_file(dir: &Path, name: &str, content: &str, mode: u32) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn vault_encrypts_at_rest_rotates_backups_and_detects_tampering() {
    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    let secret_val = "cf_super_secret_token_987654321";
    let summary = vault
        .save_credential(SaveCredentialInput {
            name: "cloudflare-personal".into(),
            description: "Personal Cloudflare account (Workers, Pages, DNS)".into(),
            username: None,
            url: None,
            preset: Some("cloudflare".into()),
            tags: vec!["global".into()],
            origins: vec![],
            headers: None,
            query_params: None,
            render_targets: vec![],
            env_var: None,
            extra_env: BTreeMap::from([("CLOUDFLARE_ACCOUNT_ID".into(), "acc_123".into())]),
            allowed_clis: None,
            ssh: None,
            sudo_password: None,
            kinit_password: None,
            secret: Zeroizing::new(secret_val.into()),
            overwrite: false,
        })
        .expect("save cloudflare");

    assert_eq!(summary.name, "cloudflare-personal");
    assert_eq!(summary.origins, vec!["https://api.cloudflare.com"]);
    assert_eq!(summary.allowed_clis, vec!["wrangler"]);
    assert_eq!(summary.env_var.as_deref(), Some("CLOUDFLARE_API_TOKEN"));

    // Raw ciphertext on disk must NOT contain the plaintext secret
    let on_disk = fs::read(vault.vault_path()).unwrap();
    assert!(
        !on_disk
            .windows(secret_val.len())
            .any(|w| w == secret_val.as_bytes()),
        "secret leaked in plaintext on disk!"
    );

    // Second save should create backup .bak.1
    vault
        .save_credential(SaveCredentialInput {
            name: "supabase-app".into(),
            description: "Main Supabase project".into(),
            username: None,
            url: None,
            preset: Some("supabase-project".into()),
            tags: vec!["myapp".into()],
            origins: vec!["https://abcd1234.supabase.co".into()],
            headers: None,
            query_params: None,
            render_targets: vec![],
            env_var: None,
            extra_env: BTreeMap::new(),
            allowed_clis: None,
            ssh: None,
            sudo_password: None,
            kinit_password: None,
            secret: Zeroizing::new("sbp_secret_key_xyz".into()),
            overwrite: false,
        })
        .expect("save supabase");

    assert!(vault.backups_dir().join("vault.enc.bak.1").exists());
    assert_eq!(vault.list(None, None).unwrap().len(), 2);
    assert_eq!(vault.list(Some("myapp"), None).unwrap().len(), 2); // myapp + global
    assert_eq!(vault.list(None, Some("cloudflare")).unwrap().len(), 1);

    // Tampering a byte in vault.enc must fail decryption
    let mut tampered = fs::read(vault.vault_path()).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    fs::write(vault.vault_path(), tampered).unwrap();
    assert!(vault.load().is_err());
}

#[test]
fn portable_backup_roundtrip_and_wrong_passphrase_rejected() {
    let tmp1 = TempDir::new().unwrap();
    let tmp2 = TempDir::new().unwrap();
    let vault1 = make_vault(tmp1.path(), true);
    let vault2 = make_vault(tmp2.path(), true);

    vault1
        .save_credential(SaveCredentialInput {
            name: "github-main".into(),
            description: "Main GitHub token".into(),
            username: None,
            url: None,
            preset: Some("github".into()),
            tags: vec!["global".into()],
            origins: vec![],
            headers: None,
            query_params: None,
            render_targets: vec![],
            env_var: None,
            extra_env: BTreeMap::new(),
            allowed_clis: None,
            ssh: None,
            sudo_password: None,
            kinit_password: None,
            secret: Zeroizing::new("ghp_1234567890abcdef".into()),
            overwrite: false,
        })
        .unwrap();

    let backup_path = tmp1.path().join("export.opb");
    vault1
        .export_backup(&backup_path, "correct-horse-battery-staple")
        .unwrap();

    // Wrong passphrase fails
    assert!(
        vault2
            .import_backup(&backup_path, "wrong-passphrase")
            .is_err()
    );

    // Correct passphrase imports into brand new vault with different master key
    let count = vault2
        .import_backup(&backup_path, "correct-horse-battery-staple")
        .unwrap();
    assert_eq!(count, 1);
    let items = vault2.list(None, None).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "github-main");
}

#[test]
fn owner_auth_gates_mutations_but_not_reads() {
    let tmp = TempDir::new().unwrap();
    // Initialize with allowed auth, then open with denied auth
    let vault_ok = make_vault(tmp.path(), true);
    vault_ok
        .save_credential(SaveCredentialInput {
            name: "cf".into(),
            description: "Cloudflare".into(),
            username: None,
            url: None,
            preset: Some("cloudflare".into()),
            tags: vec![],
            origins: vec![],
            headers: None,
            query_params: None,
            render_targets: vec![],
            env_var: None,
            extra_env: BTreeMap::new(),
            allowed_clis: None,
            ssh: None,
            sudo_password: None,
            kinit_password: None,
            secret: Zeroizing::new("cf_secret_value".into()),
            overwrite: false,
        })
        .unwrap();

    let vault_denied = make_vault(tmp.path(), false);
    // Reading/listing works automatically with zero prompts
    assert_eq!(vault_denied.list(None, None).unwrap().len(), 1);
    // Mutations are rejected when owner denies auth
    assert!(vault_denied.delete_credential("cf").is_err());
    assert!(
        vault_denied
            .save_credential(SaveCredentialInput {
                name: "evil".into(),
                description: "attempt".into(),
                username: None,
                url: None,
                preset: Some("cloudflare".into()),
                tags: vec![],
                origins: vec![],
                headers: None,
                query_params: None,
                render_targets: vec![],
                env_var: None,
                extra_env: BTreeMap::new(),
                allowed_clis: None,
                ssh: None,
                sudo_password: None,
                kinit_password: None,
                secret: Zeroizing::new("tok_1234".into()),
                overwrite: false,
            })
            .is_err()
    );
}

#[test]
fn save_from_files_cleans_up_on_success_failure_and_unsafe_mode() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();

    // 1. Happy path: name_file, description_file, secret_file all deleted after save
    let broker = Broker::new(make_vault(tmp.path(), true));
    let nf = write_secret_file(files_dir.path(), "name", "cloudflare-main\n", 0o600);
    let df = write_secret_file(files_dir.path(), "desc", "All Cloudflare projects\n", 0o600);
    let sf = write_secret_file(files_dir.path(), "secret", "cf_tok_live_9999\n", 0o600);

    let saved = broker
        .save_from_files(SaveFromFilesRequest {
            name: None,
            name_file: Some(nf.to_string_lossy().into()),
            description: None,
            description_file: Some(df.to_string_lossy().into()),
            username: None,
            username_file: None,
            url: None,
            url_file: None,
            secret_file: Some(sf.to_string_lossy().into()),
            retry_token: None,
            preset: Some("cloudflare".into()),
            tags: None,
            origins: None,
            headers: None,
            query_params: None,
            render_targets: None,
            env_var: None,
            extra_env: None,
            allowed_clis: None,
            ssh: None,
            sudo_password_file: None,
            kinit_password_file: None,
            overwrite: false,
        })
        .expect("save from files");
    assert_eq!(saved.name, "cloudflare-main");
    assert_eq!(saved.description, "All Cloudflare projects");
    assert!(!nf.exists(), "name_file must be deleted");
    assert!(!df.exists(), "description_file must be deleted");
    assert!(!sf.exists(), "secret_file must be deleted");

    // 2. Denied Touch ID still deletes the secret file!
    let broker_denied = Broker::new(make_vault(tmp.path(), false));
    let sf2 = write_secret_file(files_dir.path(), "secret2", "cf_tok_denied", 0o400);
    let err = broker_denied.save_from_files(SaveFromFilesRequest {
        name: Some("denied-cred".into()),
        name_file: None,
        description: Some("should fail auth".into()),
        description_file: None,
        username: None,
        username_file: None,
        url: None,
        url_file: None,
        secret_file: Some(sf2.to_string_lossy().into()),
        retry_token: None,
        preset: Some("cloudflare".into()),
        tags: None,
        origins: None,
        headers: None,
        query_params: None,
        render_targets: None,
        env_var: None,
        extra_env: None,
        allowed_clis: None,
        ssh: None,
        sudo_password_file: None,
        kinit_password_file: None,
        overwrite: false,
    });
    assert!(err.is_err());
    assert!(
        !sf2.exists(),
        "secret_file must be deleted even on auth denial"
    );

    // 3. World-readable 0644 file is rejected AND still cleaned up
    let sf3 = write_secret_file(files_dir.path(), "secret3", "cf_tok_unsafe", 0o644);
    let err3 = broker.save_from_files(SaveFromFilesRequest {
        name: Some("unsafe-cred".into()),
        name_file: None,
        description: Some("bad perms".into()),
        description_file: None,
        username: None,
        username_file: None,
        url: None,
        url_file: None,
        secret_file: Some(sf3.to_string_lossy().into()),
        retry_token: None,
        preset: Some("cloudflare".into()),
        tags: None,
        origins: None,
        headers: None,
        query_params: None,
        render_targets: None,
        env_var: None,
        extra_env: None,
        allowed_clis: None,
        ssh: None,
        sudo_password_file: None,
        kinit_password_file: None,
        overwrite: false,
    });
    assert!(err3.is_err());
    assert!(!sf3.exists(), "unsafe secret file must still be deleted");
}

#[test]
fn origin_and_cli_validation_block_exfiltration_tricks() {
    assert_eq!(
        normalize_origin("https://API.Cloudflare.com/").unwrap(),
        "https://api.cloudflare.com"
    );
    assert!(normalize_origin("http://api.cloudflare.com").is_err());
    assert!(normalize_origin("https://localhost").is_err());
    assert!(normalize_origin("https://127.0.0.1").is_err());
    assert!(normalize_origin("https://api.cloudflare.com/path").is_err());
    assert!(normalize_origin("https://user:pass@api.cloudflare.com").is_err());

    let allowed = vec!["https://api.cloudflare.com".to_string()];
    assert_eq!(
        resolve_and_check_url(&allowed, "/client/v4/zones").unwrap(),
        "https://api.cloudflare.com/client/v4/zones"
    );
    assert!(resolve_and_check_url(&allowed, "https://evil.com/steal").is_err());
    assert!(resolve_and_check_url(&allowed, "//evil.com/steal").is_err());
    assert!(resolve_and_check_url(&allowed, "https://api.cloudflare.com@evil.com/x").is_err());

    // Forbidden shells / secret-dumpers must never be allowlisted
    for bad in [
        "sh", "bash", "zsh", "env", "printenv", "python3", "node", "curl", "/bin/sh",
    ] {
        assert!(validate_cli_name(bad).is_err(), "{bad} must be blocked");
    }
    for good in ["wrangler", "supabase", "gh", "vercel", "stripe", "flyctl"] {
        assert!(validate_cli_name(good).is_ok(), "{good} should be allowed");
    }
}

#[test]
fn credential_names_allow_human_readable_spaces() {
    assert_eq!(
        validate_credential_name("  Acme   Gmail \n").unwrap(),
        "Acme Gmail"
    );
    assert_eq!(
        validate_credential_name("cloudflare-personal").unwrap(),
        "cloudflare-personal"
    );
    assert!(validate_credential_name("").is_err());
    assert!(validate_credential_name("   ").is_err());
    assert!(validate_credential_name("bad\0name").is_err());
    assert!(validate_credential_name("bad\x1bname").is_err());
    assert!(validate_credential_name(&"a".repeat(129)).is_err());
}

#[test]
fn mcp_server_full_lifecycle_never_exposes_secrets() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let broker = Broker::new(make_vault(tmp.path(), true));
    let mut mcp = McpServer::new(broker);

    // 1. initialize
    let init_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "clientInfo": { "name": "t3-code", "version": "1.0" }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-06-18");
    assert!(
        init_resp["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("openpass_list")
    );

    // 2. tools/list has no get_secret tool
    let tools_resp = mcp
        .handle_line(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string())
        .unwrap();
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"openpass_list"));
    assert!(names.contains(&"openpass_http"));
    assert!(names.contains(&"openpass_run"));
    assert!(names.contains(&"openpass_ssh"));
    assert!(names.contains(&"openpass_save_from_file"));
    assert!(!names.iter().any(|n| n.contains("get")));

    // 3. Save from files via MCP
    let secret_str = "cf_mcp_never_reveal_this_token";
    let nf = write_secret_file(files_dir.path(), "n", "cf-prod", 0o600);
    let df = write_secret_file(files_dir.path(), "d", "Production Cloudflare", 0o600);
    let sf = write_secret_file(files_dir.path(), "s", secret_str, 0o600);

    let save_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "openpass_save_from_file",
                    "arguments": {
                        "name_file": nf.to_string_lossy(),
                        "description_file": df.to_string_lossy(),
                        "secret_file": sf.to_string_lossy(),
                        "preset": "cloudflare"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(save_resp["result"]["isError"], false);
    assert!(!save_resp.to_string().contains(secret_str));
    assert!(!sf.exists());

    // 4. List via MCP returns name + description, never secret
    let list_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "openpass_list", "arguments": {} }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(list_resp["result"]["isError"], false);
    let list_json = list_resp.to_string();
    assert!(list_json.contains("cf-prod"));
    assert!(list_json.contains("Production Cloudflare"));
    assert!(!list_json.contains(secret_str));

    // 5. Blocked CLI via MCP returns tool error
    let cli_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "openpass_run",
                    "arguments": {
                        "credential": "cf-prod",
                        "binary": "env",
                        "args": []
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(cli_resp["result"]["isError"], true);

    // 6. Delete via MCP
    let del_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "openpass_delete", "arguments": { "name": "cf-prod" } }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(del_resp["result"]["isError"], false);
}

#[test]
fn unix_socket_daemon_roundtrip_and_cli_runner_works() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().to_path_buf();
    let broker = Arc::new(Broker::new(make_vault(&home, true)));

    let daemon_home = home.clone();
    let daemon_broker = Arc::clone(&broker);
    let handle = std::thread::spawn(move || {
        run_daemon(&daemon_home, daemon_broker).expect("daemon run");
    });

    let client = DaemonClient::new(home.clone());
    // Wait until socket comes up
    let mut ready = false;
    for _ in 0..50 {
        if matches!(
            client.call_if_running(&RpcRequest::Ping),
            Ok(RpcResponse::Pong)
        ) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready, "daemon failed to bind socket");

    // Socket permissions must be owner-only 0600
    let meta = fs::metadata(socket_path(&home)).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // Save a credential allowing harmless `uname` CLI and run it over Unix RPC
    let sf = write_secret_file(tmp.path(), "tok", "secret_for_uname_9999", 0o600);
    let resp = client
        .call_if_running(&RpcRequest::SaveFromFiles(Box::new(SaveFromFilesRequest {
            name: Some("test-cli".into()),
            name_file: None,
            description: Some("CLI test".into()),
            description_file: None,
            username: None,
            username_file: None,
            url: None,
            url_file: None,
            secret_file: Some(sf.to_string_lossy().into()),
            retry_token: None,
            preset: None,
            tags: None,
            origins: None,
            headers: None,
            query_params: None,
            render_targets: None,
            env_var: Some("TEST_TOKEN".into()),
            extra_env: None,
            allowed_clis: Some(vec!["uname".into()]),
            ssh: None,
            sudo_password_file: None,
            kinit_password_file: None,
            overwrite: false,
        })))
        .unwrap();
    assert!(matches!(resp, RpcResponse::Saved(_)));

    let run_resp = client
        .call_if_running(&RpcRequest::RunCli(CliProxyRequest {
            credential: Some("test-cli".into()),
            credentials: vec![],
            one_time_secret_file: None,
            env_var: None,
            preset: None,
            extra_env: BTreeMap::new(),
            binary: "uname".into(),
            args: vec!["-s".into()],
            cwd: None,
            timeout_secs: Some(10),
        }))
        .unwrap();
    match run_resp {
        RpcResponse::Cli(out) => {
            assert_eq!(out.exit_code, 0);
            assert!(!out.stdout.trim().is_empty());
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // SSH execution is wired over RPC; a credential without an ssh config is
    // refused with ssh_not_allowed before any ssh process starts.
    let ssh_resp = client
        .call_if_running(&RpcRequest::Ssh(SshExecRequest {
            credential: "test-cli".into(),
            command: "uptime".into(),
            sudo: false,
            one_time_sudo_file: None,
            kerberos: None,
            timeout_secs: Some(5),
        }))
        .unwrap();
    match ssh_resp {
        RpcResponse::Error { code, .. } => assert_eq!(code, "ssh_not_allowed"),
        other => panic!("unexpected ssh response: {other:?}"),
    }

    // Verify Status, Presets, and List serialize cleanly over Unix RPC
    assert!(matches!(
        client.call_if_running(&RpcRequest::Status).unwrap(),
        RpcResponse::Status(_)
    ));
    match client.call_if_running(&RpcRequest::Presets).unwrap() {
        RpcResponse::Presets(p) => assert!(p.iter().any(|x| x.id == "cloudflare")),
        other => panic!("unexpected presets response: {other:?}"),
    }
    match client
        .call_if_running(&RpcRequest::List {
            tag: None,
            query: None,
        })
        .unwrap()
    {
        RpcResponse::List(items) => assert_eq!(items.len(), 1),
        other => panic!("unexpected list response: {other:?}"),
    }

    let mut mcp = McpServer::new(client.clone());
    let retry_file = write_secret_file(tmp.path(), "retry", "dummy-value", 0o600);
    let send = |mcp: &mut McpServer<DaemonClient>, id, arguments: serde_json::Value| {
        mcp.handle_line(
            &json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": "openpass_save_from_file", "arguments": arguments}
            })
            .to_string(),
        )
        .unwrap()
    };
    let failed = send(
        &mut mcp,
        1,
        json!({
            "name":"new", "description":"", "secret_file":retry_file, "tags":["project"]
        }),
    );
    assert_eq!(
        failed["result"]["structuredContent"]["error"],
        "invalid_argument"
    );
    let retry_token = failed["result"]["structuredContent"]["retry_token"]
        .as_str()
        .unwrap();
    let saved = send(
        &mut mcp,
        2,
        json!({"retry_token":retry_token, "description":"Fixed"}),
    );
    assert_eq!(
        saved["result"]["structuredContent"]["credential"]["tags"],
        json!(["project"])
    );
    assert!(!saved.to_string().contains("dummy-value"));

    // Shutdown cleanly
    let stop = client.call_if_running(&RpcRequest::Shutdown).unwrap();
    assert!(matches!(stop, RpcResponse::Stopping));
    handle.join().unwrap();
    assert!(!socket_path(&home).exists());

    // Sanity check scrubber directly
    let scrubbed = scrub_text(
        b"token=secret_for_uname_9999",
        &["secret_for_uname_9999"],
        1024,
    );
    assert_eq!(scrubbed, "token=[REDACTED]");
}

#[test]
fn plain_login_password_reveals_locally_without_agent_visibility_or_use() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();

    let broker = Broker::with_revealer(make_vault(tmp.path(), true), Box::new(NoopRevealer));
    let mut mcp = McpServer::new(broker);

    let pw = "my_super_private_google_pw_123!";
    let nf = write_secret_file(files_dir.path(), "n", "google-personal", 0o600);
    let df = write_secret_file(files_dir.path(), "d", "Personal Google account", 0o600);
    let uf = write_secret_file(files_dir.path(), "u", "me@example.com", 0o600);
    let urlf = write_secret_file(
        files_dir.path(),
        "url",
        "https://accounts.google.com",
        0o600,
    );
    let sf = write_secret_file(files_dir.path(), "s", pw, 0o600);

    // Save plain login password (no preset, no origins, no CLIs)
    let save_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "openpass_save_from_file",
                    "arguments": {
                        "name_file": nf.to_string_lossy(),
                        "description_file": df.to_string_lossy(),
                        "username_file": uf.to_string_lossy(),
                        "url_file": urlf.to_string_lossy(),
                        "secret_file": sf.to_string_lossy()
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(save_resp["result"]["isError"], false);
    assert!(!save_resp.to_string().contains(pw));
    assert!(!uf.exists() && !urlf.exists() && !sf.exists());

    // Search by email finds it without leaking password
    let list_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "openpass_list", "arguments": { "query": "example" } }
            })
            .to_string(),
        )
        .unwrap();
    let list_str = list_resp.to_string();
    assert!(list_str.contains("google-personal"));
    assert!(list_str.contains("me@example.com"));
    assert!(!list_str.contains(pw));

    // Agent CANNOT use it via HTTP or CLI
    let http_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "openpass_http",
                    "arguments": {
                        "credential": "google-personal",
                        "url_or_path": "https://accounts.google.com"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(http_resp["result"]["isError"], true);

    let cli_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "openpass_run",
                    "arguments": { "credential": "google-personal", "binary": "gh", "args": [] }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(cli_resp["result"]["isError"], true);

    // Reveal succeeds after Touch ID and NEVER returns the password to the agent
    let reveal_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "openpass_reveal",
                    "arguments": { "name": "google-personal" }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(reveal_resp["result"]["isError"], false);
    assert_eq!(
        reveal_resp["result"]["structuredContent"]["shown_to_user"],
        true
    );
    assert!(!reveal_resp.to_string().contains(pw));

    // Reveal is blocked when Touch ID is denied
    let broker_denied =
        Broker::with_revealer(make_vault(tmp.path(), false), Box::new(NoopRevealer));
    let mut mcp_denied = McpServer::new(broker_denied);
    let denied_resp = mcp_denied
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "openpass_reveal",
                    "arguments": { "name": "google-personal" }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(denied_resp["result"]["isError"], true);
    assert!(!denied_resp.to_string().contains(pw));
}

#[test]
fn human_readable_name_with_spaces_saves_lists_and_reveals() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();

    let broker = Broker::with_revealer(make_vault(tmp.path(), true), Box::new(NoopRevealer));
    let mut mcp = McpServer::new(broker);

    let pw = "acme_gmail_private_pw_456!";
    let nf = write_secret_file(files_dir.path(), "n", "Acme Gmail\n", 0o600);
    let df = write_secret_file(files_dir.path(), "d", "Acme Google account\n", 0o600);
    let uf = write_secret_file(files_dir.path(), "u", "me@example.com\n", 0o600);
    let sf = write_secret_file(files_dir.path(), "s", pw, 0o600);

    let save_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "openpass_save_from_file",
                    "arguments": {
                        "name_file": nf.to_string_lossy(),
                        "description_file": df.to_string_lossy(),
                        "username_file": uf.to_string_lossy(),
                        "secret_file": sf.to_string_lossy()
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(save_resp["result"]["isError"], false);
    assert_eq!(
        save_resp["result"]["structuredContent"]["credential"]["name"],
        "Acme Gmail"
    );
    assert!(!save_resp.to_string().contains(pw));
    assert!(!nf.exists() && !df.exists() && !uf.exists() && !sf.exists());

    let list_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "openpass_list", "arguments": { "query": "acme gmail" } }
            })
            .to_string(),
        )
        .unwrap();
    let list_str = list_resp.to_string();
    assert!(list_str.contains("Acme Gmail"));
    assert!(list_str.contains("me@example.com"));
    assert!(!list_str.contains(pw));

    let reveal_resp = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "openpass_reveal",
                    "arguments": { "name": "Acme Gmail" }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(reveal_resp["result"]["isError"], false);
    assert_eq!(
        reveal_resp["result"]["structuredContent"]["shown_to_user"],
        true
    );
    assert_eq!(
        reveal_resp["result"]["structuredContent"]["name"],
        "Acme Gmail"
    );
    assert!(!reveal_resp.to_string().contains(pw));
}

#[test]
fn overwrite_protection_blocks_accidental_replace_until_confirmed() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let broker = Broker::with_revealer(make_vault(tmp.path(), true), Box::new(NoopRevealer));
    let mut mcp = McpServer::new(broker);

    let sf1 = write_secret_file(files_dir.path(), "pw1", "original_password_111\n", 0o600);
    let save1 = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "openpass_save_from_file",
                    "arguments": {
                        "name": "Acme Gmail",
                        "description": "Acme work email",
                        "username": "me@example.com",
                        "secret_file": sf1.to_string_lossy()
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(save1["result"]["isError"], false);

    // Attempting to save under the same name without overwrite: true must fail
    let sf2 = write_secret_file(files_dir.path(), "pw2", "accidental_new_pw_222\n", 0o600);
    let blocked = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "openpass_save_from_file",
                    "arguments": {
                        "name": "Acme Gmail",
                        "description": "Accidentally replacing",
                        "username": "other@example.com",
                        "secret_file": sf2.to_string_lossy()
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(blocked["result"]["isError"], true);
    assert_eq!(
        blocked["result"]["structuredContent"]["error"],
        "already_exists"
    );
    assert!(!sf2.exists(), "temp secret file must still be deleted");

    // Original metadata must be untouched
    let listed = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "openpass_list", "arguments": {} }
            })
            .to_string(),
        )
        .unwrap();
    let creds = listed["result"]["structuredContent"]["credentials"]
        .as_array()
        .unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0]["username"], "me@example.com");
    assert_eq!(creds[0]["description"], "Acme work email");

    // Retrying with overwrite: true after user confirms Yes succeeds
    let sf3 = write_secret_file(files_dir.path(), "pw3", "confirmed_new_pw_333\n", 0o600);
    let replaced = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "openpass_save_from_file",
                    "arguments": {
                        "name": "Acme Gmail",
                        "description": "Updated Acme email",
                        "username": "me@example.com",
                        "secret_file": sf3.to_string_lossy(),
                        "overwrite": true
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(replaced["result"]["isError"], false);
    assert_eq!(
        replaced["result"]["structuredContent"]["credential"]["description"],
        "Updated Acme email"
    );
    assert!(!sf3.exists());
}

#[test]
fn update_renames_and_edits_metadata_without_exposing_secret() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();

    let broker = Broker::with_revealer(make_vault(tmp.path(), true), Box::new(NoopRevealer));
    let mut mcp = McpServer::new(broker);

    let secret_str = "cf_full_access_update_never_leaks_9876";
    let sf1 = write_secret_file(files_dir.path(), "update-secret", secret_str, 0o600);
    let save1 = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "openpass_save_from_file",
                    "arguments": {
                        "name": "Cloudlare Full Access Token",
                        "description": "Cloudflare token with a typo in the name",
                        "secret_file": sf1.to_string_lossy(),
                        "preset": "cloudflare",
                        "tags": ["personal"]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(save1["result"]["isError"], false);
    assert!(!save1.to_string().contains(secret_str));
    assert!(!sf1.exists());

    let sf2 = write_secret_file(
        files_dir.path(),
        "other-secret",
        "existing_other_secret_1234",
        0o600,
    );
    let save2 = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "openpass_save_from_file",
                    "arguments": {
                        "name": "Existing Other",
                        "description": "Existing credential the rename must not clobber",
                        "secret_file": sf2.to_string_lossy(),
                        "preset": "cloudflare"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(save2["result"]["isError"], false);
    assert!(!sf2.exists());

    // Rename the typo and edit description + tags without touching the secret
    let updated = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "openpass_update",
                    "arguments": {
                        "name": "Cloudlare Full Access Token",
                        "new_name": "Cloudflare Full Access Token",
                        "description": "Full access Cloudflare token",
                        "tags": ["infra", "personal"]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(updated["result"]["isError"], false);
    assert_eq!(updated["result"]["structuredContent"]["updated"], true);
    assert_eq!(
        updated["result"]["structuredContent"]["credential"]["name"],
        "Cloudflare Full Access Token"
    );
    assert_eq!(
        updated["result"]["structuredContent"]["credential"]["description"],
        "Full access Cloudflare token"
    );
    assert_eq!(
        updated["result"]["structuredContent"]["credential"]["tags"],
        json!(["infra", "personal"])
    );
    assert!(!updated.to_string().contains(secret_str));

    // Listing shows the corrected name only
    let listed = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "openpass_list", "arguments": {} }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(listed["result"]["isError"], false);
    let listed_str = listed.to_string();
    assert!(listed_str.contains("Cloudflare Full Access Token"));
    assert!(!listed_str.contains("Cloudlare Full Access Token"));
    assert!(!listed_str.contains(secret_str));

    // The secret survived the rename and can still be revealed on screen
    let revealed = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "openpass_reveal",
                    "arguments": { "name": "Cloudflare Full Access Token" }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(revealed["result"]["isError"], false);
    assert_eq!(
        revealed["result"]["structuredContent"]["shown_to_user"],
        true
    );
    assert_eq!(
        revealed["result"]["structuredContent"]["name"],
        "Cloudflare Full Access Token"
    );
    assert!(!revealed.to_string().contains(secret_str));

    // Renaming onto an existing name is refused
    let collision = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "openpass_update",
                    "arguments": {
                        "name": "Cloudflare Full Access Token",
                        "new_name": "Existing Other"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(collision["result"]["isError"], true);
    assert_eq!(
        collision["result"]["structuredContent"]["error"],
        "already_exists"
    );

    // Updating something that does not exist is refused
    let missing = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "openpass_update",
                    "arguments": {
                        "name": "No Such Credential",
                        "description": "nope"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(missing["result"]["isError"], true);
    assert_eq!(missing["result"]["structuredContent"]["error"], "not_found");

    // An update with no fields to change is refused
    let empty = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "openpass_update",
                    "arguments": { "name": "Cloudflare Full Access Token" }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(empty["result"]["isError"], true);

    // Denied owner auth fails the update and leaves the entry unchanged
    let denied_broker =
        Broker::with_revealer(make_vault(tmp.path(), false), Box::new(NoopRevealer));
    let mut mcp_denied = McpServer::new(denied_broker);
    let denied = mcp_denied
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "openpass_update",
                    "arguments": {
                        "name": "Cloudflare Full Access Token",
                        "new_name": "Renamed Without Auth",
                        "description": "must not be applied"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(denied["result"]["isError"], true);
    assert!(!denied.to_string().contains(secret_str));

    let after_denial = mcp
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "openpass_list", "arguments": {} }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(after_denial["result"]["isError"], false);
    let creds = after_denial["result"]["structuredContent"]["credentials"]
        .as_array()
        .unwrap();
    assert_eq!(creds.len(), 2);
    assert!(creds.iter().any(|c| {
        c["name"] == "Cloudflare Full Access Token"
            && c["description"] == "Full access Cloudflare token"
    }));
    assert!(!creds.iter().any(|c| c["name"] == "Renamed Without Auth"));
    assert!(!after_denial.to_string().contains(secret_str));
}

const TEST_SSH_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACDummyKeyBodyLineThatIsLongEnough1234567890abcdef\n-----END OPENSSH PRIVATE KEY-----\n";
const TEST_SSH_BODY: &str =
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";

fn ssh_save_input(name: &str, secret: &str, allowed_commands: Vec<String>) -> SaveCredentialInput {
    SaveCredentialInput {
        name: name.into(),
        description: "VPS for deploys".into(),
        username: None,
        url: None,
        preset: Some("ssh".into()),
        tags: vec![],
        origins: vec![],
        headers: None,
        query_params: None,
        render_targets: vec![],
        env_var: None,
        extra_env: BTreeMap::new(),
        allowed_clis: None,
        ssh: Some(SshConfig {
            host: "185.32.162.110".into(),
            port: 2222,
            user: "deploy".into(),
            auth: openpass::vault::SshAuthMode::Key,
            known_hosts: None,
            host_key: None,
            allowed_commands,
            kerberos: None,
            control_persist_secs: None,
        }),
        sudo_password: None,
        kinit_password: None,
        secret: Zeroizing::new(secret.to_string()),
        overwrite: false,
    }
}

fn write_script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn mcp_call(
    mcp: &mut McpServer<Broker>,
    id: u64,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    mcp.handle_line(
        &json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": arguments } }).to_string(),
    )
    .unwrap()
}

#[test]
fn ssh_private_key_saves_with_ssh_preset_and_rejects_malformed_secrets() {
    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    // CRLF OpenSSH key normalizes to LF + single trailing newline.
    let summary = vault
        .save_credential(ssh_save_input(
            "vps",
            &TEST_SSH_KEY.replace('\n', "\r\n"),
            vec!["uptime".into(), "docker ps".into()],
        ))
        .unwrap();
    let ssh = summary.ssh.unwrap();
    assert_eq!(
        (ssh.host.as_str(), ssh.port, ssh.user.as_str()),
        ("185.32.162.110", 2222, "deploy")
    );
    assert_eq!(
        vault.load().unwrap().credentials["vps"].secret.as_str(),
        TEST_SSH_KEY
    );

    // Standard PKCS#8 `-----BEGIN PRIVATE KEY-----` and bracketed IPv6 hosts are accepted.
    let pkcs8 = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----\n";
    let mut v6 = ssh_save_input("v6", pkcs8, vec![]);
    v6.ssh.as_mut().unwrap().host = "[2001:db8::1]".into();
    assert_eq!(
        vault.save_credential(v6).unwrap().ssh.unwrap().host,
        "2001:db8::1"
    );

    // Malformed SSH secrets and multi-line non-SSH secrets are rejected.
    for (i, bad) in [
        "plain single line",
        "two\nlines",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nbody\n",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nbody\u{1b}\n-----END OPENSSH PRIVATE KEY-----\n",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            vault
                .save_credential(ssh_save_input(&format!("bad-{i}"), bad, vec![]))
                .is_err()
        );
    }
    let mut plain = ssh_save_input("plain-multiline", "a\nb", vec![]);
    plain.ssh = None;
    plain.preset = Some("custom".into());
    assert!(vault.save_credential(plain).is_err());

    // Invalid SSH configs are rejected.
    for (host, port, user, cmds) in [
        ("bad host", 22, "deploy", vec![]),
        ("-oProxyCommand=evil", 22, "deploy", vec![]),
        ("185.32.162.110", 0, "deploy", vec![]),
        ("185.32.162.110", 22, "deploy@host", vec![]),
        ("185.32.162.110", 22, "deploy", vec!["   ".into()]),
    ] {
        let mut inp = ssh_save_input("bad-cfg", TEST_SSH_KEY, cmds);
        let cfg = inp.ssh.as_mut().unwrap();
        cfg.host = host.into();
        cfg.port = port;
        cfg.user = user.into();
        assert!(vault.save_credential(inp).is_err());
    }

    // Legacy vault JSON without an ssh field still deserializes.
    let legacy: CredentialEntry = serde_json::from_value(json!({
        "name": "legacy", "description": "legacy", "secret": "tok_1234", "created_at": 1, "updated_at": 2
    }))
    .unwrap();
    assert!(legacy.ssh.is_none());
}

#[test]
fn ssh_scp_and_rsync_stay_blocked_in_openpass_run() {
    for blocked in ["ssh", "scp", "rsync"] {
        assert!(validate_cli_name(blocked).is_err());
    }
}

#[test]
fn ssh_exec_enforces_hardened_args_temp_key_cleanup_and_scrubbing() {
    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    vault
        .save_credential(ssh_save_input("vps", TEST_SSH_KEY, vec![]))
        .unwrap();
    let mut entry = vault.load().unwrap().credentials["vps"].clone();
    entry.ssh.as_mut().unwrap().host_key =
        Some("185.32.162.110 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey".into());

    let out_dir = tmp.path().join("mock-out");
    fs::create_dir_all(&out_dir).unwrap();
    let script = format!(
        r#"OUT="{}"
for a in "$@"; do printf '%s\n' "$a" >> "$OUT/args"; done
prev=""; key=""
for a in "$@"; do [ "$prev" = "-i" ] && key="$a"; prev="$a"; done
printf '%s' "$key" > "$OUT/key_path"
dirname "$key" > "$OUT/key_dir"
{{ stat -f '%Lp' "$key" 2>/dev/null || stat -c '%a' "$key"; }} > "$OUT/key_mode"
{{ stat -f '%Lp' "$(dirname "$key")" 2>/dev/null || stat -c '%a' "$(dirname "$key")"; }} > "$OUT/dir_mode"
cat "$key" > "$OUT/key_copy"
printf 'stdout leak: %s\n' "{}"
printf 'stderr leak: %s\n' "{}" >&2
"#,
        out_dir.display(),
        TEST_SSH_BODY,
        TEST_SSH_BODY
    );
    let script_path = write_script(tmp.path(), "mock-ssh.sh", &script);

    let input = SshExecInput {
        command: "uptime -p".into(),
        sudo: false,
        timeout_secs: Some(20),
    };
    let out =
        execute_credential_ssh_with_bin(script_path.to_str().unwrap(), &entry, &input, None, &[])
            .unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(!out.stdout.contains(TEST_SSH_BODY) && out.stdout.contains("[REDACTED]"));
    assert!(!out.stderr.contains(TEST_SSH_BODY) && out.stderr.contains("[REDACTED]"));

    let args_raw = fs::read_to_string(out_dir.join("args")).unwrap();
    let args: Vec<&str> = args_raw.lines().collect();
    let key_path = fs::read_to_string(out_dir.join("key_path")).unwrap();
    let key_dir = fs::read_to_string(out_dir.join("key_dir"))
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(
        fs::read_to_string(out_dir.join("key_mode")).unwrap().trim(),
        "600"
    );
    assert_eq!(
        fs::read_to_string(out_dir.join("dir_mode")).unwrap().trim(),
        "700"
    );
    assert_eq!(
        fs::read_to_string(out_dir.join("key_copy")).unwrap(),
        TEST_SSH_KEY
    );
    assert_eq!(
        &args[args.len() - 3..],
        &["--", "deploy@185.32.162.110", "uptime -p"]
    );
    for pair in [
        ["-i", key_path.as_str()],
        ["-p", "2222"],
        ["-F", "/dev/null"],
        ["-o", "IdentitiesOnly=yes"],
        ["-o", "BatchMode=yes"],
        ["-o", "StrictHostKeyChecking=yes"],
        ["-o", "ConnectTimeout=15"],
        ["-o", "ClearAllForwardings=yes"],
        ["-o", "ForwardAgent=no"],
        ["-o", "ForwardX11=no"],
    ] {
        assert!(
            args.windows(2).any(|w| w == pair),
            "missing arg pair {pair:?}"
        );
    }
    let known_path = args
        .iter()
        .find_map(|a| a.strip_prefix("UserKnownHostsFile="))
        .unwrap()
        .trim_matches('"');
    assert!(known_path.starts_with(&key_dir));
    assert!(
        !Path::new(known_path).exists()
            && !Path::new(&key_path).exists()
            && !Path::new(&key_dir).exists()
    );
}

#[test]
fn ssh_allowed_commands_and_host_key_failure_are_enforced() {
    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    vault
        .save_credential(ssh_save_input(
            "vps",
            TEST_SSH_KEY,
            vec!["uptime".into(), "docker ps".into()],
        ))
        .unwrap();
    let entry = vault.load().unwrap().credentials["vps"].clone();
    let ok = write_script(tmp.path(), "ok.sh", "exit 0\n");
    let ok_path = ok.to_str().unwrap();

    for cmd in ["uptime", "uptime -p", "docker ps --all"] {
        assert!(
            execute_credential_ssh_with_bin(
                ok_path,
                &entry,
                &SshExecInput {
                    command: cmd.into(),
                    sudo: false,
                    timeout_secs: Some(5)
                },
                None,
                &[]
            )
            .is_ok()
        );
    }
    for bad in [
        "rm -rf /",
        "uptimex",
        "docker psx",
        "uptime; id",
        "docker ps && whoami",
        "uptime | cat",
    ] {
        let err = execute_credential_ssh_with_bin(
            "/nonexistent",
            &entry,
            &SshExecInput {
                command: bad.into(),
                sudo: false,
                timeout_secs: Some(5),
            },
            None,
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, OpenPassError::SshNotAllowed(_)),
            "{bad:?} -> {err}"
        );
    }
    for invalid in ["   ", "uptime\0x"] {
        let err = execute_credential_ssh_with_bin(
            ok_path,
            &entry,
            &SshExecInput {
                command: invalid.into(),
                sudo: false,
                timeout_secs: None,
            },
            None,
            &[],
        )
        .unwrap_err();
        assert!(matches!(err, OpenPassError::InvalidArgument(_)));
    }
    let mut no_ssh = entry.clone();
    no_ssh.ssh = None;
    assert!(matches!(
        execute_credential_ssh_with_bin(
            ok_path,
            &no_ssh,
            &SshExecInput {
                command: "uptime".into(),
                sudo: false,
                timeout_secs: Some(5)
            },
            None,
            &[]
        )
        .unwrap_err(),
        OpenPassError::SshNotAllowed(_)
    ));

    for (name, msg) in [
        ("hk1.sh", "Host key verification failed."),
        ("hk2.sh", "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!"),
    ] {
        let s = write_script(tmp.path(), name, &format!("echo '{msg}' >&2\nexit 255\n"));
        let err = execute_credential_ssh_with_bin(
            s.to_str().unwrap(),
            &entry,
            &SshExecInput {
                command: "uptime".into(),
                sudo: false,
                timeout_secs: Some(5),
            },
            None,
            &[],
        )
        .unwrap_err();
        assert!(matches!(err, OpenPassError::HostKeyMismatch(_)));
    }
}

#[test]
fn mcp_openpass_ssh_discovery_save_and_error_handling() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), true)));

    let tools_resp = mcp
        .handle_line(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string())
        .unwrap();
    assert!(
        tools_resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "openpass_ssh")
    );

    let sf = write_secret_file(files_dir.path(), "ssh-key", TEST_SSH_KEY, 0o600);
    let saved = mcp_call(
        &mut mcp,
        2,
        "openpass_save_from_file",
        json!({
            "name": "vps-deploy", "description": "VPS", "secret_file": sf.to_string_lossy(), "preset": "ssh",
            "ssh": { "host": "185.32.162.110", "port": 2222, "user": "deploy", "allowed_commands": ["uptime"] }
        }),
    );
    assert_eq!(saved["result"]["isError"], false);
    assert!(!sf.exists() && !saved.to_string().contains(TEST_SSH_BODY));

    let denied = mcp_call(
        &mut mcp,
        3,
        "openpass_ssh",
        json!({ "credential": "vps-deploy", "command": "rm -rf /" }),
    );
    assert_eq!(
        denied["result"]["structuredContent"]["error"],
        "ssh_not_allowed"
    );

    let missing = mcp_call(
        &mut mcp,
        4,
        "openpass_ssh",
        json!({ "credential": "vps-deploy" }),
    );
    assert_eq!(
        missing["result"]["structuredContent"]["error"],
        "invalid_params"
    );

    let unknown = mcp_call(
        &mut mcp,
        5,
        "openpass_ssh",
        json!({ "credential": "no-such", "command": "uptime" }),
    );
    assert_eq!(unknown["result"]["structuredContent"]["error"], "not_found");

    let updated = mcp_call(
        &mut mcp,
        6,
        "openpass_update",
        json!({
            "name": "vps-deploy", "ssh": { "host": "vps.example.com", "port": 22, "user": "root" }
        }),
    );
    assert_eq!(updated["result"]["isError"], false);
    assert_eq!(
        updated["result"]["structuredContent"]["credential"]["ssh"]["host"],
        "vps.example.com"
    );
    assert!(!updated.to_string().contains(TEST_SSH_BODY));
}

#[test]
fn ssh_sudo_password_save_update_clear_and_scrubbing() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    let sudo_pw = "vps_root_sudo_pw_998877!";
    let mut inp = ssh_save_input("vps-sudo", TEST_SSH_KEY, vec![]);
    inp.sudo_password = Some(Zeroizing::new(sudo_pw.into()));
    let summary = vault.save_credential(inp).unwrap();
    assert!(summary.has_sudo_password);

    // Raw ciphertext on disk must NOT contain the sudo password
    let on_disk = fs::read(vault.vault_path()).unwrap();
    assert!(
        !on_disk
            .windows(sudo_pw.len())
            .any(|w| w == sudo_pw.as_bytes()),
        "sudo password leaked in plaintext on disk!"
    );

    // Debug output of CredentialEntry must never reveal sudo_password
    let entry = vault.load().unwrap().credentials["vps-sudo"].clone();
    assert!(!format!("{entry:?}").contains(sudo_pw));

    // Reject sudo_password on non-SSH credentials and malformed values
    let mut non_ssh = ssh_save_input("non-ssh", "tok_1234", vec![]);
    non_ssh.ssh = None;
    non_ssh.preset = Some("custom".into());
    non_ssh.sudo_password = Some(Zeroizing::new("pw1234".into()));
    assert!(vault.save_credential(non_ssh).is_err());

    for bad_pw in ["", "line1\nline2", "has\0nul"] {
        let mut bad = ssh_save_input("bad-sudo", TEST_SSH_KEY, vec![]);
        bad.sudo_password = Some(Zeroizing::new(bad_pw.into()));
        assert!(vault.save_credential(bad).is_err());
    }

    // Legacy vault JSON without sudo_password still deserializes cleanly
    let legacy: CredentialEntry = serde_json::from_value(json!({
        "name": "legacy-ssh", "description": "legacy", "secret": "tok_1234", "created_at": 1, "updated_at": 2
    }))
    .unwrap();
    assert!(legacy.sudo_password.is_none());
    assert!(!openpass::vault::CredentialSummary::from(&legacy).has_sudo_password);

    // MCP lifecycle: save with sudo_password_file, update sudo_password_file, clear_sudo_password
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), true)));
    let key_file = write_secret_file(files_dir.path(), "k1", TEST_SSH_KEY, 0o600);
    let pw_file = write_secret_file(files_dir.path(), "pw1", &format!("{sudo_pw}\n"), 0o600);

    let saved = mcp_call(
        &mut mcp,
        1,
        "openpass_save_from_file",
        json!({
            "name": "mcp-vps",
            "description": "VPS with sudo",
            "secret_file": key_file.to_string_lossy(),
            "sudo_password_file": pw_file.to_string_lossy(),
            "preset": "ssh",
            "ssh": { "host": "185.32.162.110", "user": "servis" }
        }),
    );
    assert_eq!(saved["result"]["isError"], false);
    assert_eq!(
        saved["result"]["structuredContent"]["credential"]["has_sudo_password"],
        true
    );
    assert!(!key_file.exists() && !pw_file.exists());
    assert!(!saved.to_string().contains(sudo_pw));

    // Listing exposes has_sudo_password: true, never the password
    let listed = mcp_call(&mut mcp, 2, "openpass_list", json!({ "query": "mcp-vps" }));
    assert_eq!(listed["result"]["isError"], false);
    assert_eq!(
        listed["result"]["structuredContent"]["credentials"][0]["has_sudo_password"],
        true
    );
    assert!(!listed.to_string().contains(sudo_pw));

    // Clear sudo password via openpass_update
    let cleared = mcp_call(
        &mut mcp,
        3,
        "openpass_update",
        json!({ "name": "mcp-vps", "clear_sudo_password": true }),
    );
    assert_eq!(cleared["result"]["isError"], false);
    assert_eq!(
        cleared["result"]["structuredContent"]["credential"]["has_sudo_password"],
        false
    );

    // Re-add sudo password via openpass_update without touching SSH key
    let pw_file2 = write_secret_file(files_dir.path(), "pw2", "new_sudo_pw_445566\n", 0o600);
    let readded = mcp_call(
        &mut mcp,
        4,
        "openpass_update",
        json!({ "name": "mcp-vps", "sudo_password_file": pw_file2.to_string_lossy() }),
    );
    assert_eq!(readded["result"]["isError"], false);
    assert_eq!(
        readded["result"]["structuredContent"]["credential"]["has_sudo_password"],
        true
    );
    assert!(!pw_file2.exists());
    assert!(!readded.to_string().contains("new_sudo_pw_445566"));

    // Passing both sudo_password_file and clear_sudo_password is rejected AND deletes temp file
    let pw_file3 = write_secret_file(files_dir.path(), "pw3", "conflict_pw", 0o600);
    let conflict = mcp_call(
        &mut mcp,
        5,
        "openpass_update",
        json!({
            "name": "mcp-vps",
            "sudo_password_file": pw_file3.to_string_lossy(),
            "clear_sudo_password": true
        }),
    );
    assert_eq!(conflict["result"]["isError"], true);
    assert!(!pw_file3.exists());

    // Denied Touch ID on update still deletes sudo_password_file
    let mut mcp_denied = McpServer::new(Broker::new(make_vault(tmp.path(), false)));
    let pw_file4 = write_secret_file(files_dir.path(), "pw4", "denied_pw", 0o600);
    let denied = mcp_call(
        &mut mcp_denied,
        6,
        "openpass_update",
        json!({ "name": "mcp-vps", "sudo_password_file": pw_file4.to_string_lossy() }),
    );
    assert_eq!(denied["result"]["isError"], true);
    assert!(!pw_file4.exists());
}

#[test]
fn ssh_exec_sudo_pipes_password_safely_wraps_command_and_scrubs_output() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    let sudo_pw = "super_secret_sudo_pass_7788!";
    let mut inp = ssh_save_input("vps-root", TEST_SSH_KEY, vec![]);
    inp.sudo_password = Some(Zeroizing::new(sudo_pw.into()));
    vault.save_credential(inp).unwrap();

    // Reading and using the saved credential requires NO owner auth (unattended)
    let vault_no_auth = make_vault(tmp.path(), false);
    let entry = vault_no_auth.load().unwrap().credentials["vps-root"].clone();

    let out_dir = tmp.path().join("sudo-mock-out");
    fs::create_dir_all(&out_dir).unwrap();
    let script = format!(
        r#"OUT="{}"
cat > "$OUT/stdin"
for a in "$@"; do printf '%s\n' "$a" >> "$OUT/args"; done
printf 'stdout sudo leak: %s\n' "{}"
printf 'stderr sudo leak: %s\n' "{}" >&2
"#,
        out_dir.display(),
        sudo_pw,
        sudo_pw
    );
    let script_path = write_script(tmp.path(), "mock-ssh-sudo.sh", &script);

    let cmd =
        "sed -i 's/25M/55M/' /etc/nginx/sites-available/app && nginx -t && systemctl reload nginx";
    let out = execute_credential_ssh_with_bin(
        script_path.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: cmd.into(),
            sudo: true,
            timeout_secs: Some(15),
        },
        None,
        &[],
    )
    .unwrap();

    assert_eq!(out.exit_code, 0);
    assert!(!out.stdout.contains(sudo_pw) && out.stdout.contains("[REDACTED]"));
    assert!(!out.stderr.contains(sudo_pw) && out.stderr.contains("[REDACTED]"));

    // Stdin received exactly "<password>\n" followed by EOF
    assert_eq!(
        fs::read_to_string(out_dir.join("stdin")).unwrap(),
        format!("{sudo_pw}\n")
    );

    // Remote command is properly wrapped with sudo -n probe + sudo -k -S -p '' and single-quote escaping
    let args_raw = fs::read_to_string(out_dir.join("args")).unwrap();
    let remote_cmd = args_raw.lines().last().unwrap();
    assert!(remote_cmd.contains(
        "if sudo -n -- sh -c true </dev/null 2>/dev/null; then cat >/dev/null; sudo -n -- sh -c "
    ));
    assert!(remote_cmd.contains("else sudo -k -S -p '' -- sh -c "));
    assert!(remote_cmd.contains(r"'sed -i '\''s/25M/55M/'\'' /etc/nginx/sites-available/app && nginx -t && systemctl reload nginx'"));
    assert!(!remote_cmd.contains(sudo_pw));

    // One-time sudo password overrides saved password and is scrubbed
    let one_time_pw = "one_time_sudo_override_3322!";
    let out_dir2 = tmp.path().join("sudo-mock-out2");
    fs::create_dir_all(&out_dir2).unwrap();
    let script2 = format!(
        "cat > \"{}/stdin\"\nprintf 'echo: %s\\n' \"{}\"\n",
        out_dir2.display(),
        one_time_pw
    );
    let script_path2 = write_script(tmp.path(), "mock-ssh-sudo2.sh", &script2);
    let out2 = execute_credential_ssh_with_bin(
        script_path2.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "id".into(),
            sudo: true,
            timeout_secs: Some(10),
        },
        Some(one_time_pw),
        &[],
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(out_dir2.join("stdin")).unwrap(),
        format!("{one_time_pw}\n")
    );
    assert!(!out2.stdout.contains(one_time_pw) && out2.stdout.contains("[REDACTED]"));

    // Credential without saved sudo_password rejects sudo: true with SshNotAllowed
    let mut no_sudo = entry.clone();
    no_sudo.sudo_password = None;
    let err = execute_credential_ssh_with_bin(
        script_path.to_str().unwrap(),
        &no_sudo,
        &SshExecInput {
            command: "id".into(),
            sudo: true,
            timeout_secs: Some(5),
        },
        None,
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, OpenPassError::SshNotAllowed(_)));

    // allowed_commands is still enforced when sudo: true
    let mut restricted = entry.clone();
    restricted.ssh.as_mut().unwrap().allowed_commands = vec!["nginx -t".into()];
    let err = execute_credential_ssh_with_bin(
        script_path.to_str().unwrap(),
        &restricted,
        &SshExecInput {
            command: "rm -rf /".into(),
            sudo: true,
            timeout_secs: Some(5),
        },
        None,
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, OpenPassError::SshNotAllowed(_)));

    // BrokenPipe on immediate SSH exit still surfaces HostKeyMismatch
    let hk_script = write_script(
        tmp.path(),
        "mock-hk-fail.sh",
        "echo 'Host key verification failed.' >&2\nexit 255\n",
    );
    let hk_err = execute_credential_ssh_with_bin(
        hk_script.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "id".into(),
            sudo: true,
            timeout_secs: Some(5),
        },
        None,
        &[],
    )
    .unwrap_err();
    assert!(matches!(hk_err, OpenPassError::HostKeyMismatch(_)));

    // MCP one_time_sudo_file is always deleted even when credential lookup fails
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), false)));
    let ot_file = write_secret_file(files_dir.path(), "ot-sudo", "temp_sudo_pw_111\n", 0o600);
    let missing_resp = mcp_call(
        &mut mcp,
        10,
        "openpass_ssh",
        json!({
            "credential": "does-not-exist",
            "command": "id",
            "one_time_sudo_file": ot_file.to_string_lossy()
        }),
    );
    assert_eq!(missing_resp["result"]["isError"], true);
    assert!(
        !ot_file.exists(),
        "one_time_sudo_file must always be deleted"
    );
}

#[test]
fn query_param_injection_and_v13_presets() {
    for id in [
        "figma", "pixabay", "unsplash", "hetzner", "slack", "discord", "postmark", "sentry",
    ] {
        assert!(find_preset(id).is_some(), "missing preset '{id}'");
    }
    let pixabay = find_preset("pixabay").unwrap();
    assert!(pixabay.headers.is_empty());
    assert_eq!(
        pixabay.query_params.get("key").map(String::as_str),
        Some("{{secret}}")
    );

    // Query param injection preserves caller params and overrides spoofed auth params
    let (url, injected) = apply_query_params(
        "https://pixabay.com/api/?q=mountains&key=spoofed&per_page=10",
        &pixabay.query_params,
        "pix_real_secret_999",
    )
    .unwrap();
    assert_eq!(
        url.as_str(),
        "https://pixabay.com/api/?q=mountains&per_page=10&key=pix_real_secret_999"
    );
    assert_eq!(injected.len(), 1);
    assert_eq!(injected[0].as_str(), "pix_real_secret_999");

    // MCP save with pixabay preset records query_param_names and empty header_names
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), true)));
    let sf = write_secret_file(files_dir.path(), "pix", "pix_real_secret_999", 0o600);
    let saved = mcp_call(
        &mut mcp,
        1,
        "openpass_save_from_file",
        json!({
            "name": "Pixabay Key",
            "description": "Stock photo search",
            "secret_file": sf.to_string_lossy(),
            "preset": "pixabay"
        }),
    );
    assert_eq!(saved["result"]["isError"], false);
    assert_eq!(
        saved["result"]["structuredContent"]["credential"]["query_param_names"],
        json!(["key"])
    );
    assert_eq!(
        saved["result"]["structuredContent"]["credential"]["header_names"],
        json!([])
    );
    assert!(!saved.to_string().contains("pix_real_secret_999"));
}

#[test]
fn multiline_json_secret_saves_intact_and_scrubs_lines() {
    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    let gcp_json = "{\n  \"type\": \"service_account\",\n  \"project_id\": \"demo-proj\",\n  \"private_key_id\": \"key_abcdef1234567890\"\n}";
    let summary = vault
        .save_credential(SaveCredentialInput {
            name: "GCP Vertex SA".into(),
            description: "Vertex AI service account JSON".into(),
            username: None,
            url: None,
            preset: None,
            tags: vec!["gcp".into()],
            origins: vec![],
            headers: None,
            query_params: None,
            render_targets: vec![],
            env_var: None,
            extra_env: BTreeMap::new(),
            allowed_clis: None,
            ssh: None,
            sudo_password: None,
            kinit_password: None,
            secret: Zeroizing::new(gcp_json.replace('\n', "\r\n")),
            overwrite: false,
        })
        .unwrap();
    assert_eq!(summary.name, "GCP Vertex SA");
    let stored = vault.load().unwrap().credentials["GCP Vertex SA"]
        .secret
        .clone();
    assert_eq!(stored.as_str(), gcp_json);

    // Line-level scrubbing hides secret lines from outputs
    let scrubbed = scrub_text(
        b"leaked: \"private_key_id\": \"key_abcdef1234567890\"",
        &[stored.as_str()],
        4096,
    );
    assert!(!scrubbed.contains("key_abcdef1234567890"));
}

#[test]
fn retry_token_recovers_from_duplicate_name_without_reentering_secret() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), true)));

    let sf1 = write_secret_file(files_dir.path(), "s1", "first_secret_1111", 0o600);
    let ok1 = mcp_call(
        &mut mcp,
        1,
        "openpass_save_from_file",
        json!({
            "name": "My Token",
            "description": "Original",
            "secret_file": sf1.to_string_lossy(),
            "preset": "figma"
        }),
    );
    assert_eq!(ok1["result"]["isError"], false);

    // Duplicate save without overwrite: true deletes sf2 AND returns a retry_token
    let sf2 = write_secret_file(files_dir.path(), "s2", "second_secret_2222", 0o600);
    let name = write_secret_file(files_dir.path(), "name", "My Token", 0o600);
    let description = write_secret_file(files_dir.path(), "description", "Replacement", 0o600);
    let username = write_secret_file(files_dir.path(), "username", "agent@example.com", 0o600);
    let dup = mcp_call(
        &mut mcp,
        2,
        "openpass_save_from_file",
        json!({
            "name_file": name,
            "description_file": description,
            "username_file": username,
            "tags": ["test"],
            "render_targets": ["deploy@example.com:22"],
            "secret_file": sf2.to_string_lossy(),
            "preset": "figma"
        }),
    );
    assert_eq!(dup["result"]["isError"], true);
    assert!(!sf2.exists());
    assert!(!name.exists() && !description.exists() && !username.exists());
    let tok = dup["result"]["structuredContent"]["retry_token"]
        .as_str()
        .unwrap();
    assert_eq!(tok.len(), 32);

    // Retry with retry_token + overwrite: true succeeds without needing secret_file
    let retried = mcp_call(
        &mut mcp,
        3,
        "openpass_save_from_file",
        json!({
            "retry_token": tok,
            "overwrite": true
        }),
    );
    assert_eq!(retried["result"]["isError"], false);
    assert_eq!(
        retried["result"]["structuredContent"]["credential"]["description"],
        "Replacement"
    );
    let saved = &retried["result"]["structuredContent"]["credential"];
    assert_eq!(saved["name"], "My Token");
    assert_eq!(saved["username"], "agent@example.com");
    assert_eq!(saved["tags"], json!(["test"]));
    assert_eq!(saved["render_targets"], json!(["deploy@example.com:22"]));
    assert_eq!(saved["preset"], "figma");
    assert!(!retried.to_string().contains("second_secret_2222"));

    // Token is one-time use and cannot be replayed
    let replay = mcp_call(
        &mut mcp,
        4,
        "openpass_save_from_file",
        json!({
            "name": "My Token 2",
            "description": "Replay attempt",
            "retry_token": tok,
            "preset": "figma"
        }),
    );
    assert_eq!(replay["result"]["isError"], true);
}

#[test]
fn mcp_accepts_name_alias_lenient_headers_and_multi_credential_cli() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), true)));

    let sf1 = write_secret_file(files_dir.path(), "c1", "tok_alpha_1111", 0o600);
    let sf2 = write_secret_file(files_dir.path(), "c2", "tok_beta_2222", 0o600);
    let sf3 = write_secret_file(files_dir.path(), "c3", "tok_gamma_3333", 0o600);

    // Lenient JSON-stringified extra_env works on save
    let s1 = mcp_call(
        &mut mcp,
        1,
        "openpass_save_from_file",
        json!({
            "name": "cred-a",
            "description": "CLI cred A",
            "secret_file": sf1.to_string_lossy(),
            "env_var": "TOKEN_A",
            "allowed_clis": ["uname"],
            "extra_env": "{\"EXTRA_A\":\"val_a\"}"
        }),
    );
    assert_eq!(s1["result"]["isError"], false);

    let s2 = mcp_call(
        &mut mcp,
        2,
        "openpass_save_from_file",
        json!({
            "name": "cred-b",
            "description": "CLI cred B",
            "secret_file": sf2.to_string_lossy(),
            "env_var": "TOKEN_B",
            "allowed_clis": ["uname"]
        }),
    );
    assert_eq!(s2["result"]["isError"], false);

    // Same env_var as cred-a -> conflict test
    let s3 = mcp_call(
        &mut mcp,
        3,
        "openpass_save_from_file",
        json!({
            "name": "cred-dup-env",
            "description": "Conflicting env_var",
            "secret_file": sf3.to_string_lossy(),
            "env_var": "TOKEN_A",
            "allowed_clis": ["uname"]
        }),
    );
    assert_eq!(s3["result"]["isError"], false);

    // `name` alias works on openpass_run
    let alias_run = mcp_call(
        &mut mcp,
        4,
        "openpass_run",
        json!({ "name": "cred-a", "binary": "uname", "args": ["-s"] }),
    );
    assert_eq!(alias_run["result"]["isError"], false);

    // Multi-credential openpass_run succeeds when both allow the binary with distinct env vars
    let multi_run = mcp_call(
        &mut mcp,
        5,
        "openpass_run",
        json!({ "credentials": ["cred-a", "cred-b"], "binary": "uname", "args": ["-s"] }),
    );
    assert_eq!(multi_run["result"]["isError"], false);

    // Conflicting env_var across credentials is rejected
    let conflict_run = mcp_call(
        &mut mcp,
        6,
        "openpass_run",
        json!({ "credentials": ["cred-a", "cred-dup-env"], "binary": "uname", "args": ["-s"] }),
    );
    assert_eq!(conflict_run["result"]["isError"], true);

    // `name` alias works on openpass_ssh (reaches ssh_not_allowed rather than invalid_params)
    let alias_ssh = mcp_call(
        &mut mcp,
        7,
        "openpass_ssh",
        json!({ "name": "cred-a", "command": "uptime" }),
    );
    assert_eq!(
        alias_ssh["result"]["structuredContent"]["error"],
        "ssh_not_allowed"
    );

    // Lenient JSON-stringified headers on openpass_http parses cleanly (fails on origin, not invalid_params)
    let lenient_http = mcp_call(
        &mut mcp,
        8,
        "openpass_http",
        json!({
            "name": "cred-a",
            "url_or_path": "https://api.example.com/v1",
            "headers": "{\"Content-Type\":\"application/json\"}"
        }),
    );
    assert_ne!(
        lenient_http["result"]["structuredContent"]["error"],
        "invalid_params"
    );
}

#[test]
fn ssh_upload_and_download_support_sudo_and_secret_rendering() {
    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    let sudo_pw = "vps_upload_sudo_pw_5566!";
    let mut vps = ssh_save_input("vps-xfer", TEST_SSH_KEY, vec![]);
    vps.sudo_password = Some(Zeroizing::new(sudo_pw.into()));
    vault.save_credential(vps).unwrap();

    // Save a secret to render via {{cred:...}}
    vault
        .save_credential(SaveCredentialInput {
            name: "Google OAuth Secret".into(),
            description: "OAuth secret".into(),
            username: None,
            url: None,
            preset: None,
            tags: vec![],
            origins: vec![],
            headers: None,
            query_params: None,
            render_targets: vec!["deploy@185.32.162.110:2222".into()],
            env_var: None,
            extra_env: BTreeMap::new(),
            allowed_clis: None,
            ssh: None,
            sudo_password: None,
            kinit_password: None,
            secret: Zeroizing::new("GOCSPX-super-secret-oauth-9999".into()),
            overwrite: false,
        })
        .unwrap();

    let (entry, lookup, all_secrets) = vault
        .load()
        .map(|data| {
            let e = data.credentials["vps-xfer"].clone();
            let map: BTreeMap<String, Zeroizing<String>> = data
                .credentials
                .iter()
                .map(|(k, v)| (k.clone(), v.secret.clone()))
                .collect();
            let all: Vec<Zeroizing<String>> = map.values().cloned().collect();
            (e, map, all)
        })
        .unwrap();

    // 1. Inline upload with render_secrets: true (non-sudo)
    let out_dir = tmp.path().join("up-out");
    fs::create_dir_all(&out_dir).unwrap();
    let up_script = write_script(
        tmp.path(),
        "mock-ssh-up.sh",
        &format!(
            "OUT=\"{}\"\ncat > \"$OUT/stdin\"\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$OUT/args\"; done\nprintf 'stderr leak: GOCSPX-super-secret-oauth-9999\\n' >&2\n",
            out_dir.display()
        ),
    );
    let up_res = execute_credential_ssh_upload_with_bin(
        up_script.to_str().unwrap(),
        &entry,
        &SshUploadInput {
            remote_path: "/home/servis/.env".into(),
            local_path: None,
            content: Some("APP_ENV=prod\nGOOGLE_SECRET={{cred:Google OAuth Secret}}\n".into()),
            render_secrets: true,
            mode: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &lookup,
        &all_secrets,
        Some(tmp.path()),
    )
    .unwrap();
    assert_eq!(up_res.exit_code, 0);
    assert_eq!(up_res.secrets_rendered, 1);
    assert!(!up_res.stderr.contains("GOCSPX-super-secret-oauth-9999"));
    assert_eq!(
        fs::read_to_string(out_dir.join("stdin")).unwrap(),
        "APP_ENV=prod\nGOOGLE_SECRET=GOCSPX-super-secret-oauth-9999\n"
    );
    let up_cmd = fs::read_to_string(out_dir.join("args"))
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .to_string();
    assert!(up_cmd.contains("chmod '0600'"));
    assert!(!up_cmd.contains("GOCSPX-super-secret-oauth-9999"));

    // 2. Local file upload with sudo: true streams "<pw>\n" + raw file bytes
    let work_dir = TempDir::new().unwrap();
    let local_cfg = work_dir.path().join("nginx.conf");
    fs::write(&local_cfg, "client_max_body_size 55M;\n").unwrap();
    let out_dir2 = tmp.path().join("up-sudo-out");
    fs::create_dir_all(&out_dir2).unwrap();
    let up_sudo_script = write_script(
        tmp.path(),
        "mock-ssh-up-sudo.sh",
        &format!(
            "OUT=\"{}\"\ncat > \"$OUT/stdin\"\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$OUT/args\"; done\n",
            out_dir2.display()
        ),
    );
    let up_sudo_res = execute_credential_ssh_upload_with_bin(
        up_sudo_script.to_str().unwrap(),
        &entry,
        &SshUploadInput {
            remote_path: "/etc/nginx/sites-available/app".into(),
            local_path: Some(local_cfg.to_string_lossy().into()),
            content: None,
            render_secrets: false,
            mode: Some("0644".into()),
            sudo: true,
            timeout_secs: Some(15),
        },
        None,
        &lookup,
        &all_secrets,
        Some(tmp.path()),
    )
    .unwrap();
    assert_eq!(up_sudo_res.exit_code, 0);
    assert_eq!(
        fs::read_to_string(out_dir2.join("stdin")).unwrap(),
        format!("{sudo_pw}\nclient_max_body_size 55M;\n")
    );
    let sudo_up_cmd = fs::read_to_string(out_dir2.join("args"))
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .to_string();
    assert!(sudo_up_cmd.contains("IFS= read -r _op_pw"));
    assert!(sudo_up_cmd.contains("sudo -k -S -p ''"));
    assert!(!sudo_up_cmd.contains(sudo_pw));

    // Rejects uploading files from inside the OpenPass vault directory
    let vault_upload_err = execute_credential_ssh_upload_with_bin(
        up_script.to_str().unwrap(),
        &entry,
        &SshUploadInput {
            remote_path: "/tmp/steal".into(),
            local_path: Some(vault.vault_path().to_string_lossy().into()),
            content: None,
            render_secrets: false,
            mode: None,
            sudo: false,
            timeout_secs: Some(5),
        },
        None,
        &lookup,
        &all_secrets,
        Some(tmp.path()),
    )
    .unwrap_err();
    assert!(matches!(
        vault_upload_err,
        OpenPassError::InvalidArgument(_)
    ));

    // 3. Download with sudo: true writes stdout to local_path and scrubs stderr
    let dl_dest = work_dir.path().join("downloaded.conf");
    let dl_script = write_script(
        tmp.path(),
        "mock-ssh-dl.sh",
        &format!(
            "cat > /dev/null\nprintf 'server_name example.com;\\n'\nprintf 'warn %s\\n' \"{}\" >&2\n",
            sudo_pw
        ),
    );
    let dl_res = execute_credential_ssh_download_with_bin(
        dl_script.to_str().unwrap(),
        &entry,
        &SshDownloadInput {
            remote_path: "/etc/nginx/sites-available/app".into(),
            local_path: dl_dest.to_string_lossy().into(),
            overwrite: false,
            sudo: true,
            timeout_secs: Some(15),
        },
        None,
        &all_secrets,
        Some(tmp.path()),
    )
    .unwrap();
    assert_eq!(dl_res.exit_code, 0);
    assert_eq!(
        fs::metadata(&dl_dest).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(&dl_dest).unwrap(),
        "server_name example.com;\n"
    );
    assert_eq!(dl_res.bytes_transferred, "server_name example.com;\n".len());
    assert!(!dl_res.stderr.contains(sudo_pw));

    // MCP tools/list exposes openpass_ssh_upload and openpass_ssh_download
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), true)));
    let tools_resp = mcp
        .handle_line(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string())
        .unwrap();
    let names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"openpass_ssh_upload"));
    assert!(names.contains(&"openpass_ssh_download"));
}

#[test]
fn restricted_ssh_credentials_cannot_transfer_files() {
    let dir = TempDir::new().unwrap();
    let vault = make_vault(dir.path(), true);
    let mut input = ssh_save_input("monitor", TEST_SSH_KEY, vec!["uptime".into()]);
    input.sudo_password = Some(Zeroizing::new("mock-password".into()));
    vault.save_credential(input).unwrap();
    let entry = vault.load().unwrap().credentials["monitor"].clone();
    for sudo in [false, true] {
        let upload: SshUploadInput = serde_json::from_value(json!({
            "remote_path": "remote", "content": "data", "sudo": sudo
        }))
        .unwrap();
        let download: SshDownloadInput = serde_json::from_value(json!({
            "remote_path": "remote", "local_path": "local", "sudo": sudo
        }))
        .unwrap();
        assert!(matches!(
            execute_credential_ssh_upload_with_bin(
                "unused",
                &entry,
                &upload,
                None,
                &BTreeMap::new(),
                &[],
                None
            ),
            Err(OpenPassError::SshNotAllowed(_))
        ));
        assert!(matches!(
            execute_credential_ssh_download_with_bin("unused", &entry, &download, None, &[], None),
            Err(OpenPassError::SshNotAllowed(_))
        ));
    }
}

#[test]
fn downloads_replace_only_regular_files_on_request_and_preserve_failed_destinations() {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new().unwrap();
    let local = TempDir::new().unwrap();
    let vault = make_vault(dir.path(), true);
    vault
        .save_credential(ssh_save_input("deploy", TEST_SSH_KEY, vec![]))
        .unwrap();
    let entry = vault.load().unwrap().credentials["deploy"].clone();
    let ok = write_script(dir.path(), "mock", "printf replacement");
    let fail = write_script(dir.path(), "fail", "printf partial; exit 7");
    let original = write_secret_file(local.path(), "existing", "original", 0o644);
    let alias = local.path().join("alias");
    fs::hard_link(&original, &alias).unwrap();
    let download = |bin: &Path, path: &Path, overwrite| {
        let input = SshDownloadInput {
            remote_path: "file".into(),
            local_path: path.display().to_string(),
            overwrite,
            sudo: false,
            timeout_secs: Some(5),
        };
        execute_credential_ssh_download_with_bin(
            bin.to_str().unwrap(),
            &entry,
            &input,
            None,
            &[],
            Some(dir.path()),
        )
    };
    assert!(download(&ok, &original, false).is_err());
    assert_eq!(download(&fail, &original, true).unwrap().exit_code, 7);
    assert_eq!(fs::read_to_string(&original).unwrap(), "original");
    assert_eq!(download(&ok, &original, true).unwrap().exit_code, 0);
    assert_eq!(fs::read_to_string(&original).unwrap(), "replacement");
    assert_eq!(fs::read_to_string(&alias).unwrap(), "original");
    assert_eq!(
        fs::metadata(&original).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let link = local.path().join("link");
    symlink(&alias, &link).unwrap();
    assert!(download(&ok, &link, true).is_err());
    assert_eq!(fs::read_to_string(&alias).unwrap(), "original");
    assert!(download(&ok, &dir.path().join("vault.enc"), true).is_err());
}

#[test]
fn query_scrubbing_matches_the_form_encoded_wire_value() {
    let params = BTreeMap::from([("key".into(), "prefix:{{secret}}".into())]);
    for secret in ["space in value", "tilde~star*plus+", "café /+~", "a%20b"] {
        let (url, values) = apply_query_params("https://example.com/", &params, secret).unwrap();
        let encoded = url.split_once("key=").unwrap().1;
        assert!(values.iter().any(|v| v.as_str() == encoded));
        let pool: Vec<_> = values.iter().map(|v| v.as_str()).collect();
        assert_eq!(
            scrub_text(url.as_bytes(), &pool, 1024),
            "https://example.com/?key=[REDACTED]"
        );
        assert_eq!(
            scrub_text(url.as_bytes(), &[&format!("prefix:{secret}")], 1024),
            "https://example.com/?key=[REDACTED]"
        );
    }
}

#[test]
fn ssh_retarget_confirmation_identifies_password_reuse_and_new_destination() {
    use openpass::auth::OwnerAuthenticator;
    use openpass::vault::UpdateCredentialInput;
    use std::sync::Mutex;
    struct Recorder(Arc<Mutex<Vec<String>>>);
    impl OwnerAuthenticator for Recorder {
        fn authenticate(&self, reason: &str) -> openpass::error::Result<()> {
            self.0.lock().unwrap().push(reason.to_string());
            Ok(())
        }
    }
    let dir = TempDir::new().unwrap();
    let reasons = Arc::new(Mutex::new(Vec::new()));
    let vault = VaultManager::new(
        dir.path().into(),
        Box::new(FileKeyStore::new(dir.path().join("key"))),
        Box::new(Recorder(reasons.clone())),
    )
    .unwrap();
    let mut first = ssh_save_input("vps", TEST_SSH_KEY, vec![]);
    first.sudo_password = Some(Zeroizing::new("test-password".into()));
    let mut dest = vault.save_credential(first).unwrap().ssh.unwrap();
    dest.host = "new.example.com".into();
    let result = vault
        .update_credential(UpdateCredentialInput {
            name: "vps".into(),
            new_name: Some("prod".into()),
            ssh: Some(dest.clone()),
            ..Default::default()
        })
        .unwrap();
    assert!(result.has_sudo_password);
    dest.port = 22;
    vault
        .update_credential(UpdateCredentialInput {
            name: "prod".into(),
            ssh: Some(dest),
            sudo_password: Some(None),
            ..Default::default()
        })
        .unwrap();
    let recorded = reasons.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert!(recorded[1].contains("reuse saved sudo password"));
    assert!(recorded[1].contains("deploy@new.example.com:2222"));
    assert!(recorded[2].contains("clear sudo password"));
    assert!(!recorded[2].contains("reuse"));
    assert!(!recorded.join("").contains("test-password"));
}

#[test]
fn cli_propagates_ssh_status_and_resolves_local_paths_before_rpc() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Command;
    let home = TempDir::new_in("/tmp").unwrap();
    let cwd = TempDir::new().unwrap();
    let listener = UnixListener::bind(socket_path(home.path())).unwrap();
    for (args, code, timeout, expected) in [
        (vec!["ssh", "test", "check"], 7, false, 7),
        (vec!["ssh-upload", "test", "local", "remote"], 1, false, 1),
        (
            vec!["ssh-download", "test", "remote", "local"],
            -1,
            true,
            124,
        ),
        (
            vec!["ssh-download", "test", "remote", "local", "--overwrite"],
            0,
            false,
            0,
        ),
    ] {
        let proc = Command::new(env!("CARGO_BIN_EXE_openpass"))
            .arg("--home")
            .arg(home.path())
            .args(&args)
            .current_dir(cwd.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&client).read_line(&mut line).unwrap();
        let req: serde_json::Value = serde_json::from_str(&line).unwrap();
        let kind = if args[0] == "ssh" {
            "ssh"
        } else {
            assert_eq!(
                req["local_path"],
                json!(cwd.path().canonicalize().unwrap().join("local"))
            );
            if args[0] == "ssh-download" {
                assert_eq!(req["overwrite"], args.contains(&"--overwrite"));
            }
            "ssh_transfer"
        };
        let reply = json!({"kind":kind, "data": {"exit_code":code,"timed_out":timeout,"stdout":"","stderr":"","remote_path":"remote","bytes_transferred":0}});
        writeln!(client, "{reply}").unwrap();
        assert_eq!(
            proc.wait_with_output().unwrap().status.code(),
            Some(expected)
        );
    }
}

#[test]
fn mcp_marks_remote_failures_and_timeouts_as_errors() {
    struct FailedSsh;
    impl openpass::mcp::McpBackend for FailedSsh {
        fn call(&self, req: RpcRequest) -> RpcResponse {
            match req {
                RpcRequest::Ssh(_) => RpcResponse::Ssh(openpass::runner::RunCliOutput {
                    exit_code: 3,
                    stdout: String::new(),
                    stderr: "failed".into(),
                    timed_out: false,
                }),
                RpcRequest::SshUpload(_) | RpcRequest::SshDownload(_) => {
                    RpcResponse::SshTransfer(openpass::ssh::SshTransferOutput {
                        exit_code: -1,
                        stdout: String::new(),
                        stderr: String::new(),
                        timed_out: true,
                        bytes_transferred: 0,
                        remote_path: "file".into(),
                        local_path: None,
                        secrets_rendered: 0,
                    })
                }
                _ => panic!("unexpected request"),
            }
        }
    }
    let mut mcp = McpServer::new(FailedSsh);
    for (name, args, expected) in [
        (
            "openpass_ssh",
            json!({"credential":"test", "command":"check"}),
            "ssh_failed",
        ),
        (
            "openpass_ssh_upload",
            json!({"credential":"test", "remote_path":"file", "content":"test"}),
            "ssh_timeout",
        ),
        (
            "openpass_ssh_download",
            json!({"credential":"test", "remote_path":"file", "local_path":"local"}),
            "ssh_timeout",
        ),
    ] {
        let response = mcp
            .handle_line(
                &json!({
                    "jsonrpc": "2.0", "id": 1, "method":"tools/call",
                    "params":{"name":name,"arguments":args}
                })
                .to_string(),
            )
            .unwrap();
        assert_eq!(response["result"]["isError"], true);
        assert_eq!(response["result"]["structuredContent"]["error"], expected);
        assert_ne!(response["result"]["structuredContent"]["exit_code"], 0);
    }
}

#[test]
fn ssh_tilde_paths_extra_env_conflicts_and_sudo_password_reveal() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    // 1. Tilde remote_path expands ~/ on remote shell while safely quoting the suffix
    let mut vps = ssh_save_input("vps-home", TEST_SSH_KEY, vec![]);
    vps.sudo_password = Some(Zeroizing::new("vps_sudo_reveal_pw_123".into()));
    vault.save_credential(vps).unwrap();
    let entry = vault.load().unwrap().credentials["vps-home"].clone();

    let out_dir = tmp.path().join("tilde-out");
    fs::create_dir_all(&out_dir).unwrap();
    let up_script = write_script(
        tmp.path(),
        "mock-tilde-up.sh",
        &format!(
            "OUT=\"{}\"\ncat > /dev/null\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$OUT/args\"; done\n",
            out_dir.display()
        ),
    );
    let up_res = execute_credential_ssh_upload_with_bin(
        up_script.to_str().unwrap(),
        &entry,
        &SshUploadInput {
            remote_path: "~/app/.env".into(),
            local_path: None,
            content: Some("HELLO=1\n".into()),
            render_secrets: false,
            mode: None,
            sudo: false,
            timeout_secs: Some(10),
        },
        None,
        &BTreeMap::new(),
        &[],
        Some(tmp.path()),
    )
    .unwrap();
    assert_eq!(up_res.exit_code, 0);
    let up_cmd = fs::read_to_string(out_dir.join("args"))
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .to_string();
    assert!(
        up_cmd.contains("~/'app/.env'"),
        "expected unquoted tilde expansion in upload cmd: {up_cmd}"
    );

    // 2. Conflicting extra_env in multi-credential openpass_run is rejected; matching is allowed
    let broker = Broker::with_revealer(make_vault(tmp.path(), true), Box::new(NoopRevealer));
    let mut mcp = McpServer::new(broker);
    let sf1 = write_secret_file(files_dir.path(), "e1", "tok_one_1111", 0o600);
    let sf2 = write_secret_file(files_dir.path(), "e2", "tok_two_2222", 0o600);
    let sf3 = write_secret_file(files_dir.path(), "e3", "tok_three_3333", 0o600);
    assert_eq!(
        mcp_call(
            &mut mcp,
            1,
            "openpass_save_from_file",
            json!({
                "name": "c-one", "description": "one", "secret_file": sf1.to_string_lossy(),
                "env_var": "TOK_ONE", "allowed_clis": ["uname"],
                "extra_env": { "SHARED_ID": "acc_1" }
            })
        )["result"]["isError"],
        false
    );
    assert_eq!(
        mcp_call(
            &mut mcp,
            2,
            "openpass_save_from_file",
            json!({
                "name": "c-two", "description": "two", "secret_file": sf2.to_string_lossy(),
                "env_var": "TOK_TWO", "allowed_clis": ["uname"],
                "extra_env": { "SHARED_ID": "acc_2" }
            })
        )["result"]["isError"],
        false
    );
    assert_eq!(
        mcp_call(
            &mut mcp,
            3,
            "openpass_save_from_file",
            json!({
                "name": "c-three", "description": "three", "secret_file": sf3.to_string_lossy(),
                "env_var": "TOK_THREE", "allowed_clis": ["uname"],
                "extra_env": { "SHARED_ID": "acc_1" }
            })
        )["result"]["isError"],
        false
    );
    assert_eq!(
        mcp_call(
            &mut mcp,
            4,
            "openpass_run",
            json!({ "credentials": ["c-one", "c-two"], "binary": "uname", "args": ["-s"] })
        )["result"]["isError"],
        true
    );
    assert_eq!(
        mcp_call(
            &mut mcp,
            5,
            "openpass_run",
            json!({ "credentials": ["c-one", "c-three"], "binary": "uname", "args": ["-s"] })
        )["result"]["isError"],
        false
    );

    // 3. openpass_reveal supports field: "sudo_password" without exposing value to agent
    let revealed = mcp_call(
        &mut mcp,
        6,
        "openpass_reveal",
        json!({ "name": "vps-home", "field": "sudo_password" }),
    );
    assert_eq!(revealed["result"]["isError"], false);
    assert_eq!(
        revealed["result"]["structuredContent"]["name"],
        "vps-home (sudo password)"
    );
    assert!(!revealed.to_string().contains("vps_sudo_reveal_pw_123"));

    // Requesting sudo_password on a credential without one fails cleanly
    let no_sudo = mcp_call(
        &mut mcp,
        7,
        "openpass_reveal",
        json!({ "name": "c-one", "field": "sudo_password" }),
    );
    assert_eq!(no_sudo["result"]["isError"], true);
}

#[test]
fn update_rotates_secret_updates_clis_and_propagates_kerberos_links() {
    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let reasons = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    struct CaptureAuth {
        reasons: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl openpass::auth::OwnerAuthenticator for CaptureAuth {
        fn authenticate(&self, reason: &str) -> openpass::error::Result<()> {
            self.reasons.lock().unwrap().push(reason.to_string());
            Ok(())
        }
    }

    let make_cap_vault = || {
        VaultManager::new(
            tmp.path().to_path_buf(),
            Box::new(FileKeyStore::new(tmp.path().join("test-master.key"))),
            Box::new(CaptureAuth {
                reasons: Arc::clone(&reasons),
            }),
        )
        .unwrap()
    };

    let mut mcp = McpServer::new(Broker::with_revealer(
        make_cap_vault(),
        Box::new(NoopRevealer),
    ));

    // Save plain login credential `einfra cz`
    let f1 = write_secret_file(files_dir.path(), "pw1", "old_einfra_pw_111\n", 0o600);
    let saved = mcp_call(
        &mut mcp,
        1,
        "openpass_save_from_file",
        json!({
            "name": "einfra cz",
            "description": "e-INFRA CZ and MetaCentrum login",
            "username": "yoncz",
            "tags": ["global", "hpc"],
            "secret_file": f1.to_string_lossy()
        }),
    );
    assert_eq!(saved["result"]["isError"], false);

    // 1. One-field password rotation via openpass_update keeps all metadata untouched
    let f2 = write_secret_file(files_dir.path(), "pw2", "new_einfra_pw_222\n", 0o600);
    let rotated = mcp_call(
        &mut mcp,
        2,
        "openpass_update",
        json!({
            "name": "einfra cz",
            "secret_file": f2.to_string_lossy()
        }),
    );
    assert_eq!(rotated["result"]["isError"], false);
    assert!(!f2.exists(), "secret_file must be deleted after update");
    assert!(!rotated.to_string().contains("new_einfra_pw_222"));
    assert_eq!(
        rotated["result"]["structuredContent"]["credential"]["description"],
        "e-INFRA CZ and MetaCentrum login"
    );
    assert_eq!(
        rotated["result"]["structuredContent"]["credential"]["username"],
        "yoncz"
    );
    assert_eq!(
        rotated["result"]["structuredContent"]["credential"]["tags"],
        json!(["global", "hpc"])
    );
    let last_reason = reasons.lock().unwrap().last().cloned().unwrap();
    assert!(
        last_reason.contains("REPLACE secret") && last_reason.contains("einfra cz"),
        "expected REPLACE secret in Touch ID prompt, got: {last_reason}"
    );
    let loaded = make_cap_vault().load().unwrap();
    assert_eq!(
        loaded.credentials["einfra cz"].secret.as_str(),
        "new_einfra_pw_222"
    );

    // 2. Promote `einfra cz` to SSH password auth with one update call (no password re-entry)
    let promoted = mcp_call(
        &mut mcp,
        3,
        "openpass_update",
        json!({
            "name": "einfra cz",
            "ssh": {
                "host": "skirit.metacentrum.cz",
                "user": "yoncz",
                "auth": "password"
            }
        }),
    );
    assert_eq!(promoted["result"]["isError"], false);
    assert_eq!(
        promoted["result"]["structuredContent"]["credential"]["ssh"]["auth"],
        "password"
    );

    // Reject switching a login password entry to key auth (secret isn't a PEM key)
    let bad_key_switch = mcp_call(
        &mut mcp,
        4,
        "openpass_update",
        json!({
            "name": "einfra cz",
            "ssh": {
                "host": "skirit.metacentrum.cz",
                "user": "yoncz",
                "auth": "key"
            }
        }),
    );
    assert_eq!(bad_key_switch["result"]["isError"], true);

    // 3. Save a key-based SSH credential linked via kerberos.password_credential to `einfra cz`
    let kf = write_secret_file(files_dir.path(), "sshkey", TEST_SSH_KEY, 0o600);
    let meta_saved = mcp_call(
        &mut mcp,
        5,
        "openpass_save_from_file",
        json!({
            "name": "meta-skirit",
            "description": "MetaCentrum skirit key + Kerberos",
            "preset": "ssh",
            "secret_file": kf.to_string_lossy(),
            "ssh": {
                "host": "skirit.metacentrum.cz",
                "user": "yoncz",
                "auth": "key",
                "kerberos": {
                    "principal": "yoncz@META",
                    "renewable": "7d",
                    "password_credential": "einfra cz"
                }
            }
        }),
    );
    assert_eq!(meta_saved["result"]["isError"], false);

    // Renaming `einfra cz` -> `e-INFRA CZ` updates the Kerberos link automatically!
    let renamed = mcp_call(
        &mut mcp,
        6,
        "openpass_update",
        json!({ "name": "einfra cz", "new_name": "e-INFRA CZ", "allowed_clis": ["uname"] }),
    );
    assert_eq!(renamed["result"]["isError"], false);
    assert_eq!(
        renamed["result"]["structuredContent"]["credential"]["allowed_clis"],
        json!(["uname"])
    );
    let refreshed = make_cap_vault().load().unwrap();
    assert_eq!(
        refreshed.credentials["meta-skirit"]
            .ssh
            .as_ref()
            .unwrap()
            .kerberos
            .as_ref()
            .unwrap()
            .password_credential
            .as_deref(),
        Some("e-INFRA CZ")
    );
}

#[test]
fn ssh_password_auth_uses_askpass_socket_without_secret_on_disk_or_env() {
    use openpass::ssh::{SshRuntimeOptions, execute_credential_ssh_with_options};
    use openpass::vault::SshAuthMode;

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    let pw = "einfra_ultra_secret_pw_4242!";

    vault
        .save_credential(SaveCredentialInput {
            name: "einfra-pw".into(),
            description: "MetaCentrum password SSH".into(),
            ssh: Some(SshConfig {
                host: "skirit.metacentrum.cz".into(),
                port: 22,
                user: "yoncz".into(),
                auth: SshAuthMode::Password,
                known_hosts: None,
                host_key: Some(
                    "skirit.metacentrum.cz ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey".into(),
                ),
                allowed_commands: vec![],
                kerberos: None,
                control_persist_secs: Some(0),
            }),
            secret: Zeroizing::new(pw.into()),
            ..Default::default()
        })
        .unwrap();

    let entry = vault.load().unwrap().credentials["einfra-pw"].clone();
    let out_dir = tmp.path().join("askpass-out");
    fs::create_dir_all(&out_dir).unwrap();

    // Mock ssh script verifies env/wrapper contain NO secret, invokes $SSH_ASKPASS (real `openpass __askpass`),
    // and writes what askpass returned so we can assert the Unix socket transport worked end-to-end.
    let script = format!(
        r#"OUT="{}"
for a in "$@"; do printf '%s\n' "$a" >> "$OUT/args"; done
env > "$OUT/env"
cp "$SSH_ASKPASS" "$OUT/wrapper_copy"
printf '%s' "$SSH_ASKPASS" > "$OUT/wrapper_path"
printf '%s' "$OPENPASS_ASKPASS_SOCK" > "$OUT/sock_path"
ASKED=$("$SSH_ASKPASS" "yoncz@skirit's password: ")
printf '%s' "$ASKED" > "$OUT/asked_pw"
printf 'leaked in stdout: %s\n' "$ASKED"
"#,
        out_dir.display()
    );
    let mock_ssh = write_script(tmp.path(), "mock-ssh-pw.sh", &script);
    let openpass_bin = Path::new(env!("CARGO_BIN_EXE_openpass"));

    let out = execute_credential_ssh_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "hostname".into(),
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        SshRuntimeOptions {
            kinit_password: None,
            kerberos: Some(false),
            control_dir: None,
            askpass_bin: Some(openpass_bin),
        },
    )
    .unwrap();

    assert_eq!(out.exit_code, 0);
    assert!(!out.stdout.contains(pw) && out.stdout.contains("[REDACTED]"));
    assert_eq!(fs::read_to_string(out_dir.join("asked_pw")).unwrap(), pw);

    // Password must NEVER appear in env or wrapper script on disk
    assert!(
        !fs::read_to_string(out_dir.join("env"))
            .unwrap()
            .contains(pw)
    );
    assert!(
        !fs::read_to_string(out_dir.join("wrapper_copy"))
            .unwrap()
            .contains(pw)
    );
    let args_raw = fs::read_to_string(out_dir.join("args")).unwrap();
    assert!(args_raw.contains("BatchMode=no"));
    assert!(args_raw.contains("StrictHostKeyChecking=yes"));
    assert!(args_raw.contains("PreferredAuthentications=password,keyboard-interactive"));

    // Askpass socket and wrapper must be cleaned up immediately after command exits
    let wrapper_path = fs::read_to_string(out_dir.join("wrapper_path")).unwrap();
    let sock_path = fs::read_to_string(out_dir.join("sock_path")).unwrap();
    assert!(!Path::new(&wrapper_path).exists());
    assert!(!Path::new(&sock_path).exists());
}

#[test]
fn ssh_kerberos_auto_refresh_control_master_and_linked_credential() {
    use openpass::ssh::{SshRuntimeOptions, execute_credential_ssh_with_options};
    use openpass::vault::{KerberosConfig, SshAuthMode};

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    let krb_pw = "meta_kerberos_secret_7788!";

    vault
        .save_credential(SaveCredentialInput {
            name: "einfra cz".into(),
            description: "e-INFRA login".into(),
            username: Some("yoncz".into()),
            secret: Zeroizing::new(krb_pw.into()),
            ..Default::default()
        })
        .unwrap();

    vault
        .save_credential(SaveCredentialInput {
            name: "meta-skirit".into(),
            description: "MetaCentrum SSH key + Kerberos".into(),
            preset: Some("ssh".into()),
            ssh: Some(SshConfig {
                host: "skirit.metacentrum.cz".into(),
                port: 22,
                user: "yoncz".into(),
                auth: SshAuthMode::Key,
                known_hosts: None,
                host_key: Some(
                    "skirit.metacentrum.cz ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey".into(),
                ),
                allowed_commands: vec![],
                kerberos: Some(KerberosConfig {
                    principal: "yoncz@META".into(),
                    ccache: None,
                    renewable: "7d".into(),
                    password_credential: Some("einfra cz".into()),
                }),
                control_persist_secs: Some(180),
            }),
            secret: Zeroizing::new(TEST_SSH_KEY.into()),
            ..Default::default()
        })
        .unwrap();

    let entry = vault.load().unwrap().credentials["meta-skirit"].clone();
    let linked_pw = vault.load().unwrap().credentials["einfra cz"]
        .secret
        .clone();

    let fake_bin = tmp.path().join("fake-krb-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let state_dir = tmp.path().join("krb-state");
    fs::create_dir_all(&state_dir).unwrap();

    // Mock `klist`: succeeds only if `$STATE/valid` exists and prints the cached principal when not `-s`
    write_script(
        &fake_bin,
        "klist",
        &format!(
            r#"printf '%s' "$KRB5CCNAME" > "{0}/ccache"
if [ ! -f "{0}/valid" ]; then exit 1; fi
if [ "${{1:-}}" != "-s" ]; then
    printf 'Default principal: %s\n' "$(cat "{0}/principal")"
fi
exit 0
"#,
            state_dir.display()
        ),
    );
    // Mock `kinit`: fails on `-R`, succeeds on `-f -r 7d yoncz@META` and records stdin password + principal
    write_script(
        &fake_bin,
        "kinit",
        &format!(
            r#"if [ "$1" = "-R" ]; then exit 1; fi
printf '%s\n' "$*" > "{0}/kinit_args"
for a in "$@"; do last_arg="$a"; done
printf '%s' "$last_arg" > "{0}/principal"
IFS= read -r pw
printf '%s' "$pw" > "{0}/kinit_pw"
touch "{0}/valid"
printf 'kinit echo: %s\n' "$pw"
"#,
            state_dir.display()
        ),
    );

    // Mock `ssh`: records argv and executes the remote command (last arg) with fake_bin in PATH
    let mock_ssh = write_script(
        tmp.path(),
        "mock-ssh-krb.sh",
        &format!(
            r#"for a in "$@"; do printf '%s\n' "$a" >> "{0}/ssh_args"; last="$a"; done
PATH="{1}:$PATH" sh -c "$last"
"#,
            state_dir.display(),
            fake_bin.display()
        ),
    );

    let mux_dir = tmp.path().join("mux");

    // 1. Expired ticket: runs kinit with linked password, exports KRB5CCNAME, and gives inner cmd EOF on stdin
    let out1 = execute_credential_ssh_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "echo ccache=$KRB5CCNAME stdin=$(cat | wc -c | tr -d ' ')".into(),
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        std::slice::from_ref(&linked_pw),
        SshRuntimeOptions {
            kinit_password: Some(linked_pw.as_str()),
            kerberos: None,
            control_dir: Some(&mux_dir),
            askpass_bin: None,
        },
    )
    .unwrap();
    assert_eq!(out1.exit_code, 0, "stderr: {}", out1.stderr);
    let expected_ccache = openpass::ssh::default_kerberos_ccache("yoncz", "yoncz@META");
    assert!(
        out1.stdout.contains(&format!("ccache={expected_ccache}")),
        "expected principal-scoped ccache {expected_ccache}, got: {}",
        out1.stdout
    );
    assert!(out1.stdout.contains("stdin=0"));
    assert!(!out1.stdout.contains(krb_pw));
    assert_eq!(
        fs::read_to_string(state_dir.join("kinit_args"))
            .unwrap()
            .trim(),
        "-f -r 7d yoncz@META"
    );
    assert_eq!(
        fs::read_to_string(state_dir.join("kinit_pw")).unwrap(),
        krb_pw
    );

    // Verify ControlMaster flags were passed
    let ssh_args = fs::read_to_string(state_dir.join("ssh_args")).unwrap();
    assert!(ssh_args.contains("ControlMaster=auto"));
    assert!(ssh_args.contains("ControlPersist=180"));
    assert!(ssh_args.contains("ControlPath="));

    // 2. Ticket now valid (`$STATE/valid` exists): kinit is NOT re-invoked and inner cmd still sees EOF
    let _ = fs::remove_file(state_dir.join("kinit_args"));
    let out2 = execute_credential_ssh_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "echo ok stdin=$(cat | wc -c | tr -d ' ')".into(),
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        std::slice::from_ref(&linked_pw),
        SshRuntimeOptions {
            kinit_password: Some(linked_pw.as_str()),
            kerberos: None,
            control_dir: None,
            askpass_bin: None,
        },
    )
    .unwrap();
    assert_eq!(out2.exit_code, 0);
    assert!(out2.stdout.contains("ok stdin=0"));
    assert!(
        !state_dir.join("kinit_args").exists(),
        "kinit should be skipped when klist -s succeeds"
    );
}

#[test]
fn ssh_directory_sync_upload_download_excludes_and_rejects_traversal() {
    use openpass::ssh::{
        SshRuntimeOptions, SshSyncDirection, SshSyncInput, execute_credential_ssh_sync_with_options,
    };

    let tmp = TempDir::new().unwrap();
    let vault_home = tmp.path().join("vault-home");
    let vault = make_vault(&vault_home, true);
    vault
        .save_credential(ssh_save_input("sync-vps", TEST_SSH_KEY, vec![]))
        .unwrap();
    let entry = vault.load().unwrap().credentials["sync-vps"].clone();

    // Local source tree with nested files and excluded patterns
    let local_src = tmp.path().join("local-src");
    fs::create_dir_all(local_src.join("sub")).unwrap();
    fs::create_dir_all(local_src.join(".git")).unwrap();
    fs::write(local_src.join("train.py"), "print('hello path d')\n").unwrap();
    fs::write(local_src.join("sub/config.json"), "{\"rank\": 32}\n").unwrap();
    fs::write(local_src.join("huge.sif"), "excluded container").unwrap();
    fs::write(local_src.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    let remote_dir = tmp.path().join("remote-dir");
    // Mock ssh that executes the remote command (last arg) directly via `sh -c`
    let mock_ssh = write_script(
        tmp.path(),
        "mock-ssh-sync.sh",
        "for a in \"$@\"; do last=\"$a\"; done\nexec sh -c \"$last\"\n",
    );

    // 1. Upload with excludes
    let up = execute_credential_ssh_sync_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Upload,
            local_dir: local_src.display().to_string(),
            remote_dir: remote_dir.display().to_string(),
            excludes: vec![".git".into(), "*.sif".into()],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(30),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap();
    assert_eq!(up.exit_code, 0, "stderr: {}", up.stderr);
    assert!(up.bytes_transferred > 0);
    assert!(up.files_transferred >= 2);
    assert_eq!(
        fs::read_to_string(remote_dir.join("train.py")).unwrap(),
        "print('hello path d')\n"
    );
    assert_eq!(
        fs::read_to_string(remote_dir.join("sub/config.json")).unwrap(),
        "{\"rank\": 32}\n"
    );
    assert!(!remote_dir.join("huge.sif").exists());
    assert!(!remote_dir.join(".git").exists());

    // 2. Download back to a fresh local directory
    let local_dst = tmp.path().join("local-dst");
    let down = execute_credential_ssh_sync_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: local_dst.display().to_string(),
            remote_dir: remote_dir.display().to_string(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(30),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap();
    assert_eq!(down.exit_code, 0, "stderr: {}", down.stderr);
    assert_eq!(
        fs::read_to_string(local_dst.join("sub/config.json")).unwrap(),
        "{\"rank\": 32}\n"
    );

    // 3. Reject syncing into vault_home_dir
    let bad_vault = execute_credential_ssh_sync_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: vault_home.join("evil").display().to_string(),
            remote_dir: remote_dir.display().to_string(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    );
    assert!(matches!(bad_vault, Err(OpenPassError::InvalidArgument(_))));

    // 4. Reject malicious tar archive containing `../escape.txt`
    let evil_tar_path = tmp.path().join("evil.tar.gz");
    let status = std::process::Command::new("python3")
        .arg("-c")
        .arg(format!(
            "import tarfile, io; tf=tarfile.open({:?}, 'w:gz'); ti=tarfile.TarInfo('../escape.txt'); data=b'pwn'; ti.size=len(data); tf.addfile(ti, io.BytesIO(data)); tf.close()",
            evil_tar_path
        ))
        .status()
        .unwrap();
    assert!(status.success());
    let evil_ssh = write_script(
        tmp.path(),
        "evil-ssh-sync.sh",
        &format!("cat '{}'\n", evil_tar_path.display()),
    );
    let safe_dst = tmp.path().join("safe-dst");
    let err = execute_credential_ssh_sync_with_options(
        evil_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: safe_dst.display().to_string(),
            remote_dir: "/remote".into(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("path traversal"),
        "expected path traversal refusal, got: {err}"
    );
    assert!(!tmp.path().join("escape.txt").exists());
}

#[test]
fn ssh_bootstrap_generates_key_installs_via_askpass_and_gates_on_touch_id() {
    use openpass::broker::SshBootstrapRequest;
    use openpass::vault::{KerberosConfig, SshAuthMode};

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    let login_pw = "bootstrap_einfra_pw_9876!";

    vault
        .save_credential(SaveCredentialInput {
            name: "einfra cz".into(),
            description: "e-INFRA login".into(),
            username: Some("yoncz".into()),
            secret: Zeroizing::new(login_pw.into()),
            ..Default::default()
        })
        .unwrap();

    // Generate a real ed25519 host pubkey to return from mock ssh-keyscan
    let host_key_base = tmp.path().join("host_ed25519");
    assert!(
        std::process::Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&host_key_base)
            .output()
            .unwrap()
            .status
            .success()
    );
    let host_pub = fs::read_to_string(tmp.path().join("host_ed25519.pub")).unwrap();
    let host_parts: Vec<&str> = host_pub.split_whitespace().collect();
    let scanned_line = format!("skirit.metacentrum.cz {} {}", host_parts[0], host_parts[1]);

    let mock_keyscan = write_script(
        tmp.path(),
        "mock-keyscan.sh",
        &format!("printf '%s\\n' '{}'\n", scanned_line),
    );
    let fake_remote_home = tmp.path().join("remote-home");
    fs::create_dir_all(fake_remote_home.join(".ssh")).unwrap();
    // Pre-populate authorized_keys WITHOUT a trailing newline to test P2 newline preservation
    let existing_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExistingKeyWithoutNewline user@host";
    fs::write(fake_remote_home.join(".ssh/authorized_keys"), existing_key).unwrap();
    let marker = tmp.path().join("ssh_called");
    let verified_marker = tmp.path().join("ssh_key_verified");
    let mock_ssh = write_script(
        tmp.path(),
        "mock-bootstrap-ssh.sh",
        &format!(
            r#"touch "{0}"
if [ -n "${{SSH_ASKPASS:-}}" ]; then
    ASKED=$("$SSH_ASKPASS" "password:")
    [ "$ASKED" = "{1}" ] || {{ echo "wrong password" >&2; exit 255; }}
    for a in "$@"; do last="$a"; done
    HOME="{2}" sh -c "$last"
else
    KEY_FILE=""
    PREV=""
    for a in "$@"; do
        if [ "$PREV" = "-i" ]; then KEY_FILE="$a"; fi
        PREV="$a"
        last="$a"
    done
    [ -n "$KEY_FILE" ] || {{ echo "missing -i key" >&2; exit 255; }}
    PUB=$(ssh-keygen -y -f "$KEY_FILE")
    grep -Fq "$PUB" "{2}/.ssh/authorized_keys" || {{ echo "key not authorized" >&2; exit 255; }}
    touch "{3}"
    HOME="{2}" sh -c "$last"
fi
"#,
            marker.display(),
            login_pw,
            fake_remote_home.display(),
            verified_marker.display()
        ),
    );

    let openpass_bin = Path::new(env!("CARGO_BIN_EXE_openpass"));

    // 1. Denied Touch ID must fail BEFORE touching mock_ssh!
    let denied_broker = Broker::new(make_vault(tmp.path(), false));
    let denied = denied_broker.ssh_bootstrap_with_bins(
        SshBootstrapRequest {
            name: "meta-key".into(),
            description: "MetaCentrum key".into(),
            host: "skirit.metacentrum.cz".into(),
            user: "yoncz".into(),
            port: 22,
            password_credential: Some("einfra cz".into()),
            one_time_password_file: None,
            known_hosts: None,
            host_key: None,
            allowed_commands: vec![],
            kerberos: None,
            control_persist_secs: None,
            tags: vec![],
            overwrite: false,
            timeout_secs: Some(15),
        },
        mock_ssh.to_str().unwrap(),
        "ssh-keygen",
        mock_keyscan.to_str().unwrap(),
        Some(openpass_bin),
    );
    assert!(matches!(denied, Err(OpenPassError::AuthDenied)));
    assert!(
        !marker.exists(),
        "ssh must not be invoked when Touch ID is denied"
    );

    // 2. Approved Touch ID installs public key into remote authorized_keys & saves pinned key credential
    let broker = Broker::new(make_vault(tmp.path(), true));
    let res = broker
        .ssh_bootstrap_with_bins(
            SshBootstrapRequest {
                name: "meta-key".into(),
                description: "MetaCentrum ed25519 key + Kerberos".into(),
                host: "skirit.metacentrum.cz".into(),
                user: "yoncz".into(),
                port: 22,
                password_credential: Some("einfra cz".into()),
                one_time_password_file: None,
                known_hosts: None,
                host_key: None,
                allowed_commands: vec![],
                kerberos: Some(KerberosConfig {
                    principal: "yoncz@META".into(),
                    ccache: None,
                    renewable: "7d".into(),
                    password_credential: Some("einfra cz".into()),
                }),
                control_persist_secs: Some(300),
                tags: vec!["hpc".into()],
                overwrite: false,
                timeout_secs: Some(15),
            },
            mock_ssh.to_str().unwrap(),
            "ssh-keygen",
            mock_keyscan.to_str().unwrap(),
            Some(openpass_bin),
        )
        .unwrap();

    assert!(res.saved);
    assert!(res.public_key.starts_with("ssh-ed25519 "));
    assert!(
        res.host_key_fingerprint
            .as_deref()
            .unwrap()
            .starts_with("SHA256:")
    );

    let auth_keys_path = fake_remote_home.join(".ssh/authorized_keys");
    let installed = fs::read_to_string(&auth_keys_path).unwrap();
    let lines: Vec<&str> = installed.lines().collect();
    assert_eq!(lines[0], existing_key);
    assert!(lines.contains(&res.public_key.as_str()));
    assert!(
        verified_marker.exists(),
        "bootstrap must verify key login before succeeding"
    );
    assert_eq!(
        fs::metadata(&auth_keys_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let stored = vault.load().unwrap().credentials["meta-key"].clone();
    assert!(
        stored
            .secret
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
    );
    let ssh_cfg = stored.ssh.as_ref().unwrap();
    assert_eq!(ssh_cfg.auth, SshAuthMode::Key);
    assert_eq!(ssh_cfg.host_key.as_deref(), Some(scanned_line.as_str()));
    assert_eq!(
        ssh_cfg
            .kerberos
            .as_ref()
            .unwrap()
            .password_credential
            .as_deref(),
        Some("einfra cz")
    );
}

#[test]
fn loopback_http_proxy_injects_auth_blocks_unauth_and_scrubs_responses() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use openpass::proxy::{ProxyConfig, RunningProxy};

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    let real_api_key = "sk-einfra-real-secret-99887766";

    vault
        .save_credential(SaveCredentialInput {
            name: "einfra-llm".into(),
            description: "e-INFRA LLM gateway".into(),
            preset: Some("custom".into()),
            origins: vec!["https://llm.ai.e-infra.cz".into()],
            headers: Some(BTreeMap::from([(
                "Authorization".into(),
                "Bearer {{secret}}".into(),
            )])),
            secret: Zeroizing::new(real_api_key.into()),
            ..Default::default()
        })
        .unwrap();

    // Start a tiny local mock upstream HTTP server that verifies the real Authorization header
    // and intentionally echoes the key back in its JSON body to verify scrubbing!
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_handle = std::thread::spawn(move || {
        for stream in upstream_listener.incoming().take(2) {
            let mut stream = stream.unwrap();
            let cloned = stream.try_clone().unwrap();
            let mut reader = BufReader::new(cloned);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut auth_hdr = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let t = line.trim();
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':')
                    && k.eq_ignore_ascii_case("authorization")
                {
                    auth_hdr = v.trim().to_string();
                }
            }
            let body = if auth_hdr == format!("Bearer {real_api_key}") {
                format!(
                    "{{\"ok\":true,\"path\":\"{}\",\"echo\":\"{real_api_key}\"}}",
                    req_line.split_whitespace().nth(1).unwrap_or("")
                )
            } else {
                format!("{{\"ok\":false,\"got\":\"{auth_hdr}\"}}")
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let entry = vault.load().unwrap().credentials["einfra-llm"].clone();
    let mut proxy = RunningProxy::start_with_test_origin(
        &entry,
        format!("http://127.0.0.1:{upstream_port}"),
        vec![entry.secret.clone()],
        &ProxyConfig {
            port: 0,
            origin: None,
            idle_timeout_secs: Some(60),
        },
    )
    .unwrap();

    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent();

    // 1. Missing or wrong token gets 401 Unauthorized
    let unauth = agent
        .get(&format!("{}/v1/models", proxy.base_url))
        .header("Authorization", "Bearer wrong_token")
        .call()
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // 2. Valid Bearer dummy token injects real key upstream and scrubs echoed real key!
    let mut ok1 = agent
        .get(&format!("{}/v1/models", proxy.base_url))
        .header("Authorization", &format!("Bearer {}", proxy.token))
        .call()
        .unwrap();
    assert_eq!(ok1.status().as_u16(), 200);
    let body1 = ok1.body_mut().read_to_string().unwrap();
    assert!(body1.contains("\"ok\":true"), "body1: {body1}");
    assert!(body1.contains("/v1/models"));
    assert!(!body1.contains(real_api_key));
    assert!(body1.contains("[REDACTED]"));

    // 3. Valid x-api-key dummy token also works (e.g. Anthropic SDK style)
    let mut ok2 = agent
        .get(&format!("{}/v1/chat", proxy.base_url))
        .header("x-api-key", &proxy.token)
        .call()
        .unwrap();
    assert_eq!(ok2.status().as_u16(), 200);
    let body2 = ok2.body_mut().read_to_string().unwrap();
    assert!(body2.contains("\"ok\":true"));
    assert!(!body2.contains(real_api_key));

    proxy.stop();
    upstream_handle.join().unwrap();

    // 4. MCP openpass_proxy_start + openpass_proxy_stop lifecycle
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), true)));
    let started = mcp_call(
        &mut mcp,
        1,
        "openpass_proxy_start",
        json!({ "credential": "einfra-llm", "idle_timeout_secs": 120 }),
    );
    assert_eq!(started["result"]["isError"], false);
    let proxy_id = started["result"]["structuredContent"]["proxy_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        started["result"]["structuredContent"]["base_url"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:")
    );
    assert!(!started.to_string().contains(real_api_key));

    let stopped = mcp_call(
        &mut mcp,
        2,
        "openpass_proxy_stop",
        json!({ "proxy_id": proxy_id }),
    );
    assert_eq!(stopped["result"]["isError"], false);
    assert_eq!(stopped["result"]["structuredContent"]["stopped"], true);
}

#[test]
fn askpass_rejects_unrelated_process_and_closes_after_first_read() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    use openpass::ssh::{SshRuntimeOptions, execute_credential_ssh_with_options};
    use openpass::vault::SshAuthMode;

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    let pw = "single_shot_askpass_pw_4242!";

    vault
        .save_credential(SaveCredentialInput {
            name: "pw-strict".into(),
            description: "Password SSH strict askpass".into(),
            preset: Some("ssh".into()),
            ssh: Some(SshConfig {
                host: "skirit.metacentrum.cz".into(),
                port: 22,
                user: "yoncz".into(),
                auth: SshAuthMode::Password,
                known_hosts: None,
                host_key: Some(
                    "skirit.metacentrum.cz ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey".into(),
                ),
                allowed_commands: vec![],
                kerberos: None,
                control_persist_secs: None,
            }),
            secret: Zeroizing::new(pw.into()),
            ..Default::default()
        })
        .unwrap();

    let entry = vault.load().unwrap().credentials["pw-strict"].clone();
    let sock_file = tmp.path().join("sock_path");
    let go_file = tmp.path().join("go_flag");
    let first_read = tmp.path().join("first_read");
    let second_read = tmp.path().join("second_read");

    let mock_ssh = write_script(
        tmp.path(),
        "mock-ssh-askpass-strict.sh",
        &format!(
            r#"printf '%s' "$OPENPASS_ASKPASS_SOCK" > "{0}"
i=0
while [ ! -f "{1}" ] && [ "$i" -lt 100 ]; do
    sleep 0.05
    i=$((i + 1))
done
"$SSH_ASKPASS" "password:" > "{2}" 2>/dev/null || true
"$SSH_ASKPASS" "password:" > "{3}" 2>/dev/null || true
echo done
"#,
            sock_file.display(),
            go_file.display(),
            first_read.display(),
            second_read.display()
        ),
    );

    let openpass_bin = Path::new(env!("CARGO_BIN_EXE_openpass")).to_path_buf();
    let sock_file_t = sock_file.clone();
    let go_file_t = go_file.clone();

    // Unrelated thread in the parent test process (NOT a descendant of mock_ssh) tries to steal the secret
    let attacker = std::thread::spawn(move || {
        for _ in 0..100 {
            if let Ok(path) = fs::read_to_string(&sock_file_t)
                && !path.trim().is_empty()
            {
                let mut buf = String::new();
                if let Ok(mut stream) = UnixStream::connect(path.trim()) {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.read_to_string(&mut buf);
                }
                fs::write(&go_file_t, "go").unwrap();
                return buf;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::write(&go_file_t, "go").unwrap();
        "timed_out".to_string()
    });

    let out = execute_credential_ssh_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "id".into(),
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        SshRuntimeOptions {
            kinit_password: None,
            kerberos: None,
            control_dir: None,
            askpass_bin: Some(&openpass_bin),
        },
    )
    .unwrap();
    let stolen = attacker.join().unwrap();

    assert_eq!(out.exit_code, 0);
    #[cfg(target_os = "macos")]
    assert!(
        stolen.is_empty(),
        "unrelated process must not receive askpass password, got: {stolen:?}"
    );
    assert_eq!(
        fs::read_to_string(&first_read).unwrap().trim(),
        pw,
        "legitimate ssh child must receive password on first read"
    );
    assert!(
        fs::read_to_string(&second_read).unwrap().trim().is_empty(),
        "askpass socket must close immediately after single password delivery"
    );
}

#[test]
fn delete_clears_kerberos_links_and_kerberos_scoping_and_bypass_work() {
    use openpass::ssh::{
        SshRuntimeOptions, default_kerberos_ccache, execute_credential_ssh_with_options,
    };
    use openpass::vault::{KerberosConfig, SshAuthMode};

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    vault
        .save_credential(SaveCredentialInput {
            name: "einfra cz".into(),
            description: "Original e-INFRA login".into(),
            secret: Zeroizing::new("old_einfra_pw_1111".into()),
            ..Default::default()
        })
        .unwrap();
    vault
        .save_credential(SaveCredentialInput {
            name: "meta-skirit".into(),
            description: "MetaCentrum key".into(),
            preset: Some("ssh".into()),
            ssh: Some(SshConfig {
                host: "skirit.metacentrum.cz".into(),
                port: 22,
                user: "yoncz".into(),
                auth: SshAuthMode::Key,
                known_hosts: None,
                host_key: Some(
                    "skirit.metacentrum.cz ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey".into(),
                ),
                allowed_commands: vec![],
                kerberos: Some(KerberosConfig {
                    principal: "yoncz@META".into(),
                    ccache: None,
                    renewable: "7d".into(),
                    password_credential: Some("einfra cz".into()),
                }),
                control_persist_secs: None,
            }),
            secret: Zeroizing::new(TEST_SSH_KEY.into()),
            ..Default::default()
        })
        .unwrap();

    // P0 #2: Deleting `einfra cz` clears inbound kerberos.password_credential links
    vault.delete_credential("einfra cz").unwrap();
    // Recreating `einfra cz` with a different secret must NOT silently re-link
    vault
        .save_credential(SaveCredentialInput {
            name: "einfra cz".into(),
            description: "Brand new unrelated token".into(),
            secret: Zeroizing::new("unrelated_api_secret_9999".into()),
            ..Default::default()
        })
        .unwrap();
    let meta = vault.load().unwrap().credentials["meta-skirit"].clone();
    assert_eq!(
        meta.ssh
            .as_ref()
            .unwrap()
            .kerberos
            .as_ref()
            .unwrap()
            .password_credential,
        None,
        "deleting a credential must clear inbound kerberos links"
    );

    // P1 #8: Distinct principals on the same SSH user get distinct default ccaches
    assert_ne!(
        default_kerberos_ccache("yoncz", "yoncz@META"),
        default_kerberos_ccache("yoncz", "yoncz@OTHER")
    );

    // P0 #2 / P1 #8: Creating a credential with a nonexistent kerberos.password_credential is rejected
    let bad_link = vault.save_credential(SaveCredentialInput {
        name: "meta-broken-link".into(),
        description: "SSH with nonexistent kerberos link".into(),
        preset: Some("ssh".into()),
        ssh: Some(SshConfig {
            host: "skirit.metacentrum.cz".into(),
            port: 22,
            user: "yoncz".into(),
            auth: SshAuthMode::Key,
            known_hosts: None,
            host_key: Some(
                "skirit.metacentrum.cz ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey".into(),
            ),
            allowed_commands: vec![],
            kerberos: Some(KerberosConfig {
                principal: "yoncz@META".into(),
                ccache: None,
                renewable: "7d".into(),
                password_credential: Some("ghost-missing-cred".into()),
            }),
            control_persist_secs: None,
        }),
        secret: Zeroizing::new(TEST_SSH_KEY.into()),
        ..Default::default()
    });
    assert!(matches!(bad_link, Err(OpenPassError::NotFound(_))));

    // P1 #8: When cached ticket belongs to a DIFFERENT principal, kinit must refresh
    let fake_bin = tmp.path().join("fake-krb-wrong-principal");
    let state_dir = tmp.path().join("krb-wrong-state");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    write_script(
        &fake_bin,
        "klist",
        r#"if [ "${1:-}" = "-s" ]; then exit 0; fi
printf 'Default principal: someone_else@OTHER\n'
"#,
    );
    write_script(
        &fake_bin,
        "kinit",
        &format!(
            r#"if [ "$1" = "-R" ]; then exit 1; fi
printf '%s\n' "$*" > "{0}/kinit_ran"
cat > /dev/null
"#,
            state_dir.display()
        ),
    );
    let mock_ssh = write_script(
        tmp.path(),
        "mock-ssh-wrong-princ.sh",
        &format!(
            "for a in \"$@\"; do last=\"$a\"; done\nPATH=\"{}:$PATH\" sh -c \"$last\"\n",
            fake_bin.display()
        ),
    );
    let entry = vault.load().unwrap().credentials["meta-skirit"].clone();
    let out = execute_credential_ssh_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "echo ran".into(),
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        SshRuntimeOptions {
            kinit_password: Some("pw_for_refresh"),
            kerberos: None,
            control_dir: None,
            askpass_bin: None,
        },
    )
    .unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(
        state_dir.join("kinit_ran").exists(),
        "wrong cached principal must trigger kinit"
    );
}

#[test]
fn ssh_sync_blocks_vault_parent_dir_and_malicious_tar_entries() {
    use openpass::ssh::{
        SshRuntimeOptions, SshSyncDirection, SshSyncInput, execute_credential_ssh_sync_with_options,
    };

    let tmp = TempDir::new().unwrap();
    let parent_containing_vault = tmp.path().join("home-sim");
    let vault_home = parent_containing_vault.join(".openpass");
    fs::create_dir_all(&vault_home).unwrap();
    let vault = make_vault(&vault_home, true);
    vault
        .save_credential(ssh_save_input("sync-sec", TEST_SSH_KEY, vec![]))
        .unwrap();
    let entry = vault.load().unwrap().credentials["sync-sec"].clone();

    let mock_ssh = write_script(
        tmp.path(),
        "mock-ssh-unused.sh",
        "echo should_not_run >&2\nexit 1\n",
    );

    // P0 #3: Uploading or downloading a parent dir containing vault_home_dir is refused!
    for direction in [SshSyncDirection::Upload, SshSyncDirection::Download] {
        let err = execute_credential_ssh_sync_with_options(
            mock_ssh.to_str().unwrap(),
            &entry,
            &SshSyncInput {
                direction,
                local_dir: parent_containing_vault.display().to_string(),
                remote_dir: "/tmp/remote".into(),
                excludes: vec![],
                max_bytes: None,
                sudo: false,
                timeout_secs: Some(15),
            },
            None,
            &[],
            Some(&vault_home),
            SshRuntimeOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, OpenPassError::InvalidArgument(_)),
            "expected InvalidArgument for parent of vault, got: {err}"
        );
    }

    // P0 #3: Crafted tar.gz with escaping relative symlink (`sub/link -> ../../outside`) is rejected
    let evil_symlink_tar = tmp.path().join("evil-symlink.tar.gz");
    let st1 = std::process::Command::new("python3")
        .arg("-c")
        .arg(format!(
            "import tarfile; tf=tarfile.open({:?}, 'w:gz'); ti=tarfile.TarInfo('sub/link'); ti.type=tarfile.SYMTYPE; ti.linkname='../../outside'; tf.addfile(ti); tf.close()",
            evil_symlink_tar
        ))
        .status()
        .unwrap();
    assert!(st1.success());
    let evil_symlink_ssh = write_script(
        tmp.path(),
        "evil-symlink-ssh.sh",
        &format!("cat '{}'\n", evil_symlink_tar.display()),
    );
    let dst1 = tmp.path().join("dst-symlink");
    let err1 = execute_credential_ssh_sync_with_options(
        evil_symlink_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: dst1.display().to_string(),
            remote_dir: "/remote".into(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap_err();
    assert!(
        err1.to_string().contains("escaping destination"),
        "expected escaping symlink rejection, got: {err1}"
    );

    // P0 #3: Crafted tar.gz with FIFO special entry is rejected
    let evil_fifo_tar = tmp.path().join("evil-fifo.tar.gz");
    let st2 = std::process::Command::new("python3")
        .arg("-c")
        .arg(format!(
            "import tarfile; tf=tarfile.open({:?}, 'w:gz'); ti=tarfile.TarInfo('badpipe'); ti.type=tarfile.FIFOTYPE; tf.addfile(ti); tf.close()",
            evil_fifo_tar
        ))
        .status()
        .unwrap();
    assert!(st2.success());
    let evil_fifo_ssh = write_script(
        tmp.path(),
        "evil-fifo-ssh.sh",
        &format!("cat '{}'\n", evil_fifo_tar.display()),
    );
    let dst2 = tmp.path().join("dst-fifo");
    let err2 = execute_credential_ssh_sync_with_options(
        evil_fifo_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: dst2.display().to_string(),
            remote_dir: "/remote".into(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap_err();
    assert!(
        err2.to_string().contains("unsupported typeflag"),
        "expected FIFO rejection, got: {err2}"
    );
}

#[test]
fn bootstrap_touch_id_discloses_overwrite_known_hosts_and_kerberos_link() {
    use std::sync::Mutex;

    use openpass::auth::OwnerAuthenticator;
    use openpass::broker::SshBootstrapRequest;
    use openpass::vault::KerberosConfig;

    struct RecordingAuth(Arc<Mutex<Vec<String>>>);
    impl OwnerAuthenticator for RecordingAuth {
        fn authenticate(&self, reason: &str) -> openpass::error::Result<()> {
            self.0.lock().unwrap().push(reason.to_string());
            Ok(())
        }
    }

    let tmp = TempDir::new().unwrap();
    let reasons = Arc::new(Mutex::new(Vec::<String>::new()));
    let ks = Box::new(FileKeyStore::new(tmp.path().join("test-master.key")));
    let vault = VaultManager::new(
        tmp.path().to_path_buf(),
        ks,
        Box::new(RecordingAuth(Arc::clone(&reasons))),
    )
    .unwrap();

    let login_pw = "bootstrap_disclose_pw_7777!";
    vault
        .save_credential(SaveCredentialInput {
            name: "einfra cz".into(),
            description: "e-INFRA login".into(),
            secret: Zeroizing::new(login_pw.into()),
            ..Default::default()
        })
        .unwrap();
    vault
        .save_credential(ssh_save_input("meta-key", TEST_SSH_KEY, vec![]))
        .unwrap();
    reasons.lock().unwrap().clear();

    // Generate a real host key and put it in a known_hosts file
    let host_key_base = tmp.path().join("kh_ed25519");
    assert!(
        std::process::Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&host_key_base)
            .output()
            .unwrap()
            .status
            .success()
    );
    let host_pub = fs::read_to_string(tmp.path().join("kh_ed25519.pub")).unwrap();
    let parts: Vec<&str> = host_pub.split_whitespace().collect();
    let known_hosts_path = tmp.path().join("known_hosts");
    fs::write(
        &known_hosts_path,
        format!("skirit.metacentrum.cz {} {}\n", parts[0], parts[1]),
    )
    .unwrap();

    let fake_remote_home = tmp.path().join("remote-home");
    fs::create_dir_all(&fake_remote_home).unwrap();
    let mock_ssh = write_script(
        tmp.path(),
        "mock-bootstrap-disclose-ssh.sh",
        &format!(
            r#"if [ -n "${{SSH_ASKPASS:-}}" ]; then
    ASKED=$("$SSH_ASKPASS" "password:")
    [ "$ASKED" = "{0}" ] || exit 255
fi
for a in "$@"; do last="$a"; done
HOME="{1}" sh -c "$last"
"#,
            login_pw,
            fake_remote_home.display()
        ),
    );
    let openpass_bin = Path::new(env!("CARGO_BIN_EXE_openpass"));
    let broker = Broker::new(vault);

    broker
        .ssh_bootstrap_with_bins(
            SshBootstrapRequest {
                name: "meta-key".into(),
                description: "Replaced key".into(),
                host: "skirit.metacentrum.cz".into(),
                user: "yoncz".into(),
                port: 22,
                password_credential: Some("einfra cz".into()),
                one_time_password_file: None,
                known_hosts: Some(known_hosts_path.display().to_string()),
                host_key: None,
                allowed_commands: vec![],
                kerberos: Some(KerberosConfig {
                    principal: "yoncz@META".into(),
                    ccache: None,
                    renewable: "7d".into(),
                    password_credential: Some("einfra cz".into()),
                }),
                control_persist_secs: None,
                tags: vec![],
                overwrite: true,
                timeout_secs: Some(15),
            },
            mock_ssh.to_str().unwrap(),
            "ssh-keygen",
            "unused-keyscan",
            Some(openpass_bin),
        )
        .unwrap();

    let recorded = reasons.lock().unwrap();
    assert_eq!(
        recorded.len(),
        1,
        "bootstrap must require exactly one Touch ID prompt"
    );
    let prompt = &recorded[0];
    assert!(
        prompt.contains("REPLACE existing credential 'meta-key'"),
        "prompt must disclose overwrite: {prompt}"
    );
    assert!(
        prompt.contains("SHA256:"),
        "prompt must resolve and disclose known_hosts fingerprint: {prompt}"
    );
    assert!(
        prompt.contains("via 'einfra cz'"),
        "prompt must disclose linked Kerberos credential: {prompt}"
    );
    // P0 #1: The approved known_hosts key must be immutably pinned in `host_key` (with `known_hosts` cleared)
    let saved_entry = make_vault(tmp.path(), true)
        .load()
        .unwrap()
        .credentials
        .remove("meta-key")
        .unwrap();
    let saved_ssh = saved_entry.ssh.unwrap();
    assert_eq!(saved_ssh.known_hosts, None);
    assert_eq!(
        saved_ssh.host_key.as_deref(),
        Some(format!("skirit.metacentrum.cz {} {}", parts[0], parts[1]).as_str())
    );
}

#[test]
fn mutation_and_rpc_invalidate_active_proxies_and_version_control_sockets() {
    use openpass::ssh::{SshRuntimeOptions, execute_credential_ssh_with_options};

    let tmp = TempDir::new().unwrap();
    let files_dir = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    vault
        .save_credential(SaveCredentialInput {
            name: "einfra-llm".into(),
            description: "LLM gateway".into(),
            preset: Some("custom".into()),
            origins: vec!["https://llm.ai.e-infra.cz".into()],
            headers: Some(BTreeMap::from([(
                "Authorization".into(),
                "Bearer {{secret}}".into(),
            )])),
            secret: Zeroizing::new("sk-old-secret-111111".into()),
            ..Default::default()
        })
        .unwrap();

    // 1. Overwriting a credential via openpass_save_from_file invalidates its running proxy!
    let mut mcp = McpServer::new(Broker::new(make_vault(tmp.path(), true)));
    let started = mcp_call(
        &mut mcp,
        1,
        "openpass_proxy_start",
        json!({ "credential": "einfra-llm", "idle_timeout_secs": 120 }),
    );
    assert_eq!(started["result"]["isError"], false);
    let proxy_id = started["result"]["structuredContent"]["proxy_id"]
        .as_str()
        .unwrap()
        .to_string();

    let new_sf = write_secret_file(files_dir.path(), "new_key", "sk-new-secret-222222", 0o600);
    let saved = mcp_call(
        &mut mcp,
        2,
        "openpass_save_from_file",
        json!({
            "name": "einfra-llm",
            "description": "Rotated LLM gateway",
            "secret_file": new_sf.to_string_lossy(),
            "preset": "custom",
            "origins": ["https://llm.ai.e-infra.cz"],
            "headers": { "Authorization": "Bearer {{secret}}" },
            "overwrite": true
        }),
    );
    assert_eq!(saved["result"]["isError"], false);

    // The old proxy should already be stopped & removed!
    let stopped = mcp_call(
        &mut mcp,
        3,
        "openpass_proxy_stop",
        json!({ "proxy_id": proxy_id }),
    );
    assert_eq!(
        stopped["result"]["structuredContent"]["stopped"], false,
        "overwriting a credential must invalidate active proxies immediately"
    );

    // 2. Daemon RpcRequest::Invalidate stops active proxies started on the daemon
    let sock_dir = TempDir::new().unwrap();
    let daemon_home = sock_dir.path().to_path_buf();
    let daemon_broker = Arc::new(Broker::new(make_vault(tmp.path(), true)));
    let daemon_home_t = daemon_home.clone();
    let daemon_handle = std::thread::spawn(move || {
        let _ = run_daemon(&daemon_home_t, daemon_broker);
    });
    let client = DaemonClient::new(daemon_home.clone());
    let mut ready = false;
    for _ in 0..50 {
        if matches!(
            client.call_if_running(&RpcRequest::Ping),
            Ok(RpcResponse::Pong)
        ) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready, "daemon failed to bind socket");
    let started_rpc = client
        .call_if_running(&RpcRequest::ProxyStart(
            openpass::broker::ProxyStartRequest {
                credential: "einfra-llm".into(),
                port: 0,
                origin: None,
                idle_timeout_secs: Some(120),
            },
        ))
        .unwrap();
    let rpc_proxy_id = match started_rpc {
        RpcResponse::ProxyStarted(r) => r.proxy_id,
        other => panic!("unexpected response: {other:?}"),
    };
    let inv = client
        .call_if_running(&RpcRequest::Invalidate {
            name: Some("einfra-llm".into()),
        })
        .unwrap();
    assert!(matches!(inv, RpcResponse::Invalidated));
    let stop_rpc = client
        .call_if_running(&RpcRequest::ProxyStop(openpass::broker::ProxyStopRequest {
            proxy_id: rpc_proxy_id,
        }))
        .unwrap();
    match stop_rpc {
        RpcResponse::ProxyStopped(r) => assert!(!r.stopped),
        other => panic!("unexpected response: {other:?}"),
    }
    let _ = client.call_if_running(&RpcRequest::Shutdown);
    daemon_handle.join().unwrap();

    // 3. ControlMaster socket path changes when host_key or updated_at changes
    let mut ssh_in = ssh_save_input("mux-ver", TEST_SSH_KEY, vec![]);
    ssh_in.ssh.as_mut().unwrap().control_persist_secs = Some(120);
    vault.save_credential(ssh_in).unwrap();
    let mut e1 = vault.load().unwrap().credentials["mux-ver"].clone();
    let mut e2 = e1.clone();
    e2.ssh.as_mut().unwrap().host_key =
        Some("185.32.162.110 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDifferentHostKey".into());
    e1.updated_at = 1_700_000_000;

    let mux_dir = tmp.path().join("mux-ver-dir");
    let args1 = tmp.path().join("mux_args_1");
    let args2 = tmp.path().join("mux_args_2");
    let s1 = write_script(
        tmp.path(),
        "mux1.sh",
        &format!(
            "for a in \"$@\"; do printf '%s\\n' \"$a\" >> \"{}\"; done\n",
            args1.display()
        ),
    );
    let s2 = write_script(
        tmp.path(),
        "mux2.sh",
        &format!(
            "for a in \"$@\"; do printf '%s\\n' \"$a\" >> \"{}\"; done\n",
            args2.display()
        ),
    );
    for (script, entry) in [(&s1, &e1), (&s2, &e2)] {
        execute_credential_ssh_with_options(
            script.to_str().unwrap(),
            entry,
            &SshExecInput {
                command: "id".into(),
                sudo: false,
                timeout_secs: Some(10),
            },
            None,
            &[],
            SshRuntimeOptions {
                kinit_password: None,
                kerberos: None,
                control_dir: Some(&mux_dir),
                askpass_bin: None,
            },
        )
        .unwrap();
    }
    let cp1 = fs::read_to_string(&args1)
        .unwrap()
        .lines()
        .find(|l| l.starts_with("ControlPath="))
        .unwrap()
        .to_string();
    let cp2 = fs::read_to_string(&args2)
        .unwrap()
        .lines()
        .find(|l| l.starts_with("ControlPath="))
        .unwrap()
        .to_string();
    assert_ne!(
        cp1, cp2,
        "ControlMaster socket path must vary with host_key/version"
    );
}

#[test]
fn proxy_enforces_identity_encoding_rejects_gzip_and_streams_sse_live() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;

    use openpass::proxy::{ProxyConfig, RunningProxy};

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    let real_api_key = "sk-sse-live-secret-55667788";

    vault
        .save_credential(SaveCredentialInput {
            name: "sse-llm".into(),
            description: "Streaming LLM".into(),
            preset: Some("custom".into()),
            origins: vec!["https://llm.ai.e-infra.cz".into()],
            headers: Some(BTreeMap::from([(
                "Authorization".into(),
                "Bearer {{secret}}".into(),
            )])),
            secret: Zeroizing::new(real_api_key.into()),
            ..Default::default()
        })
        .unwrap();

    let (sse_release_tx, sse_release_rx) = mpsc::channel::<()>();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_handle = std::thread::spawn(move || {
        for stream in upstream_listener.incoming().take(3) {
            let mut stream = stream.unwrap();
            let cloned = stream.try_clone().unwrap();
            let mut reader = BufReader::new(cloned);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut accept_encoding = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let t = line.trim();
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':')
                    && k.eq_ignore_ascii_case("accept-encoding")
                {
                    accept_encoding = v.trim().to_string();
                }
            }
            if path == "/check-enc" {
                let body = format!("{{\"accept_encoding\":\"{accept_encoding}\"}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            } else if path == "/gzip-resp" {
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfake";
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            } else if path == "/sse" {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                let first_event = format!("data: token={real_api_key}\n\n");
                stream.write_all(first_event.as_bytes()).unwrap();
                stream.flush().unwrap();
                // Block until the client confirms it ALREADY received the first event live!
                let _ = sse_release_rx.recv_timeout(Duration::from_secs(5));
                stream.write_all(b"data: [DONE]\n\n").unwrap();
                stream.flush().unwrap();
            }
        }
    });

    let entry = vault.load().unwrap().credentials["sse-llm"].clone();
    let mut proxy = RunningProxy::start_with_test_origin(
        &entry,
        format!("http://127.0.0.1:{upstream_port}"),
        vec![entry.secret.clone()],
        &ProxyConfig {
            port: 0,
            origin: None,
            idle_timeout_secs: Some(60),
        },
    )
    .unwrap();

    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent();

    // 1. Client sends Accept-Encoding: gzip, br -> upstream must see `identity`
    let mut enc_resp = agent
        .get(&format!("{}/check-enc", proxy.base_url))
        .header("Authorization", &format!("Bearer {}", proxy.token))
        .header("Accept-Encoding", "gzip, br")
        .call()
        .unwrap();
    assert_eq!(enc_resp.status().as_u16(), 200);
    let enc_body = enc_resp.body_mut().read_to_string().unwrap();
    assert!(
        enc_body.contains("\"accept_encoding\":\"identity\""),
        "proxy must override Accept-Encoding to identity, got: {enc_body}"
    );

    // 2. Upstream ignoring identity and sending Content-Encoding: gzip -> 502 Bad Gateway
    let gzip_resp = agent
        .get(&format!("{}/gzip-resp", proxy.base_url))
        .header("Authorization", &format!("Bearer {}", proxy.token))
        .call()
        .unwrap();
    assert_eq!(
        gzip_resp.status().as_u16(),
        502,
        "proxy must reject compressed upstream responses that cannot be scrubbed"
    );

    // 3. SSE streams live chunk-by-chunk with per-line secret scrubbing
    let addr = proxy.base_url.trim_start_matches("http://");
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET /sse HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        proxy.token
    )
    .unwrap();
    client.flush().unwrap();

    let mut reader = BufReader::new(client);
    // Read HTTP response headers
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    assert!(status_line.contains("200"), "status: {status_line}");
    let mut saw_chunked = false;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        if h.trim().is_empty() {
            break;
        }
        if h.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            saw_chunked = true;
        }
    }
    assert!(saw_chunked, "SSE response must stream chunked");

    // Read first SSE event BEFORE releasing the upstream server!
    let mut first_payload = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF waiting for live SSE chunk");
        first_payload.push_str(&line);
        if first_payload.contains("data: token=") {
            break;
        }
    }
    assert!(
        !first_payload.contains(real_api_key),
        "SSE stream must scrub secret live: {first_payload}"
    );
    assert!(
        first_payload.contains("[REDACTED]"),
        "SSE stream must redact secret: {first_payload}"
    );

    // Now release the upstream server to emit the second event and close
    sse_release_tx.send(()).unwrap();
    let mut rest = String::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => rest.push_str(&line),
            Err(e) => panic!("error reading rest of SSE stream: {e}"),
        }
    }
    assert!(rest.contains("data: [DONE]"), "rest: {rest}");

    proxy.stop();
    upstream_handle.join().unwrap();
}

#[test]
fn sse_scrubs_secrets_across_long_chunk_boundaries_and_bounds_headers() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};

    use openpass::proxy::{ProxyConfig, RunningProxy};

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    let real_api_key = "sk-boundary-secret-998877665544332211";

    vault
        .save_credential(SaveCredentialInput {
            name: "boundary-llm".into(),
            description: "Boundary SSE test".into(),
            preset: Some("custom".into()),
            origins: vec!["https://llm.ai.e-infra.cz".into()],
            headers: Some(BTreeMap::from([(
                "Authorization".into(),
                "Bearer {{secret}}".into(),
            )])),
            secret: Zeroizing::new(real_api_key.into()),
            ..Default::default()
        })
        .unwrap();

    // Upstream returns one giant >270 KiB single-line SSE event with the secret straddling 256 KiB!
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = upstream_listener.accept() {
            let cloned = stream.try_clone().unwrap();
            let mut reader = BufReader::new(cloned);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            // Place secret right across the 256 KiB boundary AND a 16 KiB read boundary (no newlines!)
            let mut big_line = String::with_capacity(280 * 1024);
            big_line.push_str("data: ");
            big_line.push_str(&"A".repeat(262_130));
            big_line.push_str(real_api_key);
            big_line.push_str(&"B".repeat(16_380));
            big_line.push_str(real_api_key);
            big_line.push_str("END\n\n");
            stream.write_all(big_line.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let entry = vault.load().unwrap().credentials["boundary-llm"].clone();
    let mut proxy = RunningProxy::start_with_test_origin(
        &entry,
        format!("http://127.0.0.1:{upstream_port}"),
        vec![entry.secret.clone()],
        &ProxyConfig {
            port: 0,
            origin: None,
            idle_timeout_secs: Some(60),
        },
    )
    .unwrap();

    // 1. Oversized header line without newline (>64 KiB) is rejected with 431
    let addr = proxy.base_url.trim_start_matches("http://");
    {
        let mut bad = TcpStream::connect(addr).unwrap();
        bad.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let huge = format!(
            "GET / HTTP/1.1\r\nHost: {addr}\r\nX-Huge: {}\r\n\r\n",
            "X".repeat(70 * 1024)
        );
        let _ = bad.write_all(huge.as_bytes());
        let mut resp = String::new();
        let _ = bad.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 431"),
            "expected 431, got: {resp}"
        );
    }

    // 2. Oversized chunk-size header line (>256 bytes) is rejected with 400
    {
        let mut bad = TcpStream::connect(addr).unwrap();
        bad.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let huge_chunk = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nTransfer-Encoding: chunked\r\n\r\n{};{}\r\n",
            proxy.token,
            "0",
            "Z".repeat(400)
        );
        let _ = bad.write_all(huge_chunk.as_bytes());
        let mut resp = String::new();
        let _ = bad.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "expected 400, got: {resp}"
        );
    }

    // 3. Long SSE line straddling 256 KiB and 16 KiB boundaries scrubs BOTH secrets completely
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        client,
        "GET /sse HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        proxy.token
    )
    .unwrap();
    client.flush().unwrap();
    let mut raw_resp = String::new();
    client.read_to_string(&mut raw_resp).unwrap();
    // Reassemble chunked body to verify the secret cannot be reconstructed across chunks
    let body_part = raw_resp.split_once("\r\n\r\n").unwrap().1;
    let mut reconstructed = String::new();
    let mut rest = body_part;
    while let Some((hex_line, after_hex)) = rest.split_once("\r\n") {
        let len = usize::from_str_radix(hex_line.trim(), 16).unwrap();
        if len == 0 {
            break;
        }
        reconstructed.push_str(&after_hex[..len]);
        rest = &after_hex[len + 2..];
    }
    assert!(reconstructed.contains("END"), "stream must complete");
    assert!(
        !reconstructed.contains(real_api_key),
        "SSE stream leaked secret across chunk boundary!"
    );
    assert!(
        reconstructed.matches("[REDACTED]").count() >= 2,
        "expected both boundary secrets redacted"
    );

    proxy.stop();
    upstream_handle.join().unwrap();
}

#[test]
fn kerberos_links_clear_on_overwrite_disclose_on_rotate_and_match_exact_principal() {
    use std::sync::Mutex;

    use openpass::auth::OwnerAuthenticator;
    use openpass::ssh::{SshRuntimeOptions, execute_credential_ssh_with_options};
    use openpass::vault::{KerberosConfig, SshAuthMode, UpdateCredentialInput};

    struct RecordingAuth(Arc<Mutex<Vec<String>>>);
    impl OwnerAuthenticator for RecordingAuth {
        fn authenticate(&self, reason: &str) -> openpass::error::Result<()> {
            self.0.lock().unwrap().push(reason.to_string());
            Ok(())
        }
    }

    let tmp = TempDir::new().unwrap();
    let reasons = Arc::new(Mutex::new(Vec::<String>::new()));
    let vault = VaultManager::new(
        tmp.path().to_path_buf(),
        Box::new(FileKeyStore::new(tmp.path().join("test-master.key"))),
        Box::new(RecordingAuth(Arc::clone(&reasons))),
    )
    .unwrap();

    vault
        .save_credential(SaveCredentialInput {
            name: "einfra cz".into(),
            description: "e-INFRA login".into(),
            secret: Zeroizing::new("initial_pw_1111".into()),
            ..Default::default()
        })
        .unwrap();
    vault
        .save_credential(SaveCredentialInput {
            name: "meta-skirit".into(),
            description: "MetaCentrum key".into(),
            preset: Some("ssh".into()),
            ssh: Some(SshConfig {
                host: "skirit.metacentrum.cz".into(),
                port: 22,
                user: "yoncz".into(),
                auth: SshAuthMode::Key,
                known_hosts: None,
                host_key: Some(
                    "skirit.metacentrum.cz ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey".into(),
                ),
                allowed_commands: vec![],
                kerberos: Some(KerberosConfig {
                    principal: "yoncz@META".into(),
                    ccache: None,
                    renewable: "7d".into(),
                    password_credential: Some("einfra cz".into()),
                }),
                control_persist_secs: None,
            }),
            secret: Zeroizing::new(TEST_SSH_KEY.into()),
            ..Default::default()
        })
        .unwrap();

    // P0 #3a: In-place rotation via update_credential preserves link AND discloses affected SSH host
    reasons.lock().unwrap().clear();
    vault
        .update_credential(UpdateCredentialInput {
            name: "einfra cz".into(),
            secret: Some(Zeroizing::new("rotated_pw_2222".into())),
            ..Default::default()
        })
        .unwrap();
    let rotate_prompt = reasons.lock().unwrap().pop().unwrap();
    assert!(
        rotate_prompt.contains("meta-skirit (yoncz@skirit.metacentrum.cz:22)"),
        "rotation Touch ID must disclose linked SSH destination: {rotate_prompt}"
    );
    assert_eq!(
        vault.load().unwrap().credentials["meta-skirit"]
            .ssh
            .as_ref()
            .unwrap()
            .kerberos
            .as_ref()
            .unwrap()
            .password_credential
            .as_deref(),
        Some("einfra cz")
    );

    // P0 #3b: Full replacement via save_credential(overwrite: true) clears inbound Kerberos links!
    vault
        .save_credential(SaveCredentialInput {
            name: "einfra cz".into(),
            description: "Replaced with unrelated API token".into(),
            secret: Zeroizing::new("unrelated_secret_3333".into()),
            overwrite: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        vault.load().unwrap().credentials["meta-skirit"]
            .ssh
            .as_ref()
            .unwrap()
            .kerberos
            .as_ref()
            .unwrap()
            .password_credential,
        None,
        "full overwrite must clear inbound Kerberos links"
    );

    // P1 #7: klist output with substring-matching principal (`yoncz@METACENTRUM`) and a service
    // ticket containing `yoncz@META` must NOT falsely match default principal `yoncz@META`!
    let fake_bin = tmp.path().join("fake-krb-substr");
    let state_dir = tmp.path().join("krb-substr-state");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    write_script(
        &fake_bin,
        "klist",
        r#"if [ "${1:-}" = "-s" ]; then exit 0; fi
printf 'Ticket cache: FILE:/tmp/krb5cc\nDefault principal: yoncz@METACENTRUM\n\nValid starting     Expires            Service principal\n01/01/26 00:00:00  01/02/26 00:00:00  host/yoncz@META\n'
"#,
    );
    write_script(
        &fake_bin,
        "kinit",
        &format!(
            r#"if [ "$1" = "-R" ]; then exit 1; fi
printf '%s\n' "$*" > "{0}/kinit_ran"
cat > /dev/null
"#,
            state_dir.display()
        ),
    );
    let mock_ssh = write_script(
        tmp.path(),
        "mock-ssh-exact-princ.sh",
        &format!(
            "for a in \"$@\"; do last=\"$a\"; done\nPATH=\"{}:$PATH\" sh -c \"$last\"\n",
            fake_bin.display()
        ),
    );
    let entry = vault.load().unwrap().credentials["meta-skirit"].clone();
    let out = execute_credential_ssh_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "echo ok".into(),
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        SshRuntimeOptions {
            kinit_password: Some("fresh_krb_pw"),
            kerberos: None,
            control_dir: None,
            askpass_bin: None,
        },
    )
    .unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(
        state_dir.join("kinit_ran").exists(),
        "substring/service-ticket klist match must not skip kinit"
    );
}

#[test]
fn tar_sync_rejects_malformed_pax_bounds_and_composed_symlink_escapes() {
    use openpass::ssh::{
        SshRuntimeOptions, SshSyncDirection, SshSyncInput, execute_credential_ssh_sync_with_options,
    };

    let tmp = TempDir::new().unwrap();
    let vault_home = tmp.path().join("vault-home");
    let vault = make_vault(&vault_home, true);
    vault
        .save_credential(ssh_save_input("sync-tar-hard", TEST_SSH_KEY, vec![]))
        .unwrap();
    let entry = vault.load().unwrap().credentials["sync-tar-hard"].clone();

    // 1. Malformed PAX header with rec_len <= sp_rel + 1 ("1 a=b\n") must fail cleanly, NEVER panic!
    let bad_pax_tar = tmp.path().join("bad-pax.tar.gz");
    let st1 = std::process::Command::new("python3")
        .arg("-c")
        .arg(format!(
            r#"import gzip, struct
def make_hdr(name, size, typeflag):
    hdr = bytearray(512)
    hdr[0:len(name)] = name.encode()
    hdr[100:108] = b'0000644\x00'
    hdr[108:116] = b'0000000\x00'
    hdr[116:124] = b'0000000\x00'
    hdr[124:136] = f'{{size:011o}}\x00'.encode()
    hdr[136:148] = b'00000000000\x00'
    hdr[148:156] = b'        '
    hdr[156:157] = typeflag
    hdr[257:263] = b'ustar\x00'
    hdr[263:265] = b'00'
    chksum = sum(hdr)
    hdr[148:156] = f'{{chksum:06o}}\x00 '.encode()
    return bytes(hdr)
pax = b'1 a=b\n'
pad = pax + b'\x00' * (512 - len(pax))
with gzip.open({:?}, 'wb') as f:
    f.write(make_hdr('pax', len(pax), b'x'))
    f.write(pad)
    f.write(make_hdr('ok.txt', 0, b'0'))
    f.write(b'\x00' * 1024)
"#,
            bad_pax_tar
        ))
        .status()
        .unwrap();
    assert!(st1.success());
    let bad_pax_ssh = write_script(
        tmp.path(),
        "bad-pax-ssh.sh",
        &format!("cat '{}'\n", bad_pax_tar.display()),
    );
    let err1 = execute_credential_ssh_sync_with_options(
        bad_pax_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: tmp.path().join("dst-pax").display().to_string(),
            remote_dir: "/remote".into(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap_err();
    assert!(
        err1.to_string().contains("corrupt PAX"),
        "expected corrupt PAX error, got: {err1}"
    );

    // 2. Composed symlink chain: `a/b/s1 -> ..` then `s2 -> a/b/s1/../..` (lexically depth 0, resolves to `..`!)
    let chain_tar = tmp.path().join("chain-symlink.tar.gz");
    let st2 = std::process::Command::new("python3")
        .arg("-c")
        .arg(format!(
            r#"import tarfile
tf = tarfile.open({:?}, 'w:gz')
t1 = tarfile.TarInfo('a/b/s1'); t1.type = tarfile.SYMTYPE; t1.linkname = '..'; tf.addfile(t1)
t2 = tarfile.TarInfo('s2'); t2.type = tarfile.SYMTYPE; t2.linkname = 'a/b/s1/../..'; tf.addfile(t2)
tf.close()
"#,
            chain_tar
        ))
        .status()
        .unwrap();
    assert!(st2.success());
    let chain_ssh = write_script(
        tmp.path(),
        "chain-ssh.sh",
        &format!("cat '{}'\n", chain_tar.display()),
    );
    let err2 = execute_credential_ssh_sync_with_options(
        chain_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: tmp.path().join("dst-chain").display().to_string(),
            remote_dir: "/remote".into(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap_err();
    assert!(
        err2.to_string().contains("escaping destination"),
        "expected composed symlink escape rejection, got: {err2}"
    );

    // 3. Entry traversing through a symlink ancestor (`a/b -> ..` then `a/b/escape.txt`) is rejected
    let anc_tar = tmp.path().join("anc-symlink.tar.gz");
    let st3 = std::process::Command::new("python3")
        .arg("-c")
        .arg(format!(
            r#"import tarfile, io
tf = tarfile.open({:?}, 'w:gz')
t1 = tarfile.TarInfo('a/b'); t1.type = tarfile.SYMTYPE; t1.linkname = '..'; tf.addfile(t1)
t2 = tarfile.TarInfo('a/b/escape.txt'); data = b'pwn'; t2.size = len(data); tf.addfile(t2, io.BytesIO(data))
tf.close()
"#,
            anc_tar
        ))
        .status()
        .unwrap();
    assert!(st3.success());
    let anc_ssh = write_script(
        tmp.path(),
        "anc-ssh.sh",
        &format!("cat '{}'\n", anc_tar.display()),
    );
    let err3 = execute_credential_ssh_sync_with_options(
        anc_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: tmp.path().join("dst-anc").display().to_string(),
            remote_dir: "/remote".into(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap_err();
    assert!(
        err3.to_string().contains("traversing symlink ancestor"),
        "expected symlink ancestor rejection, got: {err3}"
    );

    // 4. Tar symlink pointing through a pre-existing local filesystem symlink escaping root is rejected
    let dst_local_sym = tmp.path().join("dst-local-sym");
    fs::create_dir_all(&dst_local_sym).unwrap();
    std::os::unix::fs::symlink("../../outside", dst_local_sym.join("existing_escape")).unwrap();
    let local_sym_tar = tmp.path().join("local-sym-target.tar.gz");
    let st4 = std::process::Command::new("python3")
        .arg("-c")
        .arg(format!(
            r#"import tarfile
tf = tarfile.open({:?}, 'w:gz')
t1 = tarfile.TarInfo('s'); t1.type = tarfile.SYMTYPE; t1.linkname = 'existing_escape/secret'; tf.addfile(t1)
tf.close()
"#,
            local_sym_tar
        ))
        .status()
        .unwrap();
    assert!(st4.success());
    let local_sym_ssh = write_script(
        tmp.path(),
        "local-sym-ssh.sh",
        &format!("cat '{}'\n", local_sym_tar.display()),
    );
    let err4 = execute_credential_ssh_sync_with_options(
        local_sym_ssh.to_str().unwrap(),
        &entry,
        &SshSyncInput {
            direction: SshSyncDirection::Download,
            local_dir: dst_local_sym.display().to_string(),
            remote_dir: "/remote".into(),
            excludes: vec![],
            max_bytes: None,
            sudo: false,
            timeout_secs: Some(15),
        },
        None,
        &[],
        Some(&vault_home),
        SshRuntimeOptions::default(),
    )
    .unwrap_err();
    assert!(
        err4.to_string().contains("escaping destination"),
        "expected existing local symlink escape rejection, got: {err4}"
    );
}

#[test]
fn pinned_ssh_disables_global_known_hosts_and_same_second_fingerprint_changes() {
    use openpass::ssh::{SshRuntimeOptions, execute_credential_ssh_with_options};
    use openpass::vault::UpdateCredentialInput;

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);

    // 1. Pinned SSH passes GlobalKnownHostsFile=/dev/null alongside UserKnownHostsFile
    let mut pinned_in = ssh_save_input("pinned-ghk", TEST_SSH_KEY, vec![]);
    pinned_in.ssh.as_mut().unwrap().host_key =
        Some("[185.32.162.110]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey".into());
    vault.save_credential(pinned_in).unwrap();
    let entry = vault.load().unwrap().credentials["pinned-ghk"].clone();
    let args_file = tmp.path().join("ssh_args_ghk");
    let mock_ssh = write_script(
        tmp.path(),
        "mock-ghk-ssh.sh",
        &format!(
            "for a in \"$@\"; do printf '%s\\n' \"$a\" >> \"{}\"; done\n",
            args_file.display()
        ),
    );
    execute_credential_ssh_with_options(
        mock_ssh.to_str().unwrap(),
        &entry,
        &SshExecInput {
            command: "true".into(),
            sudo: false,
            timeout_secs: Some(10),
        },
        None,
        &[],
        SshRuntimeOptions::default(),
    )
    .unwrap();
    let recorded = fs::read_to_string(&args_file).unwrap();
    assert!(
        recorded.contains("GlobalKnownHostsFile=/dev/null"),
        "pinned SSH must disable global known_hosts: {recorded}"
    );

    // 2. Credential state fingerprint changes immediately on same-second rotation
    vault
        .save_credential(SaveCredentialInput {
            name: "fast-rot".into(),
            description: "Fast rotation".into(),
            preset: Some("custom".into()),
            origins: vec!["https://api.example.com".into()],
            secret: Zeroizing::new("secret_v1_aaaa".into()),
            ..Default::default()
        })
        .unwrap();
    let broker = Broker::new(make_vault(tmp.path(), true));
    let fp1 = broker
        .credential_state_fingerprint("fast-rot")
        .unwrap()
        .unwrap();
    vault
        .update_credential(UpdateCredentialInput {
            name: "fast-rot".into(),
            secret: Some(Zeroizing::new("secret_v2_bbbb".into())),
            ..Default::default()
        })
        .unwrap();
    let fp2 = broker
        .credential_state_fingerprint("fast-rot")
        .unwrap()
        .unwrap();
    assert_ne!(
        fp1, fp2,
        "same-second secret rotation must change state fingerprint"
    );

    // 3. Moving an identical key-value pair between headers and query_params changes fingerprint
    vault
        .save_credential(SaveCredentialInput {
            name: "hdr-vs-qp".into(),
            description: "Header auth".into(),
            preset: Some("custom".into()),
            origins: vec!["https://api.example.com".into()],
            headers: Some(BTreeMap::from([("key".into(), "{{secret}}".into())])),
            query_params: Some(BTreeMap::new()),
            secret: Zeroizing::new("secret_map_sep_1234".into()),
            ..Default::default()
        })
        .unwrap();
    let fp_hdr = broker
        .credential_state_fingerprint("hdr-vs-qp")
        .unwrap()
        .unwrap();
    vault
        .save_credential(SaveCredentialInput {
            name: "hdr-vs-qp".into(),
            description: "Query param auth".into(),
            preset: Some("custom".into()),
            origins: vec!["https://api.example.com".into()],
            headers: Some(BTreeMap::new()),
            query_params: Some(BTreeMap::from([("key".into(), "{{secret}}".into())])),
            secret: Zeroizing::new("secret_map_sep_1234".into()),
            overwrite: true,
            ..Default::default()
        })
        .unwrap();
    let fp_qp = broker
        .credential_state_fingerprint("hdr-vs-qp")
        .unwrap()
        .unwrap();
    assert_ne!(
        fp_hdr, fp_qp,
        "moving key-value pair between headers and query_params must change fingerprint"
    );
}

#[test]
fn sse_scrubs_multiline_short_line_secret_split_across_reads() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};

    use openpass::proxy::{ProxyConfig, RunningProxy};

    let tmp = TempDir::new().unwrap();
    let vault = make_vault(tmp.path(), true);
    let multiline_short = "alpha01\nbeta02\ngamma03";
    let multiline_long_first = "LONG_FIRST_LINE_OVER_SIXTEEN_BYTES_9988\ns1\ns2";

    // Store both a short-line multiline secret and a >=16-byte-first-line + short-tail secret
    vault
        .save_credential(SaveCredentialInput {
            name: "short-multiline".into(),
            description: "Multiline secret with short lines".into(),
            secret: Zeroizing::new(multiline_short.into()),
            ..Default::default()
        })
        .unwrap();
    vault
        .save_credential(SaveCredentialInput {
            name: "long-first-multiline".into(),
            description: "Multiline secret with >=16 byte first line and short tail".into(),
            secret: Zeroizing::new(multiline_long_first.into()),
            ..Default::default()
        })
        .unwrap();
    vault
        .save_credential(SaveCredentialInput {
            name: "ml-llm".into(),
            description: "Streaming LLM".into(),
            preset: Some("custom".into()),
            origins: vec!["https://llm.ai.e-infra.cz".into()],
            headers: Some(BTreeMap::from([(
                "Authorization".into(),
                "Bearer {{secret}}".into(),
            )])),
            secret: Zeroizing::new("sk-ml-api-key-9999".into()),
            ..Default::default()
        })
        .unwrap();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = upstream_listener.accept() {
            let cloned = stream.try_clone().unwrap();
            let mut reader = BufReader::new(cloned);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            // 1. Short-line multiline secret split across reads
            stream.write_all(b"data: prefix\nalpha01\n").unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_millis(120));
            stream.write_all(b"beta02\ngamma03\nmid:").unwrap();
            // 2. Long (>=16 byte) first line followed by short lines split across reads
            stream
                .write_all(b"LONG_FIRST_LINE_OVER_SIXTEEN_BYTES_9988\n")
                .unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_millis(120));
            stream.write_all(b"s1\ns2\ndata: done\n\n").unwrap();
            stream.flush().unwrap();
        }
    });

    let data = vault.load().unwrap();
    let entry = data.credentials["ml-llm"].clone();
    let all_secrets: Vec<Zeroizing<String>> = data
        .credentials
        .values()
        .map(|e| e.secret.clone())
        .collect();
    let mut proxy = RunningProxy::start_with_test_origin(
        &entry,
        format!("http://127.0.0.1:{upstream_port}"),
        all_secrets,
        &ProxyConfig {
            port: 0,
            origin: None,
            idle_timeout_secs: Some(60),
        },
    )
    .unwrap();

    let addr = proxy.base_url.trim_start_matches("http://");
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET /sse HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        proxy.token
    )
    .unwrap();
    client.flush().unwrap();

    let mut raw_resp = String::new();
    client.read_to_string(&mut raw_resp).unwrap();
    let body_part = raw_resp.split_once("\r\n\r\n").unwrap().1;
    let mut reconstructed = String::new();
    let mut rest = body_part;
    while let Some((hex_line, after_hex)) = rest.split_once("\r\n") {
        let len = usize::from_str_radix(hex_line.trim(), 16).unwrap();
        if len == 0 {
            break;
        }
        reconstructed.push_str(&after_hex[..len]);
        rest = &after_hex[len + 2..];
    }

    assert!(reconstructed.contains("data: prefix"));
    assert!(reconstructed.contains("data: done"));
    assert!(
        reconstructed.matches("[REDACTED]").count() >= 2,
        "expected both multiline secrets to be redacted: {reconstructed:?}"
    );
    assert!(
        !reconstructed.contains("alpha01")
            && !reconstructed.contains("beta02")
            && !reconstructed.contains("gamma03")
            && !reconstructed.contains("LONG_FIRST_LINE_OVER_SIXTEEN_BYTES_9988")
            && !reconstructed.contains("\ns1\ns2"),
        "multiline secret leaked across SSE read boundary: {reconstructed:?}"
    );

    proxy.stop();
    upstream_handle.join().unwrap();
}
