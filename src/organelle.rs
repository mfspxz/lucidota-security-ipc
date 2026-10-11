//! ipc as an organelle (Tier A native migration).
//!
//! The Unix-socket IPC framework (challenge-response auth, failclosed-gated
//! dispatch) exercised through the host:
//!   roundtrip {principal, token, method?, resource?, params?}
//!       -> {ok, result}   (ExternalEffect: live socket + challenge-response)
//!   auth_probe {principal, token} -> {auth_ok}
//!       (ExternalEffect: auth against a server that expects a DIFFERENT token)
//!
//! Each call spawns an ephemeral server on a unique temp socket, performs one
//! full client session (auth + call), then tears the server down. Tokens are
//! call inputs, never stored in manifests.
//!
//! Execution personality: unix-socket only, no network, no process spawn
//! (in-process threads), socket files under ${TMPDIR}. Resource envelope:
//! 1 cpu, 128 MB, 15 s wall-time.
//!
//! Private module by design: the host registers the organelle; the crate's
//! own API is unchanged (no behavior change to existing callers).
#![allow(dead_code)]

use crate::{IpcClient, IpcServer};
use failclosed::Rule;
use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static CALL_CTR: AtomicU64 = AtomicU64::new(1);

fn unique_sock() -> PathBuf {
    let n = CALL_CTR.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!("ipc-organelle-{}-{}.sock", std::process::id(), n));
    let _ = std::fs::remove_file(&p);
    p
}

fn get_str(input: &Value, k: &str, default: Option<&str>) -> Result<String, OrganelleError> {
    match input.get(k).and_then(|v| v.as_str()) {
        Some(s) => Ok(s.to_string()),
        None => default
            .map(|s| s.to_string())
            .ok_or_else(|| OrganelleError::failed(format!("missing required input: {k}"))),
    }
}

/// Run `f` against an ephemeral server bound at `sock` and wait for the
/// single-connection serve loop to finish.
fn with_ephemeral_server<T>(
    sock: PathBuf,
    server_setup: impl FnOnce(&mut IpcServer) + Send + 'static,
    client: impl FnOnce(&Path) -> Result<T, String> + Send + 'static,
) -> Result<T, String>
where
    T: Send + 'static,
{
    use std::path::Path;
    let mut srv = IpcServer::new(&sock);
    server_setup(&mut srv);
    let listener = srv.bind().map_err(|e| format!("bind: {e}"))?;
    // the configured server (principals, handlers, policy) moves to the
    // thread and serves exactly one connection, then returns.
    let th = std::thread::spawn(move || {
        srv.serve_on(listener, 1)
            .map_err(|e| format!("serve: {e}"))
    });
    let out = client(sock.as_path());
    let _ = th.join();
    let _ = std::fs::remove_file(&sock);
    out
}

fn manifest() -> OrganelleManifest {
    let str_schema = serde_json::json!({"type": "string"});
    let roundtrip_schema = serde_json::json!({
        "type": "object",
        "required": ["principal", "token"],
        "properties": {
            "principal": str_schema,
            "token": str_schema,
            "method": str_schema,
            "resource": str_schema,
            "params": {"type": "object"}
        }
    });
    let auth_schema = serde_json::json!({
        "type": "object",
        "required": ["principal", "token"],
        "properties": {"principal": str_schema, "token": str_schema}
    });
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "ipc".to_string(),
        codon: "ip".to_string(),
        version: "0.1.0".to_string(),
        description: "unix-socket IPC with challenge-response auth and failclosed-gated dispatch (organelle)"
            .to_string(),
        contracts: vec![
            Contract {
                op: "roundtrip".to_string(),
                description: "ephemeral server + one full auth+call client session; returns the reply"
                    .to_string(),
                input_schema: roundtrip_schema,
                mutation_class: Some(MutationClass::ExternalEffect),
                required_capability: Some("ip.roundtrip".to_string()),
            },
            Contract {
                op: "auth_probe".to_string(),
                description: "auth against a server expecting a different token; returns auth_ok"
                    .to_string(),
                input_schema: auth_schema,
                mutation_class: Some(MutationClass::ExternalEffect),
                required_capability: Some("ip.roundtrip".to_string()),
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ExternalEffect,
            declared_valence: Valence::Candidate, // live socket I/O; timing-sensitive
            required_capability: Some("ip.roundtrip".to_string()),
            granted_capabilities: vec!["ip.roundtrip".to_string()],
        },
        transports: vec![Transport::Native, Transport::UnixSocket],
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct IpcOrganelle {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(IpcOrganelle { manifest: manifest() })
}

use std::path::Path;

impl Organelle for IpcOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "roundtrip" => {
                let principal = get_str(&input, "principal", None)?;
                let token = get_str(&input, "token", None)?;
                let method = get_str(&input, "method", Some("echo"))?;
                let resource = get_str(&input, "resource", Some("call"))?;
                let params = input.get("params").cloned().unwrap_or(Value::Null);
                let token_b = token.as_bytes().to_vec();
                let method2 = method.clone();
                let principal_c = principal.clone();

                let res = with_ephemeral_server(
                    unique_sock(),
                    move |srv| {
                        srv.add_principal(&principal, token_b.clone());
                        srv.add_handler("echo", Box::new(|p| Ok(p.clone())));
                        srv.policy_mut().allow_rule(Rule {
                            principal: principal.clone(),
                            action: method.clone(),
                            resource: "*".to_string(),
                            reason: "organelle roundtrip probe".to_string(),
                        });
                    },
                    move |sock: &Path| {
                        let mut c = IpcClient::connect(sock, &principal_c, token.as_bytes())
                            .map_err(|e| format!("connect: {e}"))?;
                        c.call(&method2, &resource, params)
                            .map_err(|e| format!("call: {e}"))
                    },
                )
                .map_err(OrganelleError::failed)?;
                Ok(serde_json::json!({"ok": true, "result": res}))
            }
            "auth_probe" => {
                let principal = get_str(&input, "principal", None)?;
                let token = get_str(&input, "token", None)?;
                let res = with_ephemeral_server(
                    unique_sock(),
                    move |srv| {
                        // the server expects a DIFFERENT token than the probe supplies
                        srv.add_principal("server-principal", b"server-real-token".to_vec());
                        srv.policy_mut().allow_rule(Rule {
                            principal: "*".to_string(),
                            action: "*".to_string(),
                            resource: "*".to_string(),
                            reason: "probe".to_string(),
                        });
                    },
                    move |sock: &Path| {
                        match IpcClient::connect(sock, &principal, token.as_bytes()) {
                            Ok(_) => Ok(true),
                            Err(_) => Ok(false),
                        }
                    },
                )
                .map_err(OrganelleError::failed)?;
                Ok(serde_json::json!({"auth_ok": res}))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/ipc.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "ipc");
        assert_eq!(m.codon, "ip");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("ip-test", vec!["ip.roundtrip".to_string()]);

        // full auth + echo roundtrip over a real unix socket
        let out = host
            .call(
                &ctx,
                "ip",
                "roundtrip",
                serde_json::json!({
                    "principal": "alice", "token": "alice-token-123",
                    "method": "echo", "resource": "call",
                    "params": {"ping": 1}
                }),
            )
            .expect("roundtrip");
        assert_eq!(out.output["ok"], true);
        assert_eq!(out.output["result"]["ping"], 1);

        // wrong token -> auth fails, auth_ok=false (no panic, no leak)
        let probe = host
            .call(
                &ctx,
                "ip",
                "auth_probe",
                serde_json::json!({"principal": "intruder", "token": "bad-token"}),
            )
            .expect("auth_probe");
        assert_eq!(probe.output["auth_ok"], false);

        // missing required input -> clean failure, still receipted
        // (roundtrip's ephemeral server registers the supplied principal/token
        // by design, so auth itself cannot fail there; auth_probe covers the
        // negative auth path)
        assert!(host
            .call(
                &ctx,
                "ip",
                "roundtrip",
                serde_json::json!({"principal": "mallory"})
            )
            .is_err());

        // missing capability -> fail-closed at the host gate
        let ctx_nocap = CallContext::new("ip-test-nocap", vec![]);
        assert!(host
            .call(
                &ctx_nocap,
                "ip",
                "roundtrip",
                serde_json::json!({"principal": "alice", "token": "x"})
            )
            .is_err());

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 4, "register + calls + failures = >=4 receipts, got {n}");
    }
}
