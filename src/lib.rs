//! sec-004 Local IPC framework.
//!
//! Unix-domain-socket RPC with:
//! - length-prefixed JSON frames (max 1 MiB),
//! - challenge-response authentication: server sends 32-byte challenge,
//!   client replies BLAKE3(shared_token || challenge); token never crosses the wire,
//! - per-call nonce: every call carries 16 client-random bytes; the server
//!   rejects any duplicate nonce (replay protection within a dedup window),
//! - per-connection principal; every call gated by a failclosed `Policy`,
//! - socket file created with 0700 dir / 0600 socket where possible.
//!
//! Threat model: other local users/processes are untrusted. Loopback is NOT
//! a security boundary on its own (any on-device app can reach it) — the
//! shared token + policy gate is.

mod organelle;
use failclosed::{Policy, Request, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

pub const MAX_FRAME: usize = 1024 * 1024;

/// Server-side replay-dedup window: the last N call nonces are remembered.
/// Replays older than the window are the documented residual (see BOUNDS.md).
pub const NONCE_WINDOW: usize = 8192;

#[derive(Error, Debug)]
pub enum IpcError {
    #[error("io: {0}")]
    Io(String),
    #[error("frame too large: {0}")]
    FrameTooLarge(usize),
    #[error("bad frame")]
    BadFrame,
    #[error("authentication failed")]
    AuthFailed,
    #[error("policy denied: {0}")]
    Denied(String),
    #[error("unknown method: {0}")]
    UnknownMethod(String),
    #[error("replay detected: duplicate call nonce")]
    ReplayDetected,
    #[error("handler error: {0}")]
    Handler(String),
}

impl From<std::io::Error> for IpcError {
    fn from(e: std::io::Error) -> Self {
        IpcError::Io(e.to_string())
    }
}

#[derive(Serialize, Deserialize, Debug)]
struct AuthChallenge {
    challenge: String, // base64
}

#[derive(Serialize, Deserialize, Debug)]
struct AuthResponse {
    principal: String,
    response: String, // base64 blake3(token || challenge)
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Call {
    pub method: String,
    pub resource: String,
    pub params: serde_json::Value,
    /// base64 of 16 client-random bytes, fresh per call. The server rejects
    /// any duplicate within NONCE_WINDOW (replay protection, F-RT2 fix).
    pub nonce: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Reply {
    pub ok: bool,
    pub result: serde_json::Value,
    pub error: Option<String>,
}

fn write_frame(w: &mut impl Write, bytes: &[u8]) -> Result<(), IpcError> {
    if bytes.len() > MAX_FRAME {
        return Err(IpcError::FrameTooLarge(bytes.len()));
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes())?;
    w.write_all(bytes)?;
    w.flush()?;
    Ok(())
}

fn read_frame(r: &mut impl Read) -> Result<Vec<u8>, IpcError> {
    let mut lenb = [0u8; 4];
    r.read_exact(&mut lenb).map_err(|_| IpcError::BadFrame)?;
    let len = u32::from_be_bytes(lenb) as usize;
    if len > MAX_FRAME {
        return Err(IpcError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).map_err(|_| IpcError::BadFrame)?;
    Ok(buf)
}

fn b64e(b: &[u8]) -> String {
    use base64::prelude::*;
    BASE64_STANDARD.encode(b)
}
fn b64d(s: &str) -> Result<Vec<u8>, IpcError> {
    use base64::prelude::*;
    BASE64_STANDARD.decode(s).map_err(|_| IpcError::BadFrame)
}

fn fresh_challenge() -> Result<[u8; 32], IpcError> {
    let mut c = [0u8; 32];
    getrandom_fill(&mut c)?;
    Ok(c)
}

/// Serialize to a frame. Serialization of derived types is infallible;
/// the map_err documents the invariant instead of unwrapping.
fn frame_json<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, IpcError> {
    serde_json::to_vec(v).map_err(|e| IpcError::Io(format!("serialize: {}", e)))
}

fn getrandom_fill(buf: &mut [u8]) -> Result<(), IpcError> {
    // minimal getrandom without extra deps: read /dev/urandom
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| IpcError::Io(e.to_string()))?;
    f.read_exact(buf).map_err(|e| IpcError::Io(e.to_string()))?;
    Ok(())
}

/// A method handler: receives params, returns JSON or an error string.
pub type Handler = Box<dyn Fn(&serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync>;

/// Server-side: token per principal, method handlers, failclosed policy,
/// replay-dedup set (shared across connections for the server's lifetime).
pub struct IpcServer {
    sock_path: PathBuf,
    tokens: HashMap<String, Vec<u8>>,
    handlers: HashMap<String, Handler>,
    policy: Policy,
    seen_nonces: HashSet<Vec<u8>>,
    nonce_order: VecDeque<Vec<u8>>,
}

impl IpcServer {
    pub fn new(sock_path: &Path) -> Self {
        Self {
            sock_path: sock_path.to_path_buf(),
            tokens: HashMap::new(),
            handlers: HashMap::new(),
            policy: Policy::deny_by_default(),
            seen_nonces: HashSet::new(),
            nonce_order: VecDeque::new(),
        }
    }

    pub fn add_principal(&mut self, name: &str, token: Vec<u8>) {
        self.tokens.insert(name.to_string(), token);
    }

    pub fn add_handler(&mut self, method: &str, h: Handler) {
        self.handlers.insert(method.to_string(), h);
    }

    pub fn policy_mut(&mut self) -> &mut Policy {
        &mut self.policy
    }

    fn authenticate(&self, stream: &mut UnixStream) -> Result<String, IpcError> {
        let challenge = fresh_challenge()?;
        write_frame(stream, &frame_json(&AuthChallenge {
            challenge: b64e(&challenge),
        })?)?;
        let raw = read_frame(stream)?;
        let resp: AuthResponse =
            serde_json::from_slice(&raw).map_err(|_| IpcError::BadFrame)?;
        let token = self.tokens.get(&resp.principal).ok_or(IpcError::AuthFailed)?;
        let mut h = blake3::Hasher::new();
        h.update(token);
        h.update(&challenge); // challenge retained server-side, never trusted from client
        let expect = h.finalize();
        let got = b64d(&resp.response)?;
        if got.len() == 32 && got == expect.as_bytes() {
            Ok(resp.principal)
        } else {
            Err(IpcError::AuthFailed)
        }
    }

    /// Record a call nonce. Returns false if the nonce was already seen
    /// (a replay). Evicts oldest entries past NONCE_WINDOW — the documented
    /// residual: replays older than the window are not detected (BOUNDS.md).
    fn note_nonce(&mut self, nonce: Vec<u8>) -> bool {
        if !self.seen_nonces.insert(nonce.clone()) {
            return false;
        }
        self.nonce_order.push_back(nonce);
        if self.nonce_order.len() > NONCE_WINDOW {
            if let Some(old) = self.nonce_order.pop_front() {
                self.seen_nonces.remove(&old);
            }
        }
        true
    }

    fn handle_one(&mut self, mut stream: UnixStream) -> Result<(), IpcError> {
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let principal = self.authenticate(&mut stream)?;
        write_frame(&mut stream, b"OK")?; // auth ack; absence of it = failure
        loop {
            let raw = match read_frame(&mut stream) {
                Ok(b) => b,
                Err(IpcError::BadFrame) => break, // client hung up
                Err(e) => return Err(e),
            };
            let call: Call = serde_json::from_slice(&raw).map_err(|_| IpcError::BadFrame)?;
            // F-RT2 fix: replay gate BEFORE policy dispatch. A duplicate
            // nonce is rejected even when the caller is authenticated and
            // the policy would allow the call.
            let nonce_bytes = b64d(&call.nonce).map_err(|_| IpcError::BadFrame)?;
            if nonce_bytes.len() != 16 || !self.note_nonce(nonce_bytes) {
                let reply = Reply {
                    ok: false,
                    result: serde_json::Value::Null,
                    error: Some("replay detected: duplicate call nonce".to_string()),
                };
                write_frame(&mut stream, &frame_json(&reply)?)?;
                continue;
            }
            let handler = match self.handlers.get(&call.method) {
                Some(h) => h,
                None => {
                    let reply = Reply {
                        ok: false,
                        result: serde_json::Value::Null,
                        error: Some(format!("unknown method: {}", call.method)),
                    };
                    write_frame(&mut stream, &frame_json(&reply)?)?;
                    continue;
                }
            };
            let (verdict, _) = self.policy.decide(Request {
                principal: principal.clone(),
                action: call.method.clone(),
                resource: call.resource.clone(),
            });
            let reply = match verdict {
                Verdict::Deny => Reply {
                    ok: false,
                    result: serde_json::Value::Null,
                    error: Some("policy denied".to_string()),
                },
                Verdict::Allow => match handler(&call.params) {
                    Ok(v) => Reply {
                        ok: true,
                        result: v,
                        error: None,
                    },
                    Err(e) => Reply {
                        ok: false,
                        result: serde_json::Value::Null,
                        error: Some(e),
                    },
                },
            };
            write_frame(&mut stream, &frame_json(&reply)?)?;
        }
        Ok(())
    }

    /// Bind the socket with hardened permissions. Call before signalling readiness.
    pub fn bind(&self) -> Result<UnixListener, IpcError> {
        let _ = std::fs::remove_file(&self.sock_path);
        if let Some(dir) = self.sock_path.parent() {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).ok();
            }
        }
        let listener = UnixListener::bind(&self.sock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.sock_path, std::fs::Permissions::from_mode(0o600)).ok();
        }
        Ok(listener)
    }

    /// Serve exactly `max_conns` connections on an already-bound listener, then return.
    pub fn serve_on(&mut self, listener: UnixListener, max_conns: usize) -> Result<(), IpcError> {
        for _ in 0..max_conns {
            let (stream, _) = listener.accept()?;
            if let Err(e) = self.handle_one(stream) {
                eprintln!("ipc conn error: {}", e);
            }
        }
        Ok(())
    }

    /// Serve exactly `max_conns` connections then return (lets tests terminate).
    pub fn serve(&mut self, max_conns: usize) -> Result<(), IpcError> {
        let listener = self.bind()?;
        self.serve_on(listener, max_conns)
    }
}

/// Client: connects, authenticates, calls methods.
pub struct IpcClient {
    stream: UnixStream,
}

impl IpcClient {
    pub fn connect(sock_path: &Path, principal: &str, token: &[u8]) -> Result<Self, IpcError> {
        let mut stream = UnixStream::connect(sock_path)?;
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let raw = read_frame(&mut stream)?;
        let chal: AuthChallenge =
            serde_json::from_slice(&raw).map_err(|_| IpcError::BadFrame)?;
        let chal_bytes = b64d(&chal.challenge)?;
        let mut h = blake3::Hasher::new();
        h.update(token);
        h.update(&chal_bytes);
        let resp = AuthResponse {
            principal: principal.to_string(),
            response: b64e(h.finalize().as_bytes()),
        };
        write_frame(&mut stream, &frame_json(&resp)?)?;
        match read_frame(&mut stream) {
            Ok(ack) if ack == b"OK" => Ok(Self { stream }),
            _ => Err(IpcError::AuthFailed),
        }
    }

    pub fn call(
        &mut self,
        method: &str,
        resource: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, IpcError> {
        let mut nonce = [0u8; 16];
        getrandom_fill(&mut nonce)?;
        self.send_call(&Call {
            method: method.into(),
            resource: resource.into(),
            params,
            nonce: b64e(&nonce),
        })
    }

    /// Send a fully-formed call frame (used by `call()` and by tests that
    /// resend a captured frame to prove replay rejection).
    pub fn send_call(&mut self, call: &Call) -> Result<serde_json::Value, IpcError> {
        write_frame(&mut self.stream, &frame_json(call)?)?;
        let raw = read_frame(&mut self.stream)?;
        let reply: Reply = serde_json::from_slice(&raw).map_err(|_| IpcError::BadFrame)?;
        if reply.ok {
            Ok(reply.result)
        } else if reply.error.as_deref() == Some("replay detected: duplicate call nonce") {
            Err(IpcError::ReplayDetected)
        } else {
            Err(IpcError::Handler(
                reply.error.unwrap_or_else(|| "unknown".into()),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use failclosed::Rule;
    use std::sync::mpsc;
    use std::thread;

    fn test_sock(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("ipc-test-{}.sock", name));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn spawn_server(sock: PathBuf, ready: mpsc::Sender<()>, conns: usize) {
        thread::spawn(move || {
            let mut srv = IpcServer::new(&sock);
            srv.add_principal("alice", b"alice-token-123".to_vec());
            srv.add_principal("bob", b"bob-token-456".to_vec());
            srv.add_handler(
                "echo",
                Box::new(|p| Ok(p.clone())),
            );
            srv.add_handler(
                "secret-op",
                Box::new(|_| Ok(serde_json::json!({"done": true}))),
            );
            srv.policy_mut().allow_rule(Rule {
                principal: "alice".into(),
                action: "echo".into(),
                resource: "*".into(),
                reason: "test".into(),
            });
            let listener = srv.bind().unwrap();
            ready.send(()).unwrap();
            srv.serve_on(listener, conns).unwrap();
        });
    }

    #[test]
    fn auth_success_and_echo() {
        let sock = test_sock("ok");
        let (tx, rx) = mpsc::channel();
        spawn_server(sock.clone(), tx, 1);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut c = IpcClient::connect(&sock, "alice", b"alice-token-123").unwrap();
        let r = c
            .call("echo", "res", serde_json::json!({"x": 1}))
            .unwrap();
        assert_eq!(r, serde_json::json!({"x": 1}));
    }

    #[test]
    fn wrong_token_rejected() {
        let sock = test_sock("badtoken");
        let (tx, rx) = mpsc::channel();
        spawn_server(sock.clone(), tx, 1);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        match IpcClient::connect(&sock, "alice", b"wrong-token") {
            Err(IpcError::AuthFailed) => {}
            _ => panic!("expected AuthFailed"),
        }
    }

    #[test]
    fn unknown_principal_rejected() {
        let sock = test_sock("badprincipal");
        let (tx, rx) = mpsc::channel();
        spawn_server(sock.clone(), tx, 1);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        match IpcClient::connect(&sock, "mallory", b"whatever") {
            Err(IpcError::AuthFailed) => {}
            _ => panic!("expected AuthFailed"),
        }
    }

    #[test]
    fn policy_denies_unlisted_method_for_principal() {
        let sock = test_sock("deny");
        let (tx, rx) = mpsc::channel();
        spawn_server(sock.clone(), tx, 1);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        // bob authenticates fine but has no allow rule for secret-op
        let mut c = IpcClient::connect(&sock, "bob", b"bob-token-456").unwrap();
        let err = c.call("secret-op", "res", serde_json::json!({})).unwrap_err();
        assert!(matches!(err, IpcError::Handler(_)));
    }

    #[test]
    fn unknown_method_errors() {
        let sock = test_sock("unknown");
        let (tx, rx) = mpsc::channel();
        spawn_server(sock.clone(), tx, 1);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut c = IpcClient::connect(&sock, "alice", b"alice-token-123").unwrap();
        let err = c.call("nosuch", "res", serde_json::json!({})).unwrap_err();
        match err {
            IpcError::Handler(msg) => assert!(msg.contains("unknown method")),
            _ => panic!("wrong error"),
        }
    }

    #[test]
    fn oversized_frame_rejected() {
        let mut buf: &[u8] = &((MAX_FRAME + 1) as u32).to_be_bytes();
        assert!(matches!(read_frame(&mut buf), Err(IpcError::FrameTooLarge(_))));
    }

    #[test]
    fn truncated_frame_rejected() {
        let mut buf: &[u8] = &[0, 0, 0, 10, 1, 2, 3]; // claims 10 bytes, has 3
        assert!(matches!(read_frame(&mut buf), Err(IpcError::BadFrame)));
    }

    // PROPERTY (F-RT2 fix, instance-only): resending a captured call frame
    // byte-for-byte (same nonce) is rejected as a replay, while a fresh call
    // with a fresh nonce succeeds.
    #[test]
    fn replayed_call_frame_rejected() {
        let sock = test_sock("replay");
        let (tx, rx) = mpsc::channel();
        spawn_server(sock.clone(), tx, 1);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut c = IpcClient::connect(&sock, "alice", b"alice-token-123").unwrap();
        // Build the call manually so we hold the exact bytes to resend.
        let mut nonce = [0u8; 16];
        getrandom_fill(&mut nonce).unwrap();
        let call = Call {
            method: "echo".into(),
            resource: "res".into(),
            params: serde_json::json!({"x": 1}),
            nonce: b64e(&nonce),
        };
        let r1 = c.send_call(&call).unwrap();
        assert_eq!(r1, serde_json::json!({"x": 1}));
        // Replay the identical frame: must be rejected.
        match c.send_call(&call) {
            Err(IpcError::ReplayDetected) => {}
            other => panic!("expected ReplayDetected, got {:?}", other.is_ok()),
        }
        // A fresh nonce still works — the gate is replay-only, not a lockout.
        let r3 = c.call("echo", "res", serde_json::json!({"x": 2})).unwrap();
        assert_eq!(r3, serde_json::json!({"x": 2}));
    }
}
