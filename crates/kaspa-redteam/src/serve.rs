//! `kaspa-redteam serve`: the web page. People drop a `.sil` file in a browser
//! and get the same report the command line gives, without installing anything.
//!
//! Every scan runs as a separate child process of this same binary (the
//! ordinary `kaspa-redteam <file> --json` command) in a fresh temporary folder,
//! with a wall-clock limit and a memory limit, and the folder is deleted when
//! it ends. Uploaded contracts are never kept, logged or sent anywhere. With
//! `--usage-log` the server appends one line per scan (time, an anonymous
//! visitor tag, the file names, the verdict); never the code.
//!
//! Limits (Nov 28, 2026, after a day-long probe of Kaspero Labs): every endpoint
//! that starts a child process takes a permit first. One per visitor at a time,
//! at most PER_NET_RUNNING per network (/24 or /64), a cap per network per
//! WINDOW (only requests that started a child process count), and a cap overall. The visitor's address comes only from the
//! X-Real-IP header our own nginx sets; X-Forwarded-For is ignored.
//! Visitors see only messages written for them; anything else is logged with a
//! short reference and answered with a fixed text.

use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A message written for the visitor. Every other error is internal: logged, not shown.
#[derive(Debug)]
struct Shown(String);
impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Shown {}
fn shown(m: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Shown(m.into()))
}
/// `bail!` for messages the visitor may read.
macro_rules! refuse {
    ($($t:tt)*) => {
        return Err(shown(format!($($t)*)))
    };
}

const PAGE: &str = include_str!("web/index.html");
/// Link-preview card (Open Graph / X), 1200x630.
const OG_IMAGE: &[u8] = include_bytes!("web/og.png");
struct Example {
    slug: &'static str,
    title: &'static str,
    blurb: &'static str,
    /// What is wrong with the broken version, in plain words.
    bug: &'static str,
    /// What the fixed version changes.
    fix: &'static str,
    broken: &'static str,
    fixed: Option<&'static str>,
}

/// The examples the page offers: one per kind of bug. The rest of `examples/`
/// stays in the repo.
const EXAMPLES: &[Example] = &[
    Example {
        slug: "htlc_swap",
        title: "Atomic swap",
        blurb: "A coin unlocked by a secret, or refunded after a timeout.",
        bug: "the secret alone unlocks the coin. When the rightful claimer reveals it, anyone watching the network can copy it and take the coin first.",
        fix: "the claimer must also sign, so a copied secret is useless to anyone else.",
        broken: include_str!("../../../examples/htlc_swap_FAIL.sil"),
        fixed: Some(include_str!("../../../examples/htlc_swap_PASS.sil")),
    },
    Example {
        slug: "last_will",
        title: "Inheritance",
        blurb: "Goes to the heir after a long silence from the owner.",
        bug: "after the waiting period anyone can trigger the payout, and nothing says it has to go to the heir. The first person to try can send it to themselves.",
        fix: "the payout can only go to the heir.",
        broken: include_str!("../../../examples/last_will_FAIL.sil"),
        fixed: Some(include_str!("../../../examples/last_will_PASS.sil")),
    },
    Example {
        slug: "escrow",
        title: "Escrow",
        blurb: "A buyer, a seller and an arbiter who settles disputes.",
        bug: "the arbiter's signature is checked against a key the caller supplies, so anyone can sign as the arbiter and settle the dispute in their own favor.",
        fix: "the arbiter is the key fixed when the escrow was created, and can only pay the buyer or the seller.",
        broken: include_str!("../../../examples/escrow_FAIL.sil"),
        fixed: Some(include_str!("../../../examples/escrow_PASS.sil")),
    },
    Example {
        slug: "name_registry",
        title: "Name registry",
        blurb: "One coin per name; the owner is recorded inside the coin.",
        bug: "anyone can move the coin and record themselves as the new owner. There is no check that the current owner agreed.",
        fix: "only the current owner's signature can hand the name on.",
        broken: include_str!("../../../examples/name_registry_FAIL.sil"),
        fixed: Some(include_str!("../../../examples/name_registry_PASS.sil")),
    },
    Example {
        slug: "leaky_vault",
        title: "Leaky vault",
        blurb: "Every classic covenant bug in one file.",
        bug: "eight paths, each with a different classic bug: optional signatures, keys chosen by the caller, unpinned payouts, shared inputs and more.",
        fix: "",
        broken: include_str!("../../../examples/leaky_vault_FAIL.sil"),
        fixed: None,
    },
];
const MAX_BODY: usize = 1 << 20; // 1 MiB: a contract plus a baseline file
const MAX_SOURCE: usize = 256 * 1024;
const MAX_FILES: usize = 8;
const MAX_ARGS: usize = 32;
const MAX_TXIDS: usize = 20;
/// Requests being handled at once; more are answered "busy" without a thread.
const MAX_INFLIGHT: usize = 64;
/// Constructor reads (a compile each) that may run at once.
const PARAMS_JOBS: usize = 4;
/// Child processes of one kind one network may have running at once.
const PER_NET_RUNNING: usize = 2;
/// The window the per-network counts cover.
const WINDOW: Duration = Duration::from_secs(600);
const SCANS_PER_NET: usize = 30;
const PARAMS_PER_NET: usize = 120;

pub struct ServeOptions {
    pub bind: String,
    pub port: u16,
    /// Scans that may run at once; more get "busy, try again".
    pub jobs: usize,
    /// Seconds before a scan is stopped.
    pub timeout: u64,
    /// Worker threads per scan.
    pub threads: usize,
    /// Append one line per scan here (no source code).
    pub usage_log: Option<PathBuf>,
    /// The kaspa-rest-server for mainnet transaction ids (None: the public one).
    pub api: Option<String>,
}

struct Shared {
    opts: ServeOptions,
    limits: Mutex<Limits>,
    inflight: AtomicUsize,
    counter: AtomicU64,
    exe: PathBuf,
    /// Salts the visitor tag; lives only in memory, so tags cannot be linked across restarts.
    salt: std::collections::hash_map::RandomState,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kind {
    Scan,
    Params,
}

#[derive(Default)]
struct Limits {
    /// Child processes running now: who asked, and what for.
    running: Vec<(IpAddr, Kind)>,
    /// Start times inside WINDOW, per network and kind.
    recent: HashMap<(IpAddr, Kind), VecDeque<Instant>>,
}

fn lock(s: &Shared) -> MutexGuard<'_, Limits> {
    s.limits.lock().unwrap_or_else(|e| e.into_inner())
}

/// The network an address belongs to: its /24 for IPv4, its /64 for IPv6.
fn net_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            IpAddr::from([o[0], o[1], o[2], 0])
        }
        IpAddr::V6(v) => {
            let g = v.segments();
            IpAddr::from([g[0], g[1], g[2], g[3], 0, 0, 0, 0])
        }
    }
}

/// Held while a child process runs; dropping it frees the slot, even on a panic.
struct Permit<'a> {
    s: &'a Shared,
    ip: IpAddr,
    kind: Kind,
    at: Instant,
}
impl Permit<'_> {
    /// Gives back the window count of a request that never started a child
    /// process (bad body, too big, refused on validation): only real runs count.
    fn refund(&self) {
        let mut l = lock(self.s);
        if let Some(q) = l.recent.get_mut(&(net_of(self.ip), self.kind)) {
            if let Some(i) = q.iter().rposition(|t| *t == self.at) {
                q.remove(i);
            }
        }
    }
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut l = lock(self.s);
        if let Some(i) = l.running.iter().position(|x| *x == (self.ip, self.kind)) {
            l.running.swap_remove(i);
        }
    }
}

/// A slot for one child process, or the status and message to refuse with.
fn admit(s: &Shared, ip: IpAddr, kind: Kind) -> std::result::Result<Permit<'_>, (u16, &'static str)> {
    let (cap, per_window) = match kind {
        Kind::Scan => (s.opts.jobs, SCANS_PER_NET),
        Kind::Params => (PARAMS_JOBS, PARAMS_PER_NET),
    };
    let net = net_of(ip);
    let now = Instant::now();
    let mut l = lock(s);
    if l.recent.len() > 4096 {
        l.recent.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < WINDOW));
    }
    let mine = l.running.iter().any(|(i, k)| *i == ip && *k == kind);
    let on_net = l.running.iter().filter(|(i, k)| *k == kind && net_of(*i) == net).count();
    let total = l.running.iter().filter(|(_, k)| *k == kind).count();
    let q = l.recent.entry((net, kind)).or_default();
    while q.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
        q.pop_front();
    }
    let in_window = q.len();
    if mine {
        return Err((429, "You already have one running. Wait for it to finish."));
    }
    if on_net >= PER_NET_RUNNING {
        return Err((429, "Your network already has scans running. Wait for one to finish."));
    }
    if in_window >= per_window {
        return Err((429, "Too many runs from your network in the last 10 minutes. Try again later."));
    }
    if total >= cap {
        return Err((503, "Every scanner is busy right now. Try again in a minute."));
    }
    l.recent.entry((net, kind)).or_default().push_back(now);
    l.running.push((ip, kind));
    Ok(Permit { s, ip, kind, at: now })
}

/// Counts a request as in flight until it is answered.
struct InFlight(Arc<Shared>);
impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn serve(opts: ServeOptions) -> Result<()> {
    let addr = format!("{}:{}", opts.bind, opts.port);
    let server = tiny_http::Server::http(&addr).map_err(|e| anyhow::anyhow!("listen on {addr}: {e}"))?;
    let exe = std::env::current_exe().context("find this program's own path")?;
    eprintln!(
        "kaspa-redteam web page on http://{addr}  ({} scan(s) at once, {} s limit each)",
        opts.jobs, opts.timeout
    );
    if let Some(p) = &opts.usage_log {
        eprintln!("usage log: {}", p.display());
    }
    let salt = std::collections::hash_map::RandomState::new();
    let shared = Arc::new(Shared {
        opts,
        limits: Mutex::new(Limits::default()),
        inflight: AtomicUsize::new(0),
        counter: AtomicU64::new(0),
        exe,
        salt,
    });
    for req in server.incoming_requests() {
        if shared.inflight.load(Ordering::Relaxed) >= MAX_INFLIGHT {
            respond(req, 503, "text/plain", "busy, try again in a minute");
            continue;
        }
        shared.inflight.fetch_add(1, Ordering::Relaxed);
        let guard = InFlight(shared.clone());
        std::thread::spawn(move || {
            handle(req, &guard.0);
            drop(guard);
        });
    }
    Ok(())
}

fn respond(req: tiny_http::Request, status: u16, ctype: &str, body: impl Into<Vec<u8>>) {
    let header = |k: &str, v: &str| tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).expect("ascii header");
    let resp = tiny_http::Response::from_data(body.into())
        .with_status_code(status)
        .with_header(header("Content-Type", ctype))
        .with_header(header("Cache-Control", "no-store"))
        .with_header(header("X-Content-Type-Options", "nosniff"))
        .with_header(header("Referrer-Policy", "no-referrer"));
    let _ = req.respond(resp);
}

fn respond_json(req: tiny_http::Request, status: u16, v: &Value) {
    respond(req, status, "application/json; charset=utf-8", v.to_string());
}

/// A failed request: the visitor's own message as a 400, anything else logged
/// with a reference and answered with a fixed 500.
fn fail(req: tiny_http::Request, s: &Shared, e: anyhow::Error) {
    if let Some(m) = e.downcast_ref::<Shown>() {
        return respond_json(req, 400, &json!({ "error": m.0 }));
    }
    let id = s.counter.fetch_add(1, Ordering::Relaxed);
    eprintln!("[redteam-web] ref={id:x} {e:#}");
    respond_json(
        req,
        500,
        &json!({ "error": format!("Something went wrong on our side (ref {id:x}). Try again, or run kaspa-redteam on your own machine.") }),
    )
}

/// Child-process output fit to show: no server paths, no configured API address, not too long.
fn tidy(text: &str, dir: &Path, s: &Shared) -> String {
    let mut t = scrub(text, dir);
    let tmp = std::env::temp_dir().display().to_string();
    if tmp.len() > 1 {
        t = t.replace(&format!("{tmp}/"), "").replace(&tmp, ".");
    }
    if let Some(api) = s.opts.api.as_deref().map(|a| a.trim_end_matches('/')).filter(|a| !a.is_empty()) {
        t = t.replace(api, "the transaction API");
    }
    let t = t.trim().trim_start_matches("error: ").to_string();
    if t.chars().count() > 2000 { format!("{}...", t.chars().take(2000).collect::<String>()) } else { t }
}

/// `https://host` the request was made to (plain `http` only for a local address).
fn origin(req: &tiny_http::Request) -> String {
    let mut host = String::from("localhost");
    let mut proto = None;
    for h in req.headers() {
        match h.field.as_str().as_str().to_ascii_lowercase().as_str() {
            "host" => host = h.value.as_str().to_string(),
            "x-forwarded-proto" => proto = Some(h.value.as_str().to_string()),
            _ => {}
        }
    }
    let host: String =
        host.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')).collect();
    let local = host.starts_with("localhost") || host.starts_with("127.") || host.starts_with('[');
    let scheme = proto
        .filter(|p| p == "http" || p == "https")
        .unwrap_or_else(|| if local { "http".into() } else { "https".into() });
    format!("{scheme}://{host}")
}

/// Who is asking: the socket address, or, when the request came through the
/// reverse proxy on this machine, the X-Real-IP header that proxy sets.
/// X-Forwarded-For is never read: its first entry is whatever the client wrote.
/// The proxy must take the address from a source the client cannot write
/// (behind Cloudflare: CF-Connecting-IP, with the origin locked to Cloudflare).
/// Without the header every request counts as the proxy, which is strict, not open.
fn client_ip(req: &tiny_http::Request) -> IpAddr {
    let peer = req.remote_addr().map(|a| a.ip()).unwrap_or(IpAddr::from([0, 0, 0, 0]));
    if !peer.is_loopback() {
        return peer;
    }
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case("x-real-ip"))
        .and_then(|h| h.value.as_str().trim().parse().ok())
        .unwrap_or(peer)
}

fn handle(mut req: tiny_http::Request, s: &Shared) {
    let url = req.url().split('?').next().unwrap_or("/").to_string();
    // HEAD is answered like GET (link-preview crawlers often ask HEAD first); the body is dropped.
    let method = match req.method() {
        tiny_http::Method::Head => tiny_http::Method::Get,
        m => m.clone(),
    };
    match (&method, url.as_str()) {
        (&tiny_http::Method::Get, "/") | (&tiny_http::Method::Get, "/index.html") => {
            // Link previews need absolute URLs: build them from the host the page was asked for.
            let mut page = PAGE.replace("%ORIGIN%", &origin(&req));
            if s.opts.usage_log.is_some() {
                page = page.replace(
                    "The file is deleted when the run ends; nothing is kept.",
                    "The file is deleted when the run ends. The server keeps one line per run (file names and the result), never the code.",
                );
            }
            respond(req, 200, "text/html; charset=utf-8", page)
        }
        (&tiny_http::Method::Get, "/og.png") => {
            let header =
                |k: &str, v: &str| tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).expect("ascii header");
            let resp = tiny_http::Response::from_data(OG_IMAGE.to_vec())
                .with_header(header("Content-Type", "image/png"))
                .with_header(header("Cache-Control", "public, max-age=86400"));
            let _ = req.respond(resp);
        }
        (&tiny_http::Method::Get, "/api/examples") => {
            let list: Vec<Value> = EXAMPLES
                .iter()
                .map(|e| {
                    json!({
                        "slug": e.slug,
                        "title": e.title,
                        "blurb": e.blurb,
                        "bug": e.bug,
                        "fix": e.fix,
                        "broken": { "filename": format!("{}_FAIL.sil", e.slug), "source": e.broken },
                        "fixed": e.fixed.map(|s| json!({ "filename": format!("{}_PASS.sil", e.slug), "source": s })),
                    })
                })
                .collect();
            respond_json(req, 200, &json!({ "examples": list }))
        }
        (&tiny_http::Method::Get, "/api/example") => {
            let e = EXAMPLES.iter().find(|e| e.slug == "leaky_vault").expect("built in");
            respond_json(req, 200, &json!({ "filename": "leaky_vault_FAIL.sil", "source": e.broken }))
        }
        (&tiny_http::Method::Get, "/api/library") => {
            let mut rows: Vec<&'static redteam_core::AttackMeta> =
                redteam_covenant::registry().iter().map(|a| a.meta()).collect();
            rows.extend(redteam_node::registry().iter().map(|a| a.meta()));
            respond_json(
                req,
                200,
                &json!({
                    "tool_version": env!("CARGO_PKG_VERSION"),
                    "library_version": redteam_core::LIBRARY_VERSION,
                    "attacks": rows,
                }),
            )
        }
        (&tiny_http::Method::Get, "/health") => respond(req, 200, "text/plain", "ok"),
        (&tiny_http::Method::Post, "/api/params") => {
            let ip = client_ip(&req);
            // The slot is taken before the body is read: a refused request costs nothing.
            let permit = match admit(s, ip, Kind::Params) {
                Ok(p) => p,
                Err((code, msg)) => return respond_json(req, code, &json!({ "error": msg })),
            };
            let mut body = Vec::new();
            let read = req.as_reader().take(MAX_BODY as u64 + 1).read_to_end(&mut body);
            if read.is_err() || body.len() > MAX_BODY {
                permit.refund();
                return respond_json(req, 413, &json!({ "error": "That upload is over 1 MiB." }));
            }
            let spawned = Cell::new(false);
            let result = params_of(&body, s, &spawned);
            if !spawned.get() {
                permit.refund();
            }
            drop(permit);
            match result {
                Ok(v) => respond_json(req, 200, &v),
                Err(e) => fail(req, s, e),
            }
        }
        (&tiny_http::Method::Post, "/api/scan") => {
            let ip = client_ip(&req);
            let permit = match admit(s, ip, Kind::Scan) {
                Ok(p) => p,
                Err((code, msg)) => return respond_json(req, code, &json!({ "error": msg })),
            };
            let mut body = Vec::new();
            let read = req.as_reader().take(MAX_BODY as u64 + 1).read_to_end(&mut body);
            if read.is_err() || body.len() > MAX_BODY {
                permit.refund();
                return respond_json(req, 413, &json!({ "error": "That upload is over 1 MiB." }));
            }
            let started = Instant::now();
            let spawned = Cell::new(false);
            let result = scan(&body, s, &spawned);
            if !spawned.get() {
                permit.refund();
            }
            drop(permit);
            if let Some(path) = &s.opts.usage_log {
                usage_line(path, s, ip, &body, &result, started.elapsed());
            }
            match result {
                Ok(v) => respond_json(req, 200, &v),
                Err(e) => fail(req, s, e),
            }
        }
        _ => respond(req, 404, "text/plain", "not found"),
    }
}

/// One line per scan: when, an anonymous visitor tag, which files, what came out.
/// Best effort: a log that cannot be written never fails a scan.
fn usage_line(path: &Path, s: &Shared, ip: IpAddr, body: &[u8], result: &Result<Value>, took: Duration) {
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::io::Write;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let mut h = s.salt.build_hasher();
    (ip, now / 86_400).hash(&mut h);
    let visitor = format!("{:04x}", h.finish() & 0xffff);

    let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let given = |f: &Value| f.get("source").and_then(|v| v.as_str()).is_some_and(|x| !x.trim().is_empty());
    let named = |f: &Value| safe_name(f.get("filename").and_then(|v| v.as_str()).unwrap_or(""), ".sil", "contract.sil");
    let mut names: Vec<String> = req
        .get("files")
        .and_then(|v| v.as_array())
        .map(|l| l.iter().filter(|f| given(f)).map(named).collect())
        .unwrap_or_default();
    if names.is_empty() && given(&req) {
        names.push(named(&req));
    }
    let ntx = req
        .get("txids")
        .and_then(|v| v.as_str())
        .map(|t| t.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()).count())
        .unwrap_or(0);
    if names.is_empty() && ntx == 0 {
        names.push("baseline".into());
    }

    let tail = match result {
        Err(_) => "verdict=error".to_string(),
        Ok(v) => {
            let reps: Vec<&Value> = match v.pointer("/report/reports").and_then(|r| r.as_array()) {
                Some(list) => list.iter().collect(),
                None => v.get("report").into_iter().collect(),
            };
            let (mut attacks, mut findings, mut gaps) = (0usize, 0usize, 0usize);
            for r in reps {
                let res = r.get("results").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                let status =
                    |x: &Value| x.pointer("/outcome/status").and_then(|s| s.as_str()).unwrap_or("").to_string();
                let run = res.iter().filter(|x| status(x) != "skipped").count();
                attacks += run;
                // Counted as the page counts them: one finding per attack and explanation.
                let mut seen = std::collections::BTreeSet::new();
                for x in res.iter().filter(|x| status(x) == "found") {
                    for f in x.pointer("/outcome/findings").and_then(|f| f.as_array()).into_iter().flatten() {
                        seen.insert((f.get("id").map(|i| i.to_string()), f.get("explanation").map(|e| e.to_string())));
                    }
                }
                findings += seen.len();
                // A file spent only inside another contract's path is judged with that contract.
                let part_of = r.get("notes").and_then(|n| n.as_array()).is_some_and(|n| {
                    n.iter().any(|t| {
                        t.as_str().is_some_and(|t| t.contains("of this file was spent and attacked as part of"))
                    })
                });
                if !(run == 0 && part_of) {
                    gaps += r
                        .pointer("/context/spend_map")
                        .and_then(|m| m.as_array())
                        .map(|m| m.iter().filter(|p| p.get("explored") != Some(&Value::Bool(true))).count())
                        .unwrap_or(0);
                }
            }
            let verdict = if findings > 0 {
                "findings"
            } else if attacks == 0 {
                "untested"
            } else if gaps > 0 {
                "gaps"
            } else {
                "passed"
            };
            format!("verdict={verdict} attacks={attacks} findings={findings} unexplored={gaps}")
        }
    };
    let txids = if ntx > 0 { format!("  txids={ntx}") } else { String::new() };
    let line = format!(
        "{}  visitor={visitor}  files={}  contracts={}{txids}  {tail}  secs={:.1}\n",
        utc(now),
        names.len(),
        if names.is_empty() { "-".to_string() } else { names.join(",") },
        took.as_secs_f64()
    );
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line.as_bytes());
    }
}

/// `2026-10-30T19:36:02Z` from seconds since 1970 (civil from days, no time crate).
fn utc(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// `name.sil`, letters, digits, `-_.` only.
fn safe_name(name: &str, ext: &str, fallback: &str) -> String {
    let base: String = Path::new(name)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(80)
        .collect();
    let base = base.trim_start_matches('.').to_string();
    if base.is_empty() {
        fallback.to_string()
    } else if base.ends_with(ext) {
        base
    } else {
        format!("{base}{ext}")
    }
}

/// `spawned` turns true once a child process starts: from then on the run counts.
fn scan(body: &[u8], s: &Shared, spawned: &Cell<bool>) -> Result<Value> {
    let req: Value = serde_json::from_slice(body).map_err(|_| shown("The request is not JSON."))?;
    let source = req.get("source").and_then(|v| v.as_str()).unwrap_or("");
    let baseline = req.get("baseline").and_then(|v| v.as_str()).unwrap_or("");
    // A project: several files that work together, tested as one program.
    let mut project: Vec<(String, String)> = Vec::new();
    if let Some(list) = req.get("files").and_then(|v| v.as_array()) {
        if list.len() > MAX_FILES {
            refuse!("At most {MAX_FILES} files at once.");
        }
        for f in list {
            let src = f.get("source").and_then(|v| v.as_str()).unwrap_or("");
            if src.trim().is_empty() {
                continue;
            }
            if src.len() > MAX_SOURCE {
                refuse!("A contract is over 256 KiB.");
            }
            let mut name = safe_name(f.get("filename").and_then(|v| v.as_str()).unwrap_or(""), ".sil", "contract.sil");
            let mut k = 2;
            while project.iter().any(|(n, _)| *n == name) {
                name = format!("{}_{k}.sil", name.trim_end_matches(".sil"));
                k += 1;
            }
            project.push((name, src.to_string()));
        }
    }
    // Real transaction ids: pulled from the public API into a baseline before the scan.
    let mut txids: Vec<String> = Vec::new();
    for part in req
        .get("txids")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
    {
        if txids.len() >= MAX_TXIDS {
            refuse!("At most {MAX_TXIDS} transaction ids at once.");
        }
        let (id, name) = part.split_once(':').unwrap_or((part, ""));
        let ok = id.len() == 64
            && id.bytes().all(|c| c.is_ascii_hexdigit())
            && name.len() <= 40
            && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c));
        if !ok {
            refuse!(
                "`{}` is not a transaction id (64 hex characters, optionally :name).",
                part.chars().take(80).collect::<String>()
            );
        }
        txids.push(part.to_string());
    }
    let network = req.get("network").and_then(|v| v.as_str()).unwrap_or("mainnet");
    if crate::fetch::api_for(network).is_none() {
        refuse!("Unknown network `{}`.", network.chars().take(20).collect::<String>());
    }
    if !txids.is_empty() && !project.is_empty() {
        refuse!("Transaction ids work with one .sil file at a time for now.");
    }
    if source.trim().is_empty() && baseline.trim().is_empty() && project.is_empty() && txids.is_empty() {
        refuse!("Give a .sil contract (or a baseline file, or transaction ids).");
    }
    if source.len() > MAX_SOURCE {
        refuse!("That contract is over 256 KiB.");
    }
    let mut args = Vec::new();
    if let Some(list) = req.get("args").and_then(|v| v.as_array()) {
        for a in list.iter().filter_map(|a| a.as_str()).map(str::trim).filter(|a| !a.is_empty()) {
            if args.len() >= MAX_ARGS {
                refuse!("At most {MAX_ARGS} constructor values.");
            }
            let ok = a.len() <= 300
                && a.split_once('=').is_some_and(|(k, _)| {
                    !k.trim().is_empty() && k.trim().chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                && !a.chars().any(char::is_control);
            if !ok {
                refuse!("Constructor value `{}` is not NAME=VALUE.", a.chars().take(60).collect::<String>());
            }
            args.push(a.to_string());
        }
    }

    let n = s.counter.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("kaspa-redteam-web-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let _cleanup = Cleanup(dir.clone());

    let mut cmd = Command::new(&s.exe);
    let mut shown_name = String::from("baseline");
    if !project.is_empty() {
        for (name, src) in &project {
            std::fs::write(dir.join(name), src)?;
            cmd.arg(name);
        }
        shown_name = project.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ");
    } else if !source.trim().is_empty() {
        let name = safe_name(req.get("filename").and_then(|v| v.as_str()).unwrap_or(""), ".sil", "contract.sil");
        std::fs::write(dir.join(&name), source)?;
        cmd.arg(&name);
        shown_name = name;
    }
    for a in &args {
        cmd.arg("--arg").arg(a);
    }
    // A compiled script from the user's own compiler, tested instead of today's compile.
    let compiled = req.get("compiled").and_then(|v| v.as_str()).unwrap_or("").trim();
    if !compiled.is_empty() {
        if !project.is_empty() || source.trim().is_empty() {
            refuse!("A compiled script goes with exactly one .sil file (its source).");
        }
        if compiled.len() > 512 * 1024 {
            refuse!("The compiled file is over 512 KiB.");
        }
        std::fs::write(dir.join("compiled.json"), compiled)?;
        cmd.arg("--compiled").arg("compiled.json");
    }
    // Constructor values pasted as JSON (the file a project deploys with).
    let args_json = req.get("args_json").and_then(|v| v.as_str()).unwrap_or("").trim();
    if !args_json.is_empty() {
        if args_json.len() > 64 * 1024 {
            refuse!("The constructor values are over 64 KiB.");
        }
        std::fs::write(dir.join("constructor-values.json"), args_json)?;
        cmd.arg("--args").arg("constructor-values.json");
    }
    if !baseline.trim().is_empty() {
        let name = safe_name(req.get("baseline_name").and_then(|v| v.as_str()).unwrap_or(""), ".json", "baseline.json");
        std::fs::write(dir.join(&name), baseline)?;
        cmd.arg("--baseline").arg(&name);
    }
    let started = Instant::now();
    let mut fetched: Option<String> = None;
    if !txids.is_empty() {
        let mut f = Command::new(&s.exe);
        f.arg("fetch").args(&txids).args(["--network", network, "--out", "fetched.json"]);
        if let (Some(api), "mainnet") = (&s.opts.api, network) {
            f.arg("--api").arg(api);
        }
        f.current_dir(&dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
        limit_memory(&mut f);
        spawned.set(true);
        let mut child = f.spawn().context("start the fetcher")?;
        let err = child.stderr.take().expect("piped");
        let err_t = std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = err.take(16 * 1024).read_to_end(&mut v);
            v
        });
        let limit = Duration::from_secs((s.opts.timeout / 2).clamp(20, 90));
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break Some(st);
            }
            if started.elapsed() > limit {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let msg = String::from_utf8_lossy(&err_t.join().unwrap_or_default()).trim().to_string();
        match status {
            None => refuse!(
                "Fetching the transactions took longer than {} s. Try fewer, or run `kaspa-redteam fetch` yourself.",
                limit.as_secs()
            ),
            Some(st) if !st.success() => {
                refuse!("Could not fetch the transactions: {}", tidy(&msg, &dir, s))
            }
            Some(_) => {}
        }
        fetched = Some(std::fs::read_to_string(dir.join("fetched.json")).context("read the fetched transactions")?);
        cmd.arg("--baseline").arg("fetched.json");
        if shown_name == "baseline" {
            shown_name = format!("{} transaction(s)", txids.len());
        }
    }
    // Searching stops well before the hard limit so attacks still run and a report comes back.
    // A project also spends what it minted after the search (up to 20 s of its
    // own), so its search stops earlier.
    let left = s.opts.timeout.saturating_sub(started.elapsed().as_secs());
    let deadline = if project.len() > 1 { left / 2 } else { left * 2 / 3 }.max(5).to_string();
    cmd.args(["--json", "--no-color", "--out", "findings", "--deadline", &deadline])
        .current_dir(&dir)
        .env("RAYON_NUM_THREADS", s.opts.threads.to_string())
        .env_remove("REDTEAM_DEBUG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    limit_memory(&mut cmd);

    spawned.set(true);
    let mut child = cmd.spawn().context("start the scanner")?;
    let mut out = child.stdout.take().expect("piped");
    let err = child.stderr.take().expect("piped");
    let out_t = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out.read_to_end(&mut v);
        v
    });
    let err_t = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err.take(64 * 1024).read_to_end(&mut v);
        v
    });
    let limit = Duration::from_secs(s.opts.timeout);
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap_or_default();
    let stderr = String::from_utf8_lossy(&err_t.join().unwrap_or_default()).trim().to_string();
    let Some(status) = status else {
        refuse!(
            "The scan took longer than {} s and was stopped. Run kaspa-redteam on your own machine for big contracts.",
            s.opts.timeout
        );
    };
    match status.code() {
        Some(0) | Some(1) => {}
        // Exit 2: the scanner's own message about the contract, for the visitor.
        Some(2) => refuse!("{}", tidy(&stderr, &dir, s)),
        _ => {
            eprintln!("[redteam-web] scanner stopped ({status}): {}", tidy(&stderr, &dir, s));
            refuse!("The scanner stopped unexpectedly (out of memory?). Run kaspa-redteam on your own machine for big contracts.")
        }
    }
    let mut report: Value = serde_json::from_slice(&stdout).context("read the scanner's report")?;
    // Finding files, for download; paths inside them point at the temp folder, so show bare names.
    // A project writes each contract's findings to findings/<stem>/, so names
    // read `department_fund/OUT-01.json`.
    let mut names = Vec::new();
    collect(&dir.join("findings"), "", &mut names);
    names.sort();
    let mut files: Vec<Value> = names
        .iter()
        .map(|name| {
            let content = std::fs::read_to_string(dir.join("findings").join(name)).unwrap_or_default();
            json!({ "name": name, "content": scrub(&content, &dir) })
        })
        .collect();
    // The fetched transactions, so the same baseline can be run again offline.
    if let Some(text) = fetched {
        files.push(json!({ "name": "fetched-baseline.json", "content": text }));
    }
    if let Value::Object(o) = &mut report {
        if project.is_empty() {
            o.insert("web_subject".into(), Value::String(shown_name));
        }
    }
    let report: Value = serde_json::from_str(&scrub(&report.to_string(), &dir))?;
    Ok(json!({ "report": report, "files": files }))
}

/// The constructor parameters of the uploaded file(s), for the form: compiled
/// in a child process like a scan, with a short limit.
fn params_of(body: &[u8], s: &Shared, spawned: &Cell<bool>) -> Result<Value> {
    let req: Value = serde_json::from_slice(body).map_err(|_| shown("The request is not JSON."))?;
    let mut files: Vec<(String, String)> = Vec::new();
    let list = req.get("files").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    for f in list.iter().take(MAX_FILES) {
        let src = f.get("source").and_then(|v| v.as_str()).unwrap_or("");
        if src.trim().is_empty() || src.len() > MAX_SOURCE {
            continue;
        }
        let mut name = safe_name(f.get("filename").and_then(|v| v.as_str()).unwrap_or(""), ".sil", "contract.sil");
        let mut k = 2;
        while files.iter().any(|(n, _)| *n == name) {
            name = format!("{}_{k}.sil", name.trim_end_matches(".sil"));
            k += 1;
        }
        files.push((name, src.to_string()));
    }
    if files.is_empty() {
        refuse!("No contract to read.");
    }
    let n = s.counter.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("kaspa-redteam-params-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let _cleanup = Cleanup(dir.clone());
    let mut cmd = Command::new(&s.exe);
    cmd.arg("params");
    for (name, src) in &files {
        std::fs::write(dir.join(name), src)?;
        cmd.arg(name);
    }
    cmd.current_dir(&dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    limit_memory(&mut cmd);
    spawned.set(true);
    let mut child = cmd.spawn().context("start the reader")?;
    let started = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if started.elapsed() > Duration::from_secs(15) {
            let _ = child.kill();
            let _ = child.wait();
            refuse!("Reading the constructor took too long.");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    child.stdout.take().expect("piped").read_to_end(&mut out)?;
    child.stderr.take().expect("piped").take(64 * 1024).read_to_end(&mut err)?;
    if !status.success() {
        let e = String::from_utf8_lossy(&err).trim().to_string();
        refuse!("{}", tidy(&e, &dir, s));
    }
    Ok(json!({ "contracts": serde_json::from_slice::<Value>(&out).context("read the parameters")? }))
}

/// Files under `dir`, as paths relative to it (one level of folders is enough).
fn collect(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.filter_map(|e| e.ok()) {
        let name = e.file_name().to_string_lossy().to_string();
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        match e.file_type() {
            Ok(t) if t.is_dir() && prefix.is_empty() => collect(&e.path(), &path, out),
            Ok(t) if t.is_file() => out.push(path),
            _ => {}
        }
    }
}

/// Replaces the temporary folder in paths with nothing, so reports read
/// `findings/OUT-01.json` instead of a server path.
fn scrub(text: &str, dir: &Path) -> String {
    let d = dir.display().to_string();
    text.replace(&format!("{d}/"), "").replace(&d, ".")
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 2 GiB of address space per scan, so one hostile contract cannot take the
/// whole machine down.
fn limit_memory(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                let lim = libc::rlimit { rlim_cur: 2 << 30, rlim_max: 2 << 30 };
                libc::setrlimit(libc::RLIMIT_AS, &lim);
                Ok(())
            });
        }
    }
}
