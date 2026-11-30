//! kaspa-redteam: attack your Kaspa covenant before mainnet does.
//!
//!   kaspa-redteam vault.sil                       attack a covenant (in process, no node)
//!   kaspa-redteam vault.sil --arg owner=@alice    pick constructor values
//!   kaspa-redteam vault.sil --only sig,outputs    run selected packs or attack IDs
//!   kaspa-redteam vault.sil --json                machine output for CI
//!   kaspa-redteam fetch <txid>... -o honest.json  real transactions as a baseline file
//!   kaspa-redteam replay findings/OUT-01.json     re-judge a saved finding
//!   kaspa-redteam list                            every attack in the library
//!   kaspa-redteam node --kaspad ./kaspad          node and mining packs on a local simnet
//!   kaspa-redteam serve --port 8790               the drop-a-file web page
//!
//! Exit codes: 0 clean, 1 findings, 2 error.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use redteam_core::report::{TermStyle, render_json, render_terminal, write_findings};
use redteam_core::{RunReport, Target};
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

mod fetch;
mod serve;

#[derive(Parser)]
#[command(name = "kaspa-redteam", version, about = "Attack your Kaspa covenant before mainnet does.")]
#[command(args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    scan: ScanArgs,
}

#[derive(clap::Args, Default)]
struct ScanArgs {
    /// SilverScript contract(s) to attack. Several files are treated as one project.
    files: Vec<PathBuf>,
    /// Constructor value: name=123 | name=0xhex | name=true | name=@party (test key)
    #[arg(long = "arg", value_name = "NAME=VALUE")]
    args: Vec<String>,
    /// Constructor values from a JSON file (the one you deploy with): {"name": value} or [values in order]. --arg wins.
    #[arg(long = "args", value_name = "FILE")]
    args_file: Option<PathBuf>,
    /// Test this compiled script (from your own pinned compiler) instead of compiling the source: silverc JSON, any JSON with a `bytecode` hex, or a hex file. Give the .sil too, and --args with the values it was compiled with.
    #[arg(long, value_name = "FILE")]
    compiled: Option<PathBuf>,
    /// Honest transactions to attack, from your own harness (format: BASELINE.md). Repeatable.
    #[arg(long = "baseline", value_name = "FILE")]
    baselines: Vec<PathBuf>,
    /// With .sil files and --baseline: use the files only to read the real transactions (which program each coin runs, its state by field name); do not search or attack the files themselves
    #[arg(long)]
    baseline_only: bool,
    /// Keep the default constructor values even when they leave paths unexplored
    #[arg(long)]
    no_tune: bool,
    /// Stop searching after this many seconds and report what was found (unfinished paths are marked unexplored)
    #[arg(long, value_name = "SECONDS")]
    deadline: Option<u64>,
    #[command(flatten)]
    common: Common,
}

#[derive(clap::Args, Default, Clone)]
struct Common {
    /// Only these packs or attack IDs (comma separated), e.g. sig,OUT-02
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Print the report as JSON
    #[arg(long)]
    json: bool,
    /// Show every attack and the spend map
    #[arg(short, long)]
    verbose: bool,
    /// Where finding files go
    #[arg(long, default_value = "findings")]
    out: PathBuf,
    /// Write redteam-badge.svg and redteam-summary.json on a clean run
    #[arg(long)]
    badge: bool,
    /// Plain text output (also when NO_COLOR is set or output is not a terminal)
    #[arg(long)]
    no_color: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Real transactions and every coin they spent, from a Kaspa API or your own node, as a baseline file (BASELINE.md)
    Fetch {
        /// Transaction ids, each optionally followed by :name (what the report calls it), e.g. 3f1c...:buy
        #[arg(required = true)]
        txids: Vec<String>,
        /// mainnet, testnet-10 or testnet-11 (picks the public API)
        #[arg(long, default_value = "mainnet")]
        network: String,
        /// Ask this kaspa-rest-server instead of the public one (your own, or another network's)
        #[arg(long, value_name = "URL")]
        api: Option<String>,
        /// Your own node (wRPC Borsh, e.g. ws://127.0.0.1:17110): transactions and blocks come from it; the API is only asked which block holds each transaction
        #[arg(long, value_name = "URL")]
        node: Option<String>,
        /// Write the baseline file here (default: print it)
        #[arg(short, long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Re-judge saved findings; exit 1 if any still reproduces
    Replay { files: Vec<PathBuf> },
    /// Write the honest spends the search finds as a baseline file (a format example and an editable template)
    Export {
        file: PathBuf,
        #[arg(long = "arg", value_name = "NAME=VALUE")]
        args: Vec<String>,
    },
    /// The constructor parameters of each file, with the values the tool would use (JSON)
    Params { files: Vec<PathBuf> },
    /// List the attack library
    List {
        #[arg(long)]
        json: bool,
    },
    /// Web page: drop a .sil file in a browser, get the report (each scan runs isolated, nothing is kept)
    Serve {
        /// Address to listen on (put a reverse proxy in front for a public site)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        #[arg(long, default_value_t = 8790)]
        port: u16,
        /// Scans that may run at once
        #[arg(long, default_value_t = 2)]
        jobs: usize,
        /// Seconds before a scan is stopped
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        /// Worker threads per scan
        #[arg(long, default_value_t = 4)]
        threads: usize,
        /// Append one line per scan to this file: time, an anonymous visitor tag, file names, verdict. Never the code.
        #[arg(long, env = "REDTEAM_USAGE_LOG")]
        usage_log: Option<std::path::PathBuf>,
        /// The kaspa-rest-server the page fetches mainnet transaction ids from (default: the public one)
        #[arg(long, env = "REDTEAM_API", value_name = "URL")]
        api: Option<String>,
    },
    /// Node and mining attacks on local simnet kaspad processes (never mainnet)
    Node {
        /// Path to a kaspad binary
        #[arg(long, default_value = "kaspad")]
        kaspad: PathBuf,
        /// Simnet nodes to start
        #[arg(long, default_value_t = 1)]
        nodes: usize,
        /// Keep node data directories for inspection
        #[arg(long)]
        keep: bool,
        #[command(flatten)]
        common: Common,
    },
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Some(Cmd::Replay { files }) => replay(&files),
        Some(Cmd::Fetch { txids, network, api, node, out }) => fetch_cmd(&txids, &network, api, node, out),
        Some(Cmd::List { json }) => list(json),
        Some(Cmd::Params { files }) => params(&files),
        Some(Cmd::Serve { bind, port, jobs, timeout, threads, usage_log, api }) => {
            serve::serve(serve::ServeOptions {
                bind,
                port,
                jobs: jobs.max(1),
                timeout,
                threads: threads.max(1),
                usage_log,
                api,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Export { file, args }) => {
            let mut overrides = BTreeMap::new();
            for kv in &args {
                let (k, v) = kv.split_once('=').with_context(|| format!("--arg {kv}: expected NAME=VALUE"))?;
                overrides.insert(k.trim().to_string(), v.trim().to_string());
            }
            let source = std::fs::read_to_string(&file).with_context(|| format!("read {}", file.display()))?;
            let name = file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let (source, _) = redteam_covenant::legacy::prepare(&name, &source)?;
            let contract = redteam_covenant::contract::Contract::load(&name, &source, &overrides)?;
            let judge = redteam_covenant::sandbox::Judge::new();
            let paths = redteam_covenant::baseline::search_all(&contract, &judge);
            println!(
                "{}",
                serde_json::to_string_pretty(&redteam_covenant::import::export(&contract, &judge, &paths)?)?
            );
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Node { kaspad, nodes, keep, common }) => {
            let opts = redteam_node::NodeOptions { kaspad, nodes, keep_data: keep };
            let report = redteam_node::run(&opts, &common.only)?;
            finish(report, &common)
        }
        None => {
            if cli.scan.files.is_empty() && cli.scan.baselines.is_empty() {
                bail!("give a .sil file to attack, a --baseline file, or a subcommand (try --help)");
            }
            scan(&cli.scan)
        }
    }
}

fn scan(a: &ScanArgs) -> Result<ExitCode> {
    let mut overrides = BTreeMap::new();
    let mut file_notes = Vec::new();
    let mut real_values = BTreeMap::new();
    if let Some(path) = &a.args_file {
        let raw = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let mut sources = Vec::new();
        for f in &a.files {
            let src = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
            let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            sources.push(redteam_covenant::legacy::prepare(&name, &src)?.0);
        }
        let refs: Vec<&str> = sources.iter().map(String::as_str).collect();
        let (vals, notes, real) =
            redteam_covenant::ctor_file::load_full(&raw, &refs).with_context(|| format!("{}", path.display()))?;
        overrides = vals;
        file_notes = notes;
        real_values = real;
    }
    for kv in &a.args {
        let (k, v) = kv.split_once('=').with_context(|| format!("--arg {kv}: expected NAME=VALUE"))?;
        overrides.insert(k.trim().to_string(), v.trim().to_string());
    }
    // A hash lock given with --arg is used exactly as given (unlike --args, where
    // the tool plays it), so the tool holds no secret for it. Say so, or the path
    // that needs the secret looks unexplored for no reason.
    for kv in &a.args {
        let Some((k, v)) = kv.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if v.starts_with('@') || v.starts_with("spkhash(@") {
            continue;
        }
        for f in &a.files {
            let Ok(src) = std::fs::read_to_string(f) else { continue };
            let played = redteam_covenant::contract::played_by_tool(&src, k);
            if played == Some("hash lock") {
                file_notes.push(format!(
                    "`{k}` from --arg is used exactly as given, so the tool has no secret behind it: a path that needs the secret stays unexplored. Leave it out, or give it in --args, to have the tool play it."
                ));
                break;
            }
            // The hash of a payment script: only the script itself can be paid.
            if played == Some("script hash") {
                file_notes.push(format!(
                    "`{k}` from --arg is used exactly as given, so the tool has no script behind that hash and cannot build the output that pays it: a path that pays it stays unexplored. Leave it out, or give {k}=@name, to pay a test key's address."
                ));
                break;
            }
        }
    }
    if a.compiled.is_some() && a.files.len() != 1 {
        bail!("--compiled needs exactly one .sil file next to it (the source of that script)");
    }
    if a.baseline_only {
        if a.baselines.is_empty() || a.files.is_empty() {
            bail!("--baseline-only needs .sil files and at least one --baseline file");
        }
        let started = std::time::Instant::now();
        let mut files = Vec::new();
        let mut notes = file_notes;
        for f in &a.files {
            let source = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
            let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| f.display().to_string());
            let (source, n) = redteam_covenant::legacy::prepare(&name, &source)?;
            notes.extend(n);
            files.push(redteam_covenant::project::ProjectFile { name, source });
        }
        let judge = redteam_covenant::sandbox::Judge::new();
        let (mut report, _) = project_baselines(a, &files, &overrides, &real_values, &judge, started)?;
        // Nothing is searched here, so nothing is played: the files are compiled
        // with the values exactly as given (see `project_baselines`).
        notes.retain(|n| !n.starts_with("played by the tool") && !n.starts_with("keys from your file are played"));
        notes.push(format!(
            "--baseline-only: {} file(s) used to read the real transactions; the files themselves were not searched or attacked",
            files.len()
        ));
        report.notes.splice(0..0, notes);
        return finish(report, &a.common);
    }
    if a.files.len() > 1 {
        return project(a, &overrides, &real_values, file_notes);
    }
    let short =
        |p: &PathBuf| p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| p.display().to_string());
    let started = std::time::Instant::now();
    if let Some(s) = a.deadline {
        redteam_covenant::baseline::set_deadline(started + std::time::Duration::from_secs(s));
    }
    let judge = redteam_covenant::sandbox::Judge::new();
    let (contract, paths, notes) = match a.files.first() {
        Some(file) => {
            let source = std::fs::read_to_string(file).with_context(|| format!("read {}", file.display()))?;
            let (source, mut legacy) = redteam_covenant::legacy::prepare(&short(file), &source)?;
            if let Some(cpath) = &a.compiled {
                let raw = std::fs::read(cpath).with_context(|| format!("read {}", cpath.display()))?;
                let script =
                    redteam_covenant::compiled::read_script(&raw).with_context(|| format!("{}", cpath.display()))?;
                let mut c = redteam_covenant::contract::Contract::load(&short(file), &source, &overrides)?;
                let notes = redteam_covenant::compiled::apply(&mut c, script, &real_values)
                    .with_context(|| format!("{}", cpath.display()))?;
                if a.args_file.is_none() && c.args.iter().any(|x| x.ty == "pubkey") {
                    legacy.push("no --args file: the compiled script holds your real keys, which the tool cannot sign with, so signed paths stay unexplored. Give the constructor values it was compiled with (--args) and the tool swaps in test keys.".into());
                }
                let p = redteam_covenant::baseline::search_all(&c, &judge);
                legacy.extend(notes);
                legacy.extend(file_notes);
                (c, p, legacy)
            } else if a.no_tune {
                let c = redteam_covenant::contract::Contract::load(&short(file), &source, &overrides)?;
                let p = redteam_covenant::baseline::search_all(&c, &judge);
                legacy.extend(file_notes);
                (c, p, legacy)
            } else {
                let mut t = redteam_covenant::tune::tune(&short(file), &source, &overrides, &judge)?;
                // Unexplored with the tool's default numbers: once more with the
                // feature switches the user did not set at 0 (see tune::zero_overrides).
                let gaps = |p: &[redteam_covenant::baseline::PathStatus]| {
                    let names: std::collections::BTreeSet<&str> = p.iter().map(|x| x.name.as_str()).collect();
                    names.iter().filter(|n| !p.iter().any(|x| x.name == **n && x.baseline.is_some())).count()
                };
                if gaps(&t.paths) > 0 {
                    if let Some((zov, zeroed)) =
                        redteam_covenant::tune::zero_overrides(&t.contract, &overrides, &Default::default())
                    {
                        if let Ok(mut z) = redteam_covenant::tune::tune(&short(file), &source, &zov, &judge) {
                            if gaps(&z.paths) < gaps(&t.paths) {
                                z.notes.push(format!(
                                    "constructor values: with the tool's defaults some paths could not be spent, so the numbers that switch a feature on (compared with 0 or with the clock) and that you did not set were tried at 0, feature off: {}. Every other number kept the tool's default. Set them yourself to test other settings.",
                                    zeroed.join(", ")
                                ));
                                t = z;
                            }
                        }
                    }
                }
                legacy.extend(file_notes);
                legacy.extend(t.notes);
                (t.contract, t.paths, legacy)
            }
        }
        None => {
            if !overrides.is_empty() {
                bail!("--arg needs a .sil file");
            }
            let mut raw = Vec::new();
            for b in &a.baselines {
                raw.extend(std::fs::read(b).with_context(|| format!("read {}", b.display()))?);
            }
            let names: Vec<String> = a.baselines.iter().map(short).collect();
            (redteam_covenant::contract::Contract::for_import(&names.join(" + "), &raw), vec![], vec![])
        }
    };
    let mut imported = Vec::new();
    let mut notes = notes;
    for b in &a.baselines {
        let (p, n) = redteam_covenant::import::load_with(b, &contract, &judge, &[])?;
        imported.extend(p);
        notes.extend(n);
    }
    let report = redteam_covenant::run_paths_timed(&contract, &a.common.only, paths, imported, notes, started);
    finish(report, &a.common)
}

/// Several files with `--baseline`: the real transactions are attacked once,
/// with every file that is a stateful program as a partner the tool can
/// recognize in them (by template hash, with the constructor values given).
/// The file whose program matches a covenant input under test labels the report.
fn project_baselines(
    a: &ScanArgs,
    files: &[redteam_covenant::project::ProjectFile],
    overrides: &BTreeMap<String, String>,
    real: &BTreeMap<String, String>,
    judge: &redteam_covenant::sandbox::Judge,
    started: std::time::Instant,
) -> Result<(RunReport, Vec<String>)> {
    // A program on chain was compiled with the real values: the real keys, the
    // real hash locks, the real verifying key. The search plays those (a test
    // key it can sign with, a secret it knows, a key its test proof passes),
    // which changes the script. To recognize the deployed program, compile each
    // file once more exactly as deployed: the values as given, nothing swapped.
    let mut as_given = overrides.clone();
    for (k, v) in real {
        as_given.insert(k.clone(), v.clone());
    }
    let overrides = &as_given;
    let mut partners = Vec::new();
    let mut contracts = Vec::new();
    let mut notes = Vec::new();
    // The project's links (a template named `ASK_TPL` is the ...Ask program's),
    // so a program that pins another one compiles to the bytes on chain.
    let links = redteam_covenant::project::detect(files, overrides).map(|(_, l)| l).unwrap_or_default();
    for (i, f) in files.iter().enumerate() {
        let l = links.get(i).cloned().unwrap_or_default();
        // Each file gets the values for its own parameters (a project's values file names them all).
        let own = redteam_covenant::project::overrides_for(&f.source, overrides).unwrap_or_default();
        match redteam_covenant::contract::Contract::load_deployed(&f.name, &f.source, &own, &l) {
            Ok(c) => {
                if let Some(p) = redteam_covenant::known::from_contract(&c) {
                    partners.push(p);
                }
                contracts.push(c);
            }
            Err(e) => notes.push(format!("{}: not used as a partner for the real transactions ({e})", f.name)),
        }
    }
    let short =
        |p: &PathBuf| p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| p.display().to_string());
    let names: Vec<String> = a.baselines.iter().map(short).collect();
    let mut raw = Vec::new();
    for b in &a.baselines {
        raw.extend(std::fs::read(b).with_context(|| format!("read {}", b.display()))?);
    }
    let fallback = redteam_covenant::contract::Contract::for_import(&names.join(" + "), &raw);
    // Load once to see which file the covenant under test is.
    let mut owner: Option<usize> = None;
    for b in &a.baselines {
        let (paths, _) = redteam_covenant::import::load_with(b, &fallback, judge, &partners)?;
        for p in &paths {
            let Some(base) = &p.baseline else { continue };
            for inp in &base.plan.inputs {
                if let redteam_covenant::sandbox::InputSpec::Raw(r) = inp {
                    if !r.target {
                        continue;
                    }
                    if let Some(rec) = redteam_covenant::known::recognize(&r.signature_script, &partners) {
                        owner = owner.or_else(|| contracts.iter().position(|c| c.file_name == rec.pin.origin));
                    }
                }
            }
        }
    }
    let contract = owner.map(|i| &contracts[i]).unwrap_or(&fallback);
    let matched: Vec<&str> = partners.iter().map(|p| p.origin.as_str()).collect();
    if owner.is_none() && !matched.is_empty() {
        notes.push(format!(
            "real transactions: no covenant input under test is the program of {} as compiled here (constructor values differ from the deployed ones?); give them with --args to match",
            matched.join(", ")
        ));
    }
    let mut imported = Vec::new();
    for b in &a.baselines {
        let (p, n) = redteam_covenant::import::load_with(b, contract, judge, &partners)?;
        imported.extend(p);
        notes.extend(n);
    }
    let mut report = redteam_covenant::run_paths_timed(
        contract,
        &a.common.only,
        vec![],
        imported,
        std::mem::take(&mut notes),
        started,
    );
    report.subject_name = format!("{} (real transactions)", names.join(" + "));
    Ok((report, vec![names.join(" + ")]))
}

/// Several files: one project, each contract searched and attacked with its
/// links to the others, one combined report.
fn project(
    a: &ScanArgs,
    overrides: &BTreeMap<String, String>,
    real: &BTreeMap<String, String>,
    file_notes: Vec<String>,
) -> Result<ExitCode> {
    let started = std::time::Instant::now();
    if let Some(s) = a.deadline {
        redteam_covenant::baseline::set_deadline(started + std::time::Duration::from_secs(s));
    }
    let mut files = Vec::new();
    let mut legacy = Vec::new();
    for f in &a.files {
        let source = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
        let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| f.display().to_string());
        let (source, notes) = redteam_covenant::legacy::prepare(&name, &source)?;
        legacy.push(notes);
        files.push(redteam_covenant::project::ProjectFile { name, source });
    }
    let judge = redteam_covenant::sandbox::Judge::new();
    let (links, mut reports) = redteam_covenant::project::run(&files, overrides, &a.common.only, &judge)?;
    for (r, mut notes) in reports.iter_mut().zip(legacy) {
        notes.extend(file_notes.iter().cloned());
        r.notes.splice(0..0, notes);
    }
    // Real transactions: one more report, after the files' own.
    let mut report_names: Vec<String> = files.iter().map(|f| f.name.clone()).collect();
    if !a.baselines.is_empty() {
        let (r, names) = project_baselines(a, &files, overrides, real, &judge, started)?;
        reports.push(r);
        report_names.extend(names);
    }
    let c = &a.common;
    let mut any = false;
    for (name, r) in report_names.iter().zip(reports.iter_mut()) {
        if !r.is_clean() {
            any = true;
            let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name);
            let dir = c.out.join(stem);
            write_findings(r, &dir).with_context(|| format!("write findings to {}", dir.display()))?;
        }
    }
    if c.json {
        let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
        let baselines: Vec<String> = a.baselines.iter().map(|b| b.display().to_string()).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "project": { "files": names, "baselines": baselines, "links": links, "millis": started.elapsed().as_millis() },
                "reports": reports,
            }))?
        );
    } else {
        let style = TermStyle {
            color: !c.no_color && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        };
        let findings: usize = reports.iter().map(|r| r.findings().count()).sum();
        println!(
            "project: {} contracts{}, {} link(s), {} finding(s), {:.1}s",
            files.len(),
            if a.baselines.is_empty() {
                String::new()
            } else {
                format!(" + real transactions from {}", report_names.last().cloned().unwrap_or_default())
            },
            links.len(),
            findings,
            started.elapsed().as_secs_f64()
        );
        for l in &links {
            let what = match l.kind {
                "address" => "pays to the address of",
                "covenant id" => "is the covenant id of the coins of",
                _ => "pins the program of",
            };
            println!("  {} `{}` {} {}", l.from, l.via, what, l.to);
        }
        if links.is_empty() {
            println!("  no links found between the files (each was attacked on its own)");
        }
        for r in &reports {
            println!();
            print!("{}", render_terminal(r, &style, c.verbose));
        }
    }
    Ok(if any { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn finish(mut report: RunReport, c: &Common) -> Result<ExitCode> {
    if !report.is_clean() {
        write_findings(&mut report, &c.out).with_context(|| format!("write findings to {}", c.out.display()))?;
    }
    if c.json {
        println!("{}", render_json(&report));
    } else {
        let style = TermStyle {
            color: !c.no_color && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        };
        print!("{}", render_terminal(&report, &style, c.verbose));
    }
    if report.is_clean() {
        if c.badge {
            let date = utc_date();
            std::fs::write("redteam-badge.svg", redteam_core::badge::svg(&report))?;
            let summary = redteam_core::badge::summary(&report, &date);
            std::fs::write("redteam-summary.json", serde_json::to_string_pretty(&summary)?)?;
            if !c.json {
                println!("badge: redteam-badge.svg, redteam-summary.json");
            }
        }
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

/// `fetch`: pull the transactions, check that consensus accepts each one as
/// fetched, then write the baseline. The summary goes to stderr so the file
/// can be piped.
fn fetch_cmd(
    txids: &[String],
    network: &str,
    api: Option<String>,
    node: Option<String>,
    out: Option<PathBuf>,
) -> Result<ExitCode> {
    let mut wants = Vec::new();
    for arg in txids {
        for part in arg.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()) {
            wants.push(fetch::parse_want(part)?);
        }
    }
    let base = match api {
        Some(u) => u,
        None => fetch::api_for(network)
            .with_context(|| format!("no public API known for network `{network}`; give one with --api URL"))?
            .to_string(),
    };
    let rest = fetch::Rest { http: fetch::Web::new(&base)?, base: base.clone() };
    let got = match node {
        Some(url) => fetch::fetch(&fetch::Node::connect(&url, rest)?, &wants)?,
        None => fetch::fetch(&rest, &wants)?,
    };
    let text = serde_json::to_string_pretty(&got.doc)?;
    verify_fetched(&text)?;
    match &out {
        Some(p) => std::fs::write(p, &text).with_context(|| format!("write {}", p.display()))?,
        None => println!("{text}"),
    }
    let n = got.lines.len();
    eprintln!("fetched {n} transaction(s) from {}", got.source);
    for l in &got.lines {
        eprintln!("  {l}");
    }
    for s in &got.skipped {
        eprintln!("  skipped {s}");
    }
    eprintln!("consensus accepts all {n} as fetched.");
    eprintln!(
        "Signatures in them can't be remade (the tool has no keys), so a signed path is only tested for changes that break the signature; permissionless paths are tested in full."
    );
    let file = out.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "<file>".into());
    eprintln!("next: kaspa-redteam --baseline {file}   (or kaspa-redteam contract.sil --baseline {file})");
    Ok(ExitCode::SUCCESS)
}

/// Loads a fetched baseline the way a scan will, so a transaction consensus
/// rejects as fetched is reported now, not at scan time.
fn verify_fetched(text: &str) -> Result<()> {
    let dir = std::env::temp_dir().join(format!("kaspa-redteam-fetch-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let f = dir.join("fetched.json");
    std::fs::write(&f, text)?;
    let contract = redteam_covenant::contract::Contract::for_import("fetched.json", text.as_bytes());
    let r = redteam_covenant::import::load_strict(&f, &contract, &redteam_covenant::sandbox::Judge::new());
    let _ = std::fs::remove_dir_all(&dir);
    r.map(|_| ()).context("the fetched transactions do not replay in the tool's consensus judge; nothing was written. Please report this with the transaction ids")
}

fn replay(files: &[PathBuf]) -> Result<ExitCode> {
    if files.is_empty() {
        bail!("give one or more finding files");
    }
    let mut reproduced = 0;
    for f in files {
        let r = redteam_covenant::replay::replay_file(f)?;
        match r.verdict {
            redteam_covenant::sandbox::Verdict::Accepted { fee } => {
                reproduced += 1;
                println!(
                    "REPRODUCES  {} on `{}`  tx {}  (consensus accepted, fee {} sompi)",
                    r.id, r.path, r.tx_id, fee
                );
            }
            redteam_covenant::sandbox::Verdict::Rejected(why) => {
                println!("rejected    {} on `{}`  tx {}  ({why})", r.id, r.path, r.tx_id);
            }
        }
    }
    Ok(if reproduced > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

/// Constructor parameters as the web form shows them: name, type, the value
/// the tool would use (in `--arg` syntax), where it came from, and whether
/// the tool must play it (a key or a secret it cannot take from you). Every
/// file gets an entry; one that does not compile carries its `error` instead,
/// so the others still show.
fn params(files: &[PathBuf]) -> Result<ExitCode> {
    let mut out = Vec::new();
    for f in files {
        let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        match params_of_file(f, &name) {
            Ok(rows) => out.push(serde_json::json!({ "file": name, "params": rows })),
            Err(e) => {
                let first = format!("{e:#}").lines().next().unwrap_or("").to_string();
                out.push(serde_json::json!({ "file": name, "params": [], "error": first }))
            }
        }
    }
    println!("{}", serde_json::to_string(&out)?);
    Ok(ExitCode::SUCCESS)
}

fn params_of_file(f: &PathBuf, name: &str) -> Result<Vec<serde_json::Value>> {
    use silverscript_abi::ArtifactValue;
    let raw = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
    let (source, _) = redteam_covenant::legacy::prepare(name, &raw)?;
    let c = redteam_covenant::contract::Contract::load(name, &source, &BTreeMap::new())?;
    let moved = redteam_covenant::tune::bound_defaults(&c, &source);
    Ok(c.args
        .iter()
        .map(|a| {
            let value = match (&a.value, moved.get(&a.name)) {
                (_, Some(n)) => n.to_string(),
                (ArtifactValue::Int(n), None) => n.to_string(),
                (ArtifactValue::Bool(b), _) => b.to_string(),
                (ArtifactValue::Byte(b), _) => b.to_string(),
                (ArtifactValue::Bytes(b), _) => format!("0x{}", faster_hex::hex_string(b)),
                (ArtifactValue::Text(t), _) => t.clone(),
                (other, _) => format!("{other:?}"),
            };
            let played = if a.ty == "pubkey" {
                Some("key")
            } else if a.ty == "byte[32]" {
                redteam_covenant::contract::played_by_tool(&source, &a.name)
            } else {
                None
            };
            let (kind, mut hint) = redteam_covenant::contract::param_hint(&source, &a.name, &a.ty);
            let origin = if moved.contains_key(&a.name) {
                let why = "moved to meet the contract's own bound";
                hint = if hint.is_empty() { why.to_string() } else { format!("{hint}; {why}") };
                "contract bound".to_string()
            } else {
                a.origin.clone()
            };
            serde_json::json!({ "name": a.name, "type": a.ty, "value": value, "origin": origin, "played": played, "kind": kind, "hint": hint })
        })
        .collect())
}

fn list(json: bool) -> Result<ExitCode> {
    let mut rows: Vec<&'static redteam_core::AttackMeta> =
        redteam_covenant::registry().iter().map(|a| a.meta()).collect();
    rows.extend(redteam_node::registry().iter().map(|a| a.meta()));
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!("attack library v{}  ({} attacks)\n", redteam_core::LIBRARY_VERSION, rows.len());
    let mut last: Option<Target> = None;
    for m in rows {
        if last != Some(m.target) {
            println!("{} attacks", m.target.as_str());
            last = Some(m.target);
        }
        println!("  {:<8} {:<9} {:<5} {:<50} catches: {}", m.id, m.pack, m.severity.as_str(), m.title, m.catches);
    }
    Ok(ExitCode::SUCCESS)
}

/// YYYY-MM-DD from the system clock, no extra dependency.
fn utc_date() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let days = (secs / 86_400) as i64;
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}
