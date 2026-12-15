//! A local deployment process. The controlling parent owns the private pipes, paths and audit sink.
#![forbid(unsafe_code)]
mod admission;
mod control;
mod handoff;
mod reconcile;

use burncloud_compute::{probe, HostCheck, Lease, Node, Request, Resources, Scheduler, Stage};
use burncloud_inference::{Cache, Engine, Manifest};
use std::{
    fs::{self, File},
    io::{self, BufRead, Read, Write},
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const TENANT: &str = "local-customer";
const MODEL: &str = "local-text";
const ENGINE: &str = "burncloud-bigram";
const SUBJECT: &str = "workload-local";
const NODE: &str = "worker";
const TTL: u64 = 30_000;

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn send(message: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(message)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn commands() -> Result<mpsc::Receiver<Vec<u8>>> {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new().spawn(move || {
        let mut input = io::stdin().lock();
        loop {
            let mut line = Vec::new();
            match input.by_ref().take(16385).read_until(b'\n', &mut line) {
                Ok(1..=16384) if line.pop() == Some(b'\n') => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    })?;
    Ok(rx)
}

fn seed(root: &Path, name: &str) -> Result<[u8; 32]> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let folder = root.symlink_metadata()?;
        let path = root.join(name);
        let before = path.symlink_metadata()?;
        if folder.mode() & 0o077 != 0
            || !before.is_file()
            || before.mode() & 0o7777 != 0o600
            || before.nlink() != 1
            || before.uid() != folder.uid()
            || before.len() != 32
        {
            return Err("invalid private file".into());
        }
        let mut seed = [0; 32];
        let mut file = File::open(path)?;
        let actual = file.metadata()?;
        if actual.ino() != before.ino() || actual.dev() != before.dev() {
            return Err("file changed".into());
        }
        file.read_exact(&mut seed)?;
        Ok(seed)
    }
    #[cfg(not(unix))]
    {
        let _ = (root, name);
        Err("unsupported key storage".into())
    }
}

fn serve(
    root: &Path,
    s: &Scheduler,
    lease: &mut Lease,
    engine: &mut Engine,
    artifact: [u8; 32],
    keys: &reconcile::Keys,
    receipts: &mut handoff::Queue,
) -> Result<()> {
    engine.ready()?;
    let addr = engine.addr();
    let msg = serde_json::to_vec(&serde_json::json!({
        "endpoint":addr,"worker":lease.node,"generation":lease.generation,"model":MODEL,
        "upstream":ENGINE,"artifact":hex::encode(artifact),"transport":"mtls","pins":keys.pins()
    }))?;
    let (authenticated, mut registry) = control::deliver(&root.join("tls"), &msg)?;
    send(&authenticated)?;
    let rx = commands()?;
    let mut pulse = Instant::now();
    let mut seq = 0u64;
    loop {
        if pulse.elapsed() >= Duration::from_secs(5) {
            engine.ready()?;
            let at = now()?;
            s.heartbeat(NODE, SUBJECT, HostCheck::Healthy, at)?;
            *lease = s.renew(lease, at, TTL)?;
            seq = seq.checked_add(1).ok_or("heartbeat sequence exhausted")?;
            for peer in ["coordinator", NODE] {
                registry.heartbeat(peer, 1, seq, at)?;
            }
            pulse = Instant::now();
        }
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) if line == b"stop" => return Ok(()),
            Ok(line) if line == b"network-stats" => send(&serde_json::to_vec(&receipts.stats)?)?,
            Ok(line) if line.starts_with(b"cache-evaluate ") => {
                engine.ready()?;
                match control::evaluate(&mut registry, artifact, &line, lease.until_ms) {
                    Ok(answer) => send(&answer)?,
                    Err(_) => send(br#"{"error":"unconfirmed"}"#)?,
                }
            }
            Ok(line) if line == b"ready" => {
                engine.ready()?;
                send(b"ready")?;
            }
            Ok(line) => {
                if let Ok(answer) = reconcile::verify_and_record(
                    root,
                    artifact,
                    &line,
                    keys,
                    |id, archive, anchor| receipts.verify(root, keys.pins(), id, archive, anchor),
                ) {
                    send(&answer)?;
                } else {
                    send(br#"{"error":"unconfirmed"}"#)?;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("controller disconnected".into())
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !engine.alive()? {
                    return Err("worker ended unexpectedly".into());
                }
            }
        }
    }
}

fn deploy(
    root: &Path,
    approved: &str,
    publisher: Option<&str>,
    ip: std::net::IpAddr,
) -> Result<()> {
    let model = root.join("corpus.txt");
    let meta = fs::symlink_metadata(&model)?;
    if !meta.is_file() || !(1..=8 * 1024 * 1024).contains(&meta.len()) {
        return Err("invalid local model".into());
    }
    let pin: [u8; 32] = hex::decode(approved)?
        .try_into()
        .map_err(|_| "invalid digest")?;
    let manifest = Manifest::from_reader(ENGINE, "v1", "local", File::open(&model)?)?;
    if manifest.sha256() != approved {
        return Err("model not approved".into());
    }
    let approval = admission::Approval::load(root, &manifest, pin, publisher)?;
    let keys =
        reconcile::Keys::from_seeds(&seed(root, "journal.seed")?, &seed(root, "meter.seed")?)?;
    let upstream = seed(root, "upstream.seed")?;
    let at = now()?;
    let host = probe::local(root, at)?;
    fs::create_dir(root.join("leases"))?;
    let mut receipts = handoff::Queue::new(root, ip)?;
    let scheduler = Scheduler::open(root.join("leases"))?;
    let node = Node::new(NODE, TENANT, "local", ENGINE, host.available);
    scheduler.register(node, SUBJECT, at)?;
    let needs = Resources {
        cpu_millis: 100,
        ram_bytes: 64 * 1024 * 1024,
        disk_bytes: 2 * meta.len(),
    };
    let mut lease = scheduler.reserve(
        Request::new("deploy", TENANT, "local", ENGINE, needs),
        now()?,
        TTL,
    )?;
    let prepare = || -> Result<Engine> {
        let cache = Cache::open(root.join("artifacts"))?;
        let file = cache.acquire_file(TENANT, &manifest, &model)?;
        approval.verify_cache(file.path())?;
        admission::authorize_launch(root, &scheduler, &lease, pin)?;
        let executable = std::env::current_exe()?.with_file_name("burncloud-local-engine");
        scheduler.start(&lease, now()?)?;
        Ok(Engine::start_authenticated(
            executable,
            file,
            Duration::from_secs(5),
            upstream,
        )?)
    };
    let result = match prepare() {
        Ok(mut engine) => {
            let result = serve(
                root,
                &scheduler,
                &mut lease,
                &mut engine,
                pin,
                &keys,
                &mut receipts,
            );
            engine.stop()?;
            result
        }
        Err(e) => Err(e),
    };
    scheduler.release(&lease, now()?)?;
    drop(scheduler);
    let reopened = Scheduler::open(root.join("leases"))?;
    let (stored, state) = reopened.lookup(TENANT, "deploy", now()?)?;
    if state != Stage::Released || stored != lease {
        return Err("resource release not durable".into());
    }
    result?;
    send(b"released")
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [flag, dir, addr] = args.as_slice() {
        if flag == "--recover-receipt" {
            return handoff::recover(
                &fs::canonicalize(dir)?,
                addr.to_str().ok_or("invalid digest")?,
            );
        }
        if flag == "--proof-node" {
            return handoff::verify_node(
                Path::new(dir),
                addr.to_str().ok_or("invalid address")?.parse()?,
            );
        }
    }
    let (args, ip) = match args.as_slice() {
        [args @ .., flag] if flag == "--receipt-ipv6" => {
            (args, std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        }
        _ => (
            args.as_slice(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        ),
    };
    let (root, digest, publisher) = match args {
        [root, digest] => (root, digest, None),
        [root, digest, flag, key] if flag == "--publisher" => (
            root,
            digest,
            Some(key.to_str().ok_or("invalid publisher pin")?),
        ),
        _ => return Err(
            "usage: burncloud-fleet DIRECTORY SHA256 [--publisher ED25519_HEX] [--receipt-ipv6]"
                .into(),
        ),
    };
    deploy(
        &fs::canonicalize(root)?,
        digest.to_str().ok_or("invalid hash")?,
        publisher,
        ip,
    )
}
