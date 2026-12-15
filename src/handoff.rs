//! Read-only receipt verification in a separate, pinned loopback process.
use super::{control, now, send, Result, TENANT};
use burncloud_network::{Decision, LinkWindow, Node, Peer, Registry, Route, TaskLog};
use burncloud_trust::{sha256, Audit};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const FROM: &str = "coordinator";
const TO: &str = "worker";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    source: SocketAddr,
    endpoint: SocketAddr,
    pins: [String; 2],
    task: String,
    hash: [u8; 32],
    generation: u64,
    deadline: u64,
}

fn response(task: &str, hash: [u8; 32], generation: u64) -> Result<[u8; 32]> {
    Ok(sha256(&serde_json::to_vec(&(
        "verified-v1",
        TENANT,
        task,
        hash,
        generation,
    ))?))
}

fn decode(s: &str) -> Result<[u8; 32]> {
    hex::decode(s)?
        .try_into()
        .map_err(|_| "invalid pinned digest".into())
}

impl Permit {
    fn check(&self, data: &[u8]) -> Result<Vec<u8>> {
        if self.generation == 0
            || self.hash != sha256(data)
            || self.pins[0] == self.pins[1]
            || now()? >= self.deadline
        {
            return Err("expired or mismatched proof".into());
        }
        let (task, archive, anchor): (String, String, String) = serde_json::from_slice(data)?;
        if task != self.task || task.len() != 64 {
            return Err("different proof task".into());
        }
        Audit::resume(
            &hex::decode(archive)?,
            &hex::decode(anchor)?,
            decode(&self.pins[0])?,
            TENANT,
        )?
        .check_meters(&[decode(&self.pins[1])?])?;
        Ok(response(&task, self.hash, self.generation)?.to_vec())
    }
}

fn registry(tls: &Path, source: SocketAddr, endpoint: SocketAddr) -> Result<Registry> {
    let mut db = Registry::default();
    let at = now()?;
    for (name, addr) in [(FROM, source), (TO, endpoint)] {
        let pin = sha256(&std::fs::read(tls.join(format!("{name}.der")))?);
        db.register(Node::new(name, TENANT, "local", addr, pin)?, 1, at)?;
    }
    Ok(db)
}

pub(super) fn verify_node(tls: &Path, ip: IpAddr) -> Result<()> {
    if !ip.is_loopback() {
        return Err("loopback only".into());
    }
    let station = control::load(tls, TO)?;
    let listener = TcpListener::bind((ip, 0))?;
    send(listener.local_addr()?.to_string().as_bytes())?;
    let permit: Permit = serde_json::from_reader(io::stdin().lock().take(2048))?;
    if permit.endpoint != listener.local_addr()? {
        return Err("incorrect receipt endpoint".into());
    }
    let db = registry(tls, permit.source, permit.endpoint)?;
    let socket = control::next(&listener)?;
    station.serve(&db, FROM, TO, now()?, socket, |bytes| {
        permit
            .check(bytes)
            .map_err(|_| burncloud_network::Error::Invalid)
    })?;
    Ok(())
}

fn discover(worker: &mut Child, timeout: Duration) -> Result<SocketAddr> {
    let pipe = worker.stdout.take().ok_or("missing discovery pipe")?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::Builder::new().spawn(move || {
        let mut line = String::new();
        let incoming = BufReader::new(pipe)
            .take(128)
            .read_line(&mut line)
            .map(|_| line);
        drop(tx.send(incoming));
    })?;
    let line = rx
        .recv_timeout(timeout)
        .map_err(|_| "verification discovery timed out")??;
    reader.join().map_err(|_| "discovery worker failed")?;
    Ok(line.trim().parse()?)
}

fn finish(worker: &mut Child, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    loop {
        if let Some(status) = worker.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err("verifier exited unsuccessfully".into())
            };
        }
        if start.elapsed() >= timeout {
            worker.kill()?;
            worker.wait()?;
            return Err("proof worker timeout".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn previous(
    journal: &mut TaskLog,
    task: &str,
    hash: [u8; 32],
    at: u64,
    recover_only: bool,
) -> Result<bool> {
    let id = hex::encode(hash);
    let Some((lease, outcome)) = journal.lookup(TENANT, &id)? else {
        if recover_only {
            return Err("no matching verification to recover".into());
        }
        return Ok(false);
    };
    if lease.worker() != TO {
        return Err("invalid proof worker".into());
    }
    match outcome {
        Some(Decision::Completed(receipt)) => {
            if receipt != response(task, hash, lease.generation())? {
                return Err("different verifier receipt".into());
            }
            Ok(true)
        }
        Some(Decision::NotExecuted) => Ok(false),
        None => {
            let pending = lease.clone();
            journal.reconcile(&pending, Decision::NotExecuted, at)?;
            Ok(false)
        }
    }
}

pub(super) fn recover(root: &Path, digest: &str) -> Result<()> {
    let mut queue = Queue {
        stats: Stats::default(),
        ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        recover_only: true,
    };
    let keys = super::reconcile::Keys::from_seeds(
        &super::seed(root, "journal.seed")?,
        &super::seed(root, "meter.seed")?,
    )?;
    let mut data = Vec::new();
    io::stdin().lock().take(16_385).read_to_end(&mut data)?;
    let answer = super::reconcile::verify_and_record(
        root,
        decode(digest)?,
        &data,
        &keys,
        |id, archive, anchor| queue.verify(root, keys.pins(), id, archive, anchor),
    )?;
    send(&answer)
}

#[derive(Serialize, Default)]
pub(super) struct Stats {
    verified: u64,
    replayed: u64,
    ipv6: bool,
    last_latency_us: u128,
    upload_bps: u128,
    download_bps: u128,
}

pub(super) struct Queue {
    pub(super) stats: Stats,
    ip: IpAddr,
    recover_only: bool,
}
impl Queue {
    pub(super) fn new(root: &Path, ip: IpAddr) -> Result<Self> {
        TaskLog::create(&root.join("proof-tasks"))?;
        Ok(Self {
            ip,
            recover_only: false,
            stats: Stats::default(),
        })
    }

    pub(super) fn verify(
        &mut self,
        root: &Path,
        pins: [String; 2],
        task: &str,
        archive: &[u8],
        anchor: &str,
    ) -> Result<()> {
        let data = serde_json::to_vec(&(task, hex::encode(archive), anchor))?;
        if data.len() > 65_536 {
            return Err("oversized proof".into());
        }
        let hash = sha256(&data);
        let mut journal = TaskLog::open(&root.join("proof-tasks"))?;
        if previous(&mut journal, task, hash, now()?, self.recover_only)? {
            self.stats.replayed += 1;
            return Ok(());
        }
        let tls = root.join("tls");
        let coordinator = control::load(&tls, FROM)?;
        let source = TcpListener::bind((self.ip, 0))?;
        let mut worker = Command::new(std::env::current_exe()?)
            .arg("--proof-node")
            .arg(&tls)
            .arg(self.ip.to_string())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let outcome = (|| -> Result<_> {
            let endpoint = discover(&mut worker, Duration::from_secs(2))?;
            if endpoint.ip() != self.ip {
                return Err("unexpected worker address".into());
            }
            let db = registry(&tls, source.local_addr()?, endpoint)?;
            let target = db
                .discover(FROM, now()?)?
                .into_iter()
                .find(|n| n.name() == TO && n.address() == endpoint)
                .ok_or("offline proof verifier")?;
            let lease =
                journal.claim(&db, FROM, target.name(), &hex::encode(hash), hash, now()?)?;
            let permit = Permit {
                source: source.local_addr()?,
                endpoint,
                pins,
                task: task.into(),
                hash,
                generation: lease.generation(),
                deadline: lease.deadline(),
            };
            let mut input = worker.stdin.take().ok_or("missing control pipe")?;
            input.write_all(&serde_json::to_vec(&permit)?)?;
            drop(input);
            let summary = exchange(&db, &coordinator, &permit, &data)?;
            Ok((db, lease, summary))
        })();
        drop(worker.stdin.take());
        let stopped = finish(&mut worker, Duration::from_secs(1));
        let (db, lease, (summary, ack)) = outcome?;
        stopped?;
        journal.complete(&db, TO, &lease, ack, now()?)?;
        self.stats.verified += 1;
        self.stats.ipv6 = self.ip.is_ipv6();
        self.stats.last_latency_us = summary.p50.as_micros();
        self.stats.upload_bps = summary.upload_bytes_per_second;
        self.stats.download_bps = summary.download_bytes_per_second;
        Ok(())
    }
}

fn exchange(
    db: &Registry,
    coordinator: &Peer,
    permit: &Permit,
    data: &[u8],
) -> Result<(burncloud_network::Summary, [u8; 32])> {
    let mut link = LinkWindow::new(db, FROM, TO, now()?)?;
    let (route, reply) = link.request(db, coordinator, now()?, data)?;
    let expected = response(&permit.task, permit.hash, permit.generation)?;
    if route != Route::Direct(permit.endpoint) || reply != expected {
        return Err("unverified result".into());
    }
    Ok((link.summary(db, route, now()?)?, expected))
}

#[cfg(test)]
pub(super) fn test_permit(task: &str, data: &[u8], pins: [String; 2]) {
    let endpoint = "127.0.0.1:9011".parse().unwrap();
    let mut permit = Permit {
        source: endpoint,
        endpoint,
        pins: pins.clone(),
        task: task.into(),
        hash: sha256(data),
        generation: 1,
        deadline: u64::MAX,
    };
    let reply = permit.check(data).unwrap();
    assert_ne!(reply, response(task, permit.hash, 2).unwrap());
    permit.pins[1] = hex::encode([7; 32]);
    assert!(permit.check(data).is_err());
    permit.pins = pins;
    let mut altered: (String, String, String) = serde_json::from_slice(data).unwrap();
    altered.2.push_str("00");
    let bad = serde_json::to_vec(&altered).unwrap();
    permit.hash = sha256(&bad);
    assert!(permit.check(&bad).is_err());
    assert!(permit.check(data).is_err());
    permit.hash = sha256(data);
    permit.deadline = now().unwrap();
    assert!(permit.check(data).is_err());
}

#[cfg(test)]
mod recovery {
    use super::*;

    static SPAWN_AND_REOPEN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn pending_read_only_proof_is_retryable_only_after_expiry_with_the_same_digest() {
        let guard = SPAWN_AND_REOPEN.lock().unwrap();
        let path = std::env::temp_dir().join(format!(
            "bc-proof-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        let hash = sha256(b"task");
        let mut log = TaskLog::create(&path).unwrap();
        let mut db = Registry::default();
        for (id, num) in [(FROM, 1u8), (TO, 2)] {
            db.register(
                Node::new(
                    id,
                    TENANT,
                    "local",
                    ([127, 0, 0, 1], u16::from(num)).into(),
                    [num; 32],
                )
                .unwrap(),
                1,
                0,
            )
            .unwrap();
        }
        let lease = log
            .claim(&db, FROM, TO, &hex::encode(hash), hash, 1)
            .unwrap();
        assert!(matches!(
            TaskLog::open(&path),
            Err(burncloud_network::Error::Conflict)
        ));
        drop(log);
        let mut log = TaskLog::open(&path).unwrap();
        drop(guard);
        assert!(previous(&mut log, "name", hash, 20, true).is_err());
        assert!(previous(&mut log, "name", [23; 32], 40_000, true).is_err());
        assert!(!previous(&mut log, "name", hash, 30_002, true).unwrap());
        for id in [FROM, TO] {
            db.heartbeat(id, 1, 1, 20_000).unwrap();
        }
        let next = log
            .claim(&db, FROM, TO, &hex::encode(hash), hash, 30_003)
            .unwrap();
        assert_eq!(next.generation(), 2);
        let ack = response("name", hash, 2).unwrap();
        assert!(log.complete(&db, TO, &lease, ack, 30_004).is_err());
        log.complete(&db, TO, &next, ack, 30_004).unwrap();
        assert!(previous(&mut log, "name", hash, 30_005, true).unwrap());
        assert!(previous(&mut log, "other", hash, 30_005, true).is_err());
        drop(log);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn stalled_verifier_is_reaped_after_bounded_discovery() {
        let guard = SPAWN_AND_REOPEN.lock().unwrap();
        let mut worker = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        drop(guard);
        assert!(discover(&mut worker, Duration::from_millis(100)).is_err());
        assert!(finish(&mut worker, Duration::from_millis(50)).is_err());
        assert!(worker.try_wait().unwrap().is_some());
    }
}
