//! The supervisor owns price, mapping and routing. Acknowledgements are bound to a request.
use super::Plan;
use burncloud_compute::{probe, HostCheck, Lease, NodeState, Request, Resources, Scheduler, Stage};
use burncloud_inference::{
    Assignment, Control, Device, Engine, Error, Manifest, Precision, Requirements,
};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    io::{self, BufRead, Read, Write},
    net::SocketAddr,
    num::NonZeroU64,
    path::Path,
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(super) const NODE: &str = "managed";
pub(super) const SUBJECT: &str = "local-supervisor@1";
const TTL: u64 = 30_000;

pub(super) fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Unavailable)
}
pub(super) fn output(value: &Value) -> Result<(), Error> {
    let mut writer = io::stdout().lock();
    writeln!(writer, "{value}")?;
    writer.flush()?;
    Ok(())
}

pub(super) struct Pipe {
    rx: Receiver<String>,
    seq: Cell<u64>,
}
impl Pipe {
    pub(super) fn new() -> Result<Self, Error> {
        let (tx, rx) = mpsc::sync_channel(1);
        thread::Builder::new().spawn(move || {
            let mut input = io::stdin().lock();
            loop {
                let mut buf = String::new();
                if !matches!(input.by_ref().take(1025).read_line(&mut buf), Ok(1..=1024))
                    || buf.pop() != Some('\n')
                    || tx.send(buf).is_err()
                {
                    break;
                }
            }
        })?;
        Ok(Self {
            rx,
            seq: Cell::new(0),
        })
    }
    pub(super) fn next(&self, timeout: Duration) -> Result<Option<String>, Error> {
        match self.rx.recv_timeout(timeout) {
            Ok(line) => Ok(Some(line)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(Error::Unavailable),
        }
    }
    fn call(&self, mut data: Value) -> Result<NonZeroU64, Error> {
        let seq = self.seq.get().checked_add(1).ok_or(Error::Conflict)?;
        self.seq.set(seq);
        data["seq"] = json!(seq);
        output(&data)?;
        let reply: Value =
            serde_json::from_str(&self.next(Duration::from_secs(8))?.ok_or(Error::Timeout)?)?;
        if reply["seq"] != seq {
            return Err(Error::Conflict);
        }
        reply["revision"]
            .as_u64()
            .and_then(NonZeroU64::new)
            .ok_or(Error::Unavailable)
    }
}
fn job(a: &Assignment) -> String {
    format!("managed-{}", a.generation)
}
pub(super) fn lease(s: &Scheduler, a: &Assignment) -> Result<Lease, Error> {
    let (l, stage) = s
        .lookup(&a.tenant, &job(a), now()?)
        .map_err(|_| Error::Unavailable)?;
    if stage != Stage::Reserved || l.node != NODE {
        return Err(Error::Conflict);
    }
    Ok(l)
}

pub(super) fn admit(root: &Path, p: &Plan, m: &Manifest) -> Result<Resources, Error> {
    let host = probe::local(root, now()?).map_err(|_| Error::Unavailable)?;
    if p.protocol != "chat-v1"
        || p.precision != "u32"
        || p.engine != "burncloud-bigram"
        || p.abi != 1
        || p.context > 65536
        || p.concurrency != 1
        || m.size() > 8 * 1024 * 1024
        || m.model() != p.engine
        || host.disk_read_only
    {
        return Err(Error::Incompatible);
    }
    let device = Device {
        architecture: std::env::consts::ARCH,
        driver: 1,
        engine: "burncloud-bigram",
        precisions: &[Precision::Uint32],
        available_bytes: host.available.ram_bytes,
    };
    let cost = Requirements {
        architecture: &p.architecture,
        min_driver: p.abi,
        engine: &p.engine,
        precision: Precision::Uint32,
        resident_weights: m.size(),
        kv_bytes_per_token: 4,
        workspace_bytes: 64 * 1024 * 1024,
        margin_basis_points: 1000,
    }
    .estimate(&device, p.context, p.concurrency)?;
    let disk = m.size().checked_mul(2).ok_or(Error::Incompatible)?;
    if host.available.disk_bytes < disk || host.available.cpu_millis < 100 {
        return Err(Error::Incompatible);
    }
    Ok(Resources {
        cpu_millis: 100,
        ram_bytes: cost.total,
        disk_bytes: disk,
    })
}

pub(super) struct Agent<'a> {
    pub(super) scheduler: &'a Scheduler,
    pub(super) root: &'a Path,
    pub(super) pipe: &'a Pipe,
    pub(super) plan: &'a Plan,
    pub(super) listed: Option<(NonZeroU64, SocketAddr)>,
}
impl Agent<'_> {
    fn route(&self, listed: bool) -> Result<(), Error> {
        burncloud_inference::update_route(
            self.plan.router,
            super::seed(self.root, "router.seed")?,
            "local-text",
            "local-cpu",
            listed,
        )
    }
}
impl Control for Agent<'_> {
    fn offer(&mut self, tenant: &str, m: &Manifest) -> Result<NonZeroU64, Error> {
        if self.plan.tenant != tenant || m.sha256() != self.plan.digest {
            return Err(Error::Conflict);
        }
        self.pipe.call(json!({"event":"offer","tenant":tenant,"model":m.model(),"digest":m.sha256(),"version":m.version()}))
    }
    fn reserve(&mut self, a: &Assignment) -> Result<(), Error> {
        let resources = admit(self.root, self.plan, &a.manifest)?;
        let at = now()?;
        let state = self
            .scheduler
            .node(NODE, SUBJECT, at)
            .map_err(|_| Error::Unavailable)?
            .1;
        if state == NodeState::Offline {
            Engine::confirm_exit(&self.root.join("worker.lock"))?;
            self.scheduler
                .restore(NODE, SUBJECT, HostCheck::Healthy, at)
                .map_err(|_| Error::Busy)?;
        } else if state != NodeState::Online {
            return Err(Error::Busy);
        }
        let r = Request::new(&job(a), &a.tenant, "local", &self.plan.engine, resources);
        let l = self
            .scheduler
            .reserve(r, at, TTL)
            .map_err(|_| Error::Incompatible)?;
        output(
            &json!({"event":"reserved","generation":a.generation,"lease":l.generation,"ram":resources.ram_bytes,"disk":resources.disk_bytes}),
        )
    }
    fn publish(&mut self, a: &Assignment, addr: SocketAddr) -> Result<(), Error> {
        let at = now()?;
        let (l, stage) = self
            .scheduler
            .lookup(&a.tenant, &job(a), at)
            .map_err(|_| Error::Unavailable)?;
        if stage != Stage::Running || l.node != NODE || at >= l.until_ms {
            return Err(Error::Conflict);
        }
        if l.until_ms - at < TTL - 1000 {
            self.scheduler
                .heartbeat(NODE, SUBJECT, HostCheck::Healthy, at)
                .map_err(|_| Error::Unavailable)?;
            self.scheduler
                .renew(&l, at, TTL)
                .map_err(|_| Error::Unavailable)?;
        }
        if self.listed != Some((a.generation, addr)) {
            let revision=self.pipe.call(json!({"event":"publish","generation":a.generation,"endpoint":addr,"revision":a.offer,
                "model":a.manifest.model(),"tenant":a.tenant,"digest":a.manifest.sha256()}))?;
            if revision != a.offer || now()? >= l.until_ms {
                return Err(Error::Conflict);
            }
            Engine::probe_authenticated(
                addr,
                a.manifest.model(),
                super::seed(self.root, "upstream.seed")?,
            )?;
            if now()?.saturating_add(3000) >= l.until_ms {
                return Err(Error::Conflict);
            }
            self.route(true)?;
            self.listed = Some((a.generation, addr));
        }
        Ok(())
    }
    fn withdraw_and_drain(&mut self, a: &Assignment) -> Result<(), Error> {
        self.route(false)?;
        for action in ["withdraw", "drain"] {
            if self.pipe.call(
                json!({"event":action,"generation":a.generation,"tenant":a.tenant,
                "model":a.manifest.model(),"revision":a.offer}),
            )? != a.offer
            {
                return Err(Error::Conflict);
            }
        }
        self.listed = None;
        Ok(())
    }
    fn confirm_stopped(&mut self, _: &Assignment) -> Result<(), Error> {
        Engine::confirm_exit(&self.root.join("worker.lock"))
    }
    fn release(&mut self, a: &Assignment) -> Result<(), Error> {
        let s = self.scheduler;
        let name = job(a);
        let l = match s.lookup(&a.tenant, &name, now()?) {
            Err(burncloud_compute::Error::NotFound) => return Ok(()),
            Ok((l, _)) => l,
            _ => return Err(Error::Unavailable),
        };
        self.confirm_stopped(a)?;
        s.release(&l, now()?).map_err(|_| Error::Busy)?;
        if s.lookup(&a.tenant, &name, now()?) != Ok((l.clone(), Stage::Released)) {
            return Err(Error::Conflict);
        }
        output(&json!({"event":"released","generation":a.generation,"lease":l.generation}))
    }
}
