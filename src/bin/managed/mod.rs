//! A service directory owns one node and a single active deployment.
mod plane;
use burncloud_compute::{probe, HostCheck, NodeGrant, NodeState, Scheduler};
use burncloud_inference::{Cache, Catalog, Deployment, Engine, Error, Manifest};
use plane::{now, output, Agent, Pipe, NODE, SUBJECT};
use serde::Deserialize;
use serde_json::json;
use std::{
    fs::{self, File},
    io::Read,
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    tenant: String,
    manifest: Manifest,
    mirror: SocketAddr,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    router: SocketAddr,
    tenant: String,
    model: String,
    version: String,
    digest: String,
    source: String,
    architecture: String,
    engine: String,
    abi: u32,
    precision: String,
    protocol: String,
    context: u32,
    concurrency: u32,
    entries: Vec<Entry>,
}
impl Plan {
    fn read(root: &Path, pin: &str) -> Result<(Self, Catalog), Error> {
        let mut raw = Vec::new();
        File::open(root.join("catalog.json"))?
            .take(1_048_577)
            .read_to_end(&mut raw)?;
        if raw.len() > 1_048_576 || hex::encode(burncloud_trust::sha256(&raw)) != pin {
            return Err(Error::Integrity);
        }
        let plan: Self = serde_json::from_slice(&raw)?;
        let mut catalog = Catalog::default();
        for entry in &plan.entries {
            if !entry.mirror.ip().is_loopback() || entry.mirror.port() == 0 {
                return Err(Error::Invalid("mirror"));
            }
            catalog.register(&entry.tenant, entry.manifest.clone())?;
        }
        Ok((plan, catalog))
    }
    fn select(&self, catalog: &Catalog) -> Result<&Entry, Error> {
        let target = catalog.resolve(&self.tenant, &self.model, &self.version, &self.digest)?;
        let mut matches = self.entries.iter().filter(|e| {
            e.tenant == self.tenant && e.manifest == *target && e.manifest.source() == self.source
        });
        let entry = matches.next().ok_or(Error::Unavailable)?;
        if matches.next().is_some() {
            return Err(Error::Conflict);
        }
        Ok(entry)
    }
}

fn seed(root: &Path, name: &str) -> Result<[u8; 32], Error> {
    let path = root.join(name);
    let file = fs::symlink_metadata(&path)?;
    if !file.is_file()
        || file.nlink() != 1
        || file.mode() & 0o7777 != 0o600
        || file.uid() != root.metadata()?.uid()
        || file.len() != 32
    {
        return Err(Error::Invalid("private seed"));
    }
    let mut key = [0; 32];
    File::open(path)?.read_exact(&mut key)?;
    Ok(key)
}

fn enroll(
    root: &Path,
    plan: &Plan,
    s: &Scheduler,
    manifest: &Manifest,
    first_deploy: bool,
) -> Result<(), Error> {
    let at = now()?;
    let grant = NodeGrant {
        subject: "local-supervisor",
        epoch: 1,
        node: NODE,
        tenant: &plan.tenant,
        from_ms: at,
        until_ms: at + 30_000,
    };
    match s.node(NODE, SUBJECT, at) {
        Ok((spec, _))
            if spec.tenant == plan.tenant
                && spec.engine == plan.engine
                && spec.region == "local" =>
        {
            Ok(())
        }
        Err(burncloud_compute::Error::NotFound) if first_deploy => {
            plane::admit(root, plan, manifest)?;
            let inventory = probe::local(root, at).map_err(|_| Error::Unavailable)?;
            grant
                .enroll(s, &inventory, "local", &plan.engine, false, at)
                .map_err(|_| Error::Incompatible)
        }
        _ => Err(Error::Conflict),
    }
}

fn execute(
    root: &Path,
    plan: &Plan,
    entry: &Entry,
    cache: &Cache,
    action: &str,
) -> Result<(), Error> {
    let leases = root.join("leases");
    if action != "deploy" && !leases.join("snapshot").try_exists()? {
        return Err(Error::Unavailable);
    }
    if action == "deploy" && !leases.join("snapshot").try_exists()? {
        plane::admit(root, plan, &entry.manifest)?;
    }
    let scheduler = Scheduler::open(leases).map_err(|_| Error::Busy)?;
    enroll(root, plan, &scheduler, &entry.manifest, action == "deploy")?;
    let pipe = Pipe::new()?;
    let agent = Agent {
        scheduler: &scheduler,
        root,
        plan,
        pipe: &pipe,
        listed: None,
    };
    let mut deployment = Deployment::open(root.join("state"), &plan.tenant, &plan.model, agent)?;
    if action == "stop" {
        deployment.stop()?;
        return output(&json!({"event":"stopped"}));
    }
    let manifest = &entry.manifest;
    if action == "resume" && deployment.desired() != Some(manifest) {
        return Err(Error::Conflict);
    }
    let launch = |d: &mut Deployment<Agent<'_>>| {
        d.deploy_with(
            manifest,
            |_| cache.acquire_local_http(&plan.tenant, manifest, entry.mirror),
            |a, file| {
                let executable = std::env::current_exe()?.with_file_name("burncloud-local-engine");
                let resource = plane::lease(&scheduler, a)?;
                plane::admit(root, plan, manifest)?;
                scheduler
                    .start(&resource, now()?)
                    .map_err(|_| Error::Incompatible)?;
                Engine::start_fenced(
                    executable,
                    file,
                    Duration::from_secs(5),
                    seed(root, "upstream.seed")?,
                    &root.join("worker.lock"),
                )
            },
        )
    };
    let endpoint = launch(&mut deployment)?;
    output(&json!({"event":"ready","endpoint":endpoint,"digest":manifest.sha256()}))?;
    let mut pulse = Instant::now();
    loop {
        let command = pipe.next(Duration::from_secs(5).saturating_sub(pulse.elapsed()))?;
        match command.as_deref() {
            Some("stop" | "maintenance") => {
                let maintain = command.as_deref() == Some("maintenance");
                if maintain {
                    scheduler
                        .drain(NODE, SUBJECT, now()?)
                        .map_err(|_| Error::Busy)?;
                }
                deployment.stop()?;
                if maintain {
                    scheduler
                        .maintenance(NODE, SUBJECT, now()?)
                        .map_err(|_| Error::Busy)?;
                }
                let state = scheduler
                    .node(NODE, SUBJECT, now()?)
                    .map_err(|_| Error::Unavailable)?
                    .1;
                return output(&json!({"event":"stopped","state":format!("{state:?}")}));
            }
            Some("deploy") => {
                output(&json!({"event":"ready","endpoint":launch(&mut deployment)?}))?;
            }
            None | Some("refresh") => {
                let refreshed = deployment.refresh()?;
                if command.is_some() {
                    output(&json!({"event":"ready","endpoint":refreshed}))?;
                }
            }
            _ => return Err(Error::Invalid("command")),
        }
        pulse = Instant::now();
    }
}

pub(super) fn run() -> Result<(), Error> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [directory, pin, action, rest @ ..] = args.as_slice() else {
        return Err(Error::Invalid("directory catalog_pin action [search_term]"));
    };
    let root = Path::new(directory);
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err(Error::Invalid("private directory"));
    }
    let (plan, catalog) = Plan::read(root, pin)?;
    if let ("search", [term]) = (action.as_str(), rest) {
        return output(&json!({"event":"candidates","entries":catalog.search(&plan.tenant,term)}));
    }
    if !rest.is_empty() {
        return Err(Error::Invalid("arguments"));
    }
    let entry = plan.select(&catalog)?;
    let cache = Cache::open(root.join("cache"))?;
    let m = &entry.manifest;
    match action.as_str() {
        "fetch" => {
            plane::admit(root, &plan, m)?;
            let file = cache.acquire_local_http(&plan.tenant, m, entry.mirror)?;
            file.verify()?;
            output(&json!({"event":"cached","digest":m.sha256(),"bytes":m.size()}))
        }
        "evict" => output(
            &json!({"event":"eviction","removed":cache.evict_fenced(&plan.tenant,m,&root.join("worker.lock"))?}),
        ),
        "restore" => {
            let s = Scheduler::open(root.join("leases")).map_err(|_| Error::Busy)?;
            let state = s
                .node(NODE, SUBJECT, now()?)
                .map_err(|_| Error::Unavailable)?;
            if state.0.tenant != plan.tenant || state.1 != NodeState::Maintenance {
                return Err(Error::Conflict);
            }
            plane::admit(root, &plan, m)?;
            Engine::confirm_exit(&root.join("worker.lock"))?;
            s.restore(NODE, SUBJECT, HostCheck::Healthy, now()?)
                .map_err(|_| Error::Busy)?;
            output(&json!({"event":"restored"}))
        }
        "deploy" | "resume" | "stop" => execute(root, &plan, entry, &cache, action),
        _ => Err(Error::Invalid("action")),
    }
}
