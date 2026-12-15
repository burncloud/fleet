//! Authenticate the real local readiness notice before the launcher can publish the worker.
use burncloud_network::{Affinity, Evaluation, Node, Peer, Registry, Route};
use std::{
    fs,
    net::{TcpListener, TcpStream},
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub(super) fn load(dir: &Path, name: &str) -> super::Result<Peer> {
    Ok(Peer::new(
        fs::read(dir.join("ca.der"))?,
        fs::read(dir.join(format!("{name}.der")))?,
        fs::read(dir.join(format!("{name}.pk8")))?,
    )?)
}

pub(super) fn next(listener: &TcpListener) -> super::Result<TcpStream> {
    let start = Instant::now();
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(4) =>
            {
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(err.into()),
        }
    }
}

pub(super) fn deliver(dir: &Path, payload: &[u8]) -> super::Result<(Vec<u8>, Registry)> {
    let coordinator = load(dir, "coordinator")?;
    let worker = load(dir, "worker")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let source = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let mut registry = Registry::default();
    let now = super::now()?;
    registry.register(
        Node::new(
            "coordinator",
            super::TENANT,
            "local",
            address,
            coordinator.pin(),
        )?,
        1,
        now,
    )?;
    registry.register(
        Node::new(
            "worker",
            super::TENANT,
            "local",
            source.local_addr()?,
            worker.pin(),
        )?,
        1,
        now,
    )?;
    thread::scope(|scope| -> super::Result<_> {
        let server = scope.spawn(|| -> super::Result<_> {
            let mut verified = Vec::new();
            coordinator.serve(
                &registry,
                "worker",
                "coordinator",
                super::now()?,
                next(&listener)?,
                |msg| {
                    verified.extend_from_slice(msg);
                    Ok(burncloud_trust::sha256(msg).to_vec())
                },
            )?;
            Ok(verified)
        });
        let (route, reply) = worker.request(&registry, "worker", "coordinator", now, payload)?;
        let body = server.join().map_err(|_| "control thread unavailable")??;
        if route != Route::Direct(address)
            || body != payload
            || reply != burncloud_trust::sha256(payload)
        {
            return Err("invalid control receipt".into());
        }
        Ok(body)
    })
    .map(|body| (body, registry))
}

pub(super) fn evaluate(
    registry: &mut Registry,
    approved: [u8; 32],
    line: &[u8],
    until: u64,
) -> super::Result<Vec<u8>> {
    let mut words = std::str::from_utf8(line)?.split(' ');
    let (Some("cache-evaluate"), Some(approval), Some(artifact), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err("invalid cache grant".into());
    };
    let digest: [u8; 32] = hex::decode(artifact)?
        .try_into()
        .map_err(|_| "invalid hash")?;
    let at = super::now()?;
    let from = "coordinator";
    let to = super::NODE;
    let original = registry.route(from, to, at)?;
    registry.approve_evaluation(
        &Evaluation {
            approval,
            from,
            to,
            digest: approved,
            until,
        },
        at,
    )?;
    let result = registry.affinity(from, to, digest, Some(approval), super::now()?);
    registry.withdraw_evaluation(approval);
    let candidate = match result? {
        Affinity::Disabled => None,
        Affinity::Candidate(node) => Some(node),
    };
    if original != registry.route(from, to, super::now()?)? {
        return Err("route changed".into());
    }
    Ok(serde_json::to_vec(
        &serde_json::json!({"candidate":candidate,"route_changed":false}),
    )?)
}
