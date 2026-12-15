//! The local supervisor simulates the credential issuer. The scheduler owns the current placement.
use super::{now, Lease, Path, Result, Scheduler, Stage, SUBJECT, TENANT};
use burncloud_inference::Manifest;
use burncloud_trust::{
    answer, issue_execution, issue_node, verify_artifact, Action, ArtifactManifest, Assignment,
    Attempt, Audit, Challenge, Decision, Intent, Signer, Verifier, Workload,
};
use std::{
    fs::{self, File},
    io::{Read, Write},
};

pub(super) struct Approval {
    policy: ArtifactManifest,
    statement: Option<([u8; 32], Vec<u8>)>,
}

impl Approval {
    pub(super) fn load(
        root: &Path,
        model: &Manifest,
        pin: [u8; 32],
        publisher: Option<&str>,
    ) -> Result<Self> {
        let policy = ArtifactManifest {
            tenant: TENANT.into(),
            model: model.model().into(),
            version: model.version().into(),
            source: model.source().into(),
            length: model.size(),
            digest: pin,
        };
        let file = root.join("corpus.manifest");
        let statement = match publisher {
            Some(key) => {
                let public = hex::decode(key)?
                    .try_into()
                    .map_err(|_| "invalid publisher pin")?;
                if !fs::symlink_metadata(&file)?.is_file() {
                    return Err("invalid publisher manifest".into());
                }
                let mut signed = Vec::new();
                File::open(file)?.take(4097).read_to_end(&mut signed)?;
                policy.verify(
                    &signed,
                    public,
                    now()?,
                    File::open(root.join("corpus.txt"))?,
                )?;
                Some((public, signed))
            }
            None => match fs::symlink_metadata(file) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                _ => return Err("publisher pin required".into()),
            },
        };
        Ok(Self { policy, statement })
    }

    pub(super) fn verify_cache(&self, file: &Path) -> Result<()> {
        let reader = File::open(file)?;
        if let Some((pin, signed)) = &self.statement {
            self.policy.verify(signed, *pin, now()?, reader)?;
        } else {
            verify_artifact(reader, self.policy.length, self.policy.digest)?;
        }
        Ok(())
    }
}

fn owner(lease: &Lease, artifact: [u8; 32]) -> Assignment<'_> {
    Assignment {
        tenant: &lease.tenant,
        job: &lease.job,
        node: &lease.node,
        generation: lease.generation,
        until_ms: lease.until_ms,
        artifact,
    }
}

pub(super) fn authorize_launch(
    root: &Path,
    scheduler: &Scheduler,
    lease: &Lease,
    digest: [u8; 32],
) -> Result<()> {
    let start_ms = now()?;
    let issuer = Signer::generate()?;
    let node = Signer::generate()?;
    let worker = Signer::generate()?;
    let logger = Signer::generate()?;
    let cert = issue_node(
        &issuer,
        TENANT,
        &lease.node,
        node.public_key(),
        start_ms,
        lease.until_ms,
    )?;
    let workload = Workload {
        actor: SUBJECT,
        public: worker.public_key(),
        job: &lease.job,
        artifact: digest,
        from_ms: start_ms,
        until_ms: lease.until_ms,
    };
    let certificate = issue_execution(&issuer, &cert, &workload, &owner(lease, digest))?;
    let intent = Intent {
        tenant: TENANT,
        request: "launch",
        object: &lease.job,
        action: Action::ReadArtifact(digest),
    };
    let challenge = Challenge::new(now()?)?;
    let response = answer(&worker, challenge.nonce(), &certificate, &intent)?;
    let attempt = Attempt {
        challenge,
        certificate: &certificate,
        response: &response,
        intent,
    };
    let verifier = Verifier::new(TENANT, issuer.public_key())?;
    let mut audit = Audit::new(TENANT)?;
    let (current, stage) = scheduler.lookup(TENANT, &lease.job, now()?)?;
    if stage != Stage::Reserved
        || verifier.authorize_execution(
            attempt,
            &owner(&current, digest),
            now()?,
            &mut audit,
            &logger,
        )? != Decision::Granted
    {
        return Err("workload launch denied".into());
    }
    let mut receipt = File::create_new(root.join("launch.audit"))?;
    receipt.write_all(&audit.encode()?)?;
    receipt.sync_all()?;
    let mut anchor = File::create_new(root.join("launch.anchor"))?;
    anchor.write_all(&audit.anchor(&logger)?)?;
    anchor.sync_all()?;
    File::create_new(root.join("launch.pub"))?.write_all(&logger.public_key())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use burncloud_compute::{Node, Request, Resources};

    #[test]
    fn scheduler_relocation_refuses_old_launch_even_before_original_expiry() {
        let root = std::env::temp_dir().join(format!(
            "fleet-launch-{}",
            hex::encode(Signer::generate().unwrap().public_key())
        ));
        fs::create_dir(&root).unwrap();
        let scheduler = Scheduler::open(&root).unwrap();
        let budget = Resources {
            cpu_millis: 500,
            ram_bytes: 1024,
            disk_bytes: 2048,
        };
        for name in ["node-a", "node-b"] {
            scheduler
                .register(
                    Node::new(name, TENANT, "local", "cpu", budget),
                    name,
                    now().unwrap(),
                )
                .unwrap();
        }
        let original = scheduler
            .reserve(
                Request::new("job", TENANT, "local", "cpu", budget),
                now().unwrap(),
                30_000,
            )
            .unwrap();
        scheduler.start(&original, now().unwrap()).unwrap();
        scheduler.stopped(&original, now().unwrap()).unwrap();
        let current = scheduler
            .relocate(&original, now().unwrap(), 30_000)
            .unwrap();
        assert_ne!(original.node, current.node);
        assert!(original.generation < current.generation);
        assert!(original.until_ms > now().unwrap());
        for stale in [
            original.clone(),
            Lease {
                generation: original.generation,
                ..current.clone()
            },
            Lease {
                node: original.node,
                ..current.clone()
            },
        ] {
            let reason = authorize_launch(&root, &scheduler, &stale, [7; 32]).unwrap_err();
            assert_eq!(reason.to_string(), "workload launch denied");
            assert!(!root.join("launch.audit").exists());
        }
        authorize_launch(&root, &scheduler, &current, [7; 32]).unwrap();
        scheduler.start(&current, now().unwrap()).unwrap();
        assert!(root.join("launch.audit").exists());
        scheduler.release(&current, now().unwrap()).unwrap();
        drop(scheduler);
        fs::remove_dir_all(&root).unwrap();
    }
}
