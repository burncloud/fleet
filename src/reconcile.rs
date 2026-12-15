//! Validate a local metering receipt against the frozen price and posted wallet journal.
//! Only the trusted launcher can submit observations over the worker's private pipe.
use super::{Result, MODEL, TENANT};
use burncloud_trust::{sha256, Audit, Posting, Quote, Record, Signer, Source, Usage};
use commerce::{Book, Contract, Side, Trade};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    request: String,
    started_ms: u64,
    tokens: [u64; 3],
    response_digest: String,
    quote: Quote,
    posting: Posting,
    invoice_nanos: Option<u64>,
}

fn record_contracts(book: &Book, quote: &Quote) -> Result<()> {
    for (id, side, party, version) in [
        ("sales", Side::Sale, TENANT, &quote.sale_version),
        (
            "purchase",
            Side::Purchase,
            "cpu-vendor",
            &quote.discount_version,
        ),
    ] {
        book.contract(Contract {
            id: id.into(),
            side,
            party: party.into(),
            model: quote.model.clone(),
            channel: quote.channel.clone(),
            price_version: version.clone(),
            start_ms: quote.from_ms,
            end_ms: quote.until_ms,
        })?;
    }
    Ok(())
}

pub(super) struct Keys {
    signer: Signer,
    meter: Signer,
}

impl Keys {
    pub(super) fn from_seeds(signer: &[u8; 32], meter: &[u8; 32]) -> Result<Self> {
        let keys = Self {
            signer: Signer::from_seed(signer)?,
            meter: Signer::from_seed(meter)?,
        };
        if keys.signer.public_key() == keys.meter.public_key() {
            return Err("independent signing identities required".into());
        }
        Ok(keys)
    }

    #[cfg(test)]
    fn generate() -> Result<Self> {
        Ok(Self {
            signer: Signer::generate()?,
            meter: Signer::generate()?,
        })
    }

    pub(super) fn pins(&self) -> [String; 2] {
        [
            hex::encode(self.signer.public_key()),
            hex::encode(self.meter.public_key()),
        ]
    }
}

#[derive(Serialize)]
struct Receipt {
    request: String,
    revenue: u64,
    estimated: u64,
    actual_margin: Option<i128>,
    audit_id: String,
    anchor: String,
    pin: String,
    meter: String,
}

struct Decision {
    hold: String,
    scope: [u8; 32],
    bytes: Vec<u8>,
    archive: Vec<u8>,
    receipt: Receipt,
}

fn parse(input: &[u8]) -> Result<Evidence> {
    if input.len() > 16_384 {
        return Err("oversized observation".into());
    }
    let mut obs: Evidence = serde_json::from_slice(input)?;
    if obs.invoice_nanos.is_some() {
        return Err("supplier invoice requires independent authentication".into());
    }
    if !matches!(obs.tokens, [1..=65_536, 0, 1..=1024]) {
        return Err("usage outside local CPU limits".into());
    }
    let raw: serde_json::Value = serde_json::from_slice(input)?;
    if raw["quote"] != serde_json::to_value(&obs.quote)?
        || raw["posting"] != serde_json::to_value(&obs.posting)?
    {
        return Err("unexpected nested evidence field".into());
    }
    if obs.quote.model != MODEL
        || obs.quote.channel != "local-cpu"
        || obs.started_ms > super::now()?
    {
        return Err("invalid price scope or timestamp".into());
    }
    obs.response_digest.make_ascii_lowercase();
    Ok(obs)
}

fn estimated(obs: &Evidence) -> Result<u64> {
    let mut cost = obs.quote.cost;
    if cost[1] == 0 {
        cost[1] = cost[0];
    }
    Ok(obs
        .tokens
        .iter()
        .zip(cost)
        .try_fold(0u128, |sum, (&count, rate)| {
            sum.checked_add(u128::from(count) * u128::from(rate))
        })
        .ok_or("amount overflow")?
        .div_ceil(1_000_000)
        .try_into()?)
}

fn decide(obs: &Evidence, artifact: [u8; 32], keys: &Keys) -> Result<Decision> {
    let usage = Usage {
        tenant: TENANT.into(),
        request: obs.request.clone(),
        artifact,
        model: obs.quote.model.clone(),
        channel: obs.quote.channel.clone(),
        started_ms: obs.started_ms,
        tokens: obs.tokens,
        source: Source::Receipt,
        evidence: hex::decode(&obs.response_digest)?
            .try_into()
            .map_err(|_| "missing usage receipt")?,
        algorithm: "bigram-unicode-v1".into(),
    };
    let item = Record::invoice(
        "ledger",
        &usage.seal(&keys.meter)?,
        keys.meter.public_key(),
        obs.quote.clone(),
        obs.posting.clone(),
    )?;
    let mut audit = Audit::new(TENANT)?;
    audit.append(&keys.signer, obs.started_ms, item)?;
    let anchor = audit.anchor(&keys.signer)?;
    let archive = audit.encode()?;
    Audit::resume(&archive, &anchor, keys.signer.public_key(), TENANT)?
        .check_meters(&[keys.meter.public_key()])?;
    let [pin, meter] = keys.pins();
    let receipt = Receipt {
        request: obs.request.clone(),
        revenue: obs.posting.revenue,
        estimated: estimated(obs)?,
        actual_margin: None,
        audit_id: hex::encode(sha256(obs.request.as_bytes())),
        anchor: hex::encode(anchor),
        pin,
        meter,
    };
    let digest = sha256(&serde_json::to_vec(&("fleet-v1", TENANT, artifact, obs))?);
    let bytes = serde_json::to_vec(&(hex::encode(digest), hex::encode(&archive), &receipt))?;
    let scope = sha256(&serde_json::to_vec(&(
        "fleet-contract-v1",
        TENANT,
        artifact,
        &obs.quote,
        keys.pins(),
    ))?);
    Ok(Decision {
        hold: hex::encode(obs.posting.hold_digest),
        scope,
        bytes,
        archive,
        receipt,
    })
}

fn matches_file(path: &Path, expected: &[u8]) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    if !meta.is_file() || meta.len() != u64::try_from(expected.len())? {
        return Err("inconsistent receipt file".into());
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(meta.len() + 1)
        .read_to_end(&mut bytes)?;
    if bytes != expected {
        return Err("conflicting or altered evidence".into());
    }
    Ok(true)
}

fn check_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(m) if m.is_dir() => Ok(()),
        _ => Err("invalid evidence directory".into()),
    }
}

fn save(root: &Path, dir: &Path, id: &str, data: &[u8]) -> Result<()> {
    if !dir.try_exists()? {
        fs::create_dir(dir)?;
    }
    File::open(root)?.sync_all()?;
    let path = dir.join(id);
    let tmp = dir.join(format!(".{id}.pending"));
    if tmp.try_exists()? {
        if !fs::symlink_metadata(&tmp)?.is_file() {
            return Err("invalid staging file".into());
        }
        fs::remove_file(&tmp)?;
    }
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::hard_link(&tmp, &path)?;
    fs::remove_file(&tmp)?;
    File::open(dir)?.sync_all()?;
    if !matches_file(&path, data)? {
        return Err("missing durable receipt".into());
    }
    Ok(())
}

fn binding(decision: &Decision) -> (String, Vec<u8>) {
    let name = format!("{}-{}", decision.hold, decision.receipt.audit_id);
    let digest = sha256(&decision.bytes);
    let check = sha256(&[name.as_bytes(), &decision.scope, &digest].concat());
    (name, [digest, check].concat())
}

fn check_ownership(
    holds: &Path,
    dir: &Path,
    proofs: &Path,
    decision: &Decision,
) -> Result<(bool, u64)> {
    let mut requests = BTreeSet::new();
    let mut owners = BTreeSet::new();
    let (name, expected) = binding(decision);
    let bound = matches_file(&holds.join(name), &expected)?;
    if holds.try_exists()? {
        for entry in fs::read_dir(holds)? {
            let entry = entry?;
            let file = entry
                .file_name()
                .into_string()
                .map_err(|_| "invalid binding")?;
            if file.starts_with('.') && file.ends_with(".pending") {
                continue;
            }
            let (hold, id) = file.split_once('-').ok_or("invalid binding")?;
            if !entry.file_type()?.is_file()
                || ![hold, id].into_iter().all(|key| {
                    key.len() == 64
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                })
                || !requests.insert(id.to_owned())
                || !owners.insert(hold.to_owned())
                || (id == decision.receipt.audit_id) != (hold == decision.hold)
            {
                return Err("conflicting hold ownership".into());
            }
            let mut data = [0_u8; 64];
            let mut source = File::open(entry.path())?;
            source.read_exact(&mut data)?;
            let check = sha256(&[file.as_bytes(), &decision.scope, &data[..32]].concat());
            if data[32..] != check || source.metadata()?.len() != 64 {
                return Err("altered hold binding".into());
            }
        }
    }
    let count = check_files(dir, proofs, &requests)?;
    Ok((bound, count))
}

fn check_files(dir: &Path, proofs: &Path, requests: &BTreeSet<String>) -> Result<u64> {
    let mut count = 0;
    for path in [dir, proofs] {
        if !path.try_exists()? {
            continue;
        }
        for item in fs::read_dir(path)? {
            let entry = item?;
            let id = entry
                .file_name()
                .into_string()
                .map_err(|_| "invalid evidence name")?;
            if (path == dir && id == "terms") || (id.starts_with('.') && id.ends_with(".pending")) {
                continue;
            }
            if !entry.file_type()?.is_file() || !requests.contains(&id) {
                return Err("unbound decision or proof".into());
            }
            if path == dir {
                count += 1;
            } else if !fs::symlink_metadata(dir.join(id))?.is_file() {
                return Err("proof lacks decision".into());
            }
        }
    }
    Ok(count)
}

fn confirmation(scope: &[u8; 32], decision: &[u8], trade: &Trade) -> Result<Vec<u8>> {
    let digest = sha256(&serde_json::to_vec(&(
        "fleet-trade-v1",
        scope,
        sha256(decision),
        &trade.account,
        &trade.request,
        &trade.sale,
        &trade.purchase,
        trade.at_ms,
        trade.revenue,
        trade.estimated,
    ))?);
    Ok(serde_json::to_vec(&(&trade.request, hex::encode(digest)))?)
}

fn read_record(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > limit {
        return Err("invalid settlement record".into());
    }
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if u64::try_from(data.len())? != meta.len() {
        return Err("unstable settlement record".into());
    }
    Ok(data)
}

fn check_confirmations(root: &Path, book: Option<&Book>, scope: &[u8; 32]) -> Result<u64> {
    let dir = root.join("booked");
    check_directory(&dir)?;
    if !dir.try_exists()? {
        return Ok(0);
    }
    let mut confirmed = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let id = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid order name")?;
        if id.starts_with('.') && id.ends_with(".pending") {
            continue;
        }
        let bytes = read_record(&entry.path(), 512)?;
        let (request, _): (String, String) = serde_json::from_slice(&bytes)?;
        if id != hex::encode(sha256(request.as_bytes())) {
            return Err("wrong order confirmation".into());
        }
        let raw = read_record(&root.join("decisions").join(id), 131_072)?;
        let trade = book
            .ok_or("confirmed trade lacks book")?
            .trace(TENANT, &request)?
            .order;
        if confirmation(scope, &raw, &trade)? != bytes {
            return Err("confirmed order changed".into());
        }
        confirmed += 1;
    }
    Ok(confirmed)
}

fn existing_book(root: &Path, decision: &Decision, decisions: u64) -> Result<Option<Book>> {
    let scope = &decision.scope;
    let commerce = root.join("commerce");
    let initialized = matches_file(&root.join("book-initialized"), scope)?;
    let journal = commerce.join("commerce.usd");
    if !initialized && !journal.try_exists()? {
        check_confirmations(root, None, scope)?;
        return Ok(None);
    }
    for path in [&journal, &commerce.join("commerce.lock")] {
        if !fs::symlink_metadata(path)?.is_file() {
            return Err("invalid commercial journal".into());
        }
    }
    let book = Book::open(commerce)?;
    let confirmed = check_confirmations(root, initialized.then_some(&book), scope)?;
    let margins = book.margins(commerce::By::Customer, 0, u64::MAX)?;
    if !initialized {
        if !margins.is_empty() {
            return Err("recorded orders lack initialization marker".into());
        }
        return Ok(None);
    }
    if margins
        .iter()
        .any(|(tenant, margin)| tenant != TENANT || margin.orders > decisions)
    {
        return Err("journal lacks deployment decisions".into());
    }
    let orders = margins.get(TENANT).map_or(0, |row| row.orders);
    if orders != confirmed {
        let receipt = &decision.receipt;
        if orders != confirmed + 1 || root.join("booked").join(&receipt.audit_id).try_exists()? {
            return Err("replay the unconfirmed order first".into());
        }
        book.trace(TENANT, &receipt.request)?;
    }
    Ok(Some(book))
}

fn publish(root: &Path, decision: &Decision) -> Result<Book> {
    let dir = root.join("decisions");
    let proofs = root.join("proofs");
    let commerce = root.join("commerce");
    let holds = root.join("hold-bindings");
    for path in [&dir, &proofs, &commerce, &holds] {
        check_directory(path)?;
    }
    let id = &decision.receipt.audit_id;
    let known = matches_file(&dir.join(id), &decision.bytes)?;
    let published = matches_file(&proofs.join(id), &decision.archive)?;
    let scoped = matches_file(&dir.join("terms"), &decision.scope)?;
    let (bound, count) = check_ownership(&holds, &dir, &proofs, decision)?;
    let existing = existing_book(root, decision, count)?;
    if (known || bound || existing.is_some() || count > 0) && !scoped {
        return Err("missing contract scope".into());
    }
    if !known {
        if let Some(book) = &existing {
            match book.profit(TENANT, &decision.receipt.request) {
                Err(commerce::Error::Missing) => (),
                Err(error) => return Err(error.into()),
                Ok(_) => return Err("recorded trade lacks decision".into()),
            }
        }
        if !scoped {
            save(root, &dir, "terms", &decision.scope)?;
        }
        if !bound {
            let (name, digest) = binding(decision);
            save(root, &holds, &name, &digest)?;
        }
        File::open(&holds)?.sync_all()?;
        save(root, &dir, id, &decision.bytes)?;
    }
    if !published {
        save(root, &proofs, id, &decision.archive)?;
    }
    File::open(&dir)?.sync_all()?;
    File::open(&proofs)?.sync_all()?;
    if let Some(book) = existing {
        return Ok(book);
    }
    let book = Book::open(commerce)?;
    save(root, root, "book-initialized", &decision.scope)?;
    Ok(book)
}

#[cfg(test)]
fn record(root: &Path, artifact: [u8; 32], input: &[u8], keys: &Keys) -> Result<Vec<u8>> {
    verify_and_record(root, artifact, input, keys, |_, _, _| Ok(()))
}

pub(super) fn verify_and_record(
    root: &Path,
    artifact: [u8; 32],
    input: &[u8],
    keys: &Keys,
    verify: impl FnOnce(&str, &[u8], &str) -> Result<()>,
) -> Result<Vec<u8>> {
    let obs = parse(input)?;
    let decision = decide(&obs, artifact, keys)?;
    let guard = File::open(root)?;
    guard.lock()?;
    let dir = root.join("decisions");
    let proofs = root.join("proofs");
    let holds = root.join("hold-bindings");
    for path in [&dir, &proofs, &holds] {
        check_directory(path)?;
    }
    check_ownership(&holds, &dir, &proofs, &decision)?;
    matches_file(&dir.join(&decision.receipt.audit_id), &decision.bytes)?;
    matches_file(&dir.join("terms"), &decision.scope)?;
    verify(
        &decision.receipt.audit_id,
        &decision.archive,
        &decision.receipt.anchor,
    )?;
    let book = publish(root, &decision)?;
    record_contracts(&book, &obs.quote)?;
    let receipt = decision.receipt;
    let trade = Trade {
        account: TENANT.into(),
        request: receipt.request.clone(),
        sale: "sales".into(),
        purchase: "purchase".into(),
        at_ms: obs.started_ms,
        revenue: receipt.revenue,
        estimated: receipt.estimated,
    };
    let marker = confirmation(&decision.scope, &decision.bytes, &trade)?;
    book.trade(trade)?;
    let dir = root.join("booked");
    if !matches_file(&dir.join(&receipt.audit_id), &marker)? {
        save(root, &dir, &receipt.audit_id, &marker)?;
    }
    File::open(&dir)?.sync_all()?;
    Ok(serde_json::to_vec(&receipt)?)
}

#[cfg(test)]
mod tests;
