//! Offline authority custody and signing. The daemon never receives a seed.
use super::*;
use neuronedge_os_crypto_fips::FipsCsprng;
use neuronedge_os_crypto_traits::{Csprng, Ed25519Signer};
use neuronedge_os_types::{
    RevocationDirectiveV1, RevocationScopeV1, SessionId, TaskId, TenantId,
    MAX_REVOCATION_EPOCH_STEP, MAX_SAFE_JS_INT,
};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    time::{SystemTime, UNIX_EPOCH},
};
use task_runtime_core::ed25519::import_seed;
use zeroize::Zeroizing;
use CliError::Revocation as Invalid;

#[derive(Subcommand)]
pub(super) enum KeyCommand {
    Init {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        force: bool,
    },
}
#[derive(Args)]
pub(super) struct Sign {
    #[arg(long)]
    seed: PathBuf,
    #[arg(long)]
    key_id: String,
    #[arg(long)]
    tenant_id: String,
    #[arg(long)]
    prev_epoch: u64,
    #[arg(long)]
    epoch: u64,
    #[arg(long,value_parser=["session","task","tenant-all"])]
    scope: String,
    #[arg(long)]
    task_id: Option<String>,
    #[arg(long)]
    session_id: Option<String>,
    #[arg(long)]
    installation_id: Option<String>,
    #[arg(long)]
    reason: String,
    #[arg(long,default_value_t=3600,value_parser=clap::value_parser!(u64).range(60..=604800))]
    ttl_secs: u64,
    #[arg(long)]
    out: PathBuf,
}
fn save(path: &Path, data: &[u8], force: bool) -> Result<(), CliError> {
    let mut options = fs::OpenOptions::new();
    options
        .write(true)
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32);
    let mut file = match options.create_new(true).open(path) {
        Ok(file) => file,
        Err(e) if force && e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_file()
                || meta.nlink() != 1
                || meta.uid() != rustix::process::geteuid().as_raw()
            {
                return Err(Invalid);
            }
            let mut nonce = [0; 16];
            FipsCsprng.fill_bytes(&mut nonce).map_err(|_| Invalid)?;
            let temp = path.with_file_name(format!(".seed-{}", hex::encode(nonce)));
            let mut staged = options.open(&temp)?;
            let result = (|| {
                staged.set_permissions(fs::Permissions::from_mode(0o600))?;
                staged.write_all(data)?;
                staged.sync_all()?;
                let current = fs::symlink_metadata(path)?;
                if !current.is_file()
                    || current.nlink() != 1
                    || current.dev() != meta.dev()
                    || current.ino() != meta.ino()
                    || current.uid() != meta.uid()
                {
                    return Err(Invalid);
                }
                fs::rename(&temp, path)?;
                Ok(())
            })();
            if result.is_err() {
                let _ = fs::remove_file(&temp);
            }
            return result;
        }
        Err(e) => return Err(e.into()),
    };
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}
pub(super) fn init(command: KeyCommand) -> Result<(String, u8), CliError> {
    let KeyCommand::Init { out, key_id, force } = command;
    if !(1..=64).contains(&key_id.len())
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(Invalid);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    FipsCsprng.fill_bytes(&mut *seed).map_err(|_| Invalid)?;
    let key = import_seed(&key_id, &*seed).map_err(|_| Invalid)?;
    save(&out, &*seed, force)?;
    Ok((
        format!(
            "{}\n",
            serde_json::json!({"key_id":key_id,"public_key_hex":hex::encode(key.public_key())})
        ),
        0,
    ))
}
pub(super) fn sign(a: Sign) -> Result<(String, u8), CliError> {
    if a.epoch <= a.prev_epoch
        || a.epoch - a.prev_epoch > MAX_REVOCATION_EPOCH_STEP
        || a.epoch > MAX_SAFE_JS_INT
    {
        return Err(Invalid);
    }
    let task = a
        .task_id
        .as_deref()
        .map(TaskId::parse)
        .transpose()
        .map_err(|_| Invalid)?;
    let session = a
        .session_id
        .as_deref()
        .map(SessionId::parse)
        .transpose()
        .map_err(|_| Invalid)?;
    let scope = match (a.scope.as_str(), task, session) {
        ("session", Some(task_id), Some(session_id)) => RevocationScopeV1::Session {
            task_id,
            session_id,
        },
        ("task", Some(task_id), None) => RevocationScopeV1::Task { task_id },
        ("tenant-all", None, None) => RevocationScopeV1::TenantAllActiveSessions {},
        _ => return Err(Invalid),
    };
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(a.seed)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(Invalid);
    }
    let mut seed = Zeroizing::new([0; 33]);
    if file.take(33).read(&mut *seed)? != 32 || meta.len() != 32 {
        return Err(Invalid);
    }
    let signer = import_seed(&a.key_id, &seed[..32]).map_err(|_| Invalid)?;
    let mut id = [0; 16];
    FipsCsprng.fill_bytes(&mut id).map_err(|_| Invalid)?;
    let issued_at_ms: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Invalid)?
        .as_millis()
        .try_into()
        .map_err(|_| Invalid)?;
    let mut d = RevocationDirectiveV1 {
        schema_version: 1,
        directive_id: format!("rdir_{}", hex::encode(id)),
        tenant_id: TenantId::parse(&a.tenant_id).map_err(|_| Invalid)?,
        revocation_epoch: a.epoch,
        scope,
        target_installation_id: a.installation_id,
        issued_at_ms,
        expires_at_ms: issued_at_ms + a.ttl_secs * 1000,
        reason_code: serde_json::from_value(serde_json::Value::String(a.reason.replace('-', "_")))
            .map_err(|_| Invalid)?,
        authority_key_id: a.key_id,
        signature_hex: String::new(),
    };
    d.signature_hex = hex::encode(
        signer
            .sign(&d.signing_payload().map_err(|_| Invalid)?)
            .map_err(|_| Invalid)?,
    );
    save(&a.out, &serde_json::to_vec(&d).map_err(|_| Invalid)?, false)?;
    Ok((format!("{}\n", d.directive_id), 0))
}
