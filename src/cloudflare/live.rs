//! An operator publishes a complete settings document by atomic rename on a
//! private in-memory mount. Reads take one coherent snapshot per RPC. The
//! provider never accepts endpoint, identity, transport or path overrides.

use super::*;
use rustix::fs::{Mode, OFlags, open, openat};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt};
use zeroize::Zeroizing;

struct LiveFile {
    dir: std::os::fd::OwnedFd,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    revision: u64,
    zone: String,
    suffix: String,
    features: Vec<String>,
    // Missing is an error. Only an explicit null selects the deployment key.
    #[serde(deserialize_with = "Option::deserialize")]
    token: Option<String>,
}

impl LiveFile {
    fn open(path: &Path) -> anyhow::Result<Self> {
        ensure!(
            path.is_absolute(),
            "live settings need an absolute file path"
        );
        let parent = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing settings directory"))?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid settings filename"))?;
        let dir = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            dir,
            name: name.to_owned(),
        })
    }

    fn read(&self) -> Option<Document> {
        const LIMIT: u64 = 64 * 1024;
        let fd = openat(
            &self.dir,
            self.name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
        .ok()?;
        let file = File::from(fd);
        let meta = file.metadata().ok()?;
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || meta.len() > LIMIT
        {
            return None;
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
        file.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > LIMIT {
            return None;
        }
        // Never propagate JSON parser errors which might contain sensitive input.
        serde_json::from_slice(&bytes).ok()
    }
}

#[derive(Clone)]
pub struct LiveDns {
    base: Cloudflare,
    file: Option<Arc<LiveFile>>,
    // Acquire before taking a snapshot, so queued mutations do not execute
    // using an old token or zone when a new revision arrives while they wait.
    writers: Arc<tokio::sync::Mutex<()>>,
}

impl LiveDns {
    pub fn new(base: Cloudflare, path: Option<&Path>) -> anyhow::Result<Self> {
        Ok(Self {
            base,
            file: path.map(LiveFile::open).transpose()?.map(Arc::new),
            writers: Default::default(),
        })
    }

    async fn snapshot(&self) -> Result<Cloudflare, Status> {
        let Some(file) = self.file.clone() else {
            return Ok(self.base.clone());
        };
        let invalid = || Status::unavailable("Cloudflare live settings unavailable");
        let state = tokio::task::spawn_blocking(move || file.read())
            .await
            .ok()
            .flatten()
            .ok_or_else(invalid)?;
        let features = Features(state.features.iter().cloned().collect());
        if state.revision > 9_007_199_254_740_991
            || features.0.len() != state.features.len()
            || !features.0.contains("address")
            || features.validate(FEATURES).is_err()
            || !valid_target(&state.zone, &state.suffix)
        {
            return Err(invalid());
        }
        let mut provider = self.base.clone();
        if let Some(token) = state.token {
            if !(1..=4096).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(invalid());
            }
            provider.sdk.token = Token::Fixed(token);
        }
        provider.zone = state.zone;
        provider.suffix = state.suffix;
        provider.features = Arc::new(features);
        Ok(provider)
    }

    pub async fn reachable(&self) -> bool {
        match self.snapshot().await {
            Ok(provider) => provider.reachable().await,
            Err(_) => false,
        }
    }
}

macro_rules! live_dns {
    ($($method:ident ($request:ty) -> $response:ty),* $(,)?)=>{
        #[tonic::async_trait]
        impl Dns for LiveDns {
            async fn inspect(&self,request:Request<InspectRequest>)->Result<Response<InspectResponse>,Status> {
                self.snapshot().await?.inspect(request).await
            }
            async fn list_records(&self,request:Request<AddressRef>)->Result<Response<RecordList>,Status> {
                self.snapshot().await?.list_records(request).await
            }
            $(
                async fn $method(&self,request:Request<$request>)->Result<Response<$response>,Status>{
                    let _guard=self.writers.lock().await;
                    self.snapshot().await?.$method(request).await
                }
            )*
        }
    }
}
live_dns! {
    ensure_address(AddressRequest) -> AddressRecord,
    delete_address(AddressRef) -> AddressRemoval,
    ensure_record(RecordRequest) -> Record,
    delete_record(RecordRequest) -> RecordList,
    ensure_tunnel(TunnelRequest) -> Tunnel,
    delete_tunnel(TunnelRequest) -> TunnelRemoval,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{ID, context, naming};
    use std::io::Write;

    #[tokio::test]
    async fn waiting_mutation_reads_the_new_revision_after_the_previous_writer() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("live.json");
        let publish = |revision, features| {
            let mut pending = tempfile::NamedTempFile::new_in(root.path()).unwrap();
            let document = json!({
              "revision": revision, "features": features, "zone": "a".repeat(32),
              "suffix": "fixture.invalid", "token": null
            });
            pending
                .write_all(&serde_json::to_vec(&document).unwrap())
                .unwrap();
            pending.persist(&path).unwrap();
        };
        publish(0, vec!["address", "proxy"]);
        let base = Cloudflare {
            sdk: Sdk::fixture(&url::Url::parse("http://127.0.0.1:1").unwrap(), None),
            features: Arc::new(Features::default()),
            naming: Arc::new(naming()),
            zone: "b".repeat(32),
            suffix: "previous.invalid".into(),
            write: Default::default(),
        };
        let provider = LiveDns::new(base, Some(&path)).unwrap();
        let active = provider.writers.lock().await;
        let mut future = provider.ensure_address(Request::new(AddressRequest {
            installation_id: ID.into(),
            context: context(),
            public_ipv4: "192.0.2.1".into(),
            proxied: true,
            ..Default::default()
        }));
        assert!(
            future
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        publish(1, vec!["address"]);
        drop(active);
        let err = future.await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("proxy"));
    }
}
