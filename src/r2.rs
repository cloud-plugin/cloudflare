//! Cloudflare R2 as a `spitzli.provider.bucket.v1` provider. Every bucket
//! lives in the EU jurisdiction.
use std::{collections::BTreeMap, fmt, path::PathBuf, sync::Arc};

use anyhow::ensure;
use cloudflare::{endpoints::r2::r2::DeleteBucket, framework::endpoint::Method};
use serde::Deserialize;
use serde_json::{Value, json};
use tonic::{Code, Request, Response, Status};
use wire::bucket::{
    Bucket, BucketList, BucketRequest, CorsRequest, Credential, CredentialRemoval,
    CredentialRequest, InspectRequest, InspectResponse, LifecycleRequest, buckets_server::Buckets,
};

use crate::{
    Features, Naming, Transport,
    cloudflare::{Call, Sdk, valid_id},
    correlation, dns_label,
};

/// Data stays in the EU: buckets are created in, and only looked up in, this jurisdiction.
const JURISDICTION: &str = "eu";
const LOCATION_HINT: &str = "weur";
/// Permission groups "Workers R2 Storage Bucket Item Read" and "... Write".
const ITEM_READ: &str = "6a018a9f2fc74eb6b293b0c548f38b39";
const ITEM_WRITE: &str = "2efd5506f9c8494dacb1fa10a3e7d5b6";
const CORS_METHODS: &[&str] = &["GET", "HEAD", "PUT", "POST", "DELETE"];
pub(crate) const FEATURES: &[&str] = &["buckets", "credentials", "cors", "lifecycle"];

/// Buckets stay on when `features` is omitted; the rest is opt-in.
fn default_features() -> Features {
    Features(["buckets".to_owned()].into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub transport: Transport,
    pub token_file: PathBuf,
    pub naming: Naming,
    /// Cloudflare account ID that holds the buckets.
    pub account: String,
    #[serde(default = "default_features")]
    pub features: Features,
}

#[derive(Clone)]
pub struct R2 {
    /// Sends `cf-r2-jurisdiction: eu` with every bucket request.
    r2: Sdk,
    /// Account API tokens; no jurisdiction header.
    tokens: Sdk,
    naming: Arc<Naming>,
    features: Arc<Features>,
    account: String,
    write: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug, Deserialize)]
struct R2Bucket {
    name: String,
    jurisdiction: Option<String>,
}

impl R2Bucket {
    fn in_eu(&self) -> bool {
        self.jurisdiction
            .as_deref()
            .is_none_or(|value| value == JURISDICTION)
    }
}

#[derive(Debug, Deserialize)]
struct R2Buckets {
    #[serde(default)]
    buckets: Vec<R2Bucket>,
}

/// Token value; returned once by Cloudflare and never printed.
#[derive(Deserialize)]
#[serde(transparent)]
struct TokenValue(String);

impl fmt::Debug for TokenValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Deserialize)]
struct ApiToken {
    id: String,
    name: String,
    value: Option<TokenValue>,
    #[serde(default)]
    policies: Vec<Policy>,
}

#[derive(Debug, Deserialize)]
struct Policy {
    effect: String,
    resources: BTreeMap<String, Value>,
    permission_groups: Vec<Group>,
}

#[derive(Debug, Deserialize)]
struct Group {
    id: String,
}

fn invalid(message: &'static str) -> Status {
    Status::invalid_argument(message)
}

impl R2 {
    pub async fn open(settings: Settings) -> anyhow::Result<Self> {
        settings.naming.validate()?;
        settings.features.validate(FEATURES)?;
        ensure!(valid_id(&settings.account), "invalid Cloudflare account");
        Ok(Self {
            r2: Sdk::open(&settings.token_file, Some(JURISDICTION)).await?,
            tokens: Sdk::open(&settings.token_file, None).await?,
            naming: Arc::new(settings.naming),
            features: Arc::new(settings.features),
            account: settings.account,
            write: Default::default(),
        })
    }

    pub async fn reachable(&self) -> bool {
        self.r2
            .send::<R2Buckets>(Call::get(self.buckets_path()).query(&[("per_page", "1")]))
            .await
            .is_ok()
    }

    fn buckets_path(&self) -> String {
        format!("accounts/{}/r2/buckets", self.account)
    }

    /// `<prefix><installation>-<name>`; the name alone marks ownership, R2 has no labels.
    fn bucket(&self, installation: &str, name: &str) -> Result<String, Status> {
        let bucket = format!("{}-{name}", self.naming.resource(installation)?);
        if !dns_label(name) || bucket.len() > 63 {
            return Err(invalid("invalid bucket name"));
        }
        Ok(bucket)
    }

    fn wire(&self, bucket: String, name: &str) -> Bucket {
        Bucket {
            bucket,
            name: name.into(),
            endpoint: format!(
                "https://{}.{JURISDICTION}.r2.cloudflarestorage.com",
                self.account
            ),
            location: JURISDICTION.into(),
        }
    }

    async fn lookup(&self, bucket: &str) -> Result<bool, Status> {
        match self
            .r2
            .send::<R2Bucket>(Call::get(format!("{}/{bucket}", self.buckets_path())))
            .await
        {
            Ok(found) if found.name == bucket && found.in_eu() => Ok(true),
            Ok(_) => Err(Status::failed_precondition(
                "bucket name belongs to a different resource",
            )),
            Err(error) if error.code() == Code::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn existing(&self, bucket: &str) -> Result<(), Status> {
        if self.lookup(bucket).await? {
            Ok(())
        } else {
            Err(Status::not_found("bucket missing"))
        }
    }

    fn token_name(&self, installation: &str, name: &str, read_only: bool) -> String {
        let mode = if read_only { "ro" } else { "rw" };
        format!("{}:{name}:{mode}", self.naming.dns_comment(installation))
    }

    fn policies(&self, bucket: &str, read_only: bool) -> Value {
        let resource = format!(
            "com.cloudflare.edge.r2.bucket.{}_{JURISDICTION}_{bucket}",
            self.account
        );
        let group = if read_only { ITEM_READ } else { ITEM_WRITE };
        json!([{"effect": "allow", "resources": {resource: "*"}, "permission_groups": [{"id": group}]}])
    }

    /// A token matches only with exactly this bucket and permission group.
    fn scoped(&self, token: &ApiToken, bucket: &str, read_only: bool) -> bool {
        let want = &self.policies(bucket, read_only)[0];
        let [policy] = token.policies.as_slice() else {
            return false;
        };
        valid_id(&token.id)
            && policy.effect == "allow"
            && json!(policy.resources) == want["resources"]
            && policy.permission_groups.len() == 1
            && policy.permission_groups[0].id == want["permission_groups"][0]["id"]
    }

    /// Tokens named for this credential; a same-named token with any other
    /// scope belongs to someone else and blocks the name.
    async fn owned_tokens(
        &self,
        name: &str,
        bucket: &str,
        read_only: bool,
    ) -> Result<Vec<ApiToken>, Status> {
        let mut owned = Vec::new();
        // ponytail: 40 pages of 50 tokens; move to a token prefix filter if accounts grow past it.
        for page in 1..=40u32 {
            let page = page.to_string();
            let tokens: Vec<ApiToken> = self
                .tokens
                .send(
                    Call::get(format!("accounts/{}/tokens", self.account))
                        .query(&[("per_page", "50"), ("page", &page)]),
                )
                .await?;
            let last = tokens.len() < 50;
            owned.extend(tokens.into_iter().filter(|token| token.name == name));
            if last {
                break;
            }
        }
        if owned
            .iter()
            .any(|token| !self.scoped(token, bucket, read_only))
        {
            return Err(Status::failed_precondition(
                "credential name belongs to a different token",
            ));
        }
        Ok(owned)
    }

    /// Revokes the bucket's credential of one mode. Callers hold `write`.
    async fn revoke(
        &self,
        installation: &str,
        name: &str,
        bucket: &str,
        read_only: bool,
    ) -> Result<bool, Status> {
        let token_name = self.token_name(installation, name, read_only);
        let tokens = self.owned_tokens(&token_name, bucket, read_only).await?;
        let mut failure = None;
        for token in &tokens {
            let deleted = self
                .tokens
                .send::<Value>(Call::new(
                    Method::DELETE,
                    format!("accounts/{}/tokens/{}", self.account, token.id),
                ))
                .await;
            failure = failure.or(deleted.err());
        }
        if !tokens.is_empty()
            && !self
                .owned_tokens(&token_name, bucket, read_only)
                .await?
                .is_empty()
        {
            return Err(failure.unwrap_or_else(|| {
                Status::unavailable("R2 credential revocation requires reconciliation")
            }));
        }
        Ok(!tokens.is_empty())
    }

    async fn put_lifecycle(&self, bucket: &str, rules: Value) -> Result<(), Status> {
        self.r2
            .send::<Value>(
                Call::new(
                    Method::PUT,
                    format!("{}/{bucket}/lifecycle", self.buckets_path()),
                )
                .json(&json!({ "rules": rules })),
            )
            .await
            .map(drop)
    }
}

fn expire(id: &str, prefix: &str, seconds: u64) -> Value {
    json!({
        "id": id, "enabled": true, "conditions": {"prefix": prefix},
        "deleteObjectsTransition": {"condition": {"type": "Age", "maxAge": seconds}},
        "abortMultipartUploadsTransition": {"condition": {"type": "Age", "maxAge": seconds}},
    })
}

fn cors_origin(origin: &str) -> bool {
    origin == "*"
        || url::Url::parse(origin).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == origin
        })
}

#[tonic::async_trait]
impl Buckets for R2 {
    async fn inspect(
        &self,
        _: Request<InspectRequest>,
    ) -> Result<Response<InspectResponse>, Status> {
        Ok(Response::new(InspectResponse {
            provider: "r2".into(),
            reachable: self.reachable().await,
            features: self.features.enabled(),
        }))
    }

    async fn ensure_bucket(
        &self,
        request: Request<BucketRequest>,
    ) -> Result<Response<Bucket>, Status> {
        self.features.require("buckets")?;
        let request = request.into_inner();
        let bucket = self.bucket(&request.installation_id, &request.name)?;
        let request_id = correlation(request.context)?;
        let _write = self.write.lock().await;
        if !self.lookup(&bucket).await? {
            let created = self
                .r2
                .send::<Value>(
                    Call::new(Method::POST, self.buckets_path())
                        .json(&json!({"name": bucket, "locationHint": LOCATION_HINT})),
                )
                .await;
            // Also confirms a lost receipt and the EU jurisdiction of the result.
            if !self.lookup(&bucket).await? {
                return Err(created.err().unwrap_or_else(|| {
                    Status::unavailable("R2 bucket creation requires reconciliation")
                }));
            }
        }
        tracing::info!(%request_id, installation = %request.installation_id, %bucket, "R2 bucket observed");
        Ok(Response::new(self.wire(bucket, &request.name)))
    }

    async fn list_buckets(
        &self,
        request: Request<BucketRequest>,
    ) -> Result<Response<BucketList>, Status> {
        self.features.require("buckets")?;
        let request = request.into_inner();
        let prefix = format!("{}-", self.naming.resource(&request.installation_id)?);
        correlation(request.context)?;
        // ponytail: one page of 1000 buckets per installation prefix.
        let found: R2Buckets = self
            .r2
            .send(
                Call::get(self.buckets_path())
                    .query(&[("name_contains", prefix.as_str()), ("per_page", "1000")]),
            )
            .await?;
        let buckets = found
            .buckets
            .into_iter()
            .filter(R2Bucket::in_eu)
            .filter_map(|found| {
                let name = found
                    .name
                    .strip_prefix(&prefix)
                    .filter(|name| dns_label(name))?;
                Some(self.wire(found.name.clone(), name))
            })
            .collect();
        Ok(Response::new(BucketList { buckets }))
    }

    /// Revokes the bucket's credentials and deletes it once it is empty. While
    /// objects remain, a lifecycle rule expires them and the bucket is returned;
    /// the caller repeats until the list is empty.
    async fn delete_bucket(
        &self,
        request: Request<BucketRequest>,
    ) -> Result<Response<BucketList>, Status> {
        self.features.require("buckets")?;
        let request = request.into_inner();
        let installation = &request.installation_id;
        let bucket = self.bucket(installation, &request.name)?;
        let request_id = correlation(request.context)?;
        let _write = self.write.lock().await;
        if !self.lookup(&bucket).await? {
            return Ok(Response::new(BucketList::default()));
        }
        if self.features.require("credentials").is_ok() {
            for read_only in [false, true] {
                self.revoke(installation, &request.name, &bucket, read_only)
                    .await?;
            }
        }
        let deleted = self
            .r2
            .request(&DeleteBucket {
                account_identifier: &self.account,
                bucket_name: &bucket,
            })
            .await;
        if !self.lookup(&bucket).await? {
            tracing::info!(%request_id, installation = %installation, %bucket, "R2 bucket deleted");
            return Ok(Response::new(BucketList::default()));
        }
        // Not empty yet (or the delete failed): expire every object, then retry later.
        self.put_lifecycle(&bucket, json!([expire("spitzli-purge", "", 86400)]))
            .await?;
        tracing::info!(%request_id, installation = %installation, %bucket, delete = ?deleted.err().map(|status| status.code()), "R2 bucket is being emptied");
        Ok(Response::new(BucketList {
            buckets: vec![self.wire(bucket, &request.name)],
        }))
    }

    /// Issues a fresh S3 credential limited to one bucket. A previous
    /// credential of the same mode, for example from a lost receipt, is revoked.
    async fn create_credential(
        &self,
        request: Request<CredentialRequest>,
    ) -> Result<Response<Credential>, Status> {
        self.features.require("credentials")?;
        let request = request.into_inner();
        let installation = &request.installation_id;
        let bucket = self.bucket(installation, &request.name)?;
        let request_id = correlation(request.context)?;
        let read_only = request.read_only;
        let _write = self.write.lock().await;
        self.existing(&bucket).await?;
        self.revoke(installation, &request.name, &bucket, read_only)
            .await?;
        let name = self.token_name(installation, &request.name, read_only);
        let token: ApiToken = self
            .tokens
            .send(
                Call::new(Method::POST, format!("accounts/{}/tokens", self.account))
                    .json(&json!({"name": name, "policies": self.policies(&bucket, read_only)})),
            )
            .await?;
        let value = match &token.value {
            Some(value) if token.name == name && self.scoped(&token, &bucket, read_only) => value,
            _ => {
                return Err(Status::failed_precondition(
                    "Cloudflare receipt does not match the requested credential",
                ));
            }
        };
        // R2's S3 secret is the SHA-256 of the token value.
        let digest = ring::digest::digest(&ring::digest::SHA256, value.0.as_bytes());
        let secret_access_key = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        tracing::info!(%request_id, installation = %installation, %bucket, read_only, credential = %token.id, "R2 credential created");
        Ok(Response::new(Credential {
            credential_id: token.id.clone(),
            access_key_id: token.id,
            secret_access_key,
        }))
    }

    async fn revoke_credential(
        &self,
        request: Request<CredentialRequest>,
    ) -> Result<Response<CredentialRemoval>, Status> {
        self.features.require("credentials")?;
        let request = request.into_inner();
        let installation = &request.installation_id;
        let bucket = self.bucket(installation, &request.name)?;
        let request_id = correlation(request.context)?;
        let _write = self.write.lock().await;
        let removed = self
            .revoke(installation, &request.name, &bucket, request.read_only)
            .await?;
        tracing::info!(%request_id, installation = %installation, %bucket, read_only = request.read_only, removed, "R2 credential revocation requested");
        Ok(Response::new(CredentialRemoval { removed }))
    }

    /// Replaces the CORS rules; no origins removes them.
    async fn set_cors(&self, request: Request<CorsRequest>) -> Result<Response<Bucket>, Status> {
        self.features.require("cors")?;
        let request = request.into_inner();
        let bucket = self.bucket(&request.installation_id, &request.name)?;
        if request.allowed_origins.len() > 100
            || !request
                .allowed_origins
                .iter()
                .all(|origin| cors_origin(origin))
        {
            return Err(invalid("invalid CORS origin"));
        }
        if !request.allowed_origins.is_empty()
            && (request.allowed_methods.is_empty()
                || !request
                    .allowed_methods
                    .iter()
                    .all(|method| CORS_METHODS.contains(&method.as_str())))
        {
            return Err(invalid("CORS methods are GET, HEAD, PUT, POST or DELETE"));
        }
        let request_id = correlation(request.context)?;
        let _write = self.write.lock().await;
        self.existing(&bucket).await?;
        let path = format!("{}/{bucket}/cors", self.buckets_path());
        let call = if request.allowed_origins.is_empty() {
            Call::new(Method::DELETE, path)
        } else {
            Call::new(Method::PUT, path).json(&json!({"rules": [{
                "allowed": {
                    "origins": request.allowed_origins,
                    "methods": request.allowed_methods,
                    "headers": ["content-type"],
                },
                "exposeHeaders": ["ETag"],
                "maxAgeSeconds": 3600,
            }]}))
        };
        self.r2.send::<Value>(call).await?;
        tracing::info!(%request_id, installation = %request.installation_id, %bucket, origins = request.allowed_origins.len(), "R2 CORS rules replaced");
        Ok(Response::new(self.wire(bucket, &request.name)))
    }

    /// Replaces the lifecycle with one expiry rule; 0 days removes it.
    async fn set_lifecycle(
        &self,
        request: Request<LifecycleRequest>,
    ) -> Result<Response<Bucket>, Status> {
        self.features.require("lifecycle")?;
        let request = request.into_inner();
        let bucket = self.bucket(&request.installation_id, &request.name)?;
        if request.expire_after_days > 36500
            || request.prefix.len() > 1024
            || request.prefix.chars().any(char::is_control)
        {
            return Err(invalid("invalid lifecycle rule"));
        }
        let request_id = correlation(request.context)?;
        let _write = self.write.lock().await;
        self.existing(&bucket).await?;
        let rules = match request.expire_after_days {
            0 => json!([]),
            days => json!([expire(
                "spitzli-expiry",
                &request.prefix,
                u64::from(days) * 86400
            )]),
        };
        self.put_lifecycle(&bucket, rules).await?;
        tracing::info!(%request_id, installation = %request.installation_id, %bucket, days = request.expire_after_days, "R2 lifecycle replaced");
        Ok(Response::new(self.wire(bucket, &request.name)))
    }
}

#[cfg(test)]
mod tests;
