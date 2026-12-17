use std::{
    collections::BTreeMap,
    fmt::Debug,
    marker::PhantomData,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::ensure;
use cloudflare::{
    endpoints::{
        cfd_tunnel::{self, ConfigurationSrc},
        dns::dns::DeleteDnsRecord,
        zones::zone::ZoneDetails,
    },
    framework::{
        Environment,
        auth::Credentials,
        client::{ClientConfig, async_api::Client},
        endpoint::{Method, RequestBody, serialize_query, spec::EndpointSpec},
        response::{ApiFailure, ApiResult, ApiSuccess},
    },
};
use reqwest::header::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tonic::{Request, Response, Status};
use wire::dns::{
    AddressRecord, AddressRef, AddressRemoval, AddressRequest, InspectRequest, InspectResponse,
    Record, RecordList, RecordRequest, Tunnel, TunnelRemoval, TunnelRequest, dns_server::Dns,
};

use crate::{Features, Naming, TokenFile, Transport, correlation, dns_label};

/// Production endpoint of the Cloudflare v4 API.
pub(crate) const API: &str = "https://api.cloudflare.com/client/v4/";

/// Cloudflare SDK client that rereads the token file on every request, so an
/// atomic file replacement rotates the credential.
#[derive(Clone)]
pub(crate) struct Sdk {
    base: String,
    token: Token,
    /// `cf-r2-jurisdiction` sent with every request of this client.
    jurisdiction: Option<&'static str>,
    client: Arc<std::sync::Mutex<Option<Cached>>>,
}

/// The client built for the current token value.
type Cached = (String, Arc<Client>);

#[derive(Clone)]
enum Token {
    File(TokenFile),
    #[cfg(test)]
    Fixture(String),
}

impl Sdk {
    pub(crate) async fn open(
        path: &Path,
        jurisdiction: Option<&'static str>,
    ) -> anyhow::Result<Self> {
        let token = TokenFile::open(path)?;
        token.read(4096).await?;
        Ok(Self::with(API.into(), Token::File(token), jurisdiction))
    }

    #[cfg(test)]
    pub(crate) fn fixture(base: &url::Url, jurisdiction: Option<&'static str>) -> Self {
        let base = base.join("client/v4/").unwrap().to_string();
        Self::with(base, Token::Fixture("fixture".into()), jurisdiction)
    }

    fn with(base: String, token: Token, jurisdiction: Option<&'static str>) -> Self {
        Self {
            base,
            token,
            jurisdiction,
            client: Default::default(),
        }
    }

    async fn client(&self) -> Result<Arc<Client>, Status> {
        let unavailable = || Status::unavailable("provider credential unavailable");
        let token = match &self.token {
            Token::File(file) => file.read(4096).await.map_err(|_| unavailable())?,
            #[cfg(test)]
            Token::Fixture(token) => token.clone(),
        };
        let mut cached = self.client.lock().expect("client cache poisoned");
        if let Some((current, client)) = cached.as_ref()
            && *current == token
        {
            return Ok(client.clone());
        }
        let mut headers = HeaderMap::new();
        if let Some(jurisdiction) = self.jurisdiction {
            headers.insert("cf-r2-jurisdiction", HeaderValue::from_static(jurisdiction));
        }
        let config = ClientConfig {
            http_timeout: Duration::from_secs(10),
            default_headers: headers,
            resolve_ip: None,
        };
        let credentials = Credentials::UserAuthToken {
            token: token.clone(),
        };
        let client = Client::new(credentials, config, Environment::Custom(self.base.clone()))
            .map_err(|_| unavailable())?;
        let client = Arc::new(client);
        *cached = Some((token, client.clone()));
        Ok(client)
    }

    /// Sends an SDK endpoint and maps failures without echoing upstream text.
    pub(crate) async fn request<E, T>(&self, endpoint: &E) -> Result<T, Status>
    where
        E: EndpointSpec<JsonResponse = T, ResponseType = ApiSuccess<T>> + Send + Sync,
        T: ApiResult,
    {
        let client = self.client().await?;
        match client.request(endpoint).await {
            Ok(success) => Ok(success.result),
            Err(ApiFailure::Error(status, _)) => Err(match status.as_u16() {
                404 => Status::not_found("upstream resource missing"),
                409 | 422 => Status::already_exists("upstream rejected a conflicting resource"),
                401 | 403 => Status::permission_denied("provider access denied"),
                _ => Status::unavailable("upstream operation unavailable"),
            }),
            Err(ApiFailure::Invalid(_)) => Err(Status::unavailable("invalid upstream response")),
        }
    }

    pub(crate) async fn send<T: DeserializeOwned + Debug>(
        &self,
        call: Call<T>,
    ) -> Result<T, Status> {
        self.request(&call).await.map(|Json(value)| value)
    }
}

/// An API route the SDK does not model (record comments, tunnel configuration
/// and tokens, current R2 routes), sent through the SDK client all the same.
pub(crate) struct Call<T> {
    method: Method,
    path: String,
    query: Option<String>,
    body: Option<String>,
    reply: PhantomData<fn() -> T>,
}

impl<T> Call<T> {
    pub(crate) fn new(method: Method, path: String) -> Self {
        Self {
            method,
            path,
            query: None,
            body: None,
            reply: PhantomData,
        }
    }

    pub(crate) fn get(path: String) -> Self {
        Self::new(Method::GET, path)
    }

    pub(crate) fn query(mut self, query: &impl Serialize) -> Self {
        self.query = serialize_query(query);
        self
    }

    pub(crate) fn json(mut self, body: &impl Serialize) -> Self {
        self.body = serde_json::to_string(body).ok();
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(transparent)]
pub(crate) struct Json<T>(T);

impl<T: DeserializeOwned + Debug> ApiResult for Json<T> {}

impl<T: DeserializeOwned + Debug> EndpointSpec for Call<T> {
    type JsonResponse = Json<T>;
    type ResponseType = ApiSuccess<Json<T>>;

    fn method(&self) -> Method {
        self.method.clone()
    }

    fn path(&self) -> String {
        self.path.clone()
    }

    fn query(&self) -> Option<String> {
        self.query.clone()
    }

    fn body(&self) -> Option<RequestBody<'_>> {
        self.body.clone().map(RequestBody::Json)
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(crate) const FEATURES: &[&str] = &["address", "records", "proxy", "tunnel"];

/// Address records stay on when `features` is omitted; the rest is opt-in.
fn default_features() -> Features {
    Features(["address".to_owned()].into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub transport: Transport,
    pub token_file: PathBuf,
    pub naming: Naming,
    pub zone: String,
    pub suffix: String,
    #[serde(default = "default_features")]
    pub features: Features,
}

#[derive(Clone)]
pub struct Cloudflare {
    sdk: Sdk,
    naming: Arc<Naming>,
    features: Arc<Features>,
    zone: String,
    suffix: String,
    write: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug, Deserialize)]
struct Rec {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    name: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    proxied: bool,
    #[serde(default)]
    ttl: u32,
    priority: Option<u16>,
    comment: Option<String>,
}

impl Rec {
    fn owned_by(&self, name: &str, comment: &str) -> bool {
        valid_id(&self.id) && self.name == name && self.comment.as_deref() == Some(comment)
    }

    fn matches(&self, want: &Want) -> bool {
        self.kind == want.kind
            && self.content == want.content
            && self.proxied == want.proxied
            && self.ttl == want.ttl
            && (want.priority.is_none() || self.priority == want.priority)
    }

    fn into_wire(self) -> Record {
        Record {
            external_id: self.id,
            name: self.name,
            r#type: self.kind,
            content: self.content,
            ttl: self.ttl,
            priority: self.priority.unwrap_or_default().into(),
            proxied: self.proxied,
        }
    }
}

/// Desired record state; `data` replaces `content` for CAA and SRV.
struct Want {
    kind: &'static str,
    content: String,
    data: Option<Value>,
    ttl: u32,
    priority: Option<u16>,
    proxied: bool,
}

fn invalid(message: &'static str) -> Status {
    Status::invalid_argument(message)
}

fn public_v4(value: &str) -> Result<Ipv4Addr, Status> {
    let address: Ipv4Addr = value.parse().map_err(|_| invalid("invalid IPv4 address"))?;
    if address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_private()
        || address.is_link_local()
    {
        return Err(invalid("expected a public IPv4 address"));
    }
    Ok(address)
}

fn public_v6(value: &str) -> Result<Ipv6Addr, Status> {
    let address: Ipv6Addr = value.parse().map_err(|_| invalid("invalid IPv6 address"))?;
    if address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address.is_unique_local()
        || address.is_unicast_link_local()
        || address.to_ipv4_mapped().is_some()
    {
        return Err(invalid("expected a public IPv6 address"));
    }
    Ok(address)
}

fn hostname(value: &str) -> Result<String, Status> {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.len() > 253 || !value.contains('.') || !value.split('.').all(dns_label) {
        return Err(invalid("invalid target hostname"));
    }
    Ok(value.to_owned())
}

impl Want {
    fn parse(
        kind: &str,
        content: &str,
        ttl: u32,
        priority: u32,
        proxied: bool,
    ) -> Result<Self, Status> {
        let kind = ["A", "AAAA", "CNAME", "TXT", "MX", "CAA", "SRV"]
            .into_iter()
            .find(|known| *known == kind)
            .ok_or_else(|| invalid("unsupported record type"))?;
        if proxied && !matches!(kind, "A" | "AAAA" | "CNAME") {
            return Err(invalid("only A, AAAA and CNAME records can be proxied"));
        }
        // Cloudflare uses 1 for automatic; proxied records always use it.
        let ttl = match ttl {
            _ if proxied => 1,
            0 => 1,
            60..=86400 => ttl,
            _ => return Err(invalid("TTL must be 0 or 60 to 86400 seconds")),
        };
        let priority = match (kind, u16::try_from(priority)) {
            ("MX" | "SRV", Ok(priority)) => Some(priority),
            (_, Ok(0)) => None,
            _ => return Err(invalid("invalid record priority")),
        };
        let mut data = None;
        let content = match kind {
            "A" => public_v4(content)?.to_string(),
            "AAAA" => public_v6(content)?.to_string(),
            "CNAME" | "MX" => hostname(content)?,
            "TXT" => {
                if !(1..=2048).contains(&content.len())
                    || !content.bytes().all(|b| (b' '..=b'~').contains(&b))
                {
                    return Err(invalid("invalid TXT content"));
                }
                content.to_owned()
            }
            "CAA" => {
                let mut parts = content.splitn(3, ' ');
                let (Some(flags), Some(tag), Some(value)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return Err(invalid("CAA content is `<flags> <tag> <value>`"));
                };
                let flags: u8 = flags.parse().map_err(|_| invalid("invalid CAA flags"))?;
                let value = value.trim_matches('"');
                if !matches!(tag, "issue" | "issuewild" | "iodef")
                    || !(1..=255).contains(&value.len())
                    || !value.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
                {
                    return Err(invalid("invalid CAA content"));
                }
                data = Some(json!({"flags": flags, "tag": tag, "value": value}));
                format!("{flags} {tag} \"{value}\"")
            }
            _ => {
                let mut parts = content.split(' ');
                let (Some(weight), Some(port), Some(target), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Err(invalid("SRV content is `<weight> <port> <target>`"));
                };
                let weight: u16 = weight.parse().map_err(|_| invalid("invalid SRV weight"))?;
                let port: u16 = port.parse().map_err(|_| invalid("invalid SRV port"))?;
                let target = hostname(target)?;
                data = Some(json!({
                    "priority": priority, "weight": weight, "port": port, "target": target,
                }));
                format!("{weight} {port} {target}")
            }
        };
        Ok(Self {
            kind,
            content,
            data,
            ttl,
            priority,
            proxied,
        })
    }
}

impl Cloudflare {
    pub async fn open(settings: Settings) -> anyhow::Result<Self> {
        settings.naming.validate()?;
        settings.features.validate(FEATURES)?;
        ensure!(
            valid_id(&settings.zone)
                && settings.suffix.len() <= 180
                && settings.suffix.contains('.')
                && settings.suffix.split('.').all(dns_label),
            "invalid Cloudflare target zone"
        );
        Ok(Self {
            sdk: Sdk::open(&settings.token_file, None).await?,
            naming: Arc::new(settings.naming),
            features: Arc::new(settings.features),
            zone: settings.zone,
            suffix: settings.suffix,
            write: Default::default(),
        })
    }

    /// <prefix><id> or a customer label. Labels never take the reserved prefix,
    /// and records stay bound to the installation through their comment.
    fn record_name(&self, installation: &str, label: &str) -> Result<String, Status> {
        self.address_name(installation, label)?
            .ok_or_else(|| Status::invalid_argument("invalid host label"))
    }

    /// Only a rejected customer label is unaddressable. A bad installation
    /// ID is an error even on deletion. Empty labels use the managed name.
    fn address_name(&self, installation: &str, label: &str) -> Result<Option<String>, Status> {
        let default = self.naming.resource(installation)?;
        let host = if label.is_empty() {
            &default
        } else if let Some(host) = self.naming.host_label(label) {
            host
        } else {
            return Ok(None);
        };
        Ok(Some(format!("{host}.{}", self.suffix)))
    }

    /// A name below the installation's address, for example `_acme-challenge`.
    fn sub_name(&self, installation: &str, label: &str, name: &str) -> Result<String, Status> {
        let host = self.record_name(installation, label)?;
        if name.is_empty() {
            return Ok(host);
        }
        let valid = name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        });
        if !valid || name.len() + host.len() >= 253 {
            return Err(invalid("invalid record name"));
        }
        Ok(format!("{name}.{host}"))
    }

    /// Verifies the zone and the suffix, and returns the zone's account.
    async fn account(&self) -> Result<String, Status> {
        let zone = self
            .sdk
            .request(&ZoneDetails {
                identifier: &self.zone,
            })
            .await?;
        if zone.id != self.zone
            || (self.suffix != zone.name && !self.suffix.ends_with(&format!(".{}", zone.name)))
            || !valid_id(&zone.account.id)
        {
            return Err(Status::failed_precondition(
                "Cloudflare suffix is outside the configured zone",
            ));
        }
        Ok(zone.account.id)
    }

    pub async fn reachable(&self) -> bool {
        self.account().await.is_ok()
    }

    fn records_path(&self) -> String {
        format!("zones/{}/dns_records", self.zone)
    }

    /// All records with this name; any record without our comment blocks the name.
    async fn records_at(&self, name: &str, installation: &str) -> Result<Vec<Rec>, Status> {
        let comment = self.naming.dns_comment(installation);
        let records: Vec<Rec> = self
            .sdk
            .send(
                Call::get(self.records_path()).query(&[("name.exact", name), ("per_page", "100")]),
            )
            .await?;
        if records
            .iter()
            .any(|record| !record.owned_by(name, &comment))
        {
            return Err(Status::failed_precondition(
                "DNS name belongs to a different resource",
            ));
        }
        Ok(records)
    }

    /// Creates or updates the owned record of `want.kind` at `name`. Callers hold `write`.
    async fn upsert(&self, name: &str, installation: &str, want: &Want) -> Result<Rec, Status> {
        let comment = self.naming.dns_comment(installation);
        let records = self.records_at(name, installation).await?;
        if records
            .iter()
            .any(|record| (record.kind == "CNAME") != (want.kind == "CNAME"))
        {
            return Err(Status::failed_precondition(
                "a CNAME cannot share its name with other records",
            ));
        }
        let existing = records.into_iter().find(|record| record.kind == want.kind);
        let mut body = json!({
            "name": name, "type": want.kind, "ttl": want.ttl, "proxied": want.proxied, "comment": comment,
        });
        match &want.data {
            Some(data) => body["data"] = data.clone(),
            None => body["content"] = json!(want.content),
        }
        if let Some(priority) = want.priority {
            body["priority"] = json!(priority);
        }
        let call = match existing {
            Some(record) if record.matches(want) => return Ok(record),
            Some(record) => Call::new(
                Method::PATCH,
                format!("{}/{}", self.records_path(), record.id),
            ),
            None => Call::new(Method::POST, self.records_path()),
        };
        match self.sdk.send::<Rec>(call.json(&body)).await {
            Ok(record) if record.owned_by(name, &comment) && record.kind == want.kind => Ok(record),
            Ok(_) => Err(Status::failed_precondition(
                "Cloudflare receipt does not match the requested record",
            )),
            // A lost receipt: accept the record if it landed.
            Err(error) => self
                .records_at(name, installation)
                .await?
                .into_iter()
                .find(|record| record.matches(want))
                .ok_or(error),
        }
    }

    /// Deletes the owned records at `name` that `pick` selects. Callers hold `write`.
    async fn remove(
        &self,
        name: &str,
        installation: &str,
        pick: impl Fn(&Rec) -> bool,
    ) -> Result<bool, Status> {
        let targets: Vec<Rec> = self
            .records_at(name, installation)
            .await?
            .into_iter()
            .filter(&pick)
            .collect();
        let mut failure = None;
        for record in &targets {
            let deleted = self
                .sdk
                .request(&DeleteDnsRecord {
                    zone_identifier: &self.zone,
                    identifier: &record.id,
                })
                .await;
            failure = failure.or(deleted.err());
        }
        if self.records_at(name, installation).await?.iter().any(pick) {
            return Err(failure.unwrap_or_else(|| {
                Status::unavailable("Cloudflare record deletion requires reconciliation")
            }));
        }
        Ok(!targets.is_empty())
    }

    /// Owned records at the installation's address and below.
    async fn owned_records(&self, installation: &str, label: &str) -> Result<Vec<Record>, Status> {
        let host = self.record_name(installation, label)?;
        let below = format!(".{host}");
        let comment = self.naming.dns_comment(installation);
        let mut owned = Vec::new();
        // ponytail: 20 pages of 100 records; an installation never owns more.
        for page in 1..=20u32 {
            let page = page.to_string();
            let records: Vec<Rec> = self
                .sdk
                .send(Call::get(self.records_path()).query(&[
                    ("comment.exact", comment.as_str()),
                    ("per_page", "100"),
                    ("page", &page),
                ]))
                .await?;
            let last = records.len() < 100;
            owned.extend(
                records
                    .into_iter()
                    .filter(|record| {
                        record.owned_by(&record.name, &comment)
                            && (record.name == host || record.name.ends_with(&below))
                    })
                    .map(Rec::into_wire),
            );
            if last {
                break;
            }
        }
        Ok(owned)
    }

    async fn find_tunnel(
        &self,
        account: &str,
        installation: &str,
    ) -> Result<Option<cfd_tunnel::Tunnel>, Status> {
        let name = self.naming.resource(installation)?;
        let tunnels = self
            .sdk
            .request(&cfd_tunnel::list_tunnels::ListTunnels {
                account_identifier: account,
                params: cfd_tunnel::list_tunnels::Params {
                    name: Some(name.clone()),
                    is_deleted: Some(false),
                    ..Default::default()
                },
            })
            .await?;
        let mut tunnels: Vec<_> = tunnels
            .into_iter()
            .filter(|tunnel| tunnel.name == name && tunnel.deleted_at.is_none())
            .collect();
        if tunnels.len() > 1
            || tunnels
                .iter()
                .any(|tunnel| !self.owns_tunnel(tunnel, installation))
        {
            return Err(Status::failed_precondition(
                "tunnel name belongs to a different resource",
            ));
        }
        Ok(tunnels.pop())
    }

    fn owns_tunnel(&self, tunnel: &cfd_tunnel::Tunnel, installation: &str) -> bool {
        serde_json::from_value::<BTreeMap<String, String>>(tunnel.metadata.clone())
            .is_ok_and(|labels| self.naming.owns(&labels, installation))
    }
}

fn tunnel_target(tunnel: &cfd_tunnel::Tunnel) -> String {
    format!("{}.cfargotunnel.com", tunnel.id)
}

/// Origin inside the instance, for example `http://localhost:80`.
fn origin_service(value: &str) -> Result<&str, Status> {
    let url = url::Url::parse(value).map_err(|_| invalid("invalid tunnel service"))?;
    if value.len() > 256
        || !matches!(url.scheme(), "http" | "https" | "tcp" | "ssh" | "rdp")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid("invalid tunnel service"));
    }
    Ok(value)
}

#[tonic::async_trait]
impl Dns for Cloudflare {
    async fn inspect(
        &self,
        _: Request<InspectRequest>,
    ) -> Result<Response<InspectResponse>, Status> {
        Ok(Response::new(InspectResponse {
            provider: "cloudflare".into(),
            reachable: self.reachable().await,
            features: self.features.enabled(),
        }))
    }

    async fn ensure_address(
        &self,
        request: Request<AddressRequest>,
    ) -> Result<Response<AddressRecord>, Status> {
        self.features.require("address")?;
        let request = request.into_inner();
        if request.proxied {
            self.features.require("proxy")?;
        }
        let name = self.record_name(&request.installation_id, &request.host_label)?;
        let ipv4 = Want::parse("A", &request.public_ipv4, 300, 0, request.proxied)?;
        let ipv6 = match request.public_ipv6.as_str() {
            "" => None,
            address => Some(Want::parse("AAAA", address, 300, 0, request.proxied)?),
        };
        let request_id = correlation(request.context)?;
        let installation = &request.installation_id;
        self.account().await?;
        let _write = self.write.lock().await;
        let a = self.upsert(&name, installation, &ipv4).await?;
        // A stale AAAA would keep pointing at an address the instance gave up.
        let aaaa = match &ipv6 {
            Some(want) => Some(self.upsert(&name, installation, want).await?),
            None => {
                self.remove(&name, installation, |record| record.kind == "AAAA")
                    .await?;
                None
            }
        };
        tracing::info!(%request_id, installation = %installation, ipv6 = aaaa.is_some(), proxied = a.proxied, "Cloudflare address records observed");
        Ok(Response::new(AddressRecord {
            external_id: a.id,
            hostname: a.name,
            public_ipv4: a.content,
            public_ipv6: aaaa.map(|record| record.content).unwrap_or_default(),
            proxied: a.proxied,
        }))
    }

    async fn delete_address(
        &self,
        request: Request<AddressRef>,
    ) -> Result<Response<AddressRemoval>, Status> {
        self.features.require("address")?;
        let request = request.into_inner();
        let name = self.address_name(&request.installation_id, &request.host_label)?;
        let request_id = correlation(request.context)?;
        self.account().await?;
        let Some(name) = name else {
            // EnsureAddress cannot have created this customer address.
            tracing::info!(%request_id, installation = %request.installation_id, "Cloudflare address absent for invalid host label");
            return Ok(Response::new(AddressRemoval { removed: false }));
        };
        let _write = self.write.lock().await;
        let removed = self
            .remove(&name, &request.installation_id, |record| {
                matches!(record.kind.as_str(), "A" | "AAAA")
            })
            .await?;
        tracing::info!(%request_id, installation = %request.installation_id, removed, "Cloudflare address record deletion requested");
        Ok(Response::new(AddressRemoval { removed }))
    }

    async fn ensure_record(
        &self,
        request: Request<RecordRequest>,
    ) -> Result<Response<Record>, Status> {
        self.features.require("records")?;
        let request = request.into_inner();
        if request.proxied {
            self.features.require("proxy")?;
        }
        let name = self.sub_name(&request.installation_id, &request.host_label, &request.name)?;
        let want = Want::parse(
            &request.r#type,
            &request.content,
            request.ttl,
            request.priority,
            request.proxied,
        )?;
        let request_id = correlation(request.context)?;
        self.account().await?;
        let _write = self.write.lock().await;
        let record = self.upsert(&name, &request.installation_id, &want).await?;
        tracing::info!(%request_id, installation = %request.installation_id, kind = want.kind, "Cloudflare record observed");
        Ok(Response::new(record.into_wire()))
    }

    async fn list_records(
        &self,
        request: Request<AddressRef>,
    ) -> Result<Response<RecordList>, Status> {
        self.features.require("records")?;
        let request = request.into_inner();
        correlation(request.context)?;
        self.account().await?;
        let records = self
            .owned_records(&request.installation_id, &request.host_label)
            .await?;
        Ok(Response::new(RecordList { records }))
    }

    /// Returns the installation's remaining owned records.
    async fn delete_record(
        &self,
        request: Request<RecordRequest>,
    ) -> Result<Response<RecordList>, Status> {
        self.features.require("records")?;
        let request = request.into_inner();
        let name = self.sub_name(&request.installation_id, &request.host_label, &request.name)?;
        if !["A", "AAAA", "CNAME", "TXT", "MX", "CAA", "SRV"].contains(&request.r#type.as_str()) {
            return Err(invalid("unsupported record type"));
        }
        let request_id = correlation(request.context)?;
        self.account().await?;
        let removed = {
            let _write = self.write.lock().await;
            self.remove(&name, &request.installation_id, |record| {
                record.kind == request.r#type
            })
            .await?
        };
        tracing::info!(%request_id, installation = %request.installation_id, kind = %request.r#type, removed, "Cloudflare record deletion requested");
        let records = self
            .owned_records(&request.installation_id, &request.host_label)
            .await?;
        Ok(Response::new(RecordList { records }))
    }

    async fn ensure_tunnel(
        &self,
        request: Request<TunnelRequest>,
    ) -> Result<Response<Tunnel>, Status> {
        self.features.require("tunnel")?;
        let request = request.into_inner();
        let installation = &request.installation_id;
        let tunnel_name = self.naming.resource(installation)?;
        let host = self.record_name(installation, &request.host_label)?;
        let service = origin_service(&request.service)?;
        let request_id = correlation(request.context)?;
        let account = self.account().await?;
        let _write = self.write.lock().await;
        let tunnel = match self.find_tunnel(&account, installation).await? {
            Some(tunnel) => tunnel,
            None => {
                let mut secret = vec![0; 32];
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret)
                    .map_err(|_| Status::internal("random source unavailable"))?;
                let created = self
                    .sdk
                    .request(&cfd_tunnel::create_tunnel::CreateTunnel {
                        account_identifier: &account,
                        params: cfd_tunnel::create_tunnel::Params {
                            name: &tunnel_name,
                            tunnel_secret: &secret,
                            config_src: &ConfigurationSrc::Cloudflare,
                            metadata: Some(self.naming.labels(installation)),
                        },
                    })
                    .await;
                match created {
                    Ok(tunnel)
                        if tunnel.name == tunnel_name
                            && self.owns_tunnel(&tunnel, installation) =>
                    {
                        tunnel
                    }
                    Ok(_) => {
                        return Err(Status::failed_precondition(
                            "Cloudflare receipt does not match the requested tunnel",
                        ));
                    }
                    Err(error) => self
                        .find_tunnel(&account, installation)
                        .await?
                        .ok_or(error)?,
                }
            }
        };
        let id = tunnel.id.to_string();
        let ingress = json!({"config": {"ingress": [
            {"hostname": host, "service": service},
            {"service": "http_status:404"},
        ]}});
        self.sdk
            .send::<Value>(
                Call::new(
                    Method::PUT,
                    format!("accounts/{account}/cfd_tunnel/{id}/configurations"),
                )
                .json(&ingress),
            )
            .await?;
        let route = Want {
            kind: "CNAME",
            content: tunnel_target(&tunnel),
            data: None,
            ttl: 1,
            priority: None,
            proxied: true,
        };
        self.upsert(&host, installation, &route).await?;
        let token: String = self
            .sdk
            .send(Call::get(format!(
                "accounts/{account}/cfd_tunnel/{id}/token"
            )))
            .await?;
        if token.is_empty() {
            return Err(Status::unavailable("Cloudflare returned no tunnel token"));
        }
        tracing::info!(%request_id, installation = %installation, tunnel = %id, "Cloudflare tunnel observed");
        Ok(Response::new(Tunnel {
            external_id: id,
            hostname: host,
            token,
        }))
    }

    async fn delete_tunnel(
        &self,
        request: Request<TunnelRequest>,
    ) -> Result<Response<TunnelRemoval>, Status> {
        self.features.require("tunnel")?;
        let request = request.into_inner();
        let installation = &request.installation_id;
        let host = self.record_name(installation, &request.host_label)?;
        let request_id = correlation(request.context)?;
        let account = self.account().await?;
        let _write = self.write.lock().await;
        let tunnel = self.find_tunnel(&account, installation).await?;
        let mut removed = self
            .remove(&host, installation, |record| {
                record.kind == "CNAME" && record.content.ends_with(".cfargotunnel.com")
            })
            .await?;
        if let Some(tunnel) = tunnel {
            let id = tunnel.id.to_string();
            let deleted = self
                .sdk
                .request(&cfd_tunnel::delete_tunnel::DeleteTunnel {
                    account_identifier: &account,
                    tunnel_id: &id,
                    params: cfd_tunnel::delete_tunnel::Params { cascade: true },
                })
                .await;
            if self.find_tunnel(&account, installation).await?.is_some() {
                return Err(deleted.err().unwrap_or_else(|| {
                    Status::unavailable("Cloudflare tunnel deletion requires reconciliation")
                }));
            }
            removed = true;
        }
        tracing::info!(%request_id, installation = %installation, removed, "Cloudflare tunnel deletion requested");
        Ok(Response::new(TunnelRemoval { removed }))
    }
}

#[cfg(test)]
pub(crate) mod tests;
