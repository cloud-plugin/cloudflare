use std::{
    collections::HashMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response as HttpResponse},
    routing::{get, patch, put},
};
use tokio::sync::Mutex;
use tonic::{Code, transport::Channel};
use url::Url;
use wire::dns::{dns_client::DnsClient, dns_server::DnsServer};

use super::*;
use crate::tests::{self as test, ID};

const ZONE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ACCOUNT: &str = "dddddddddddddddddddddddddddddddd";

pub(crate) fn ok(result: Value) -> Json<Value> {
    Json(json!({"success": true, "errors": [], "messages": [], "result": result}))
}

/// Records and tunnels of one fake Cloudflare account.
#[derive(Clone, Default)]
struct Fake {
    records: Arc<Mutex<Vec<Value>>>,
    tunnels: Arc<Mutex<Vec<Value>>>,
    ingress: Arc<Mutex<Option<Value>>>,
    writes: Arc<AtomicUsize>,
    deletes: Arc<AtomicUsize>,
    created: Arc<AtomicUsize>,
    /// Drops the receipt of the first tunnel creation.
    lose_receipt: bool,
    lookup_failure: Option<(usize, Failure)>,
    tunnel_failure: Option<(usize, Failure)>,
    fail_after_delete: bool,
    per_page_only: bool,
    suffix: Option<&'static str>,
    ignore_comment_filter: bool,
}

type Params = Query<HashMap<String, String>>;

#[derive(Clone, Copy)]
enum Failure {
    Http(StatusCode),
    Transport,
    MissingInfo,
    ApiErrors,
}

fn page_reply(
    found: &[Value],
    page: usize,
    failure: Option<(usize, Failure)>,
    per_page_only: bool,
) -> HttpResponse {
    let mut reply = ok(json!(
        found.iter().skip(page - 1).take(1).collect::<Vec<_>>()
    ));
    if let Some((_, failure)) = failure.filter(|(failed, _)| *failed == page) {
        match failure {
            Failure::Http(status) => {
                return (status, Json(json!({"success": false, "errors": []}))).into_response();
            }
            Failure::Transport => {
                let broken = futures_util::stream::once(async {
                    Err::<axum::body::Bytes, _>(std::io::Error::from(
                        std::io::ErrorKind::ConnectionReset,
                    ))
                });
                return axum::body::Body::from_stream(broken).into_response();
            }
            Failure::MissingInfo => return reply.into_response(),
            Failure::ApiErrors => reply.0["errors"] = json!([{"code": 1000, "message": "failed"}]),
        }
    }
    reply.0["result_info"] = json!({"page": page, "per_page": 1});
    if !per_page_only {
        reply.0["result_info"]["total_pages"] = json!(found.len());
    }
    reply.into_response()
}

async fn list_records(State(fake): State<Fake>, Query(query): Params) -> HttpResponse {
    let page: usize = query["page"].parse().unwrap();
    if !query.contains_key("name.exact") {
        assert_eq!(query["comment.exact"], test::naming().dns_comment(ID));
    }
    if fake.fail_after_delete && fake.deletes.load(Ordering::SeqCst) > 0 {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let records = fake.records.lock().await;
    let found: Vec<_> = records
        .iter()
        .filter(|record| {
            query
                .get("name.exact")
                .is_none_or(|name| record["name"] == **name)
        })
        .filter(|record| {
            fake.ignore_comment_filter
                || query
                    .get("comment.exact")
                    .is_none_or(|comment| record["comment"] == **comment)
        })
        .cloned()
        .collect();
    page_reply(&found, page, fake.lookup_failure, fake.per_page_only)
}

async fn create_record(State(fake): State<Fake>, Json(mut body): Json<Value>) -> Json<Value> {
    let count = fake.writes.fetch_add(1, Ordering::SeqCst);
    body["id"] = json!(format!("{:032x}", 0xc000 + count));
    fake.records.lock().await.push(body.clone());
    ok(body)
}

async fn update_record(
    State(fake): State<Fake>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    fake.writes.fetch_add(1, Ordering::SeqCst);
    let mut records = fake.records.lock().await;
    let Some(record) = records.iter_mut().find(|record| record["id"] == id) else {
        return (StatusCode::NOT_FOUND, Json(json!({"errors": []})));
    };
    for (key, value) in body.as_object().unwrap() {
        record[key] = value.clone();
    }
    (StatusCode::OK, ok(record.clone()))
}

async fn delete_record(State(fake): State<Fake>, Path(id): Path<String>) -> Json<Value> {
    fake.deletes.fetch_add(1, Ordering::SeqCst);
    fake.records
        .lock()
        .await
        .retain(|record| record["id"] != id);
    ok(json!({"id": id}))
}

async fn list_tunnels(State(fake): State<Fake>, Query(query): Params) -> HttpResponse {
    let tunnels = fake.tunnels.lock().await;
    let found: Vec<_> = tunnels
        .iter()
        .filter(|tunnel| {
            query
                .get("name")
                .is_none_or(|name| tunnel["name"] == **name)
        })
        .cloned()
        .collect();
    page_reply(
        &found,
        query["page"].parse().unwrap(),
        fake.tunnel_failure,
        fake.per_page_only,
    )
}

fn tunnel(name: &str, metadata: Value, count: usize) -> Value {
    json!({
        "id": format!("00000000-0000-4000-8000-{count:012x}"), "name": name,
        "created_at": "2026-01-01T00:00:00Z", "deleted_at": null,
        "connections": [], "metadata": metadata,
    })
}

async fn create_tunnel(State(fake): State<Fake>, Json(body): Json<Value>) -> impl IntoResponse {
    assert_eq!(body["config_src"], "cloudflare");
    assert!(body["tunnel_secret"].as_str().unwrap().len() >= 44);
    let count = fake.created.fetch_add(1, Ordering::SeqCst);
    let created = tunnel(
        body["name"].as_str().unwrap(),
        body["metadata"].clone(),
        count,
    );
    fake.tunnels.lock().await.push(created.clone());
    if fake.lose_receipt && count == 0 {
        return (StatusCode::BAD_GATEWAY, Json(json!({"errors": []})));
    }
    (StatusCode::OK, ok(created))
}

async fn delete_tunnel(
    State(fake): State<Fake>,
    Path(id): Path<String>,
    Query(query): Params,
) -> Json<Value> {
    assert_eq!(query.get("cascade").map(String::as_str), Some("true"));
    fake.deletes.fetch_add(1, Ordering::SeqCst);
    let mut tunnels = fake.tunnels.lock().await;
    let index = tunnels
        .iter()
        .position(|tunnel| tunnel["id"] == id)
        .unwrap();
    ok(tunnels.remove(index))
}

pub(crate) fn zone() -> Value {
    json!({
        "id": ZONE, "name": "fixture.invalid", "account": {"id": ACCOUNT, "name": "fixture"},
        "activated_on": "2026-01-01T00:00:00Z", "created_on": "2026-01-01T00:00:00Z",
        "modified_on": "2026-01-01T00:00:00Z", "development_mode": 0,
        "meta": {"custom_certificate_quota": 0, "page_rule_quota": 3, "phishing_detected": false},
        "name_servers": [], "owner": {"type": "user"}, "paused": false, "permissions": [],
        "status": "active", "type": "full",
    })
}

async fn start(fake: &Fake, features: &[&str]) -> (DnsClient<Channel>, impl Drop) {
    start_with_prefix(fake, features, "spitzli-").await
}

async fn start_with_prefix(
    fake: &Fake,
    features: &[&str],
    prefix: &str,
) -> (DnsClient<Channel>, impl Drop) {
    let zone_root = format!("/client/v4/zones/{ZONE}");
    let tunnels = format!("/client/v4/accounts/{ACCOUNT}/cfd_tunnel");
    let router = Router::new()
        .route(&zone_root, get(|| async { ok(zone()) }))
        .route(
            &format!("{zone_root}/dns_records"),
            get(list_records).post(create_record),
        )
        .route(
            &format!("{zone_root}/dns_records/{{id}}"),
            patch(update_record).delete(delete_record),
        )
        .route(&tunnels, get(list_tunnels).post(create_tunnel))
        .route(
            &format!("{tunnels}/{{id}}"),
            axum::routing::delete(delete_tunnel),
        )
        .route(
            &format!("{tunnels}/{{id}}/configurations"),
            put(
                |State(fake): State<Fake>, Json(body): Json<Value>| async move {
                    *fake.ingress.lock().await = Some(body);
                    ok(json!({}))
                },
            ),
        )
        .route(
            &format!("{tunnels}/{{id}}/token"),
            get(|| async { ok(json!("eyJhIjoiZml4dHVyZSJ9")) }),
        )
        .with_state(fake.clone());
    let (vendor, vendor_task) = test::serve(router).await;
    let mut provider = provider(&vendor, features);
    if let Some(suffix) = fake.suffix {
        provider.suffix = suffix.into();
    }
    Arc::make_mut(&mut provider.naming).prefix = prefix.into();
    let (channel, _, stop) =
        test::native(move |server| server.add_service(DnsServer::new(provider))).await;
    struct Stop(
        Option<tokio::sync::oneshot::Sender<()>>,
        tokio::task::JoinHandle<std::io::Result<()>>,
    );
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.take().unwrap().send(());
            self.1.abort();
        }
    }
    (DnsClient::new(channel), Stop(Some(stop), vendor_task))
}

fn provider(vendor: &Url, features: &[&str]) -> Cloudflare {
    Cloudflare {
        sdk: Sdk::fixture(vendor, None),
        naming: Arc::new(test::naming()),
        features: Arc::new(Features(
            features.iter().map(|name| name.to_string()).collect(),
        )),
        zone: ZONE.into(),
        suffix: "fixture.invalid".into(),
        write: Default::default(),
    }
}

fn address(label: &str, ipv6: &str, proxied: bool) -> tonic::Request<AddressRequest> {
    test::request(AddressRequest {
        installation_id: ID.into(),
        public_ipv4: "192.0.2.18".into(),
        context: test::context(),
        host_label: label.into(),
        public_ipv6: ipv6.into(),
        proxied,
    })
}

fn address_ref(label: &str) -> tonic::Request<AddressRef> {
    test::request(AddressRef {
        installation_id: ID.into(),
        context: test::context(),
        host_label: label.into(),
    })
}

fn record(name: &str, kind: &str, content: &str) -> RecordRequest {
    RecordRequest {
        installation_id: ID.into(),
        context: test::context(),
        name: name.into(),
        r#type: kind.into(),
        content: content.into(),
        host_label: "lch-cloud".into(),
        ..Default::default()
    }
}

fn tunnel_request() -> tonic::Request<TunnelRequest> {
    test::request(TunnelRequest {
        installation_id: ID.into(),
        context: test::context(),
        host_label: "lch-cloud".into(),
        service: "http://localhost:80".into(),
    })
}

#[tokio::test]
async fn native_dns_rejects_foreign_records_and_replays_its_own_create() {
    let fake = Fake::default();
    let name = format!("spitzli-{ID}.fixture.invalid");
    fake.records.lock().await.push(json!({
        "id": "b".repeat(32), "name": name, "type": "A", "content": "192.0.2.1", "comment": "unrelated",
    }));
    let (mut rpc, _stop) = start(&fake, &["address"]).await;
    assert_eq!(
        rpc.ensure_address(address("", "", false))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(fake.writes.load(Ordering::SeqCst), 0);
    fake.records.lock().await.clear();
    let mut another = rpc.clone();
    let (first, retry) = tokio::join!(
        rpc.ensure_address(address("", "", false)),
        another.ensure_address(address("", "", false))
    );
    let first = first.unwrap().into_inner();
    assert_eq!(first, retry.unwrap().into_inner());
    assert_eq!(first.hostname, name);
    assert_eq!(fake.writes.load(Ordering::SeqCst), 1);
    assert_eq!(
        fake.records.lock().await[0]["comment"],
        test::naming().dns_comment(ID)
    );
}

#[tokio::test]
async fn invalid_host_cannot_mask_account_failures() {
    for (status, expected) in [
        (StatusCode::FORBIDDEN, Code::PermissionDenied),
        (StatusCode::BAD_GATEWAY, Code::Unavailable),
    ] {
        let (vendor, task) = test::serve(Router::new().route(
            &format!("/client/v4/zones/{ZONE}"),
            get(move || async move { (status, Json(json!({"success": false, "errors": []}))) }),
        ))
        .await;
        let dns = provider(&vendor, &["address"]);
        assert_eq!(
            dns.delete_address(address_ref("spitzli-test"))
                .await
                .unwrap_err()
                .code(),
            expected
        );
        task.abort();
        let _ = task.await;
        assert_eq!(
            dns.delete_address(address_ref("spitzli-test"))
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable
        );
    }
}

#[tokio::test]
async fn native_dns_deletes_only_its_own_record() {
    let fake = Fake::default();
    fake.records.lock().await.push(json!({
        "id": "b".repeat(32), "name": "lch-cloud.fixture.invalid", "type": "A",
        "content": "192.0.2.1", "comment": "unrelated",
    }));
    let (mut rpc, _stop) = start(&fake, &["address"]).await;
    for label in ["spitzli-test", "x", "Lch"] {
        assert_eq!(
            rpc.ensure_address(address(label, "", false))
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert!(
            !rpc.delete_address(address_ref(label))
                .await
                .unwrap()
                .into_inner()
                .removed
        );
    }
    let mut invalid_id = address_ref("spitzli-test");
    invalid_id.get_mut().installation_id.clear();
    let mut missing_context = address_ref("spitzli-test");
    missing_context.get_mut().context = None;
    for invalid in [invalid_id, missing_context] {
        assert_eq!(
            rpc.delete_address(invalid).await.unwrap_err().code(),
            Code::InvalidArgument
        );
    }
    assert!(
        !rpc.delete_address(address_ref("lch-cloud"))
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert_eq!(fake.deletes.load(Ordering::SeqCst), 0);
    fake.records.lock().await[0]["comment"] = json!(test::naming().dns_comment(ID));
    assert!(
        rpc.delete_address(address_ref("lch-cloud"))
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert!(
        !rpc.delete_address(address_ref("lch-cloud"))
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert_eq!(fake.deletes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn disabled_features_fail_before_any_upstream_write() {
    let fake = Fake::default();
    let (mut rpc, _stop) = start(&fake, &["address"]).await;
    let inspect = rpc
        .inspect(test::request(InspectRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert!(inspect.reachable);
    assert_eq!(inspect.features, ["address"]);
    let refused = [
        rpc.ensure_address(address("", "", true)).await.unwrap_err(),
        rpc.ensure_record(test::request(record("mail", "TXT", "v=spf1 -all")))
            .await
            .unwrap_err(),
        rpc.list_records(address_ref("lch-cloud"))
            .await
            .unwrap_err(),
        rpc.ensure_tunnel(tunnel_request()).await.unwrap_err(),
        rpc.delete_tunnel(tunnel_request()).await.unwrap_err(),
    ];
    for status in refused {
        assert_eq!(status.code(), Code::FailedPrecondition);
        assert!(status.message().starts_with("feature "));
    }
    let (mut none, _stop) = start(&fake, &[]).await;
    assert_eq!(
        none.ensure_address(address("", "", false))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(fake.writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn address_reconciles_ipv6_and_proxy() {
    let fake = Fake::default();
    let (mut rpc, _stop) = start(&fake, &["address", "proxy"]).await;
    let both = rpc
        .ensure_address(address("lch-cloud", "2001:db8::18", true))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (both.public_ipv6.as_str(), both.proxied),
        ("2001:db8::18", true)
    );
    {
        let records = fake.records.lock().await;
        let kinds: Vec<_> = records
            .iter()
            .map(|record| record["type"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["A", "AAAA"]);
        assert!(
            records
                .iter()
                .all(|record| record["proxied"] == true && record["ttl"] == 1)
        );
    }
    for bad in ["fd00::1", "::1", "::ffff:192.0.2.1", "192.0.2.1"] {
        assert_eq!(
            rpc.ensure_address(address("lch-cloud", bad, false))
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
    }
    // Dropping IPv6 removes the stale AAAA record.
    let only = rpc
        .ensure_address(address("lch-cloud", "", false))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((only.public_ipv6.as_str(), only.proxied), ("", false));
    assert_eq!(fake.records.lock().await.len(), 1);
    assert!(
        rpc.delete_address(address_ref("lch-cloud"))
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert!(fake.records.lock().await.is_empty());
}

#[tokio::test]
async fn records_stay_owned_and_below_the_address() {
    let fake = Fake::default();
    let comment = test::naming().dns_comment(ID);
    fake.records.lock().await.extend([
        json!({"id": "b".repeat(32), "name": "mail.lch-cloud.fixture.invalid", "type": "A",
               "content": "192.0.2.1", "comment": "unrelated"}),
        // Our comment, but outside the address: not listed.
        json!({"id": "e".repeat(32), "name": "other.fixture.invalid", "type": "TXT",
               "content": "x", "comment": comment}),
    ]);
    let (mut rpc, _stop) = start(&fake, &["address", "records", "proxy"]).await;
    let txt = rpc
        .ensure_record(test::request(record(
            "_acme-challenge",
            "TXT",
            "token-value",
        )))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(txt.name, "_acme-challenge.lch-cloud.fixture.invalid");
    let mut mx = record("", "MX", "mx.example.net.");
    mx.priority = 10;
    let mx = rpc
        .ensure_record(test::request(mx))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((mx.content.as_str(), mx.priority), ("mx.example.net", 10));
    assert_eq!(
        rpc.ensure_record(test::request(record("mail", "TXT", "v=spf1 -all")))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    let mut proxied_txt = record("www", "TXT", "x");
    proxied_txt.proxied = true;
    for bad in [
        record("../x", "TXT", "x"),
        record("A", "TXT", "x"),
        record("www", "NS", "ns.example.net"),
        record("www", "TXT", "line\nbreak"),
        record("www", "A", "10.0.0.1"),
        proxied_txt,
    ] {
        assert_eq!(
            rpc.ensure_record(test::request(bad))
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
    }
    let listed = rpc
        .list_records(address_ref("lch-cloud"))
        .await
        .unwrap()
        .into_inner()
        .records;
    assert_eq!(listed.len(), 2);
    let remaining = rpc
        .delete_record(test::request(record("_acme-challenge", "TXT", "")))
        .await
        .unwrap()
        .into_inner()
        .records;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].r#type, "MX");
    assert_eq!(fake.records.lock().await.len(), 3);
}

#[tokio::test]
async fn tunnel_is_created_replayed_and_deleted_with_its_route() {
    let fake = Fake {
        lose_receipt: true,
        ..Default::default()
    };
    let (mut rpc, _stop) = start(&fake, &["address", "tunnel"]).await;
    let first = rpc
        .ensure_tunnel(tunnel_request())
        .await
        .unwrap()
        .into_inner();
    let again = rpc
        .ensure_tunnel(tunnel_request())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first, again);
    assert_eq!(fake.created.load(Ordering::SeqCst), 1);
    assert_eq!(first.hostname, "lch-cloud.fixture.invalid");
    assert!(!first.token.is_empty());
    let tunnel = fake.tunnels.lock().await[0].clone();
    assert_eq!(tunnel["name"], format!("spitzli-{ID}"));
    assert_eq!(tunnel["metadata"], test::naming().labels(ID));
    let ingress = fake.ingress.lock().await.clone().unwrap();
    assert_eq!(
        ingress["config"]["ingress"][0]["hostname"],
        "lch-cloud.fixture.invalid"
    );
    assert_eq!(
        ingress["config"]["ingress"][1]["service"],
        "http_status:404"
    );
    {
        let records = fake.records.lock().await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["type"], "CNAME");
        assert_eq!(
            records[0]["content"],
            format!("{}.cfargotunnel.com", first.external_id)
        );
        assert_eq!(records[0]["proxied"], true);
    }
    // The CNAME blocks address records at the same name.
    let mut address_rpc = rpc.clone();
    assert_eq!(
        address_rpc
            .ensure_address(address("lch-cloud", "", false))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert!(
        rpc.delete_tunnel(tunnel_request())
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert!(fake.tunnels.lock().await.is_empty());
    assert!(fake.records.lock().await.is_empty());
    assert!(
        !rpc.delete_tunnel(tunnel_request())
            .await
            .unwrap()
            .into_inner()
            .removed
    );
}

#[tokio::test]
async fn foreign_tunnels_are_never_reused_or_deleted() {
    let fake = Fake::default();
    let foreign = json!({"spitzli.cloud/owner": "core-staging", "spitzli.cloud/instance": ID});
    fake.tunnels
        .lock()
        .await
        .push(tunnel(&format!("spitzli-{ID}"), foreign, 9));
    let (mut rpc, _stop) = start(&fake, &["tunnel"]).await;
    assert_eq!(
        rpc.ensure_tunnel(tunnel_request())
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert!(
        !rpc.delete_tunnel(tunnel_request())
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    let mut bad = tunnel_request();
    bad.get_mut().service = "http://user:pw@localhost/path".into();
    assert_eq!(
        rpc.ensure_tunnel(bad).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    assert_eq!(fake.tunnels.lock().await.len(), 1);
    assert_eq!(
        fake.created.load(Ordering::SeqCst) + fake.deletes.load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn changed_prefix_deletes_only_owned_addresses_across_pages() {
    let fake = Fake {
        ignore_comment_filter: true,
        ..Default::default()
    };
    let (mut original, _old) = start(&fake, &["address", "records"]).await;
    original
        .ensure_address(address("lch-cloud", "2001:db8::1", false))
        .await
        .unwrap();
    original
        .ensure_record(test::request(record("mail", "TXT", "keep")))
        .await
        .unwrap();
    let foreign = json!({"id":"b".repeat(32), "name":"lch-cloud.fixture.invalid", "type":"A", "comment":"other"});
    fake.records.lock().await.insert(0, foreign.clone());
    let (mut rpc, _stop) = start_with_prefix(&fake, &["address", "records"], "lch-").await;
    assert_eq!(
        rpc.ensure_address(address("lch-cloud", "", false))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    for expected in [true, false] {
        assert_eq!(
            rpc.delete_address(address_ref("lch-cloud"))
                .await
                .unwrap()
                .into_inner()
                .removed,
            expected
        );
    }
    assert_eq!(fake.deletes.load(Ordering::SeqCst), 2);
    let records = rpc
        .list_records(address_ref("lch-cloud"))
        .await
        .unwrap()
        .into_inner()
        .records;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].r#type, "TXT");
    let txt = || test::request(record("mail", "TXT", ""));
    assert_eq!(
        rpc.ensure_record(txt()).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    assert!(
        rpc.delete_record(txt())
            .await
            .unwrap()
            .into_inner()
            .records
            .is_empty()
    );
    assert_eq!(*fake.records.lock().await, [foreign]);
}

#[tokio::test]
async fn failed_owner_lookup_blocks_deletion_before_writes() {
    for (failure, expected) in failures() {
        let fake = Fake {
            lookup_failure: Some((2, failure)),
            ..Default::default()
        };
        for (i, kind) in ["A", "AAAA"].into_iter().enumerate() {
            fake.records.lock().await.push(json!({"id":format!("{i:032x}"),"name":"spitzli-shop.fixture.invalid","type":kind,"comment":test::naming().dns_comment(ID)}));
        }
        let (mut rpc, _stop) = start(&fake, &["address"]).await;
        assert_eq!(
            rpc.delete_address(address_ref("spitzli-shop"))
                .await
                .unwrap_err()
                .code(),
            expected
        );
        assert_eq!(fake.deletes.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn changed_prefix_finds_owned_tunnel_and_route_by_markers() {
    let fake = Fake::default();
    let (mut original, _old) = start(&fake, &["tunnel"]).await;
    original.ensure_tunnel(tunnel_request()).await.unwrap();
    let foreign = tunnel(&format!("lch-{ID}"), json!({}), 123);
    fake.tunnels.lock().await.push(foreign.clone());
    let (mut rpc, _stop) = start_with_prefix(&fake, &["tunnel"], "lch-").await;
    assert_eq!(
        rpc.ensure_tunnel(tunnel_request())
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    for expected in [true, false] {
        assert_eq!(
            rpc.delete_tunnel(tunnel_request())
                .await
                .unwrap()
                .into_inner()
                .removed,
            expected
        );
    }
    assert!(fake.records.lock().await.is_empty());
    assert_eq!(*fake.tunnels.lock().await, [foreign]);
}

fn failures() -> [(Failure, Code); 6] {
    [
        (Failure::Http(StatusCode::FORBIDDEN), Code::PermissionDenied),
        (
            Failure::Http(StatusCode::TOO_MANY_REQUESTS),
            Code::Unavailable,
        ),
        (Failure::Http(StatusCode::BAD_GATEWAY), Code::Unavailable),
        (Failure::Transport, Code::Unavailable),
        (Failure::MissingInfo, Code::Unavailable),
        (Failure::ApiErrors, Code::Unavailable),
    ]
}

#[test]
fn pagination_requires_evidence_of_completion_at_limit() {
    assert!(last_page(Some(&json!({"total_pages": MAX_PAGES})), MAX_PAGES, 1).unwrap());
    assert_eq!(
        last_page(Some(&json!({"per_page": 1})), MAX_PAGES, 1)
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    assert_eq!(
        last_page(Some(&json!({})), 1, 0).unwrap_err().code(),
        Code::Unavailable
    );
}

#[tokio::test]
async fn valid_label_with_new_suffix_ignores_foreign_records_at_both_names() {
    let fake = Fake {
        ignore_comment_filter: true,
        per_page_only: true,
        ..Default::default()
    };
    let (mut original, _old) = start(&fake, &["address"]).await;
    original
        .ensure_address(address("lch-cloud", "", false))
        .await
        .unwrap();
    let foreign = json!({"id":"b".repeat(32), "name":"lch-cloud.fixture.invalid", "type":"A", "comment":test::naming().dns_comment("another-instance")});
    let current = json!({"id":"d".repeat(32), "name":"lch-cloud.new.fixture.invalid", "type":"AAAA", "comment":"foreign"});
    fake.records
        .lock()
        .await
        .extend([foreign.clone(), current.clone()]);
    let changed = Fake {
        suffix: Some("new.fixture.invalid"),
        ..fake.clone()
    };
    let (mut rpc, _stop) = start(&changed, &["address"]).await;
    assert!(
        rpc.delete_address(address_ref("lch-cloud"))
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert_eq!(*fake.records.lock().await, [foreign, current]);
}

#[tokio::test]
async fn valid_label_finds_all_owned_tunnels_and_old_route_on_later_pages() {
    let fake = Fake {
        per_page_only: true,
        ignore_comment_filter: true,
        ..Default::default()
    };
    let (mut original, _old) = start(&fake, &["tunnel"]).await;
    original.ensure_tunnel(tunnel_request()).await.unwrap();
    let foreign = tunnel(
        &format!("new-{ID}"),
        test::naming().labels("another-instance"),
        9,
    );
    fake.tunnels.lock().await.insert(0, foreign.clone());
    fake.tunnels
        .lock()
        .await
        .push(tunnel("older", test::naming().labels(ID), 10));
    let route = json!({"id":"b".repeat(32),"name":"lch-cloud.fixture.invalid","type":"CNAME","content":"other.cfargotunnel.com","comment":test::naming().dns_comment("another-instance")});
    fake.records.lock().await.push(route.clone());
    let changed = Fake {
        suffix: Some("new.fixture.invalid"),
        ..fake.clone()
    };
    let (mut rpc, _stop) = start_with_prefix(&changed, &["tunnel"], "new-").await;
    assert!(
        rpc.delete_tunnel(tunnel_request())
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert_eq!(*fake.tunnels.lock().await, [foreign]);
    assert_eq!(*fake.records.lock().await, [route]);
}

#[tokio::test]
async fn failed_tunnel_or_route_lookup_blocks_deletion_before_writes() {
    for (failure, expected) in failures() {
        for tunnels in [true, false] {
            let fake = Fake {
                tunnel_failure: tunnels.then_some((2, failure)),
                lookup_failure: (!tunnels).then_some((1, failure)),
                ..Default::default()
            };
            fake.tunnels.lock().await.extend([
                tunnel("old", test::naming().labels(ID), 1),
                tunnel("foreign", json!({}), 2),
            ]);
            fake.records.lock().await.push(json!({"id":"a".repeat(32),"name":"old.fixture.invalid","type":"CNAME","content":"old.cfargotunnel.com","comment":test::naming().dns_comment(ID)}));
            let (mut rpc, _stop) = start(&fake, &["tunnel"]).await;
            assert_eq!(
                rpc.delete_tunnel(tunnel_request())
                    .await
                    .unwrap_err()
                    .code(),
                expected
            );
            assert_eq!(fake.deletes.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn failed_control_listing_cannot_confirm_address_deletion() {
    let fake = Fake {
        fail_after_delete: true,
        ..Default::default()
    };
    let (mut rpc, _stop) = start(&fake, &["address"]).await;
    rpc.ensure_address(address("lch-cloud", "", false))
        .await
        .unwrap();
    assert_eq!(
        rpc.delete_address(address_ref("lch-cloud"))
            .await
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    assert_eq!(fake.deletes.load(Ordering::SeqCst), 1);
}

fn live_document() -> Value {
    json!({"revision":0,"zone":ZONE,"suffix":"fixture.invalid","features":["address"],"token":null})
}

fn publish(path: &std::path::Path, document: &Value) {
    use std::io::Write;
    let mut pending = tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
    pending
        .write_all(&serde_json::to_vec(document).unwrap())
        .unwrap();
    pending.persist(path).unwrap();
}

#[tokio::test]
async fn live_settings_rotate_on_rpc_and_status_with_deployment_fallback() {
    const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let router = Router::new().route(
        "/client/v4/zones/{id}",
        get(
            |Path(id): Path<String>, headers: axum::http::HeaderMap| async move {
                let auth = headers["authorization"].to_str().unwrap();
                if !matches!(
                    (id.as_str(), auth),
                    (ZONE, "Bearer deployment-fixture") | (OTHER, "Bearer rotated-fixture")
                ) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let mut result = zone();
                result["id"] = json!(id);
                if id == OTHER {
                    result["name"] = json!("second.invalid");
                }
                ok(result).into_response()
            },
        ),
    );
    let (vendor, task) = test::serve(router).await;
    let dir = tempfile::tempdir().unwrap();
    let credential = dir.path().join("credential");
    std::fs::write(&credential, "deployment-fixture").unwrap();
    let mut base = provider(&vendor, &["records"]);
    base.sdk.token = Token::File(TokenFile::open(&credential).unwrap());
    let path = dir.path().join("runtime.json");
    let provider = LiveDns::new(base, Some(&path)).unwrap();
    let probe = provider.clone();
    let (channel, _, stop) =
        test::native(move |server| server.add_service(DnsServer::new(provider))).await;
    let mut client = DnsClient::new(channel);
    assert!(!probe.reachable().await);
    assert_eq!(
        client
            .inspect(test::request(InspectRequest::default()))
            .await
            .unwrap_err()
            .code(),
        Code::Unavailable
    );

    publish(&path, &live_document());
    assert!(probe.reachable().await);
    let status = client
        .inspect(test::request(InspectRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert!(status.reachable);
    assert_eq!(status.features, ["address"]);
    let mut next = json!({"revision":1,"zone":OTHER,"suffix":"sub.second.invalid","features":["address","proxy"],"token":"rotated-fixture"});
    publish(&path, &next);
    let status = client
        .inspect(test::request(InspectRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert!(status.reachable);
    assert_eq!(status.features, ["address", "proxy"]);
    assert!(probe.reachable().await);

    next["suffix"] = json!("not-second.invalid");
    publish(&path, &next);
    assert!(!probe.reachable().await);
    next["suffix"] = json!("second.invalid");
    next["token"] = Value::Null;
    publish(&path, &next);
    assert!(!probe.reachable().await);
    publish(&path, &live_document());
    assert!(probe.reachable().await);
    let _ = stop.send(());
    task.abort();
}

#[tokio::test]
async fn malformed_or_unsafe_live_config_fails_closed_without_echoing_input() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let fake = Url::parse("http://127.0.0.1:1/").unwrap();
    let provider = LiveDns::new(provider(&fake, &[]), Some(&path)).unwrap();
    let reject = || async {
        let error = provider
            .inspect(test::request(InspectRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        assert_eq!(error.message(), "Cloudflare live settings unavailable");
        assert!(!probe_message_is_sensitive(&error));
    };
    fn probe_message_is_sensitive(error: &Status) -> bool {
        format!("{error:?}").contains("secret-fixture")
    }
    for (field, bad) in [
        ("suffix", json!("bad..test")),
        ("zone", json!("bad")),
        ("revision", json!(-1)),
        ("revision", json!(9_007_199_254_740_992u64)),
        ("token", json!("")),
        ("token", json!("secret-fixture\n")),
        ("token", json!("x".repeat(4097))),
        ("features", json!(["address", "address"])),
        ("features", json!(["records"])),
        ("features", json!(["address", "secret-fixture"])),
        ("token_file", json!("/secret-fixture")),
        ("naming", json!({})),
    ] {
        let mut doc = live_document();
        doc[field] = bad;
        publish(&path, &doc);
        reject().await;
    }
    let mut doc = live_document();
    doc.as_object_mut().unwrap().remove("token");
    publish(&path, &doc);
    reject().await;
    publish(&path, &live_document());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    reject().await;
    let other = dir.path().join("other");
    publish(&other, &live_document());
    std::fs::remove_file(&path).unwrap();
    symlink(other, &path).unwrap();
    reject().await;
}
