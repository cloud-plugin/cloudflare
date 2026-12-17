use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, put},
};
use tokio::sync::Mutex;
use tonic::{Code, transport::Channel};
use wire::bucket::{buckets_client::BucketsClient, buckets_server::BucketsServer};

use super::*;
use crate::{
    cloudflare::tests::ok,
    tests::{self as test, ID},
};

const ACCOUNT: &str = "dddddddddddddddddddddddddddddddd";
const OTHER: &str = "0e1b6a3c-0000-4000-8000-000000000000";

/// Buckets and account tokens of one fake Cloudflare account. `ns` is the
/// jurisdiction namespace a bucket lives in; `jurisdiction` is what R2 reports.
#[derive(Clone, Default)]
struct Fake {
    buckets: Arc<Mutex<Vec<Value>>>,
    tokens: Arc<Mutex<Vec<Value>>>,
    lifecycle: Arc<Mutex<Option<Value>>>,
    cors: Arc<Mutex<Option<Value>>>,
    creates: Arc<AtomicUsize>,
}

type Params = Query<std::collections::HashMap<String, String>>;

/// Every bucket request carries the EU jurisdiction.
fn eu(headers: &HeaderMap) -> &str {
    let value = headers
        .get("cf-r2-jurisdiction")
        .and_then(|value| value.to_str().ok());
    assert_eq!(value, Some("eu"), "bucket request without EU jurisdiction");
    "eu"
}

fn missing() -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"errors": [{"code": 10006, "message": "missing"}]})),
    )
}

async fn list_buckets(
    State(fake): State<Fake>,
    headers: HeaderMap,
    Query(query): Params,
) -> Json<Value> {
    let ns = eu(&headers);
    let contains = query.get("name_contains").cloned().unwrap_or_default();
    let buckets: Vec<_> = fake
        .buckets
        .lock()
        .await
        .iter()
        .filter(|bucket| bucket["ns"] == ns && bucket["name"].as_str().unwrap().contains(&contains))
        .cloned()
        .collect();
    ok(json!({ "buckets": buckets }))
}

async fn create_bucket(
    State(fake): State<Fake>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    let ns = eu(&headers);
    assert_eq!(body["locationHint"], "weur");
    fake.creates.fetch_add(1, Ordering::SeqCst);
    let bucket = json!({"name": body["name"], "ns": ns, "jurisdiction": ns, "location": "WEUR", "objects": 0});
    fake.buckets.lock().await.push(bucket.clone());
    ok(bucket)
}

async fn get_bucket(
    State(fake): State<Fake>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let ns = eu(&headers);
    let buckets = fake.buckets.lock().await;
    match buckets
        .iter()
        .find(|bucket| bucket["name"] == name && bucket["ns"] == ns)
    {
        Some(bucket) => (StatusCode::OK, ok(bucket.clone())),
        None => missing(),
    }
}

async fn delete_bucket(
    State(fake): State<Fake>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let ns = eu(&headers);
    let mut buckets = fake.buckets.lock().await;
    let Some(index) = buckets
        .iter()
        .position(|bucket| bucket["name"] == name && bucket["ns"] == ns)
    else {
        return missing();
    };
    if buckets[index]["objects"] != 0 {
        return (
            StatusCode::CONFLICT,
            Json(json!({"errors": [{"code": 10008, "message": "not empty"}]})),
        );
    }
    buckets.remove(index);
    (StatusCode::OK, ok(json!({})))
}

async fn list_tokens(State(fake): State<Fake>, Query(query): Params) -> Json<Value> {
    let page: usize = query["page"].parse().unwrap();
    let tokens = fake.tokens.lock().await;
    ok(json!(
        tokens
            .iter()
            .skip((page - 1) * 50)
            .take(50)
            .cloned()
            .collect::<Vec<_>>()
    ))
}

async fn create_token(State(fake): State<Fake>, Json(body): Json<Value>) -> Json<Value> {
    let count = fake.creates.fetch_add(1, Ordering::SeqCst);
    let id = format!("{:032x}", 0x7000 + count);
    let token =
        json!({"id": id, "name": body["name"], "policies": body["policies"], "status": "active"});
    fake.tokens.lock().await.push(token.clone());
    let mut receipt = token;
    receipt["value"] = json!(format!("fixture-token-value-{count}"));
    ok(receipt)
}

async fn delete_token(State(fake): State<Fake>, Path(id): Path<String>) -> Json<Value> {
    fake.tokens.lock().await.retain(|token| token["id"] != id);
    ok(json!({"id": id}))
}

async fn start(fake: &Fake, features: &[&str]) -> (BucketsClient<Channel>, impl Drop) {
    let root = format!("/client/v4/accounts/{ACCOUNT}");
    let router = Router::new()
        .route(
            &format!("{root}/r2/buckets"),
            get(list_buckets).post(create_bucket),
        )
        .route(
            &format!("{root}/r2/buckets/{{name}}"),
            get(get_bucket).delete(delete_bucket),
        )
        .route(
            &format!("{root}/r2/buckets/{{name}}/lifecycle"),
            put(
                |State(fake): State<Fake>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    eu(&headers);
                    *fake.lifecycle.lock().await = Some(body);
                    ok(json!({}))
                },
            ),
        )
        .route(
            &format!("{root}/r2/buckets/{{name}}/cors"),
            put(
                |State(fake): State<Fake>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    eu(&headers);
                    *fake.cors.lock().await = Some(body);
                    ok(json!({}))
                },
            )
            .delete(|State(fake): State<Fake>, headers: HeaderMap| async move {
                eu(&headers);
                *fake.cors.lock().await = None;
                ok(json!({}))
            }),
        )
        .route(
            &format!("{root}/tokens"),
            get(list_tokens).post(create_token),
        )
        .route(&format!("{root}/tokens/{{id}}"), delete(delete_token))
        .with_state(fake.clone());
    let (vendor, vendor_task) = test::serve(router).await;
    let provider = R2 {
        r2: Sdk::fixture(&vendor, Some(JURISDICTION)),
        tokens: Sdk::fixture(&vendor, None),
        naming: Arc::new(test::naming()),
        features: Arc::new(Features(
            features.iter().map(|name| name.to_string()).collect(),
        )),
        account: ACCOUNT.into(),
        write: Default::default(),
    };
    let (channel, _, stop) =
        test::native(move |server| server.add_service(BucketsServer::new(provider))).await;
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
    (BucketsClient::new(channel), Stop(Some(stop), vendor_task))
}

fn bucket(name: &str) -> tonic::Request<BucketRequest> {
    test::request(BucketRequest {
        installation_id: ID.into(),
        context: test::context(),
        name: name.into(),
    })
}

fn credential(name: &str, read_only: bool) -> tonic::Request<CredentialRequest> {
    test::request(CredentialRequest {
        installation_id: ID.into(),
        context: test::context(),
        name: name.into(),
        read_only,
    })
}

fn ours(name: &str) -> String {
    format!("spitzli-{ID}-{name}")
}

#[tokio::test]
async fn buckets_are_created_in_the_eu_and_listed_by_owned_name() {
    let fake = Fake::default();
    fake.buckets.lock().await.extend([
        json!({"name": format!("spitzli-{OTHER}-media"), "ns": "eu", "jurisdiction": "eu", "objects": 0}),
        json!({"name": "unrelated", "ns": "eu", "jurisdiction": "eu", "objects": 0}),
        // Same name outside the EU namespace: invisible and untouched.
        json!({"name": ours("media"), "ns": "default", "jurisdiction": "default", "objects": 1}),
    ]);
    let (mut rpc, _stop) = start(&fake, &["buckets"]).await;
    let inspect = rpc
        .inspect(test::request(InspectRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (inspect.reachable, inspect.features),
        (true, vec!["buckets".to_owned()])
    );
    let created = rpc
        .ensure_bucket(bucket("media"))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        created,
        rpc.ensure_bucket(bucket("media"))
            .await
            .unwrap()
            .into_inner()
    );
    assert_eq!(fake.creates.load(Ordering::SeqCst), 1);
    assert_eq!(created.bucket, ours("media"));
    assert_eq!(created.location, "eu");
    assert_eq!(
        created.endpoint,
        format!("https://{ACCOUNT}.eu.r2.cloudflarestorage.com")
    );
    for bad in ["Media", "../x", "-x", &"x".repeat(20)] {
        assert_eq!(
            rpc.ensure_bucket(bucket(bad)).await.unwrap_err().code(),
            Code::InvalidArgument
        );
    }
    let listed = rpc
        .list_buckets(bucket(""))
        .await
        .unwrap()
        .into_inner()
        .buckets;
    assert_eq!(listed, [created]);
}

#[tokio::test]
async fn disabled_features_are_refused() {
    let fake = Fake::default();
    let (mut rpc, _stop) = start(&fake, &["buckets"]).await;
    let cors = test::request(CorsRequest {
        installation_id: ID.into(),
        context: test::context(),
        name: "media".into(),
        ..Default::default()
    });
    let lifecycle = test::request(LifecycleRequest {
        installation_id: ID.into(),
        context: test::context(),
        name: "media".into(),
        ..Default::default()
    });
    for status in [
        rpc.create_credential(credential("media", false))
            .await
            .unwrap_err(),
        rpc.revoke_credential(credential("media", false))
            .await
            .unwrap_err(),
        rpc.set_cors(cors).await.unwrap_err(),
        rpc.set_lifecycle(lifecycle).await.unwrap_err(),
    ] {
        assert_eq!(status.code(), Code::FailedPrecondition);
    }
    let (mut none, _stop) = start(&fake, &[]).await;
    assert_eq!(
        none.ensure_bucket(bucket("media"))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(fake.creates.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn credentials_are_scoped_to_exactly_one_bucket() {
    let fake = Fake::default();
    let (mut rpc, _stop) = start(&fake, &["buckets", "credentials"]).await;
    assert_eq!(
        rpc.create_credential(credential("media", false))
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    rpc.ensure_bucket(bucket("media")).await.unwrap();
    let write = rpc
        .create_credential(credential("media", false))
        .await
        .unwrap()
        .into_inner();
    let resource = format!(
        "com.cloudflare.edge.r2.bucket.{ACCOUNT}_eu_{}",
        ours("media")
    );
    {
        let tokens = fake.tokens.lock().await;
        let [token] = tokens.as_slice() else {
            panic!("one token")
        };
        assert_eq!(token["id"], write.access_key_id.as_str());
        assert_eq!(token["name"], format!("spitzli:core-test:{ID}:media:rw"));
        assert_eq!(
            token["policies"][0]["resources"],
            json!({resource.clone(): "*"})
        );
        assert_eq!(
            token["policies"][0]["permission_groups"],
            json!([{"id": ITEM_WRITE}])
        );
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, b"fixture-token-value-1");
    let expected: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(write.secret_access_key, expected);
    assert_eq!(write.credential_id, write.access_key_id);

    let read = rpc
        .create_credential(credential("media", true))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        fake.tokens.lock().await[1]["policies"][0]["permission_groups"],
        json!([{"id": ITEM_READ}])
    );
    // A repeated create rotates: the earlier write credential is revoked.
    let rotated = rpc
        .create_credential(credential("media", false))
        .await
        .unwrap()
        .into_inner();
    assert_ne!(rotated.access_key_id, write.access_key_id);
    let ids: Vec<_> = fake
        .tokens
        .lock()
        .await
        .iter()
        .map(|token| token["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids, [read.access_key_id.clone(), rotated.access_key_id]);

    assert!(
        rpc.revoke_credential(credential("media", true))
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert!(
        !rpc.revoke_credential(credential("media", true))
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    // A same-named token with a broader scope is someone else's.
    fake.tokens.lock().await.push(json!({
        "id": "f".repeat(32), "name": format!("spitzli:core-test:{ID}:media:ro"),
        "policies": [{"effect": "allow", "resources": {format!("com.cloudflare.api.account.{ACCOUNT}"): "*"},
                      "permission_groups": [{"id": ITEM_READ}]}],
    }));
    assert_eq!(
        rpc.revoke_credential(credential("media", true))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(fake.tokens.lock().await.len(), 2);
}

#[tokio::test]
async fn delete_revokes_credentials_and_empties_before_deleting() {
    let fake = Fake::default();
    fake.buckets.lock().await.push(
        // Named like ours, but R2 reports another jurisdiction: never touched.
        json!({"name": ours("legacy"), "ns": "eu", "jurisdiction": "us", "objects": 0}),
    );
    let (mut rpc, _stop) = start(&fake, &["buckets", "credentials", "cors", "lifecycle"]).await;
    assert_eq!(
        rpc.delete_bucket(bucket("legacy"))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    rpc.ensure_bucket(bucket("media")).await.unwrap();
    rpc.create_credential(credential("media", false))
        .await
        .unwrap();

    let mut cors = CorsRequest {
        installation_id: ID.into(),
        context: test::context(),
        name: "media".into(),
        allowed_origins: vec!["https://shop.example".into()],
        allowed_methods: vec!["GET".into(), "PUT".into()],
    };
    for (origins, methods) in [
        (vec!["https://shop.example/path"], vec!["GET"]),
        (vec!["https://shop.example"], vec!["PATCH"]),
    ] {
        let mut bad = cors.clone();
        bad.allowed_origins = origins.into_iter().map(Into::into).collect();
        bad.allowed_methods = methods.into_iter().map(Into::into).collect();
        assert_eq!(
            rpc.set_cors(test::request(bad)).await.unwrap_err().code(),
            Code::InvalidArgument
        );
    }
    rpc.set_cors(test::request(cors.clone())).await.unwrap();
    let rules = fake.cors.lock().await.clone().unwrap();
    assert_eq!(
        rules["rules"][0]["allowed"]["origins"],
        json!(["https://shop.example"])
    );
    cors.allowed_origins.clear();
    rpc.set_cors(test::request(cors)).await.unwrap();
    assert!(fake.cors.lock().await.is_none());

    let lifecycle = |days| {
        test::request(LifecycleRequest {
            installation_id: ID.into(),
            context: test::context(),
            name: "media".into(),
            expire_after_days: days,
            prefix: "tmp/".into(),
        })
    };
    rpc.set_lifecycle(lifecycle(30)).await.unwrap();
    let rule = fake.lifecycle.lock().await.clone().unwrap()["rules"][0].clone();
    assert_eq!(rule["conditions"]["prefix"], "tmp/");
    assert_eq!(
        rule["deleteObjectsTransition"]["condition"]["maxAge"],
        30 * 86400
    );
    rpc.set_lifecycle(lifecycle(0)).await.unwrap();
    assert_eq!(
        fake.lifecycle.lock().await.clone().unwrap()["rules"],
        json!([])
    );

    // Objects remain: the bucket is returned and set to expire everything.
    fake.buckets
        .lock()
        .await
        .iter_mut()
        .find(|b| b["name"] == ours("media"))
        .unwrap()["objects"] = json!(3);
    let pending = rpc
        .delete_bucket(bucket("media"))
        .await
        .unwrap()
        .into_inner()
        .buckets;
    assert_eq!(pending.len(), 1);
    assert!(fake.tokens.lock().await.is_empty());
    let purge = fake.lifecycle.lock().await.clone().unwrap()["rules"][0].clone();
    assert_eq!(
        (
            purge["conditions"]["prefix"].as_str(),
            purge["deleteObjectsTransition"]["condition"]["maxAge"].as_u64()
        ),
        (Some(""), Some(86400))
    );

    fake.buckets
        .lock()
        .await
        .iter_mut()
        .find(|b| b["name"] == ours("media"))
        .unwrap()["objects"] = json!(0);
    assert!(
        rpc.delete_bucket(bucket("media"))
            .await
            .unwrap()
            .into_inner()
            .buckets
            .is_empty()
    );
    assert!(
        rpc.delete_bucket(bucket("media"))
            .await
            .unwrap()
            .into_inner()
            .buckets
            .is_empty()
    );
    assert_eq!(fake.buckets.lock().await.len(), 1);
}
