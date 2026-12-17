use axum::Router;
use tonic::{Request, transport::Channel};
use url::Url;
use wire::provider_common::RequestContext;

/// Ownership markers of the test installation.
pub(crate) fn naming() -> crate::Naming {
    crate::Naming {
        prefix: "spitzli-".into(),
        owner: "core-test".into(),
    }
}

pub(crate) const ID: &str = "97bddc7b-12aa-447e-9fd8-682ee6374b59";
pub(crate) const RPC_TOKEN: &str = "fixture-rpc-abcdef0123456789-abcdefgh";

pub(crate) async fn serve(router: Router) -> (Url, tokio::task::JoinHandle<std::io::Result<()>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let running = tokio::spawn(async move { axum::serve(listener, router).await });
    (origin, running)
}

pub(crate) fn request<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request.metadata_mut().insert(
        "authorization",
        format!("Bearer {RPC_TOKEN}").parse().unwrap(),
    );
    request
}

pub(crate) fn context() -> Option<RequestContext> {
    Some(RequestContext {
        request_id: "fixture-request-0001".into(),
    })
}

pub(crate) async fn native<P>(register: P) -> (Channel, String, tokio::sync::oneshot::Sender<()>)
where
    P: FnOnce(plugin_server::PluginServer) -> plugin_server::PluginServer,
{
    let server = plugin_server::PluginServer::bind("127.0.0.1:0".parse().unwrap(), RPC_TOKEN)
        .await
        .unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let server = register(server);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        server
            .serve(async {
                let _ = stopped.await;
            })
            .await
            .unwrap()
    });
    let channel = Channel::from_shared(origin.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    (channel, origin, stop)
}

#[tokio::test]
async fn token_file_picks_up_an_atomic_replacement() {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("provider-rotation-{}-{epoch}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let file = directory.join("token");
    fs::write(&file, "first-fixture-token").unwrap();
    let token = crate::TokenFile::open(&file).unwrap();
    assert_eq!(token.read(4096).await.unwrap(), "first-fixture-token");
    let staged = directory.join("replacement");
    fs::write(&staged, "second-fixture-token").unwrap();
    fs::rename(staged, &file).unwrap();
    assert_eq!(token.read(4096).await.unwrap(), "second-fixture-token");
    fs::remove_file(file).unwrap();
    assert!(token.read(4096).await.is_err());
    fs::remove_dir(directory).unwrap();
}

#[test]
fn ownership_requires_this_installation_and_instance() {
    let naming = naming();
    let ours = |owner: &str, instance: &str| -> std::collections::BTreeMap<String, String> {
        serde_json::from_value(
            serde_json::json!({ crate::OWNER_LABEL: owner, crate::INSTANCE_LABEL: instance }),
        )
        .unwrap()
    };
    assert!(naming.owns(&ours("core-test", ID), ID));
    // Another Core installation in the same provider project, or another instance.
    assert!(!naming.owns(&ours("core-staging", ID), ID));
    assert!(!naming.owns(&ours("core-test", "other-instance-0000"), ID));
    assert_eq!(naming.resource(ID).unwrap(), format!("spitzli-{ID}"));
    assert!(naming.host_label("spitzli-shop").is_none());
    assert!(naming.validate().is_ok());
    assert!(
        crate::Naming {
            prefix: "acme".into(),
            owner: "x".into()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn example_settings_parse() {
    let dns: crate::cloudflare::Settings =
        crate::read_settings("manifests/cloudflare/config.example.yml".as_ref()).unwrap();
    assert!(dns.features.validate(crate::cloudflare::FEATURES).is_ok());
    let buckets: crate::r2::Settings =
        crate::read_settings("manifests/r2/config.example.yml".as_ref()).unwrap();
    assert!(buckets.features.validate(crate::r2::FEATURES).is_ok());
}
