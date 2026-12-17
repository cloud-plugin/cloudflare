//! Cloudflare R2 as a `spitzli.provider.bucket.v1` provider.
use cloud_plugin_cloudflare::{
    config_path,
    r2::{R2, Settings},
    read_settings, shutdown,
};
use wire::bucket::buckets_server::BucketsServer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let path = config_path("usage: r2-provider --config PATH")?;
    let settings: Settings = read_settings(&path)?;
    let transport = settings.transport.clone();
    let provider = R2::open(settings).await?;
    let probe = provider.clone();
    transport
        .bind("r2", "Cloudflare R2", move || {
            let probe = probe.clone();
            async move { probe.reachable().await }
        })
        .await?
        .add_service(BucketsServer::new(provider).max_decoding_message_size(8192))
        .serve(shutdown())
        .await
}
