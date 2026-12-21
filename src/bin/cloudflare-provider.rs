use cloud_plugin_cloudflare::{
    cloudflare::{Cloudflare, LiveDns, Settings},
    config_path, read_settings, shutdown,
};
use wire::dns::dns_server::DnsServer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let path = config_path("usage: cloudflare-provider --config PATH")?;
    let settings: Settings = read_settings(&path)?;
    let transport = settings.transport.clone();
    let provider = Cloudflare::open(settings).await?;
    let live_path = std::env::var_os("SPITZLI_CLOUDFLARE_LIVE").map(std::path::PathBuf::from);
    let provider = LiveDns::new(provider, live_path.as_deref())?;
    let probe = provider.clone();
    transport
        .bind("cloudflare", "Cloudflare DNS", move || {
            let probe = probe.clone();
            async move { probe.reachable().await }
        })
        .await?
        .add_service(DnsServer::new(provider).max_decoding_message_size(8192))
        .serve(shutdown())
        .await
}
