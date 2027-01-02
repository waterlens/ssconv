mod cache;
mod cli;
mod http;
mod profiles;
mod service;

#[tokio::main]
async fn main() {
    // `ssconv convert > file` must not end up with log lines in the file.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ssconv=info,tower_http=info".parse().unwrap()),
        )
        .init();

    if let Err(e) = cli::run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
