use enigma_core::{crypto::KekStore, state::AppState};
use enigma_rs::{
    app::{build_router, create_pool},
    config::Config,
    startup,
};
use tokio::net::TcpListener;
use tracing::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    startup::init_tracing(&config.log_level);

    let pool = create_pool(&config.database_url).await?;
    startup::run_migrations(&pool).await?;
    startup::bootstrap_admin(&pool).await?;

    let keks = KekStore::from_env()?;
    let state = AppState { pool, keks };
    let app = build_router(state);

    let listener = TcpListener::bind(config.http_bind).await?;
    info!("listening on {}", config.http_bind);

    axum::serve(listener, app).await?;
    Ok(())
}
