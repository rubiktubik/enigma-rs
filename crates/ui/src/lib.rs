mod db;
mod handlers;
mod helpers;
mod models;
mod views;

use axum::Router;

use enigma_core::state::AppState;

pub fn router() -> Router<AppState> {
    handlers::router()
}
