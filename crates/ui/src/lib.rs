pub mod auth_support;
mod features;
mod shared;

use axum::Router;

use enigma_core::state::AppState;

pub fn router() -> Router<AppState> {
    features::router()
}
