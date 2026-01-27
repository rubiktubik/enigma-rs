mod admin;
mod api_keys;
mod auth;
mod home;
mod members;
mod onboarding;
mod projects;
mod secrets;

use axum::Router;

use enigma_core::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(home::router())
        .merge(auth::router())
        .merge(onboarding::router())
        .merge(projects::router())
        .merge(secrets::router())
        .merge(members::router())
        .merge(api_keys::router())
        .merge(admin::router())
}
