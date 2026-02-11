use axum::{
    Router,
    extract::State,
    response::{IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;

use enigma_core::state::AppState;

use crate::shared::helpers::session_user_id;

pub fn router() -> Router<AppState> {
    Router::new().route("/", axum::routing::get(index))
}

async fn index(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    match session_user_id(&state.pool, &jar).await {
        Ok(Some(_)) => Redirect::to("/ui/projects").into_response(),
        Ok(None) => Redirect::to("/ui/login").into_response(),
        Err(err) => crate::shared::helpers::ui_error_response(err, None),
    }
}
