use askama::Template;

use enigma_core::error::AppError;

use crate::shared::layout::BaseContext;

#[derive(Template)]
#[template(path = "shared/error.html")]
pub struct ErrorTemplate {
    pub base: BaseContext,
    pub message: String,
}

pub fn render_template<T: Template>(template: T) -> Result<String, AppError> {
    template
        .render()
        .map_err(|_| AppError::internal("failed to render template"))
}
