use askama::Template;

use crate::shared::layout::BaseContext;

#[derive(Template)]
#[template(path = "onboarding/onboarding.html")]
pub struct OnboardingTemplate {
    pub base: BaseContext,
    pub csrf: String,
}
