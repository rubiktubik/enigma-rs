use std::str::FromStr;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{error::AppError, rbac::Role};

pub fn ensure_owner_or_maintainer(role: Role) -> Result<(), AppError> {
    match role {
        Role::Admin | Role::Owner | Role::Maintainer => Ok(()),
        _ => Err(AppError::forbidden("insufficient role")),
    }
}

pub fn ensure_write_role(role: Role) -> Result<(), AppError> {
    match role {
        Role::Admin | Role::Owner | Role::Maintainer => Ok(()),
        _ => Err(AppError::forbidden("insufficient role")),
    }
}

pub async fn require_project_role(
    pool: &PgPool,
    project_slug: &str,
    user_id: Uuid,
) -> Result<(Uuid, Role), AppError> {
    let row = sqlx::query("SELECT is_admin FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| AppError::internal("failed to load user"))?;
    if let Some(row) = row {
        let is_admin: bool = row
            .try_get("is_admin")
            .map_err(|_| AppError::internal("failed to read user role"))?;
        if is_admin {
            let row = sqlx::query("SELECT id FROM projects WHERE slug = $1")
                .bind(project_slug)
                .fetch_optional(pool)
                .await
                .map_err(|_| AppError::internal("failed to load project"))?;
            let row = row.ok_or_else(|| AppError::not_found("project not found"))?;
            let project_id: Uuid = row
                .try_get("id")
                .map_err(|_| AppError::internal("failed to read project id"))?;
            return Ok((project_id, Role::Admin));
        }
    }

    let row = sqlx::query(
        "SELECT p.id as project_id, pm.role \
         FROM projects p \
         JOIN project_members pm ON pm.project_id = p.id \
         WHERE p.slug = $1 AND pm.user_id = $2",
    )
    .bind(project_slug)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| AppError::internal("failed to load project membership"))?;

    let row = row.ok_or_else(|| AppError::not_found("project not found"))?;
    let project_id: Uuid = row
        .try_get("project_id")
        .map_err(|_| AppError::internal("failed to read project id"))?;
    let role_str: String = row
        .try_get("role")
        .map_err(|_| AppError::internal("failed to read role"))?;
    let role = Role::from_str(&role_str).map_err(|_| AppError::internal("invalid role"))?;

    Ok((project_id, role))
}
