//! Trusted owner-only staging registry. Do not mount owner credentials in a service.
use r_i_application::operator_registry::{
    CurrentOperatorCredential, EnrollmentError, OperatorRegistry,
};
use r_i_domain::operator::{OperatorEnrollment, OperatorId, OperatorRole};
use r_suite_postgres::OwnerCatalogPool;

pub struct PgOperatorRegistry {
    catalog: OwnerCatalogPool,
}

impl PgOperatorRegistry {
    pub async fn connect(url: &str) -> Result<Self, EnrollmentError> {
        Ok(Self {
            catalog: OwnerCatalogPool::connect(url)
                .await
                .map_err(|_| EnrollmentError::Unavailable)?,
        })
    }
}

impl OperatorRegistry for PgOperatorRegistry {
    async fn register(
        &self,
        operator: OperatorId,
        role: OperatorRole,
        credential_id: &[u8],
        public_material: &[u8],
    ) -> Result<(), EnrollmentError> {
        validate_material(credential_id, public_material)?;
        let role = match role {
            OperatorRole::Grantor => "grantor",
            OperatorRole::Issuer => "issuer",
        };
        sqlx::query("SELECT identity.register_platform_operator($1::uuid,$2,$3,$4)")
            .bind(operator.to_string())
            .bind(role)
            .bind(credential_id)
            .bind(public_material)
            .execute(self.catalog.pool())
            .await
            .map_err(map_error)?;
        Ok(())
    }

    async fn rotate(
        &self,
        operator: OperatorId,
        expected_generation: u64,
        credential_id: &[u8],
        public_material: &[u8],
    ) -> Result<u64, EnrollmentError> {
        validate_material(credential_id, public_material)?;
        let expected = generation(expected_generation)?;
        let next: Option<i64> =
            sqlx::query_scalar("SELECT identity.rotate_platform_operator($1::uuid,$2,$3,$4)")
                .bind(operator.to_string())
                .bind(expected)
                .bind(credential_id)
                .bind(public_material)
                .fetch_one(self.catalog.pool())
                .await
                .map_err(map_error)?;
        next.and_then(|n| u64::try_from(n).ok())
            .ok_or(EnrollmentError::Denied)
    }

    async fn disable(
        &self,
        operator: OperatorId,
        expected_generation: u64,
    ) -> Result<bool, EnrollmentError> {
        let expected = generation(expected_generation)?;
        let result: Option<bool> =
            sqlx::query_scalar("SELECT identity.disable_platform_operator($1::uuid,$2)")
                .bind(operator.to_string())
                .bind(expected)
                .fetch_one(self.catalog.pool())
                .await
                .map_err(map_error)?;
        result.ok_or(EnrollmentError::Denied)
    }

    async fn find_current(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<CurrentOperatorCredential>, EnrollmentError> {
        if !(1..=1024).contains(&credential_id.len()) {
            return Err(EnrollmentError::InvalidInput);
        }
        let row: Option<(Vec<u8>, String, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT uuid_send(o.id),o.role,o.generation,c.public_material
             FROM identity.platform_operators o
             JOIN identity.platform_operator_credentials c
               ON c.operator_id=o.id AND c.generation=o.generation
             WHERE c.credential_id=$1 AND o.disabled_at IS NULL",
        )
        .bind(credential_id)
        .fetch_optional(self.catalog.pool())
        .await
        .map_err(map_error)?;
        row.map(|(id, role, version, public_material)| {
            let bytes = id.try_into().map_err(|_| EnrollmentError::Unavailable)?;
            let operator =
                OperatorId::from_bytes(bytes).map_err(|_| EnrollmentError::Unavailable)?;
            let role = match role.as_str() {
                "grantor" => OperatorRole::Grantor,
                "issuer" => OperatorRole::Issuer,
                _ => return Err(EnrollmentError::Unavailable),
            };
            let credential_generation =
                u64::try_from(version).map_err(|_| EnrollmentError::Unavailable)?;
            if credential_generation == 0 || !(1..=4096).contains(&public_material.len()) {
                return Err(EnrollmentError::Unavailable);
            }
            Ok(CurrentOperatorCredential {
                enrollment: OperatorEnrollment {
                    operator,
                    role,
                    credential_generation,
                    enabled: true,
                },
                public_material,
            })
        })
        .transpose()
    }
}

fn generation(value: u64) -> Result<i64, EnrollmentError> {
    let value = i64::try_from(value).map_err(|_| EnrollmentError::InvalidInput)?;
    if value == 0 {
        return Err(EnrollmentError::InvalidInput);
    }
    Ok(value)
}

fn validate_material(credential: &[u8], material: &[u8]) -> Result<(), EnrollmentError> {
    if !(1..=1024).contains(&credential.len()) || !(1..=4096).contains(&material.len()) {
        return Err(EnrollmentError::InvalidInput);
    }
    Ok(())
}

fn map_error(error: sqlx::Error) -> EnrollmentError {
    if let Some(db) = error.as_database_error() {
        if db.is_unique_violation() {
            return EnrollmentError::Conflict;
        }
    }
    EnrollmentError::Unavailable
}
