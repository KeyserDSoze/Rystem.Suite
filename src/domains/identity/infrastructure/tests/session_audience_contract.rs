use r_i_domain::principals::PrincipalId;
use r_i_infrastructure::authentication::{AuthError, AuthService, PasswordEngine, SessionAudience};
use r_suite_postgres::{CatalogPool, PoolConfig};

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn sessions_are_bound_to_the_issued_audience() {
    let catalog = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let auth = AuthService::new(&catalog, PasswordEngine::new(2).unwrap());
    let id = PrincipalId::from_bytes([191; 16]).unwrap();
    let phrase = "fixture transport long passphrase";
    sqlx::query("INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,'audience-alice','Alice')")
        .bind(id.to_string()).execute(catalog.pool()).await.unwrap();
    auth.set_password(id, phrase, id).await.unwrap();
    let internal = auth.login("audience-alice", phrase, 3600).await.unwrap();
    let native = auth
        .login_for("audience-alice", phrase, 3600, SessionAudience::Native)
        .await
        .unwrap();
    let web = auth
        .login_for("audience-alice", phrase, 3600, SessionAudience::Web)
        .await
        .unwrap();
    for (issued, audience) in [
        (&internal, SessionAudience::Internal),
        (&native, SessionAudience::Native),
        (&web, SessionAudience::Web),
    ] {
        for candidate in [
            SessionAudience::Internal,
            SessionAudience::Native,
            SessionAudience::Web,
        ] {
            if candidate == audience {
                assert_eq!(
                    auth.authenticate_for(issued.token(), candidate)
                        .await
                        .unwrap(),
                    id
                );
            } else {
                assert_eq!(
                    auth.authenticate_for(issued.token(), candidate).await,
                    Err(AuthError::InvalidSession)
                );
                assert!(!auth.logout_for(issued.token(), candidate).await.unwrap());
                assert_eq!(
                    auth.authenticate_for(issued.token(), audience)
                        .await
                        .unwrap(),
                    id
                );
            }
        }
        assert!(
            sqlx::query("UPDATE identity.sessions SET audience='web' WHERE id=$1::uuid")
                .bind(issued.id())
                .execute(catalog.pool())
                .await
                .is_err()
        );
    }
    assert!(auth
        .logout_for(web.token(), SessionAudience::Web)
        .await
        .unwrap());
    assert_eq!(
        auth.authenticate_for(web.token(), SessionAudience::Web)
            .await,
        Err(AuthError::InvalidSession)
    );
    assert_eq!(
        auth.authenticate_for(native.token(), SessionAudience::Native)
            .await
            .unwrap(),
        id
    );
    assert_eq!(auth.authenticate(internal.token()).await.unwrap(), id);
    auth.set_password(id, "fixture rotated transport passphrase", id)
        .await
        .unwrap();
    assert_eq!(
        auth.authenticate_for(native.token(), SessionAudience::Native)
            .await,
        Err(AuthError::InvalidSession)
    );
    assert_eq!(
        auth.authenticate(internal.token()).await,
        Err(AuthError::InvalidSession)
    );
}
