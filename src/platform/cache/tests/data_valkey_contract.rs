use r_suite_cache::data::{
    CacheApplication, CacheKey, CachePayload, CacheRevision, CacheScope, CacheTtl, DataCache,
    DataCacheError,
};
use std::time::Duration;

#[tokio::test]
#[ignore = "isolated dedicated Valkey fixture"]
async fn data_cache_is_scoped_bounded_and_disposable() {
    let url = std::env::var("R_SUITE_TEST_DATA_CACHE_URL").unwrap();
    let admin_url = std::env::var("R_SUITE_TEST_DATA_ADMIN_URL").unwrap();
    assert!(matches!(
        DataCache::connect(&admin_url, true).await,
        Err(DataCacheError::InvalidConfiguration)
    ));
    assert!(matches!(
        DataCache::connect(&url, false).await,
        Err(DataCacheError::InvalidConfiguration)
    ));
    let a = DataCache::connect(&url, true).await.unwrap();
    let b = DataCache::connect(&url, true).await.unwrap();
    let key =
        |org, app| CacheKey::new(CacheScope::new(org, app).unwrap(), "profile", [3; 16]).unwrap();
    let x = key([1; 16], CacheApplication::Identity);
    let y = key([2; 16], CacheApplication::Identity);
    let z = key([1; 16], CacheApplication::Mail);
    let ttl = CacheTtl::new(60).unwrap();
    let binary = CachePayload::new(&[0, 255, 42]).unwrap();
    assert!(a.get(&x).await.unwrap().is_none());
    a.put(&x, &binary, ttl).await.unwrap();
    assert_eq!(
        b.get(&x).await.unwrap().unwrap().as_bytes(),
        binary.as_bytes()
    );
    assert!(b.get(&y).await.unwrap().is_none());
    assert!(b.get(&z).await.unwrap().is_none());
    b.put(&y, &CachePayload::new(&[]).unwrap(), ttl)
        .await
        .unwrap();
    assert!(a.get(&y).await.unwrap().unwrap().as_bytes().is_empty());
    a.invalidate(&x).await.unwrap();
    a.invalidate(&x).await.unwrap();
    assert!(b.get(&x).await.unwrap().is_none());
    assert!(b.get(&y).await.unwrap().is_some());
    let max = CachePayload::new(&vec![42; CachePayload::MAX_BYTES]).unwrap();
    a.put(&z, &max, ttl).await.unwrap();
    assert_eq!(b.get(&z).await.unwrap().unwrap().as_bytes(), max.as_bytes());
    a.put(&x, &binary, CacheTtl::new(1).unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert!(b.get(&x).await.unwrap().is_none());

    // Simulate an old reader completing its cache fill after a newer reader.
    let scope = CacheScope::new([1; 16], CacheApplication::Identity).unwrap();
    let old =
        CacheKey::for_revision(scope, "profile", [3; 16], CacheRevision::new(1).unwrap()).unwrap();
    let current =
        CacheKey::for_revision(scope, "profile", [3; 16], CacheRevision::new(2).unwrap()).unwrap();
    let fresh = CachePayload::new(b"current").unwrap();
    let stale = CachePayload::new(b"stale").unwrap();
    b.put(&current, &fresh, ttl).await.unwrap();
    a.put(&old, &stale, CacheTtl::new(1).unwrap())
        .await
        .unwrap();
    a.invalidate(&x).await.unwrap();
    assert_eq!(
        b.get(&current).await.unwrap().unwrap().as_bytes(),
        b"current"
    );
    assert_eq!(b.get(&old).await.unwrap().unwrap().as_bytes(), b"stale");
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert!(a.get(&old).await.unwrap().is_none());
    assert_eq!(
        a.get(&current).await.unwrap().unwrap().as_bytes(),
        b"current"
    );

    let client = redis::Client::open(url.as_str()).unwrap();
    let mut restricted = client.get_multiplexed_async_connection().await.unwrap();
    let denied: redis::RedisResult<Option<Vec<u8>>> = redis::cmd("GETRANGE")
        .arg("rsuite:security:v1:login:global")
        .arg(0)
        .arg(1)
        .query_async(&mut restricted)
        .await;
    assert!(denied.is_err());
    let admin = redis::Client::open(admin_url.as_str()).unwrap();
    let mut conn = admin.get_multiplexed_async_connection().await.unwrap();
    let _: () = redis::cmd("SET")
        .arg(x.as_str())
        .arg(vec![42u8; CachePayload::MAX_BYTES + 1])
        .arg("EX")
        .arg(60)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(matches!(a.get(&x).await, Err(DataCacheError::Unavailable)));
    let _: Result<(), _> = redis::cmd("SHUTDOWN")
        .arg("NOSAVE")
        .query_async(&mut conn)
        .await;
    assert!(matches!(b.get(&y).await, Err(DataCacheError::Unavailable)));
    assert!(matches!(
        b.clone().put(&y, &binary, ttl).await,
        Err(DataCacheError::Unavailable)
    ));
}
