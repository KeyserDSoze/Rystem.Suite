//! Isolated SQLx outbox repository contract.
#[path = "outbox_repository_candidate/repository.rs"]
mod repository;

use repository::{OutboxRepository, RepositoryError};
use r_suite_messaging::{
    jetstream::{JetStreamBoundary, PublishReceipt}, Application, EventEnvelope, EventId,
    EventKind, EventScope, EventVersion, OrganizationId,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::time::Duration;

fn scope(org: u8) -> EventScope {
    EventScope::new(OrganizationId::new([org; 16]).unwrap(), Application::Identity)
}

fn event(scope: EventScope, id: u8) -> EventEnvelope {
    EventEnvelope::new(
        EventId::new([id; 16]).unwrap(), scope,
        EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(), 100, b"repository fixture",
    ).unwrap()
}

fn receipt(scope: EventScope, id: u8, sequence: u64) -> PublishReceipt {
    JetStreamBoundary::new(scope).prepare(&event(scope, id)).unwrap()
        .confirm(Some(("EVENTS", sequence, true))).unwrap()
}

async fn pool(port: u16, role: &str, password: &str) -> PgPool {
    PgPoolOptions::new().max_connections(2).acquire_timeout(Duration::from_secs(5))
        .connect(&format!("postgres://{role}:{password}@127.0.0.1:{port}/outbox_a?sslmode=disable"))
        .await.expect("fixture connection")
}

#[tokio::test]
async fn real_transaction_and_fenced_repository() {
    let port = std::env::var("RSUITE_OUTBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let writer = pool(port, "outbox_a_writer", "fixture-outbox_a_writer").await;
    let relay = pool(port, "outbox_a_relay", "fixture-outbox_a_relay").await;
    let owner = pool(port, "outbox_fixture_owner", "fixture-outbox-owner").await;
    let a = scope(2);
    let b = scope(3);
    let repo = OutboxRepository::new(a).unwrap();
    let original = event(a, 7);
    let mut tx = writer.begin().await.unwrap();
    sqlx::query("INSERT INTO identity.settings VALUES('rust-repository','new')")
        .execute(&mut *tx).await.unwrap();
    assert_eq!(repo.enqueue(&mut tx, &event(b, 7)).await, Err(RepositoryError::ScopeMismatch));
    repo.enqueue(&mut tx, &original).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(repo.claim(&relay, 30).await.unwrap().is_none());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.settings WHERE key='rust-repository'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(count, 0);

    let mut tx = writer.begin().await.unwrap();
    sqlx::query("INSERT INTO identity.settings VALUES('rust-repository','new')")
        .execute(&mut *tx).await.unwrap();
    repo.enqueue(&mut tx, &original).await.unwrap();
    tx.commit().await.unwrap();
    let mut duplicate = writer.begin().await.unwrap();
    assert_eq!(repo.enqueue(&mut duplicate, &original).await, Err(RepositoryError::Duplicate));
    duplicate.rollback().await.unwrap();

    assert!(repo.inspect_publication(&relay, &original).await.unwrap().is_none());
    assert_eq!(repo.inspect_publication(&relay, &event(b, 7)).await.unwrap_err(), RepositoryError::ScopeMismatch);
    assert_eq!(repo.inspect_publication(&writer, &original).await.unwrap_err(), RepositoryError::Storage);
    let first = repo.claim(&relay, 30).await.unwrap().unwrap();
    assert!(repo.inspect_publication(&relay, &original).await.unwrap().is_none());
    assert_eq!(first.envelope().encode(), original.encode());
    assert_eq!(first.generation(), 1);
    assert!(repo.claim(&relay, 30).await.unwrap().is_none());
    sqlx::query("UPDATE identity.event_outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE event_id=$1::uuid")
        .bind("07070707-0707-0707-0707-070707070707")
        .execute(&owner).await.unwrap();
    let second = repo.claim(&relay, 30).await.unwrap().unwrap();
    assert_eq!(second.generation(), 2);
    assert_eq!(second.envelope().encode(), original.encode());
    assert_eq!(repo.complete(&relay, &first, &receipt(a, 7, 42)).await, Err(RepositoryError::LeaseLost));
    for wrong in [receipt(b, 7, 42), receipt(a, 8, 42), receipt(a, 7, u64::MAX)] {
        assert_eq!(repo.complete(&relay, &second, &wrong).await, Err(RepositoryError::ReceiptMismatch));
    }
    let altered = EventEnvelope::new(original.id(), a, original.kind().clone(),
        original.version(), 101, b"changed repository fixture").unwrap();
    for duplicate in [false, true] {
        let wrong = JetStreamBoundary::new(a).prepare(&altered).unwrap()
            .confirm(Some(("EVENTS", 42, duplicate))).unwrap();
        assert_eq!(repo.complete(&relay, &second, &wrong).await, Err(RepositoryError::ReceiptMismatch));
    }
    repo.release(&relay, &second, 0).await.unwrap();
    let third = repo.claim(&relay, 30).await.unwrap().unwrap();
    assert_eq!(third.generation(), 3);
    repo.complete(&relay, &third, &receipt(a, 7, 42)).await.unwrap();
    let restarted = OutboxRepository::new(a).unwrap();
    let observed = restarted.inspect_publication(&relay, &original).await.unwrap().unwrap();
    assert_eq!(observed.generation(), 3);
    assert_eq!(observed.sequence(), 42);
    assert_eq!(restarted.inspect_publication(&relay, &altered).await.unwrap_err(), RepositoryError::ReceiptMismatch);
    assert!(restarted.inspect_publication(&relay, &event(a, 9)).await.unwrap().is_none());
    assert!(repo.claim(&relay, 30).await.unwrap().is_none());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.event_outbox WHERE event_id='07070707-0707-0707-0707-070707070707' AND state='published' AND broker_sequence=42 AND generation=3")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(count, 1);

    // Exercise both fenced operations through the restricted relay role,
    // with an unchanged tuple held by an independent owner transaction.
    for (id,complete) in [(10,false),(11,true)] {
        let candidate=event(a,id);
        let mut tx=writer.begin().await.unwrap();
        repo.enqueue(&mut tx,&candidate).await.unwrap();
        tx.commit().await.unwrap();
        let claim=repo.claim(&relay,30).await.unwrap().unwrap();
        assert_eq!(claim.envelope().encode(),candidate.encode());
        let mut worker=relay.acquire().await.unwrap();
        let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *worker).await.unwrap();
        sqlx::query("UPDATE identity.event_outbox SET lease_until=clock_timestamp()+interval '5 seconds'
            WHERE frame=$1").bind(candidate.encode()).execute(&owner).await.unwrap();
        let mut holder=owner.begin().await.unwrap();
        sqlx::query("SELECT event_id FROM identity.event_outbox WHERE frame=$1 FOR UPDATE")
            .bind(candidate.encode()).execute(&mut *holder).await.unwrap();
        let operation=async {
            let statement=if complete {
                "SELECT identity.complete_outbox($1::uuid,$2::uuid,$3,43)"
            } else {
                "SELECT identity.release_outbox($1::uuid,$2::uuid,$3,0)"
            };
            let part=format!("{id:02x}").repeat(16);
            let event_id=format!("{}-{}-{}-{}-{}",&part[..8],&part[8..12],&part[12..16],&part[16..20],&part[20..]);
            sqlx::query_scalar::<_,bool>(statement)
                .bind("02020202-0202-0202-0202-020202020202").bind(event_id).bind(claim.generation())
                .fetch_one(&mut *worker).await.unwrap()
        };
        let unlock=async {
            tokio::time::timeout(Duration::from_secs(3),async {
                loop {
                    let waiting:bool=sqlx::query_scalar("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))")
                        .bind(pid).fetch_one(&mut *holder).await.unwrap();
                    if waiting {break;}
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.expect("relay must wait on unchanged tuple");
            let live:bool=sqlx::query_scalar("SELECT lease_until>clock_timestamp() FROM identity.event_outbox WHERE frame=$1")
                .bind(candidate.encode()).fetch_one(&mut *holder).await.unwrap();
            assert!(live);
            sqlx::query("SELECT pg_sleep(5.1)").execute(&mut *holder).await.unwrap();
            holder.commit().await.unwrap();
        };
        let (changed,())=tokio::join!(operation,unlock);
        assert!(!changed);
        drop(worker);
        let state:(String,i64)=sqlx::query_as("SELECT state,generation FROM identity.event_outbox WHERE frame=$1")
            .bind(candidate.encode()).fetch_one(&owner).await.unwrap();
        assert_eq!(state,("leased".to_owned(),1));
        assert!(repo.inspect_publication(&relay,&candidate).await.unwrap().is_none());
        let successor=repo.claim(&relay,30).await.unwrap().unwrap();
        assert_eq!(successor.generation(),2);
        repo.complete(&relay,&successor,&receipt(a,id,43)).await.unwrap();
    }

    // Database header checks do not replace canonical decoding.
    let mut malformed = event(a, 8).encode();
    malformed[38] = 0;
    malformed[39] = 0;
    sqlx::query("INSERT INTO identity.event_outbox(organization_id,event_id,frame) VALUES($1::uuid,$2::uuid,$3)")
        .bind("02020202-0202-0202-0202-020202020202")
        .bind("08080808-0808-0808-0808-080808080808").bind(malformed)
        .execute(&owner).await.unwrap();
    assert_eq!(repo.claim(&relay, 30).await.unwrap_err(), RepositoryError::CorruptRecord);
    let generation: i64 = sqlx::query_scalar("SELECT generation FROM identity.event_outbox WHERE event_id='08080808-0808-0808-0808-080808080808'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(generation, 0);
}
