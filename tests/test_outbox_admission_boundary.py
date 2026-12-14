"""Static boundary checks for the isolated outbox/admission SQL."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SQL = ROOT / "probes/inbox-ack/outbox_completion.sql"


class OutboxAdmissionBoundary(unittest.TestCase):
    def test_completion_wrapper_dollar_quotes_are_paired(self):
        source = SQL.read_text(encoding="utf-8")
        for name in ("complete_outbox_from_confirmed_admission",
                     "complete_outbox_from_retired_admission"):
            with self.subTest(routine=name):
                body = source.split("CREATE FUNCTION identity." + name + "(", 1)[1]
                body = body.split("REVOKE ALL ON FUNCTION", 1)[0]
                match = re.search(r"AS (\$[A-Za-z_0-9]*\$)\n", body)
                self.assertIsNotNone(match)
                self.assertTrue(body.rstrip().endswith(match.group(1) + ";"))

    def test_discovery_has_no_write_or_broker_authority(self):
        source = SQL.read_text(encoding="utf-8")
        body = source.split("CREATE FUNCTION identity.inspect_outbox_admission_evidence(", 1)[1]
        body = body.split("REVOKE ALL ON FUNCTION", 1)[0]
        self.assertIn("STABLE SECURITY INVOKER", body)
        self.assertNotRegex(body, r"\b(INSERT INTO|UPDATE identity|DELETE FROM|TRUNCATE|FOR UPDATE)\b")
        self.assertIn("LIMIT 2", body)

    def test_outbox_reservation_locks_checkpoint_before_lease(self):
        source = SQL.read_text(encoding="utf-8")
        body = source.split("CREATE FUNCTION identity.reserve_outbox_admission(", 1)[1]
        body = body.split("REVOKE ALL ON FUNCTION", 1)[0]
        self.assertIn("VOLATILE SECURITY INVOKER", body)
        checks = ("FROM identity.recovery_checkpoint", "FOR UPDATE",
                  "identity.inspect_outbox_admission_evidence", "FROM identity.event_outbox",
                  "FOR UPDATE", "lease_until", "identity.reserve_recovery_admission")
        offset = 0
        for check in checks:
            offset = body.index(check, offset) + len(check)
        self.assertIn("'unproven'", body)

    def test_one_shot_relay_never_retries_or_releases(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn publish_outbox_once(", 1)[1]
        body = body.split("\n    }", 1)[0]
        checks = ("self.reserve_outbox_publication(", "self.verify_incarnation()",
                  "producer.publish_expected(", "self.reconcile_publication(",
                  "inspect_admission_evidence(", "complete_discovered_admission(")
        offsets = [body.index(check) for check in checks]
        self.assertEqual(offsets, sorted(offsets))
        self.assertEqual(body.count("producer.publish_expected("), 1)
        self.assertNotRegex(body, r"\b(loop|while|release|cancel_fenced_pending)\b")

    def test_claim_recovery_has_no_send_or_release(self):
        source = (ROOT / "probes/inbox-ack/outbox_completion.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn recover_claimed_admission(", 1)[1]
        body = body.split("\n}", 1)[0]
        self.assertIn("inspect_admission_evidence(", body)
        self.assertIn("complete_discovered_admission(", body)
        self.assertIn("inspect_admission_completion(", body)
        self.assertNotRegex(body, r"\b(ScopedProducer|publish_expected|reserve_outbox_admission|release|loop)\b")

    def test_selective_recovery_claim_is_bounded_and_fenced(self):
        source = SQL.read_text(encoding="utf-8")
        body = source.split("CREATE FUNCTION identity.claim_confirmed_outbox(", 1)[1]
        body = body.split("REVOKE ALL ON FUNCTION", 1)[0]
        self.assertIn("LIMIT 1 FOR UPDATE OF o SKIP LOCKED", body)
        self.assertIn("identity.admission_confirmation", body)
        self.assertIn("identity.inspect_outbox_admission_evidence", body)
        self.assertLess(body.index("FROM identity.recovery_checkpoint"), body.index("FROM identity.event_outbox"))
        self.assertIn("generation=o.generation+1", body)

    def test_discovery_distinguishes_occupied_event(self):
        source = SQL.read_text(encoding="utf-8")
        body = source.split("CREATE FUNCTION identity.inspect_outbox_admission_evidence(", 1)[1]
        body = body.split("REVOKE ALL ON FUNCTION", 1)[0]
        self.assertIn("q.occupied_event=p_id", body)
        self.assertIn("k.occupied_frame IS DISTINCT FROM p_frame", body)
        self.assertIn("boundary := 'occupied'", body)
        self.assertIn("outbox_admission_position_matches", body)

    def test_first_publication_claim_excludes_prior_history_and_blockers(self):
        source = SQL.read_text(encoding="utf-8")
        body = source.split("CREATE FUNCTION identity.claim_unproven_outbox(", 1)[1]
        body = body.split("REVOKE ALL ON FUNCTION", 1)[0]
        for check in ("c.admission_event IS NOT NULL", "c.maintenance_hold_id IS NOT NULL",
                      "identity.recovery_activation_pending", "identity.recovery_incident",
                      "identity.mixed_gap_manifest_present", "a.event_id=o.event_id",
                      "k.pending_event=o.event_id", "k.occupied_event=o.event_id",
                      "LIMIT 1 FOR UPDATE OF o SKIP LOCKED",
                      "identity.inspect_outbox_admission_evidence"):
            self.assertIn(check, body)
        self.assertIn("evidence IS DISTINCT FROM 'unproven'", body)
        self.assertLess(body.index("FROM identity.recovery_checkpoint"), body.index("FROM identity.event_outbox"))

    def test_terminal_history_blocks_first_publication(self):
        source = SQL.read_text(encoding="utf-8")
        discovery = source.split("CREATE FUNCTION identity.inspect_outbox_admission_evidence(", 1)[1]
        discovery = discovery.split("REVOKE ALL ON FUNCTION", 1)[0]
        self.assertIn("identity.event_inbox", discovery)
        self.assertIn("identity.event_quarantine", discovery)
        self.assertIn("boundary := 'terminal-only'", discovery)
        reserve = source.split("CREATE FUNCTION identity.reserve_outbox_admission(", 1)[1]
        reserve = reserve.split("REVOKE ALL ON FUNCTION", 1)[0]
        self.assertLess(reserve.index("identity.lock_inbox_key("), reserve.index("identity.inspect_outbox_admission_evidence("))
        claim = source.split("CREATE FUNCTION identity.claim_unproven_outbox(", 1)[1]
        self.assertIn("identity.event_inbox", claim)
        self.assertIn("identity.event_quarantine", claim)

    def test_relay_tick_recovers_before_first_send(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn relay_tick(", 1)[1]
        body = body.split("\n    }", 1)[0]
        self.assertLess(body.index("outbox.scope()"), body.index("recover_next_confirmed("))
        self.assertLess(body.index("recover_next_confirmed("), body.index("return Ok(RelayTick::Recovered"))
        self.assertLess(body.index("return Ok(RelayTick::Recovered"), body.index("self.publish_next_outbox_once("))
        self.assertNotRegex(body, r"\b(loop|while|release|publish_expected)\b")

    def test_backlog_page_is_bounded_and_read_only(self):
        source = SQL.read_text(encoding="utf-8")
        body = source.split("CREATE FUNCTION identity.inspect_outbox_backlog_page(", 1)[1]
        body = body.split("REVOKE ALL ON FUNCTION", 1)[0]
        self.assertIn("STABLE SECURITY INVOKER", body)
        self.assertIn("p_limit NOT BETWEEN 1 AND 32", body)
        self.assertIn("LIMIT p_limit+1", body)
        self.assertIn("MATERIALIZED", body)
        self.assertIn("identity.inspect_outbox_admission_evidence", body)
        self.assertNotRegex(body, r"\b(INSERT INTO|UPDATE identity|DELETE FROM|TRUNCATE|FOR UPDATE)\b")

    def test_relay_reports_durable_blockers_before_broker_send(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn relay_tick(", 1)[1]
        body = body.split("\n    }", 1)[0]
        self.assertLess(body.index("return Ok(RelayTick::Recovered"), body.index("repo.inspect_admission_blockers("))
        self.assertLess(body.index("return Ok(RelayTick::Blocked"), body.index("self.publish_next_outbox_once("))
        self.assertNotIn("verify_incarnation(", body)

    def test_session_never_cancels_inflight_tick(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("async fn drive_relay_session_with_progress", 1)[1]
        body = body.split("\n}", 1)[0]
        self.assertIn("let result=tick().await", body)
        self.assertIn("metrics.record(&result)", body)
        self.assertNotIn("tokio::select!", body)
        self.assertNotIn("tokio::spawn", body)

    def test_completion_checks_lease_clock_after_lock(self):
        source = SQL.read_text(encoding="utf-8")
        body = source.split("CREATE FUNCTION identity.complete_outbox_from_admission_at(", 1)[1]
        body = body.split("REVOKE ALL ON FUNCTION", 1)[0]
        row_lock = body.index("FROM identity.event_outbox o")
        self.assertLess(body.index("FROM identity.recovery_checkpoint"), row_lock)
        locked = body.index("FOR UPDATE", row_lock)
        self.assertLess(locked, body.index("stored.lease_until<=clock_timestamp()", locked))
        self.assertLess(locked, body.index("UPDATE identity.event_outbox", locked))

    def test_standalone_release_and_completion_clock_after_lock(self):
        source = (ROOT / "probes/postgres-outbox/schema.sql").read_text(encoding="utf-8")
        for name in ("release_outbox","complete_outbox"):
            body = source.split("CREATE FUNCTION identity." + name + "(",1)[1]
            body = body.split("REVOKE ALL ON FUNCTION",1)[0]
            locked = body.index("FOR UPDATE")
            self.assertLess(locked,body.index("stored.lease_until<=clock_timestamp()",locked))
            self.assertLess(locked,body.index("UPDATE identity.event_outbox",locked))
        claim = source.split("CREATE FUNCTION identity.claim_outbox(",1)[1]
        claim = claim.split("REVOKE ALL ON FUNCTION",1)[0]
        self.assertIn("lease_until=clock_timestamp()+make_interval",claim)

    def test_readiness_is_observation_not_claim(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn inspect_relay_readiness(",1)[1]
        body = body.split("\n    }",1)[0]
        self.assertLess(body.index("return Ok(RelayReadiness::Blocked"),body.index("self.verify_incarnation()"))
        self.assertEqual(body.count("repo.inspect_admission_blockers("),2)
        self.assertNotRegex(body,r"\b(claim_for_first_publication|relay_tick|reserve_outbox_publication|publish_expected|release)\b")

    def test_supervisor_marks_started_before_await(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("impl RelaySupervisor {",1)[1]
        body = body.split("\n}",1)[0]
        self.assertLess(body.index("self.state=RelaySupervisorState::Started"),body.index("drive_relay_session_with_progress("))
        self.assertLess(body.index("drive_relay_session_with_progress("),body.index("self.state=RelaySupervisorState::Finished"))
        self.assertNotIn("tokio::spawn",body)

    def test_producer_scope_checked_before_durable_relay_operations(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        for method, operation in (
            ("publish_admitted", "self.reserve_publication("),
            ("publish_outbox_once", "self.reserve_outbox_publication("),
            ("publish_next_outbox_once", "self.verify_incarnation("),
            ("relay_tick", "recover_next_confirmed("),
            ("run_supervised_relay", "supervisor.run("),
            ("replay_held_pending", "self.pending_replay_evidence("),
        ):
            with self.subTest(method=method):
                body = source.split("pub async fn " + method + "(", 1)[1]
                body = body.split("\n    }", 1)[0]
                self.assertLess(body.index("producer.scope()"), body.index(operation))

    def test_supervisor_validates_pin_before_started(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("impl RelaySupervisor {",1)[1].split("\n}",1)[0]
        self.assertLess(body.index("pin!=&self.pin"),body.index("self.state=RelaySupervisorState::Started"))
        call = source.split("pub async fn run_supervised_relay(",1)[1].split("\n    }",1)[0]
        self.assertIn("supervisor.run(self.scope,&self.pin,stop",call)

    def test_shutdown_boundary_has_no_reset_or_raw_receiver(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        self.assertIn("pub struct RelayShutdownHandle(tokio::sync::watch::Sender<bool>);",source)
        self.assertIn("pub struct RelayStopSignal(tokio::sync::watch::Receiver<bool>);",source)
        handle = source.split("impl RelayShutdownHandle {",1)[1].split("\n}",1)[0]
        self.assertIn("send_replace(true)",handle)
        self.assertNotIn("false",handle)
        for signature in ("pub(crate) async fn drive_relay_session",
                          "pub async fn run_relay_session(",
                          "pub async fn run_supervised_relay("):
            body = source.split(signature,1)[1].split("->",1)[0]
            self.assertIn("stop:RelayStopSignal",body)
            self.assertNotIn("watch::Receiver",body)

    def test_supervisor_retains_progress_in_shared_driver(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        supervisor = source.split("impl RelaySupervisor {",1)[1].split("\n}",1)[0]
        self.assertIn("drive_relay_session_with_progress(self.config,stop,tick,&mut self.progress,&mut self.phase)",supervisor)
        driver = source.split("async fn drive_relay_session_with_progress",1)[1].split("\n}",1)[0]
        self.assertLess(driver.index("let result=tick().await"),driver.index("metrics.record(&result)"))
        self.assertLess(driver.index("metrics.record(&result)"),driver.index("wait_relay_delay("))
        self.assertNotIn("RelayMetrics::default()",driver)

    def test_interruption_phase_brackets_tick_await_and_record(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        driver = source.split("async fn drive_relay_session_with_progress",1)[1].split("\n}",1)[0]
        self.assertLess(driver.index("*phase=RelayInterruption::TickOutcomeUnknown"),driver.index("let result=tick().await"))
        self.assertLess(driver.index("metrics.record(&result)"),driver.index("*phase=RelayInterruption::BetweenTicks"))
        self.assertLess(driver.index("*phase=RelayInterruption::BetweenTicks"),driver.index("wait_relay_delay("))

    def test_post_session_review_is_bounded_database_only(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn inspect_relay_post_session(",1)[1].split("\n    }",1)[0]
        self.assertLess(body.index("supervisor.scope"),body.index("repo.inspect_admission_blockers("))
        self.assertLess(body.index("supervisor.pin"),body.index("repo.inspect_admission_blockers("))
        self.assertLess(body.index("RelayPostSessionError::NotStarted"),body.index("repo.inspect_admission_blockers("))
        self.assertLess(body.index("RelayPostSessionError::InvalidLimit"),body.index("repo.inspect_admission_blockers("))
        self.assertEqual(body.count("repo.inspect_admission_blockers("),2)
        self.assertLess(body.index("repo.inspect_admission_blockers("),body.index("inspect_backlog_page("))
        self.assertLess(body.index("inspect_backlog_page("),body.rindex("repo.inspect_admission_blockers("))
        self.assertIn("RelayPostSessionError::ObservationChanged",body)
        self.assertNotRegex(body,r"\b(relay_tick|verify_incarnation|recover_next_confirmed|publish_expected|reconcile_pending|claim_for_recovery)\b")

    def test_post_session_evidence_is_conditional_and_read_only(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn inspect_relay_post_session_evidence(",1)[1].split("\n    }",1)[0]
        self.assertEqual(body.count("self.inspect_relay_post_session("),2)
        self.assertLess(body.index("self.inspect_relay_post_session("),body.index("!first.blockers.pending_reservation"))
        self.assertLess(body.index("!first.blockers.pending_reservation"),body.index("self.inspect_pending_terminal("))
        self.assertEqual(body.count("repo.load_pending_admission("),2)
        self.assertLess(body.index("repo.load_pending_admission("),body.index("self.inspect_pending_terminal("))
        self.assertLess(body.index("self.inspect_pending_terminal("),body.rindex("repo.load_pending_admission("))
        self.assertIn("RelayPostSessionError::ObservationChanged",body)
        self.assertIn("RelayPostSessionError::PendingEvidence",body)
        self.assertNotRegex(body,r"\b(relay_tick|reconcile_pending|recover_next_confirmed|publish_expected|claim_for_recovery|confirm_retained_publication|cancel_fenced_pending)\b")

    def test_post_session_recovery_review_policy_has_no_capabilities(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("pub(crate) fn classify_relay_recovery_review(",1)[1].split("\n}",1)[0]
        self.assertIn("RelayRecoveryReview",body)
        self.assertIn("blockers.pending_reservation",body)
        self.assertNotRegex(body,r"\b(PgPool|Client|ScopedProducer|await|relay_tick|reconcile_pending|publish_expected|cancel_fenced_pending)\b")

    def test_reviewed_confirmation_locks_before_policy_and_confirmation(self):
        source = (ROOT / "probes/postgres-inbox/repository.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn confirm_reviewed_admission(",1)[1].split("\n    }",1)[0]
        self.assertLess(body.index("FOR UPDATE"),body.index("NOT c.sealed"))
        self.assertLess(body.index("NOT c.sealed"),body.index("identity.confirm_recovery_admission("))
        for guard in ("c.generation=$3","c.last_advisory=$4","c.maintenance_hold_id IS NULL",
                      "identity.recovery_activation_pending","identity.mixed_gap_manifest_present",
                      "identity.recovery_incident","identity.replay_intents_consistent"):
            self.assertIn(guard,body)
        self.assertLess(body.index("identity.confirm_recovery_admission("),body.index("tx.commit()"))
        recovery = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        method = recovery.split("pub async fn reconcile_reviewed_relay_publication(",1)[1].split("\n    }",1)[0]
        self.assertLess(method.index("inspect_relay_post_session_evidence("),method.index("repo.confirm_reviewed_admission("))
        self.assertLess(method.index("self.retained("),method.index("repo.confirm_reviewed_admission("))
        self.assertNotRegex(method,r"\b(publish_expected|recover_next_confirmed|relay_tick|cancel_fenced_pending)\b")

    def test_relay_finalization_observation_is_database_only(self):
        source = (ROOT / "probes/inbox-ack/recovery.rs").read_text(encoding="utf-8")
        body = source.split("pub async fn inspect_relay_confirmation_outcome(",1)[1].split("\n    }",1)[0]
        self.assertIn("repo.inspect_admission_finalization(",body)
        self.assertIn("repo.inspect_retired_admission(",body)
        self.assertNotRegex(body,r"\b(verify_incarnation|retained|confirm_admission|confirm_reviewed_admission|relay_tick|publish_expected)\b")
