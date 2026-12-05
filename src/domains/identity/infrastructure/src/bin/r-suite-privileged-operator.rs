//! Offline operator executable. Run only from an independently authenticated
//! trusted launcher on an isolated Unix host. No API or worker integration.

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("Privileged operator requires a trusted Unix host.");
    std::process::ExitCode::FAILURE
}

#[cfg(unix)]
mod unix {
    use r_i_domain::principals::PrincipalId;
    use r_i_infrastructure::{
        privileged_issuance::{IssuanceOperation, PrivilegedGrantAuthority, PrivilegedIssuer},
        protected_delivery::DeliveryError,
    };
    use std::{
        env,
        io::{self, IsTerminal, Read},
        path::Path,
        process::ExitCode,
    };

    enum Operation<'a> {
        Grant(PrincipalId),
        RemoveGrant(PrincipalId),
        Approve(PrincipalId, u32, IssuanceOperation),
        CancelApproval(PrincipalId, i64),
        ListApprovals(PrincipalId, i64, u32),
        Issue(PrincipalId, i64, u32, &'a Path),
        Rotate(PrincipalId, i64, u32, &'a Path),
        Revoke(PrincipalId, &'a str),
        RevokeApprovalSession(PrincipalId, i64),
    }

    fn uuid_bytes(value: &str) -> Option<[u8; 16]> {
        let bytes = value.as_bytes();
        if bytes.len() != 36 {
            return None;
        }
        let mut result = [0; 16];
        let mut digits = 0;
        for (index, &byte) in bytes.iter().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return None;
                }
                continue;
            }
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return None,
            };
            result[digits / 2] = result[digits / 2] * 16 + digit;
            digits += 1;
        }
        (result != [0; 16]).then_some(result)
    }

    fn parse(args: &[String]) -> Option<Operation<'_>> {
        let principal = PrincipalId::from_bytes(uuid_bytes(args.get(1)?)?).ok()?;
        match args {
            [command, _] if command == "grant" => Some(Operation::Grant(principal)),
            [command, _] if command == "remove-grant" => Some(Operation::RemoveGrant(principal)),
            [command, _, after, limit] if command == "list-approvals" => {
                let after = after.parse::<i64>().ok()?;
                let limit = limit.parse::<u32>().ok()?;
                if after < 0 || !(1..=100).contains(&limit) {
                    return None;
                }
                Some(Operation::ListApprovals(principal, after, limit))
            }
            [command, _, id] if command == "cancel-approval" => {
                let id = id.parse::<i64>().ok()?;
                if id <= 0 {
                    return None;
                }
                Some(Operation::CancelApproval(principal, id))
            }
            [command, _, ttl] if matches!(command.as_str(), "approve-issue" | "approve-rotate") => {
                let ttl = ttl.parse::<u32>().ok()?;
                if !(60..=900).contains(&ttl) {
                    return None;
                }
                let kind = if command == "approve-issue" {
                    IssuanceOperation::Issue
                } else {
                    IssuanceOperation::Rotate
                };
                Some(Operation::Approve(principal, ttl, kind))
            }
            [command, _, approval, ttl, destination]
                if matches!(command.as_str(), "issue" | "rotate") =>
            {
                let approval = approval.parse::<i64>().ok()?;
                if approval <= 0 {
                    return None;
                }
                let ttl = ttl.parse::<u32>().ok()?;
                let destination = Path::new(destination);
                if !(60..=900).contains(&ttl) || !destination.is_absolute() {
                    return None;
                }
                if command == "issue" {
                    Some(Operation::Issue(principal, approval, ttl, destination))
                } else {
                    Some(Operation::Rotate(principal, approval, ttl, destination))
                }
            }
            [command, _, approval] if command == "revoke-approval-session" => {
                let approval = approval.parse::<i64>().ok()?;
                if approval <= 0 {
                    return None;
                }
                Some(Operation::RevokeApprovalSession(principal, approval))
            }
            [command, _, session] if command == "revoke" => {
                uuid_bytes(session)?;
                Some(Operation::Revoke(principal, session))
            }
            _ => None,
        }
    }

    fn read_catalog_url() -> Option<String> {
        let stdin = io::stdin();
        if stdin.is_terminal() {
            return None;
        }
        let mut url = String::new();
        stdin.lock().take(4097).read_to_string(&mut url).ok()?;
        if url.len() > 4096 {
            return None;
        }
        if url.ends_with('\n') {
            url.pop();
        }
        if !(url.starts_with("postgres://") || url.starts_with("postgresql://"))
            || url.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        Some(url)
    }

    fn changed(value: bool) {
        println!("{}", if value { "changed" } else { "unchanged" });
    }

    fn delivered(result: Result<String, DeliveryError>) -> ExitCode {
        match result {
            Ok(session_id) => {
                println!("{session_id}");
                ExitCode::SUCCESS
            }
            Err(DeliveryError::RevocationUnconfirmed { session_id }) => {
                eprintln!("Revocation unconfirmed; recover session {session_id}.");
                ExitCode::FAILURE
            }
            Err(DeliveryError::DeliveryRevoked) => {
                eprintln!("Delivery failed; new session revoked.");
                ExitCode::FAILURE
            }
            Err(_) => failed(),
        }
    }

    fn failed() -> ExitCode {
        eprintln!("Privileged operation rejected or unavailable.");
        ExitCode::FAILURE
    }

    pub async fn run() -> ExitCode {
        let args: Result<Vec<_>, _> = env::args_os()
            .skip(1)
            .map(|arg| arg.into_string())
            .collect();
        let Ok(args) = args else {
            return failed();
        };
        let Some(operation) = parse(&args) else {
            eprintln!("Expected grant/remove-grant PRINCIPAL, approve-issue/approve-rotate PRINCIPAL TTL, cancel-approval PRINCIPAL APPROVAL_ID, list-approvals PRINCIPAL AFTER_ID LIMIT, issue/rotate PRINCIPAL APPROVAL_ID TTL ABSOLUTE_FILE, revoke PRINCIPAL SESSION, or revoke-approval-session PRINCIPAL APPROVAL_ID.");
            return ExitCode::FAILURE;
        };
        let Some(url) = read_catalog_url() else {
            return failed();
        };
        let result = match operation {
            Operation::ListApprovals(principal, after, limit) => {
                let Ok(grantor) = PrivilegedGrantAuthority::connect(&url).await else {
                    return failed();
                };
                drop(url);
                return match grantor
                    .list_pending_approvals(principal, after, limit)
                    .await
                {
                    Ok(rows) => {
                        for row in rows {
                            let operation = match row.operation {
                                IssuanceOperation::Issue => "issue",
                                IssuanceOperation::Rotate => "rotate",
                            };
                            println!(
                                "{}\t{}\t{}\t{}",
                                row.id, operation, row.ttl_seconds, row.expires_at_unix_seconds
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(_) => failed(),
                };
            }
            Operation::CancelApproval(principal, id) => {
                let Ok(grantor) = PrivilegedGrantAuthority::connect(&url).await else {
                    return failed();
                };
                drop(url);
                grantor.cancel_approval(principal, id).await
            }
            Operation::Approve(principal, ttl, kind) => {
                let Ok(grantor) = PrivilegedGrantAuthority::connect(&url).await else {
                    return failed();
                };
                drop(url);
                return match grantor.approve(principal, ttl, kind).await {
                    Ok(id) => {
                        println!("{id}");
                        ExitCode::SUCCESS
                    }
                    Err(_) => failed(),
                };
            }
            Operation::Grant(principal) | Operation::RemoveGrant(principal) => {
                let Ok(grantor) = PrivilegedGrantAuthority::connect(&url).await else {
                    return failed();
                };
                drop(url);
                if matches!(operation, Operation::Grant(_)) {
                    grantor.grant(principal).await
                } else {
                    grantor.remove_grant(principal).await
                }
            }
            operation => {
                let Ok(issuer) = PrivilegedIssuer::connect(&url).await else {
                    return failed();
                };
                drop(url);
                match operation {
                    Operation::RevokeApprovalSession(principal, approval) => {
                        issuer.revoke_approval_session(principal, approval).await
                    }
                    Operation::Revoke(principal, session) => {
                        issuer.revoke(principal, session).await
                    }
                    Operation::Issue(principal, approval, ttl, path) => {
                        return delivered(
                            issuer.issue_to_file(principal, approval, ttl, path).await,
                        );
                    }
                    Operation::Rotate(principal, approval, ttl, path) => {
                        return delivered(
                            issuer.rotate_to_file(principal, approval, ttl, path).await,
                        );
                    }
                    _ => return failed(),
                }
            }
        };
        match result {
            Ok(value) => {
                changed(value);
                ExitCode::SUCCESS
            }
            Err(_) => failed(),
        }
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    unix::run().await
}
