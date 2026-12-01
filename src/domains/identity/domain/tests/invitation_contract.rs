use r_i_domain::invitations::{InvitationLifetime, RecipientEmail};

#[test]
fn recipient_and_lifetime_are_validated() {
    assert_eq!(
        RecipientEmail::parse("Alice@EXAMPLE.COM").unwrap().as_str(),
        "Alice@example.com"
    );
    for invalid in [
        "alice",
        "a..b@example.com",
        ".a@example.com",
        "a@localhost",
        "a@-example.com",
        "a@ex..com",
        "a@example.com ",
        "a\n@example.com",
        "a@éxample.com",
    ] {
        assert!(RecipientEmail::parse(invalid).is_err());
    }
    assert!(InvitationLifetime::new(0).is_err());
    assert!(InvitationLifetime::new(604801).is_err());
    assert_eq!(InvitationLifetime::new(3600).unwrap().seconds(), 3600);
}
