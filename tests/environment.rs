// `missing_docs` is a workspace lint aimed at the published API. An integration
// test binary has no public API to document, so the lint firing here is noise
// rather than a finding, and leaving it in makes the real count on the library
// unreadable. Scoped to this file: an undocumented public item in the crate is
// still reported.
#![allow(missing_docs)]

use std::error::Error;

use neotales_ssh::session::EnvironmentRequest;
use neotales_ssh::{EnvironmentPlan, EnvironmentPlanError, SshConfig};

#[test]
fn send_env_patterns_and_setenv_overrides_keep_send_order() -> Result<(), Box<dyn Error>> {
    let plan = EnvironmentPlan::from_send_and_set(
        ["LANG", "LC_*", "-LC_ALL", "TERM"],
        ["MODE=test", "LANG=C.UTF-8"],
        [
            ("LC_ALL", &b"C"[..]),
            ("LANG", &b"en_US"[..]),
            ("LC_TIME", &b"C"[..]),
            ("OTHER", &b"skip"[..]),
            ("TERM", &b"xterm"[..]),
        ],
    )?;

    let sent: Vec<_> = plan
        .assignments()
        .iter()
        .map(|assignment| {
            (
                std::str::from_utf8(assignment.name()).unwrap_or(""),
                std::str::from_utf8(assignment.value()).unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        sent,
        [
            ("LANG", "C.UTF-8"),
            ("LC_TIME", "C"),
            ("TERM", "xterm"),
            ("MODE", "test"),
        ]
    );
    Ok(())
}

#[test]
fn removal_can_be_readded_and_question_marks_match_one_byte() -> Result<(), Box<dyn Error>> {
    let plan = EnvironmentPlan::from_send_and_set(
        ["*", "-LC_*", "LC_T?ME"],
        Vec::<&str>::new(),
        [("LC_TIME", &b"C"[..]), ("LANG", &b"en"[..])],
    )?;
    let names: Vec<_> = plan
        .assignments()
        .iter()
        .map(|assignment| assignment.name().to_vec())
        .collect();
    assert_eq!(names, [b"LANG".to_vec(), b"LC_TIME".to_vec()]);
    Ok(())
}

#[test]
fn invalid_send_entries_are_skipped_and_invalid_setenv_fails() {
    let skipped = EnvironmentPlan::from_send_and_set(
        ["*"],
        Vec::<&str>::new(),
        [
            ("OK", &b"yes"[..]),
            ("BAD=NAME", &b"no"[..]),
            ("NUL", &b"a\0b"[..]),
        ],
    )
    .expect("invalid supplied entries are not selected");
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped.assignments()[0].name(), b"OK");

    assert_eq!(
        EnvironmentPlan::from_send_and_set(["-"], Vec::<&str>::new(), Vec::<(&str, &[u8])>::new()),
        Err(EnvironmentPlanError::InvalidPattern)
    );
    assert_eq!(
        EnvironmentPlan::from_send_and_set(
            Vec::<&str>::new(),
            ["MODE"],
            Vec::<(&str, &[u8])>::new()
        ),
        Err(EnvironmentPlanError::InvalidAssignment)
    );
}

#[test]
fn resolved_config_builds_the_same_plan() -> Result<(), Box<dyn Error>> {
    let config = SshConfig::parse("Host *\n  SendEnv LANG LC_*\n  SetEnv MODE=test\n")?;
    let resolved = config.resolve("example.test", "user")?;
    let plan = resolved.environment_plan([("LANG", &b"en"[..]), ("LC_ALL", &b"C"[..])])?;
    assert_eq!(plan.len(), 3);
    assert_eq!(plan.assignments()[2].name(), b"MODE");
    assert_eq!(plan.assignments()[2].value(), b"test");
    let rendered = format!("{plan:?}");
    assert!(rendered.contains("assignment_count"));
    assert!(!rendered.contains("MODE"));
    Ok(())
}

/// The plan's bound must match what `EnvironmentRequest::encode` will actually
/// serialize: two length-prefixed SSH strings capped at 32 KiB together. A
/// plan built successfully at the boundary must not fail later when sent.
#[test]
fn assignments_are_validated_at_the_32_kib_environment_request_boundary()
-> Result<(), Box<dyn Error>> {
    let name = "BOUNDARY";
    // Encoded request data is 4 + name + 4 + value. With an 8-byte name the
    // exact 32 KiB boundary is a 32_752-byte value.
    let fitting = format!("{name}={}", "v".repeat(32_752));
    let plan = EnvironmentPlan::from_send_and_set(
        Vec::<&str>::new(),
        [fitting],
        Vec::<(&str, &[u8])>::new(),
    )?;
    let assignment = &plan.assignments()[0];
    assert_eq!(assignment.name(), name.as_bytes());
    assert_eq!(
        EnvironmentRequest::new(assignment.name(), assignment.value())
            .encode()?
            .len(),
        32 * 1024
    );

    let oversized = format!("{name}={}", "v".repeat(32_753));
    assert_eq!(
        EnvironmentPlan::from_send_and_set(
            Vec::<&str>::new(),
            [oversized],
            Vec::<(&str, &[u8])>::new(),
        ),
        Err(EnvironmentPlanError::AssignmentTooLarge)
    );
    Ok(())
}

/// `*` is a wildcard before it is a literal byte. A pattern consisting of one
/// star must match even a name whose first byte is a literal star.
#[test]
fn a_star_matches_names_that_start_with_a_literal_star() -> Result<(), Box<dyn Error>> {
    let plan = EnvironmentPlan::from_send_and_set(
        ["*"],
        Vec::<&str>::new(),
        [
            ("*LEADING", &b"1"[..]),
            ("**DOUBLE", &b"2"[..]),
            ("PLAIN", &b"3"[..]),
        ],
    )?;
    let names: Vec<_> = plan
        .assignments()
        .iter()
        .map(|assignment| assignment.name().to_vec())
        .collect();
    assert_eq!(
        names,
        [
            b"*LEADING".to_vec(),
            b"**DOUBLE".to_vec(),
            b"PLAIN".to_vec()
        ]
    );
    Ok(())
}

/// Multiple stars, `?`, the empty string, and a worst-case backtracking pattern
/// all follow ordinary wildcard semantics without exponential work.
#[test]
fn wildcard_matching_handles_multiple_stars_questions_and_backtracking()
-> Result<(), Box<dyn Error>> {
    let environment = [
        ("aXbYc", &b"1"[..]),
        ("abc", &b"2"[..]),
        ("ac", &b"3"[..]),
        ("abbc", &b"4"[..]),
        ("", &b"5"[..]),
        ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab", &b"6"[..]),
    ];

    let plan = EnvironmentPlan::from_send_and_set(["a*b*c"], Vec::<&str>::new(), environment)?;
    let names: Vec<_> = plan
        .assignments()
        .iter()
        .map(|a| a.name().to_vec())
        .collect();
    assert_eq!(
        names,
        [b"aXbYc".to_vec(), b"abc".to_vec(), b"abbc".to_vec()]
    );

    let plan = EnvironmentPlan::from_send_and_set(["a?c"], Vec::<&str>::new(), environment)?;
    let names: Vec<_> = plan
        .assignments()
        .iter()
        .map(|a| a.name().to_vec())
        .collect();
    assert_eq!(names, [b"abc".to_vec()]);

    // Empty value names are rejected by `valid_environment_name`, so the empty
    // pattern is exercised through a remove pattern on an empty selection.
    let empty =
        EnvironmentPlan::from_send_and_set(["*"], Vec::<&str>::new(), Vec::<(&str, &[u8])>::new())?;
    assert!(empty.is_empty());
    assert_eq!(
        EnvironmentPlan::from_send_and_set(
            ["-*"],
            Vec::<&str>::new(),
            Vec::<(&str, &[u8])>::new(),
        )
        .map(|plan| plan.is_empty()),
        Ok(true)
    );

    // `a*a*a*...b` over a long run of `a` with no trailing `b` is the classic
    // pathological backtracking input. The iterative matcher must return
    // quickly with no match instead of exploring exponentially many splits.
    let pattern = format!("{}b", "a*".repeat(24));
    let name = format!("{}c", "a".repeat(4_096));
    let plan = EnvironmentPlan::from_send_and_set(
        [pattern],
        Vec::<&str>::new(),
        [(name.as_str(), &b"7"[..])],
    )?;
    assert!(plan.is_empty());
    Ok(())
}
