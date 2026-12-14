// `missing_docs` is a workspace lint aimed at the published API. An integration
// test binary has no public API to document, so the lint firing here is noise
// rather than a finding, and leaving it in makes the real count on the library
// unreadable. Scoped to this file: an undocumented public item in the crate is
// still reported.
#![allow(missing_docs, unreachable_pub)]

#[path = "../src/known_hosts.rs"]
mod known_hosts;

use std::error::Error;

#[cfg(not(feature = "hashed-known-hosts"))]
use known_hosts::hash_hostname;
use known_hosts::{
    AppendEntry, DEFAULT_MAX_KNOWN_HOSTS_BYTES, DEFAULT_MAX_KNOWN_HOSTS_ENTRIES, KnownHosts,
    KnownHostsError, KnownHostsLimits, KnownHostsMarker, KnownHostsStatus, decode_base64,
    encode_base64, fingerprint_sha256, format_append_entry,
};
#[cfg(feature = "hashed-known-hosts")]
use known_hosts::{
    append, append_certificate_authority, append_hashed, append_plain, append_revoked,
    format_append_entry_with_salt, hash_host_token_with_salt, try_host_token,
};
use neotales_ssh::Writer;

const ALGORITHM: &str = "ssh-ed25519";

#[test]
fn parses_comments_plain_patterns_and_nondefault_ports() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x11)?;
    let encoded = encode_base64(&key);
    let text = format!(
        "\n  # ignored comment\napi*.example,!bastion.example {ALGORITHM} {encoded}\n\
         api?.example {ALGORITHM} {encoded}\n\
         [db.example]:2200 {ALGORITHM} {encoded}\n"
    );
    let hosts = KnownHosts::parse(&text)?;

    assert_eq!(
        hosts.check("api.example", 22, &key),
        KnownHostsStatus::Trusted
    );
    assert_eq!(
        hosts.check("bastion.example", 22, &key),
        KnownHostsStatus::NotFound
    );
    assert_eq!(
        hosts.check("APX.EXAMPLE", 22, &key),
        KnownHostsStatus::NotFound
    );
    assert_eq!(
        hosts.check("apx.example", 22, &key),
        KnownHostsStatus::NotFound
    );
    // Plain host patterns fold ASCII case, as OpenSSH's `match_hostname` does.
    assert_eq!(
        hosts.check("API.EXAMPLE", 22, &key),
        KnownHostsStatus::Trusted
    );
    assert_eq!(
        hosts.check("db.example", 2200, &key),
        KnownHostsStatus::Trusted
    );
    assert_eq!(
        hosts.check("db.example", 22, &key),
        KnownHostsStatus::NotFound
    );
    assert_eq!(hosts.len(), 3);
    Ok(())
}

#[cfg(feature = "hashed-known-hosts")]
#[test]
fn matches_hashed_entries_and_pins_the_encoding() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x22)?;
    let salt = [0x33_u8; 20];
    let host_token = try_host_token("hashed.example", 22)?;
    let hashed = hash_host_token_with_salt(&host_token, &salt)?;
    let line = format!("{hashed} {ALGORITHM} {}", encode_base64(&key));
    let port_token = try_host_token("hashed.example", 2200)?;
    let hashed_port = hash_host_token_with_salt(&port_token, &salt)?;
    let port_line = format!("{hashed_port} {ALGORITHM} {}", encode_base64(&key));
    let hosts = KnownHosts::parse(&format!("{line}\n{port_line}\n"))?;

    assert_eq!(
        hashed,
        "|1|MzMzMzMzMzMzMzMzMzMzMzMzMzM=|ZwTv6WWoDbmNa7vP5hekfHBLS20="
    );
    assert_eq!(
        hosts.check("hashed.example", 22, &key),
        KnownHostsStatus::Trusted
    );
    assert_eq!(
        hosts.check("hashed.example", 2200, &key),
        KnownHostsStatus::Trusted
    );
    assert_eq!(
        hosts.check("other.example", 22, &key),
        KnownHostsStatus::NotFound
    );
    Ok(())
}

#[test]
fn applies_decision_order_and_never_accepts_a_revoked_key() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x44)?;
    let changed = key_blob(0x55)?;
    let line = format!(
        "server.example {ALGORITHM} {}\n@revoked server.example {ALGORITHM} {}\n",
        encode_base64(&key),
        encode_base64(&key)
    );
    let hosts = KnownHosts::parse(&line)?;

    assert_eq!(
        hosts.check("server.example", 22, &key),
        KnownHostsStatus::Revoked
    );
    assert_eq!(
        hosts.check("server.example", 22, &changed),
        KnownHostsStatus::Changed
    );

    let revoked_only = KnownHosts::parse(&format!(
        "@revoked revoked.example {ALGORITHM} {}\n",
        encode_base64(&key)
    ))?;
    assert_eq!(
        revoked_only.check("revoked.example", 22, &key),
        KnownHostsStatus::Revoked
    );
    assert_eq!(
        revoked_only.check("revoked.example", 22, &changed),
        KnownHostsStatus::NotFound
    );
    Ok(())
}

#[test]
fn a_certificate_authority_line_does_not_trust_a_raw_host_key() -> Result<(), Box<dyn Error>> {
    let authority = key_blob(0x66)?;
    let other = key_blob(0x77)?;
    let hosts = KnownHosts::parse(&format!(
        "@cert-authority ca.example {ALGORITHM} {}\n",
        encode_base64(&authority)
    ))?;

    let status = hosts.check("ca.example", 22, &authority);
    assert_eq!(status, KnownHostsStatus::CertificateAuthority);
    assert!(!status.is_trusted());
    assert_eq!(
        hosts.check("ca.example", 22, &other),
        KnownHostsStatus::NotFound
    );

    // A CA match outranks `Changed`, but it is still not trust for a raw key.
    let with_changed_plain = KnownHosts::parse(&format!(
        "ca.example {ALGORITHM} {}\n@cert-authority ca.example {ALGORITHM} {}\n",
        encode_base64(&other),
        encode_base64(&authority)
    ))?;
    let status = with_changed_plain.check("ca.example", 22, &authority);
    assert_eq!(status, KnownHostsStatus::CertificateAuthority);
    assert!(!status.is_trusted());
    assert_eq!(
        with_changed_plain.check("ca.example", 22, &other),
        KnownHostsStatus::Trusted
    );
    Ok(())
}

#[cfg(feature = "hashed-known-hosts")]
#[test]
fn append_writes_plain_hashed_and_marked_lines() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x88)?;
    let mut plain = Vec::new();
    append_plain(&mut plain, "plain.example", 22, &key)?;
    append_hashed(&mut plain, "hashed.example", 2200, &key)?;
    append_revoked(&mut plain, "revoked.example", 22, &key)?;
    append_certificate_authority(&mut plain, "ca.example", 22, &key)?;

    assert!(plain.ends_with(b"\n"));
    let text = std::str::from_utf8(&plain)?;
    let hosts = KnownHosts::parse(text)?;
    assert_eq!(
        hosts.check("plain.example", 22, &key),
        KnownHostsStatus::Trusted
    );
    assert_eq!(
        hosts.check("hashed.example", 2200, &key),
        KnownHostsStatus::Trusted
    );
    assert_eq!(
        hosts.check("revoked.example", 22, &key),
        KnownHostsStatus::Revoked
    );
    assert_eq!(
        hosts.check("ca.example", 22, &key),
        KnownHostsStatus::CertificateAuthority
    );

    let entry = AppendEntry::new(["fixed.example"], &key, KnownHostsMarker::None, true)?;
    let fixed = format_append_entry_with_salt(&entry, &[0x5a; 20])?;
    let expected = hash_host_token_with_salt("fixed.example", &[0x5a; 20])?;
    assert!(fixed.starts_with(&format!("{expected} ")));
    assert!(fixed.ends_with('\n'));
    Ok(())
}

/// Without the feature a `|1|` token is an explicit error, never a silent
/// "not found": a caller that believes it checked a hashed entry must not be
/// told the host is absent when the check never ran.
#[cfg(not(feature = "hashed-known-hosts"))]
#[test]
fn hashed_entries_are_rejected_when_the_feature_is_off() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0xcc)?;
    let line = format!(
        "|1|MzMzMzMzMzMzMzMzMzMzMzMzMzM=|ZwTv6WWoDbmNa7vP5hekfHBLS20= {ALGORITHM} {}",
        encode_base64(&key)
    );
    assert_eq!(
        KnownHosts::parse(&line),
        Err(KnownHostsError::UnsupportedHashedHost)
    );
    assert_eq!(
        hash_hostname("hashed.example", 22),
        Err(KnownHostsError::UnsupportedHashedHost)
    );
    assert_eq!(
        known_hosts::hash_host_token("hashed.example"),
        Err(KnownHostsError::UnsupportedHashedHost)
    );
    Ok(())
}

#[test]
fn fingerprint_is_stable_and_unpadded() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x42)?;
    assert_eq!(
        fingerprint_sha256(&key),
        "SHA256:LgZpRzWEAbVvBimxTv69/UB88PD8jyOSDqfozr+iNX0"
    );
    assert!(!fingerprint_sha256(&key).contains('='));
    Ok(())
}

#[test]
fn malformed_markers_and_base64_reject_the_whole_document() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x99)?;
    let valid = format!("server.example {ALGORITHM} {}", encode_base64(&key));
    let text = format!(
        "{valid}\n@unknown server.example {ALGORITHM} {}\n",
        encode_base64(&key)
    );
    assert!(KnownHosts::parse(&text).is_err());
    assert!(KnownHosts::parse(&format!("{valid} @unknown")).is_err());
    assert!(KnownHosts::parse("server.example ssh-ed25564 !!!").is_err());
    assert_eq!(decode_base64("aGVsbG8=")?, b"hello");
    assert!(decode_base64("aGVsbG8").is_err());
    assert!(decode_base64("aGVsbG8===").is_err());
    Ok(())
}

#[test]
fn a_changed_key_is_rejected_by_an_existing_plain_line() -> Result<(), Box<dyn Error>> {
    let trusted = key_blob(0xaa)?;
    let replacement = key_blob(0xbb)?;
    let hosts = KnownHosts::parse(&format!(
        "server.example {ALGORITHM} {}",
        encode_base64(&trusted)
    ))?;

    assert_eq!(
        hosts.check("server.example", 22, &replacement),
        KnownHostsStatus::Changed
    );
    assert!(!hosts.check("server.example", 22, &replacement).is_trusted());

    let mismatched_algorithm = KnownHosts::parse(&format!(
        "server.example ssh-rsa {}",
        encode_base64(&trusted)
    ))?;
    assert_eq!(
        mismatched_algorithm.check("server.example", 22, &trusted),
        KnownHostsStatus::Changed
    );
    Ok(())
}

#[cfg(feature = "hashed-known-hosts")]
#[test]
fn append_accepts_well_formed_hashed_patterns() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x12)?;
    let salt = [0x21_u8; 20];
    let hashed = hash_host_token_with_salt(&try_host_token("hashed.example", 22)?, &salt)?;
    assert!(hashed.starts_with("|1|"));

    let entry = AppendEntry::new([hashed.clone()], &key, KnownHostsMarker::None, false)?;
    let line = format_append_entry(&entry)?;
    assert!(line.starts_with(&format!("{hashed} ")));
    let mut written = Vec::new();
    append(&mut written, &entry)?;
    assert_eq!(written, line.into_bytes());

    let parsed = KnownHosts::parse(&String::from_utf8(written)?)?;
    assert_eq!(
        parsed.check("hashed.example", 22, &key),
        KnownHostsStatus::Trusted
    );

    // A negated hash is a valid pattern too. On its own line it excludes the
    // line, so the host is not matched by it.
    let negated = format!("!{hashed}");
    let entry = AppendEntry::new([hashed, negated], &key, KnownHostsMarker::None, false)?;
    let parsed = KnownHosts::parse(&format_append_entry(&entry)?)?;
    assert_eq!(
        parsed.check("hashed.example", 22, &key),
        KnownHostsStatus::NotFound
    );
    Ok(())
}

#[cfg(feature = "hashed-known-hosts")]
#[test]
fn append_rejects_malformed_hashed_patterns() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x13)?;
    for pattern in [
        "|1|",
        "|1|onlysalt",
        "|1|MZ=|Zw==",
        "|1|MzMzMzMzMzMzMzMzMzMzMzMzMzM=|!!!!",
        "!|1|MzMzMzMzMzMzMzMzMzMzMzMzMzM=",
    ] {
        let entry = AppendEntry::new([pattern], &key, KnownHostsMarker::None, false)?;
        assert_eq!(
            format_append_entry(&entry),
            Err(KnownHostsError::InvalidHashedHost),
            "pattern {pattern} should be rejected"
        );
    }
    Ok(())
}

/// Without the feature, appending a `|1|` pattern must fail rather than write
/// an entry this build could never match.
#[cfg(not(feature = "hashed-known-hosts"))]
#[test]
fn appending_a_hashed_pattern_fails_without_the_feature() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x14)?;
    for pattern in [
        "|1|MzMzMzMzMzMzMzMzMzMzMzMzMzM=|ZwTv6WWoDbmNa7vP5hekfHBLS20=",
        "!|1|MzMzMzMzMzMzMzMzMzMzMzMzMzM=|ZwTv6WWoDbmNa7vP5hekfHBLS20=",
    ] {
        let entry = AppendEntry::new([pattern], &key, KnownHostsMarker::None, false)?;
        assert_eq!(
            format_append_entry(&entry),
            Err(KnownHostsError::UnsupportedHashedHost),
            "pattern {pattern} should be rejected without the feature"
        );
    }
    Ok(())
}

#[test]
fn negation_excludes_only_its_own_line_and_case_is_folded() -> Result<(), Box<dyn Error>> {
    let first = key_blob(0x1a)?;
    let second = key_blob(0x1b)?;
    let hosts = KnownHosts::parse(&format!(
        "*.example,!Server.Example {ALGORITHM} {}\nserver.example {ALGORITHM} {}\n",
        encode_base64(&first),
        encode_base64(&second)
    ))?;

    assert_eq!(
        hosts.check("SERVER.EXAMPLE", 22, &second),
        KnownHostsStatus::Trusted
    );
    assert_eq!(
        hosts.check("server.example", 22, &first),
        KnownHostsStatus::Changed
    );
    assert_eq!(
        hosts.check("other.example", 22, &first),
        KnownHostsStatus::Trusted
    );
    Ok(())
}

#[test]
fn certificate_authority_lookup_prioritizes_revocation_and_ignores_plain_entries()
-> Result<(), Box<dyn Error>> {
    let authority = key_blob(0x18)?;
    let other = key_blob(0x19)?;
    let hosts = KnownHosts::parse(&format!(
        "ca.example {ALGORITHM} {}\n@cert-authority ca.example {ALGORITHM} {}\n",
        encode_base64(&other),
        encode_base64(&authority)
    ))?;

    assert_eq!(
        hosts.check_certificate_authority("ca.example", 22, &authority),
        KnownHostsStatus::CertificateAuthority
    );
    // A plain entry for the same host does not become a CA and does not mask
    // the marker.
    assert_eq!(
        hosts.check_certificate_authority("ca.example", 22, &other),
        KnownHostsStatus::NotFound
    );
    assert_eq!(
        hosts.check_certificate_authority("elsewhere.example", 22, &authority),
        KnownHostsStatus::NotFound
    );

    let revoked = KnownHosts::parse(&format!(
        "@cert-authority ca.example {ALGORITHM} {}\n@revoked ca.example {ALGORITHM} {}\n",
        encode_base64(&authority),
        encode_base64(&authority)
    ))?;
    assert_eq!(
        revoked.check_certificate_authority("ca.example", 22, &authority),
        KnownHostsStatus::Revoked
    );
    Ok(())
}

#[test]
fn has_certificate_authority_matches_host_and_port_only() -> Result<(), Box<dyn Error>> {
    let authority = key_blob(0x1c)?;
    let pin = key_blob(0x1d)?;
    let hosts = KnownHosts::parse(&format!(
        "@cert-authority ca.example {ALGORITHM} {auth}\n\
         @cert-authority *.wild.example {ALGORITHM} {auth}\n\
         @cert-authority !blocked.wild.example,*.wild.example {ALGORITHM} {auth}\n\
         @cert-authority [ported.example]:2200 {ALGORITHM} {auth}\n\
         pin.example {ALGORITHM} {pin}\n\
         @revoked revoked.example {ALGORITHM} {auth}\n",
        auth = encode_base64(&authority),
        pin = encode_base64(&pin),
    ))?;

    // A matching CA entry counts regardless of the stored key blob, and
    // plain/revoked lines never count.
    assert!(hosts.has_certificate_authority("ca.example", 22));
    assert!(hosts.has_certificate_authority("CA.EXAMPLE", 22));
    assert!(!hosts.has_certificate_authority("pin.example", 22));
    assert!(!hosts.has_certificate_authority("revoked.example", 22));

    // Host patterns follow the same wildcard and negation rules as the
    // other lookups: the negated line alone does not match its host, but a
    // separate wildcard CA line still does.
    assert!(hosts.has_certificate_authority("host.wild.example", 22));
    assert!(hosts.has_certificate_authority("blocked.wild.example", 22));

    // Port is part of the host token: bare names are port 22 only.
    assert!(!hosts.has_certificate_authority("ca.example", 2200));
    assert!(hosts.has_certificate_authority("ported.example", 2200));
    assert!(!hosts.has_certificate_authority("ported.example", 22));

    // Unknown and invalid targets report no CA rather than an error.
    assert!(!hosts.has_certificate_authority("absent.example", 22));
    assert!(!hosts.has_certificate_authority("", 22));
    assert!(!hosts.has_certificate_authority("ca.example", 0));
    assert!(!KnownHosts::default().has_certificate_authority("ca.example", 22));
    Ok(())
}

#[cfg(feature = "hashed-known-hosts")]
#[test]
fn has_certificate_authority_matches_hashed_entries() -> Result<(), Box<dyn Error>> {
    let authority = key_blob(0x1e)?;
    let hashed = hash_host_token_with_salt(&try_host_token("hashed-ca.example", 22)?, &[0x5a; 20])?;
    let hosts = KnownHosts::parse(&format!(
        "@cert-authority {hashed} {ALGORITHM} {}\n",
        encode_base64(&authority)
    ))?;

    assert!(hosts.has_certificate_authority("hashed-ca.example", 22));
    assert!(!hosts.has_certificate_authority("other.example", 22));
    Ok(())
}

#[test]
fn parse_limits_fail_closed() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x15)?;
    let encoded = encode_base64(&key);
    let line = format!("a.example {ALGORITHM} {encoded}");

    assert_eq!(
        KnownHosts::parse_with_limits(&line, KnownHostsLimits::new(line.len() - 1, 10, 10)),
        Err(KnownHostsError::LimitExceeded)
    );
    assert_eq!(
        KnownHosts::parse_with_limits(
            &format!("{line}\n{line}\n"),
            KnownHostsLimits::new(4096, 1, 10)
        ),
        Err(KnownHostsError::LimitExceeded)
    );
    let patterns = (0..4)
        .map(|index| format!("h{index}.example"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        KnownHosts::parse_with_limits(
            &format!("{patterns} {ALGORITHM} {encoded}"),
            KnownHostsLimits::new(4096, 10, 3)
        ),
        Err(KnownHostsError::LimitExceeded)
    );

    // A document exactly at every bound still parses.
    let hosts = KnownHosts::parse_with_limits(&line, KnownHostsLimits::new(line.len(), 1, 1))?;
    assert_eq!(hosts.len(), 1);
    Ok(())
}

#[test]
fn default_byte_and_entry_limits_are_enforced() {
    let oversized = "#".repeat(DEFAULT_MAX_KNOWN_HOSTS_BYTES + 1);
    assert_eq!(
        KnownHosts::parse(&oversized),
        Err(KnownHostsError::LimitExceeded)
    );

    let line = "h ssh-ed25519 AAAA\n";
    let at_limit = line.repeat(DEFAULT_MAX_KNOWN_HOSTS_ENTRIES);
    assert_eq!(
        KnownHosts::parse(&at_limit).map(|hosts| hosts.len()),
        Ok(DEFAULT_MAX_KNOWN_HOSTS_ENTRIES)
    );
    assert_eq!(
        KnownHosts::parse(&format!("{at_limit}{line}")),
        Err(KnownHostsError::LimitExceeded)
    );
}

#[test]
fn from_path_reads_bounded_and_parses() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x16)?;
    let line = format!("path.example {ALGORITHM} {}\n", encode_base64(&key));
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "neotales-known-hosts-{}-{nanos}",
        std::process::id()
    ));
    std::fs::write(&path, &line)?;

    let parsed = KnownHosts::from_path(&path);
    let oversized =
        KnownHosts::from_path_with_limits(&path, KnownHostsLimits::new(line.len() - 1, 10, 10));
    std::fs::remove_file(&path)?;

    let hosts = parsed?;
    assert_eq!(
        hosts.check("path.example", 22, &key),
        KnownHostsStatus::Trusted
    );
    assert_eq!(oversized, Err(KnownHostsError::LimitExceeded));
    Ok(())
}

#[test]
fn debug_output_does_not_leak_entries_or_keys() -> Result<(), Box<dyn Error>> {
    let key = key_blob(0x17)?;
    let encoded = encode_base64(&key);
    let hosts = KnownHosts::parse(&format!("secret.example {ALGORITHM} {encoded}\n"))?;
    let debug = format!("{hosts:?}");
    assert_eq!(debug, "KnownHosts { entries: 1 }");
    assert!(!debug.contains("secret.example"));
    assert!(!debug.contains(&encoded));

    let entry = AppendEntry::new(["secret.example"], &key, KnownHostsMarker::None, false)?;
    let debug = format!("{entry:?}");
    assert!(debug.contains("host_patterns: 1"));
    assert!(debug.contains("key_blob_len"));
    assert!(!debug.contains("secret.example"));
    assert!(!debug.contains(&encoded));
    Ok(())
}

fn key_blob(fill: u8) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut writer = Writer::new();
    writer.write_string(ALGORITHM)?;
    let point = [fill; 32];
    writer.write_string(&point)?;
    Ok(writer.into_bytes())
}
