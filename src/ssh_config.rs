//! A small, side-effect-free parser and resolver for OpenSSH client configuration.
//!
//! This module deliberately treats configuration as text.  It does not open
//! files, inspect the environment, expand home-directory shortcuts, or run a
//! proxy command.  [`SshConfig::resolve`] only performs the token substitutions
//! documented for the selected values and returns the resulting text to the
//! caller.

#![allow(clippy::module_name_repetitions, dead_code)]

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Component, Path};
use std::str::FromStr;

/// Maximum byte length of one configuration file, root or included.
pub const MAX_CONFIG_FILE_BYTES: usize = 1_048_576;
/// Maximum aggregate byte length of the root document and every included file.
pub const MAX_CONFIG_TOTAL_BYTES: usize = 1_048_576;
/// Maximum number of non-empty directives processed across all files.
pub const MAX_CONFIG_DIRECTIVES: usize = 4_096;
/// Maximum byte length of one token-expanded value.
pub const MAX_EXPANDED_TOKEN_BYTES: usize = 4_096;
/// Maximum recursion depth for nested `Include` directives.
const MAX_INCLUDE_DEPTH: usize = 8;
/// Maximum number of `Include` files loaded for one parse.
const MAX_INCLUDE_FILES: usize = 16;

/// Shell metacharacters rejected in a substituted `ProxyCommand`/`ProxyJump`
/// host or user.
const SHELL_METACHARACTERS: &[char] = &[
    ';', '|', '&', '$', '`', '\'', '"', '\\', '<', '>', '(', ')', '{', '}', '[', ']', '*', '?',
    '!', '~', '#',
];

/// An error produced while parsing or resolving an SSH client configuration.
///
/// Error values intentionally do not contain configuration text.  This keeps
/// diagnostics bounded even when a caller parses an untrusted document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SshConfigError {
    /// A non-empty line could not be separated into a keyword and value.
    MalformedLine,
    /// A double-quoted value was not closed before the end of the line.
    UnterminatedQuote,
    /// A known keyword was written without a value.
    MissingValue,
    /// A `Host` or `Match host` pattern was empty or malformed.
    InvalidHostPattern,
    /// A `Match` directive did not contain a usable criterion.
    InvalidMatch,
    /// A yes/no option contained something other than `yes` or `no`.
    InvalidBoolean,
    /// An integer option was negative, empty, or outside the supported range.
    InvalidInteger,
    /// A port was outside the range 1 through 65535.
    InvalidPort,
    /// `StrictHostKeyChecking` was not one of the four supported values.
    InvalidStrictHostKeyChecking,
    /// A token-expanded keyword contained an unsupported percent sequence.
    InvalidToken,
    /// `Include` is deliberately unsupported by this text-only module.
    Include,
    /// An algorithm list was empty, duplicated, modified, or contained an unimplemented name.
    InvalidAlgorithm,
    /// Include path invalid or limits exceeded.
    InvalidInclude,
    /// A `ProxyJump` value or a resolved proxy route was malformed or unsafe.
    InvalidProxyRoute,
}

impl fmt::Display for SshConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedLine => formatter.write_str("SSH configuration line is malformed"),
            Self::UnterminatedQuote => {
                formatter.write_str("SSH configuration contains an unterminated quote")
            }
            Self::MissingValue => formatter.write_str("SSH configuration keyword has no value"),
            Self::InvalidHostPattern => {
                formatter.write_str("SSH configuration contains an invalid host pattern")
            }
            Self::InvalidMatch => {
                formatter.write_str("SSH configuration contains an invalid Match")
            }
            Self::InvalidBoolean => {
                formatter.write_str("SSH configuration boolean must be yes or no")
            }
            Self::InvalidInteger => formatter.write_str("SSH configuration integer is invalid"),
            Self::InvalidPort => formatter.write_str("SSH configuration port is invalid"),
            Self::InvalidStrictHostKeyChecking => {
                formatter.write_str("SSH StrictHostKeyChecking must be yes, no, ask, or accept-new")
            }
            Self::InvalidToken => {
                formatter.write_str("SSH configuration contains an unsupported token")
            }
            Self::Include => {
                formatter.write_str("SSH configuration Include directives are unsupported")
            }
            Self::InvalidAlgorithm => {
                formatter.write_str("SSH configuration algorithm list is unsupported")
            }
            Self::InvalidInclude => {
                formatter.write_str("SSH configuration include is invalid or exceeds limits")
            }
            Self::InvalidProxyRoute => {
                formatter.write_str("SSH configuration proxy route is invalid or unsafe")
            }
        }
    }
}

impl std::error::Error for SshConfigError {}

/// A compatibility name for [`SshConfigError`].
pub type Error = SshConfigError;

/// A compatibility name for [`SshConfigError`].
pub type ParseError = SshConfigError;

/// A parsed SSH client configuration document.
///
/// The document retains stanzas in source order.  Scalar options use the first
/// value obtained from an applicable stanza, while the designated list options
/// retain every value in source order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SshConfig {
    stanzas: Vec<Stanza>,
}

impl SshConfig {
    /// Parses an SSH client configuration from text.
    ///
    /// `Host` and `Match` directives start new stanzas.  Lines before the first
    /// stanza are treated as an implicit `Host *` stanza.  `Include` is rejected
    /// without inspecting its path.
    ///
    /// # Errors
    ///
    /// Returns [`SshConfigError`] for malformed syntax, invalid known values,
    /// unsupported `Include`, or malformed host and match patterns.
    pub fn parse(text: &str) -> Result<Self, SshConfigError> {
        parse_document(text)
    }

    /// Parses configuration using a caller-supplied Include loader.
    ///
    /// `loader` receives each `Include` path exactly as it appears after
    /// `lex_line` quoting and comment removal. Included files are parsed with
    /// the enclosing `Host`/`Match` stanza still in scope, so their plain
    /// directives belong to that stanza; the enclosing context is restored
    /// after each file, so a `Host *` inside the file cannot change the scope
    /// of later parent lines. Per-file and aggregate byte budgets and a global
    /// directive count are enforced.
    ///
    /// # Errors
    /// Returns syntax errors, loader errors, or [`SshConfigError::InvalidInclude`]
    /// when a byte, directive, depth, or include-count limit is exceeded.
    pub fn parse_with_loader<F>(text: &str, loader: &mut F) -> Result<Self, SshConfigError>
    where
        F: FnMut(&str) -> Result<String, SshConfigError>,
    {
        let mut loader = Some(loader as &mut dyn FnMut(&str) -> Result<String, SshConfigError>);
        parse_document_with_loader(text, &mut loader)
    }

    /// Resolves this document for one original command-line host.
    ///
    /// Resolution walks stanzas from top to bottom.  `Host` patterns always
    /// compare against `original_host`; `Match host` compares against the
    /// `HostName` obtained by an earlier applicable stanza, or the original
    /// host when no such value has been obtained.  Token expansion is performed
    /// only after that scan.
    ///
    /// # Errors
    ///
    /// Returns [`SshConfigError::InvalidToken`] when a selected token-expanded
    /// keyword contains an unsupported percent sequence.
    pub fn resolve(
        &self,
        original_host: &str,
        default_user: &str,
    ) -> Result<ResolvedConfig, SshConfigError> {
        let mut values = Accumulator::default();
        for stanza in &self.stanzas {
            let current_remote_host = match values.hostname.as_deref() {
                Some(hostname) => hostname,
                None => original_host,
            };
            if stanza.applies(original_host, current_remote_host) {
                for entry in &stanza.entries {
                    values.apply(entry)?;
                }
            }
        }
        values.into_resolved(original_host, default_user)
    }

    /// Returns whether the parsed document contains no stanzas.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stanzas.is_empty()
    }
}

/// Builds a loader that reads relative files confined to `root`.
///
/// Each file is read through a bounded reader, so a file larger than
/// [`MAX_CONFIG_FILE_BYTES`] is rejected instead of being loaded whole.
pub fn directory_include_loader(
    root: impl AsRef<Path>,
) -> impl FnMut(&str) -> Result<String, SshConfigError> {
    let root = fs::canonicalize(root).map_err(|_| SshConfigError::InvalidInclude);
    move |name| {
        let root = root.as_ref().map_err(|_| SshConfigError::InvalidInclude)?;
        let path = Path::new(name);
        if path.is_absolute()
            || path.components().any(|part| {
                matches!(
                    part,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(SshConfigError::InvalidInclude);
        }
        let full = fs::canonicalize(root.join(path)).map_err(|_| SshConfigError::InvalidInclude)?;
        if !full.starts_with(root) || !full.is_file() {
            return Err(SshConfigError::InvalidInclude);
        }
        let file = fs::File::open(full).map_err(|_| SshConfigError::InvalidInclude)?;
        let mut bytes = Vec::new();
        file.take((MAX_CONFIG_FILE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| SshConfigError::InvalidInclude)?;
        if bytes.len() > MAX_CONFIG_FILE_BYTES {
            return Err(SshConfigError::InvalidInclude);
        }
        String::from_utf8(bytes).map_err(|_| SshConfigError::InvalidInclude)
    }
}

#[derive(Default)]
struct ParseBudget {
    total_bytes: usize,
    directives: usize,
    include_files: usize,
}

impl ParseBudget {
    fn add_file(&mut self, text: &str) -> Result<(), SshConfigError> {
        if text.len() > MAX_CONFIG_FILE_BYTES {
            return Err(SshConfigError::InvalidInclude);
        }
        self.total_bytes = self.total_bytes.saturating_add(text.len());
        if self.total_bytes > MAX_CONFIG_TOTAL_BYTES {
            return Err(SshConfigError::InvalidInclude);
        }
        Ok(())
    }

    fn add_directive(&mut self) -> Result<(), SshConfigError> {
        self.directives = self.directives.saturating_add(1);
        if self.directives > MAX_CONFIG_DIRECTIVES {
            return Err(SshConfigError::InvalidInclude);
        }
        Ok(())
    }

    fn add_include_file(&mut self) -> Result<(), SshConfigError> {
        self.include_files = self.include_files.saturating_add(1);
        if self.include_files > MAX_INCLUDE_FILES {
            return Err(SshConfigError::InvalidInclude);
        }
        Ok(())
    }
}

type IncludeLoader<'loader> = dyn FnMut(&str) -> Result<String, SshConfigError> + 'loader;

/// Parses one configuration file and returns its finalized stanzas, the stanza
/// still open at end of file, whether that stanza exists, and whether this file
/// introduced a `Host`/`Match` boundary.
///
/// `guards` are the conditions inherited from enclosing `Include` blocks.
/// `current` is the enclosing stanza, so plain directives at the top of an
/// included file belong to it. When the file introduces a stanza boundary, the
/// caller is responsible for restoring the enclosing scope afterwards.
fn parse_text(
    text: &str,
    loader: &mut Option<&mut IncludeLoader<'_>>,
    depth: usize,
    budget: &mut ParseBudget,
    guards: &[StanzaCondition],
    mut current: Stanza,
    mut has_current: bool,
) -> Result<(Vec<Stanza>, Stanza, bool, bool), SshConfigError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(SshConfigError::InvalidInclude);
    }
    budget.add_file(text)?;

    let mut stanzas = Vec::new();
    let mut introduced_stanza = false;

    for raw_line in text.lines() {
        let tokens = lex_line(raw_line)?;
        if tokens.is_empty() {
            continue;
        }
        budget.add_directive()?;
        let (original_keyword, values) = split_keyword(&tokens)?;
        let keyword = original_keyword.to_ascii_lowercase();
        match keyword.as_str() {
            "host" => {
                let patterns = parse_patterns(&values)?;
                let next = Stanza::host(patterns, guards.to_vec());
                if has_current {
                    stanzas.push(std::mem::replace(&mut current, next));
                } else {
                    current = next;
                }
                has_current = true;
                introduced_stanza = true;
            }
            "match" => {
                let criteria = parse_match_criteria(&values)?;
                let next = Stanza::matching(criteria, guards.to_vec());
                if has_current {
                    stanzas.push(std::mem::replace(&mut current, next));
                } else {
                    current = next;
                }
                has_current = true;
                introduced_stanza = true;
            }
            "include" => {
                if values.is_empty() {
                    return Err(SshConfigError::InvalidInclude);
                }
                let enclosing = current.clone();
                let enclosing_has_current = has_current;
                let mut nested_guards = guards.to_vec();
                if has_current && current.explicit {
                    nested_guards.push(StanzaCondition::from_stanza(&current));
                }
                for name in &values {
                    budget.add_include_file()?;
                    let included = {
                        let loader = loader.as_mut().ok_or(SshConfigError::Include)?;
                        loader(name)?
                    };
                    budget.add_file(&included)?;
                    let (mut nested_stanzas, nested_tail, nested_has, nested_introduced) =
                        parse_text(
                            &included,
                            loader,
                            depth.saturating_add(1),
                            budget,
                            &nested_guards,
                            current.clone(),
                            has_current,
                        )?;
                    if nested_introduced {
                        if nested_has {
                            nested_stanzas.push(nested_tail);
                        }
                        stanzas.extend(nested_stanzas);
                        // The included file closed the enclosing stanza. Restore
                        // an empty stanza with the same scope for parent lines.
                        current = fresh_like(&enclosing);
                        has_current = enclosing_has_current;
                        introduced_stanza = true;
                    } else {
                        // Plain directives were appended to the enclosing
                        // stanza; keep it open so it is finalized exactly once.
                        stanzas.extend(nested_stanzas);
                        current = nested_tail;
                        has_current = nested_has;
                    }
                }
            }
            _ => {
                let entry = make_entry(original_keyword, keyword, values)?;
                current.entries.push(entry);
                has_current = true;
            }
        }
    }

    Ok((stanzas, current, has_current, introduced_stanza))
}

/// Creates an empty stanza with the same kind, patterns, criteria, guards, and
/// explicitness.
fn fresh_like(stanza: &Stanza) -> Stanza {
    Stanza {
        kind: stanza.kind.clone(),
        patterns: stanza.patterns.clone(),
        criteria: stanza.criteria.clone(),
        entries: Vec::new(),
        guards: stanza.guards.clone(),
        explicit: stanza.explicit,
    }
}

fn parse_document_with_loader(
    text: &str,
    loader: &mut Option<&mut IncludeLoader<'_>>,
) -> Result<SshConfig, SshConfigError> {
    let mut budget = ParseBudget::default();
    let (mut stanzas, tail, has_tail, _introduced) =
        parse_text(text, loader, 0, &mut budget, &[], Stanza::implicit(), false)?;
    if has_tail {
        stanzas.push(tail);
    }
    Ok(SshConfig { stanzas })
}

impl FromStr for SshConfig {
    type Err = SshConfigError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// Parses an SSH client configuration from text.
///
/// This is the free-function form of [`SshConfig::parse`].
///
/// # Errors
///
/// Returns [`SshConfigError`] for malformed syntax, invalid known values,
/// unsupported `Include`, or malformed host and match patterns.
pub fn parse(text: &str) -> Result<SshConfig, SshConfigError> {
    SshConfig::parse(text)
}

/// One validated hop in a resolved `ProxyJump` route.
///
/// The host never carries IPv6 brackets, matching the accepted `ProxyJump`
/// syntax where brackets are only delimiters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyHop {
    /// The explicit hop username, when the `ProxyJump` item had one.
    pub user: Option<String>,
    /// The hop host without brackets.
    pub host: String,
    /// The hop TCP port.
    pub port: u16,
}

/// A validated proxy route derived from resolved configuration text.
///
/// A `ProxyCommand` wins over `ProxyJump`, which wins over a direct connection.
/// The [`ResolvedConfig::proxy_jump`] and [`ResolvedConfig::proxy_command`]
/// fields remain the expanded configuration text; this type is the validated,
/// typed form that a transport can act on.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResolvedProxyRoute {
    /// Dial the destination directly.
    Direct,
    /// Connect through validated jump hops in the listed order.
    Jump(Vec<ProxyHop>),
    /// Hand the expanded command to a caller-supplied opener or shell.
    Command(String),
}

/// The effective configuration for one original command-line host.
///
/// Unset scalar options are represented by `None`.  `hostname`, `user`, and
/// `port` always have values: the original host, the caller-supplied default
/// user, and port 22 respectively are used when no earlier value was obtained.
/// Paths remain literal text except for the explicitly supported percent
/// tokens; in particular, a leading `~` is not expanded.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ResolvedConfig {
    /// The original host supplied to [`SshConfig::resolve`].
    pub original_host: String,
    /// The expanded `HostName`, or the original host when `HostName` is unset.
    pub hostname: String,
    /// The obtained `User`, or the default user supplied to the resolver.
    pub user: String,
    /// The obtained `Port`, or 22 when `Port` is unset.
    pub port: u16,
    /// All selected `IdentityFile` values in file order.
    pub identity_files: Vec<String>,
    /// The first selected `IdentitiesOnly` value.
    pub identities_only: Option<bool>,
    /// The first selected, token-expanded `IdentityAgent` value.
    pub identity_agent: Option<String>,
    /// All selected `CertificateFile` values in file order.
    pub certificate_files: Vec<String>,
    /// The first selected, token-expanded `ProxyJump` value.
    ///
    /// This is expanded configuration text. Use [`Self::proxy_route`] for the
    /// validated typed route.
    pub proxy_jump: Option<String>,
    /// The first selected, token-expanded `ProxyCommand` text.
    ///
    /// This value is never interpreted or executed by this module. Use
    /// [`Self::proxy_route`] for the validated typed route.
    pub proxy_command: Option<String>,
    /// The validated proxy route derived from the selected proxy options.
    proxy_route: ResolvedProxyRoute,
    /// All selected `SendEnv` tokens in file order.
    pub send_env: Vec<String>,
    /// All selected `SetEnv` tokens in file order.
    pub set_env: Vec<String>,
    /// All selected `UserKnownHostsFile` values in file order.
    pub user_known_hosts_files: Vec<String>,
    /// All selected `GlobalKnownHostsFile` values in file order.
    pub global_known_hosts_files: Vec<String>,
    /// The first selected `StrictHostKeyChecking` value.
    pub strict_host_key_checking: Option<String>,
    /// The first selected `HashKnownHosts` value.
    pub hash_known_hosts: Option<bool>,
    /// The first selected `KexAlgorithms` value.
    pub kex_algorithms: Option<String>,
    /// The first selected `Ciphers` value.
    pub ciphers: Option<String>,
    /// The first selected `MACs` value.
    pub macs: Option<String>,
    /// The first selected `HostKeyAlgorithms` value.
    pub host_key_algorithms: Option<String>,
    /// The first selected `PubkeyAcceptedAlgorithms` value.
    pub pubkey_accepted_algorithms: Option<String>,
    /// The first selected `PreferredAuthentications` value.
    pub preferred_authentications: Option<String>,
    /// The first selected `ConnectTimeout` value.
    pub connect_timeout: Option<u64>,
    /// The first selected `ServerAliveInterval` value.
    pub server_alive_interval: Option<u64>,
    /// The first selected `ServerAliveCountMax` value.
    pub server_alive_count_max: Option<u64>,
    /// Unknown keywords from applicable stanzas, in source order.
    pub unknown_keywords: Vec<(String, String)>,
}

impl ResolvedConfig {
    /// Builds an implemented-only client proposal from algorithm keywords.
    ///
    /// Explicit comma-separated lists preserve their order. OpenSSH list
    /// modifiers (`+`, `-`, `^`) and wildcard names are not accepted by this
    /// bounded subset. No file, environment, or proxy command is consulted.
    /// `SendEnv` and `SetEnv` remain the responsibility of [`Self::environment_plan`].
    ///
    /// # Errors
    /// Rejects every unknown/refused name, duplicate, or empty algorithm list.
    pub fn to_kexinit(&self) -> Result<neotales_ssh::KexInit, SshConfigError> {
        let mut proposal = neotales_ssh::ClientConfig::new().kexinit().clone();
        if let Some(value) = &self.kex_algorithms {
            let mechanisms = proposal
                .kex_algorithms
                .iter()
                .filter(|name| !name.starts_with("kex-strict-") && !name.starts_with("ext-info-"))
                .cloned()
                .collect::<Vec<_>>();
            let mut selected = select_algorithms(value, &mechanisms)?;
            selected.extend(
                proposal
                    .kex_algorithms
                    .iter()
                    .filter(|name| name.starts_with("kex-strict-"))
                    .cloned(),
            );
            proposal.kex_algorithms = selected;
        }
        if let Some(value) = &self.ciphers {
            let selected =
                select_algorithms(value, &proposal.encryption_algorithms_client_to_server)?;
            proposal
                .encryption_algorithms_client_to_server
                .clone_from(&selected);
            proposal.encryption_algorithms_server_to_client = selected;
        }
        if let Some(value) = &self.macs {
            let selected = select_algorithms(value, &proposal.mac_algorithms_client_to_server)?;
            proposal
                .mac_algorithms_client_to_server
                .clone_from(&selected);
            proposal.mac_algorithms_server_to_client = selected;
        }
        if let Some(value) = &self.host_key_algorithms {
            proposal.server_host_key_algorithms =
                select_algorithms(value, &proposal.server_host_key_algorithms)?;
        }
        Ok(proposal)
    }

    /// Returns the original command-line host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.original_host
    }

    /// Returns the validated proxy route for this configuration.
    ///
    /// Precedence is `ProxyCommand`, then `ProxyJump`, then a direct
    /// connection. A malformed or unsafe route is rejected during
    /// [`SshConfig::resolve`], so this method cannot fail. The returned value is
    /// a clone; [`Self::proxy_jump`] and [`Self::proxy_command`] remain the
    /// expanded configuration text.
    #[must_use]
    pub fn proxy_route(&self) -> ResolvedProxyRoute {
        self.proxy_route.clone()
    }

    /// Returns the accumulated identity file values.
    #[must_use]
    pub fn identity_file(&self) -> &[String] {
        &self.identity_files
    }

    /// Returns the accumulated certificate file values.
    #[must_use]
    pub fn certificate_file(&self) -> &[String] {
        &self.certificate_files
    }

    /// Returns the accumulated user known-hosts file values.
    #[must_use]
    pub fn user_known_hosts_file(&self) -> &[String] {
        &self.user_known_hosts_files
    }

    /// Returns the accumulated global known-hosts file values.
    #[must_use]
    pub fn global_known_hosts_file(&self) -> &[String] {
        &self.global_known_hosts_files
    }

    /// Returns unknown keyword/value pairs from applicable stanzas.
    #[must_use]
    pub fn unknown(&self) -> &[(String, String)] {
        &self.unknown_keywords
    }

    /// Builds the `env` requests implied by this config's `SendEnv` and `SetEnv`.
    ///
    /// `environment` is the caller's explicit environment. This method does not
    /// read the process environment and does not send the requests.
    ///
    /// # Errors
    ///
    /// Returns [`neotales_ssh::session::EnvironmentPlanError`] when a stored
    /// directive or the supplied environment cannot form a bounded plan.
    pub fn environment_plan<N, V>(
        &self,
        environment: impl IntoIterator<Item = (N, V)>,
    ) -> Result<neotales_ssh::session::EnvironmentPlan, neotales_ssh::session::EnvironmentPlanError>
    where
        N: AsRef<str>,
        V: AsRef<[u8]>,
    {
        neotales_ssh::session::EnvironmentPlan::from_send_and_set(
            &self.send_env,
            &self.set_env,
            environment,
        )
    }
}

fn select_algorithms(value: &str, implemented: &[String]) -> Result<Vec<String>, SshConfigError> {
    let mut selected = Vec::new();
    for name in value.split(',') {
        if !implemented.iter().any(|allowed| allowed == name)
            || selected.iter().any(|selected| selected == name)
        {
            return Err(SshConfigError::InvalidAlgorithm);
        }
        selected.push(name.to_owned());
    }
    if selected.is_empty() {
        return Err(SshConfigError::InvalidAlgorithm);
    }
    Ok(selected)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum StanzaKind {
    Host,
    Match,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Pattern {
    negated: bool,
    text: String,
}

impl Pattern {
    fn parse(text: &str) -> Result<Self, SshConfigError> {
        if text.is_empty() {
            return Err(SshConfigError::InvalidHostPattern);
        }
        let (negated, body) = match text.strip_prefix('!') {
            Some(body) => (true, body),
            None => (false, text),
        };
        if body.is_empty() {
            return Err(SshConfigError::InvalidHostPattern);
        }
        Ok(Self {
            negated,
            text: body.to_owned(),
        })
    }

    fn matches(&self, host: &str) -> bool {
        wildcard_match(&self.text, host)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum MatchCriterion {
    All,
    Host(Vec<Pattern>),
    Unsupported,
}

/// A `Host`/`Match` condition inherited from an enclosing block.
///
/// An `Include` inside a `Host` or `Match` block is conditionally included: the
/// content of the included file applies only when the enclosing block also
/// matches. The guard records that enclosing condition on every stanza the
/// included file introduces.
#[derive(Clone, Debug, Eq, PartialEq)]
struct StanzaCondition {
    kind: StanzaKind,
    patterns: Vec<Pattern>,
    criteria: Vec<MatchCriterion>,
}

impl StanzaCondition {
    fn from_stanza(stanza: &Stanza) -> Self {
        Self {
            kind: stanza.kind.clone(),
            patterns: stanza.patterns.clone(),
            criteria: stanza.criteria.clone(),
        }
    }

    fn applies(&self, original_host: &str, current_remote_host: &str) -> bool {
        condition_applies(
            &self.kind,
            &self.patterns,
            &self.criteria,
            original_host,
            current_remote_host,
        )
    }
}

fn condition_applies(
    kind: &StanzaKind,
    patterns: &[Pattern],
    criteria: &[MatchCriterion],
    original_host: &str,
    current_remote_host: &str,
) -> bool {
    match kind {
        StanzaKind::Host => patterns_match(patterns, original_host),
        StanzaKind::Match => {
            if criteria
                .iter()
                .any(|criterion| matches!(criterion, MatchCriterion::Unsupported))
            {
                return false;
            }
            criteria.iter().all(|criterion| match criterion {
                MatchCriterion::All => true,
                MatchCriterion::Host(patterns) => patterns_match(patterns, current_remote_host),
                MatchCriterion::Unsupported => false,
            })
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Stanza {
    kind: StanzaKind,
    patterns: Vec<Pattern>,
    criteria: Vec<MatchCriterion>,
    entries: Vec<Entry>,
    /// Conditions inherited from `Include` blocks enclosing this stanza.
    guards: Vec<StanzaCondition>,
    /// Whether this stanza came from a `Host`/`Match` directive, rather than
    /// the implicit leading `Host *` container.
    explicit: bool,
}

impl Stanza {
    fn implicit() -> Self {
        Self {
            kind: StanzaKind::Host,
            patterns: vec![Pattern {
                negated: false,
                text: "*".to_owned(),
            }],
            criteria: Vec::new(),
            entries: Vec::new(),
            guards: Vec::new(),
            explicit: false,
        }
    }

    fn host(patterns: Vec<Pattern>, guards: Vec<StanzaCondition>) -> Self {
        Self {
            kind: StanzaKind::Host,
            patterns,
            criteria: Vec::new(),
            entries: Vec::new(),
            guards,
            explicit: true,
        }
    }

    fn matching(criteria: Vec<MatchCriterion>, guards: Vec<StanzaCondition>) -> Self {
        Self {
            kind: StanzaKind::Match,
            patterns: Vec::new(),
            criteria,
            entries: Vec::new(),
            guards,
            explicit: true,
        }
    }

    fn applies(&self, original_host: &str, current_remote_host: &str) -> bool {
        self.guards
            .iter()
            .all(|guard| guard.applies(original_host, current_remote_host))
            && condition_applies(
                &self.kind,
                &self.patterns,
                &self.criteria,
                original_host,
                current_remote_host,
            )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Entry {
    keyword: String,
    original_keyword: String,
    value: String,
    values: Vec<String>,
}

#[derive(Default)]
struct Accumulator {
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_files: Vec<String>,
    identities_only: Option<bool>,
    identity_agent: Option<String>,
    certificate_files: Vec<String>,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
    send_env: Vec<String>,
    set_env: Vec<String>,
    user_known_hosts_files: Vec<String>,
    global_known_hosts_files: Vec<String>,
    strict_host_key_checking: Option<String>,
    hash_known_hosts: Option<bool>,
    kex_algorithms: Option<String>,
    ciphers: Option<String>,
    macs: Option<String>,
    host_key_algorithms: Option<String>,
    pubkey_accepted_algorithms: Option<String>,
    preferred_authentications: Option<String>,
    connect_timeout: Option<u64>,
    server_alive_interval: Option<u64>,
    server_alive_count_max: Option<u64>,
    unknown_keywords: Vec<(String, String)>,
}

impl Accumulator {
    fn apply(&mut self, entry: &Entry) -> Result<(), SshConfigError> {
        match entry.keyword.as_str() {
            "hostname" => set_once(&mut self.hostname, entry.value.clone()),
            "user" => set_once(&mut self.user, entry.value.clone()),
            "port" => set_once(&mut self.port, parse_port(&entry.value)?),
            "identityfile" => self.identity_files.extend(entry.values.iter().cloned()),
            "identitiesonly" => {
                set_once(&mut self.identities_only, parse_boolean(&entry.value)?);
            }
            "identityagent" => set_once(&mut self.identity_agent, entry.value.clone()),
            "certificatefile" => self.certificate_files.extend(entry.values.iter().cloned()),
            "proxyjump" => set_once(&mut self.proxy_jump, entry.value.clone()),
            "proxycommand" => set_once(&mut self.proxy_command, entry.value.clone()),
            "sendenv" => self.send_env.extend(entry.values.iter().cloned()),
            "setenv" => self.set_env.extend(entry.values.iter().cloned()),
            "userknownhostsfile" => self
                .user_known_hosts_files
                .extend(entry.values.iter().cloned()),
            "globalknownhostsfile" => self
                .global_known_hosts_files
                .extend(entry.values.iter().cloned()),
            "stricthostkeychecking" => {
                set_once(
                    &mut self.strict_host_key_checking,
                    parse_strict_host_key_checking(&entry.value)?.to_owned(),
                );
            }
            "hashknownhosts" => {
                set_once(&mut self.hash_known_hosts, parse_boolean(&entry.value)?);
            }
            "kexalgorithms" => set_once(&mut self.kex_algorithms, entry.value.clone()),
            "ciphers" => set_once(&mut self.ciphers, entry.value.clone()),
            "macs" => set_once(&mut self.macs, entry.value.clone()),
            "hostkeyalgorithms" => {
                set_once(&mut self.host_key_algorithms, entry.value.clone());
            }
            "pubkeyacceptedalgorithms" => {
                set_once(&mut self.pubkey_accepted_algorithms, entry.value.clone());
            }
            "preferredauthentications" => {
                set_once(&mut self.preferred_authentications, entry.value.clone());
            }
            "connecttimeout" => {
                set_once(&mut self.connect_timeout, parse_integer(&entry.value)?);
            }
            "serveraliveinterval" => {
                set_once(
                    &mut self.server_alive_interval,
                    parse_integer(&entry.value)?,
                );
            }
            "serveralivecountmax" => {
                set_once(
                    &mut self.server_alive_count_max,
                    parse_integer(&entry.value)?,
                );
            }
            _ => self
                .unknown_keywords
                .push((entry.original_keyword.clone(), entry.value.clone())),
        }
        Ok(())
    }

    fn into_resolved(
        self,
        original_host: &str,
        default_user: &str,
    ) -> Result<ResolvedConfig, SshConfigError> {
        let hostname = match self.hostname {
            Some(value) => expand_hostname(&value, original_host)?,
            None => original_host.to_owned(),
        };
        let user = match self.user {
            Some(value) => value,
            None => default_user.to_owned(),
        };
        let port = self.port.as_ref().map_or(22, |value| *value);
        let context = ExpansionContext {
            original_host,
            hostname: &hostname,
            port,
            user: &user,
        };

        let identity_files =
            expand_values(self.identity_files, &context, SubstitutionSafety::Text)?;
        let identity_agent =
            expand_optional(self.identity_agent, &context, SubstitutionSafety::Text)?;
        let certificate_files =
            expand_values(self.certificate_files, &context, SubstitutionSafety::Text)?;
        let proxy_jump = expand_optional(self.proxy_jump, &context, SubstitutionSafety::ShellSafe)?;
        let proxy_command =
            expand_optional(self.proxy_command, &context, SubstitutionSafety::ShellSafe)?;
        let proxy_route = resolve_proxy_route(proxy_command.as_deref(), proxy_jump.as_deref())?;
        let user_known_hosts_files = expand_values(
            self.user_known_hosts_files,
            &context,
            SubstitutionSafety::Text,
        )?;
        let global_known_hosts_files = expand_values(
            self.global_known_hosts_files,
            &context,
            SubstitutionSafety::Text,
        )?;

        Ok(ResolvedConfig {
            original_host: original_host.to_owned(),
            hostname,
            user,
            port,
            identity_files,
            identities_only: self.identities_only,
            identity_agent,
            certificate_files,
            proxy_jump,
            proxy_command,
            proxy_route,
            send_env: self.send_env,
            set_env: self.set_env,
            user_known_hosts_files,
            global_known_hosts_files,
            strict_host_key_checking: self.strict_host_key_checking,
            hash_known_hosts: self.hash_known_hosts,
            kex_algorithms: self.kex_algorithms,
            ciphers: self.ciphers,
            macs: self.macs,
            host_key_algorithms: self.host_key_algorithms,
            pubkey_accepted_algorithms: self.pubkey_accepted_algorithms,
            preferred_authentications: self.preferred_authentications,
            connect_timeout: self.connect_timeout,
            server_alive_interval: self.server_alive_interval,
            server_alive_count_max: self.server_alive_count_max,
            unknown_keywords: self.unknown_keywords,
        })
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T) {
    if slot.is_none() {
        *slot = Some(value);
    }
}

fn parse_document(text: &str) -> Result<SshConfig, SshConfigError> {
    let mut loader: Option<&mut IncludeLoader<'_>> = None;
    parse_document_with_loader(text, &mut loader)
}

fn make_entry(
    original_keyword: String,
    keyword: String,
    values: Vec<String>,
) -> Result<Entry, SshConfigError> {
    let value = values.join(" ");
    if is_known_keyword(&keyword) {
        validate_known_entry(&keyword, &values, &value)?;
    }
    Ok(Entry {
        keyword,
        original_keyword,
        value,
        values,
    })
}

fn is_known_keyword(keyword: &str) -> bool {
    matches!(
        keyword,
        "hostname"
            | "user"
            | "port"
            | "identityfile"
            | "identitiesonly"
            | "identityagent"
            | "certificatefile"
            | "proxyjump"
            | "proxycommand"
            | "sendenv"
            | "setenv"
            | "userknownhostsfile"
            | "globalknownhostsfile"
            | "stricthostkeychecking"
            | "hashknownhosts"
            | "kexalgorithms"
            | "ciphers"
            | "macs"
            | "hostkeyalgorithms"
            | "pubkeyacceptedalgorithms"
            | "preferredauthentications"
            | "connecttimeout"
            | "serveraliveinterval"
            | "serveralivecountmax"
    )
}

fn validate_known_entry(
    keyword: &str,
    values: &[String],
    value: &str,
) -> Result<(), SshConfigError> {
    if values.is_empty() || values.iter().any(String::is_empty) {
        return Err(SshConfigError::MissingValue);
    }
    match keyword {
        "identitiesonly" | "hashknownhosts" => {
            parse_boolean(value)?;
        }
        "stricthostkeychecking" => {
            parse_strict_host_key_checking(value)?;
        }
        "port" => {
            parse_port(value)?;
        }
        "connecttimeout" | "serveraliveinterval" | "serveralivecountmax" => {
            parse_integer(value)?;
        }
        _ => {}
    }
    Ok(())
}

fn parse_boolean(value: &str) -> Result<bool, SshConfigError> {
    if value.eq_ignore_ascii_case("yes") {
        Ok(true)
    } else if value.eq_ignore_ascii_case("no") {
        Ok(false)
    } else {
        Err(SshConfigError::InvalidBoolean)
    }
}

fn parse_integer(value: &str) -> Result<u64, SshConfigError> {
    value
        .parse::<u64>()
        .map_err(|_| SshConfigError::InvalidInteger)
}

fn parse_port(value: &str) -> Result<u16, SshConfigError> {
    let port = parse_integer(value)?;
    if port == 0 {
        return Err(SshConfigError::InvalidPort);
    }
    u16::try_from(port).map_err(|_| SshConfigError::InvalidPort)
}

fn parse_strict_host_key_checking(value: &str) -> Result<&str, SshConfigError> {
    if value.eq_ignore_ascii_case("yes")
        || value.eq_ignore_ascii_case("no")
        || value.eq_ignore_ascii_case("ask")
        || value.eq_ignore_ascii_case("accept-new")
    {
        Ok(value)
    } else {
        Err(SshConfigError::InvalidStrictHostKeyChecking)
    }
}

fn parse_patterns(values: &[String]) -> Result<Vec<Pattern>, SshConfigError> {
    let mut patterns = Vec::new();
    for value in values {
        for part in value.split(',') {
            patterns.push(Pattern::parse(part)?);
        }
    }
    if patterns.is_empty() {
        return Err(SshConfigError::InvalidHostPattern);
    }
    Ok(patterns)
}

fn parse_match_criteria(values: &[String]) -> Result<Vec<MatchCriterion>, SshConfigError> {
    if values.is_empty() {
        return Err(SshConfigError::InvalidMatch);
    }

    let mut criteria = Vec::new();
    let mut index = 0;
    while index < values.len() {
        let criterion = values[index].to_ascii_lowercase();
        match criterion.as_str() {
            "all" => {
                criteria.push(MatchCriterion::All);
                index += 1;
            }
            "host" => {
                index += 1;
                let start = index;
                while index < values.len() && !is_match_criterion_word(&values[index]) {
                    index += 1;
                }
                if start == index {
                    return Err(SshConfigError::InvalidMatch);
                }
                criteria.push(MatchCriterion::Host(parse_patterns(&values[start..index])?));
            }
            _ => {
                criteria.push(MatchCriterion::Unsupported);
                break;
            }
        }
    }
    Ok(criteria)
}

fn is_match_criterion_word(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let name = match lower.split_once('=') {
        Some((name, _)) => name,
        None => lower.as_str(),
    };
    matches!(
        name,
        "address"
            | "all"
            | "ca"
            | "canonical"
            | "cert"
            | "environment"
            | "exec"
            | "final"
            | "host"
            | "inaddr"
            | "key"
            | "laddr"
            | "localnetwork"
            | "localuser"
            | "lport"
            | "luser"
            | "originalhost"
            | "principals"
            | "rdomain"
            | "user"
            | "version"
    )
}

fn patterns_match(patterns: &[Pattern], host: &str) -> bool {
    let mut has_positive = false;
    let mut has_negative = false;
    for pattern in patterns {
        if pattern.matches(host) {
            if pattern.negated {
                has_negative = true;
            } else {
                has_positive = true;
            }
        }
    }
    has_positive && !has_negative
}

fn wildcard_match(pattern: &str, host: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let host: Vec<char> = host.chars().collect();
    let mut pattern_index = 0;
    let mut host_index = 0;
    let mut star_index = None;
    let mut star_host_index = 0;

    while host_index < host.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == '?'
                || chars_equal(pattern[pattern_index], host[host_index]))
        {
            pattern_index += 1;
            host_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star_index = Some(pattern_index);
            star_host_index = host_index;
            pattern_index += 1;
        } else if let Some(star) = star_index {
            pattern_index = star + 1;
            star_host_index += 1;
            host_index = star_host_index;
        } else {
            return false;
        }
    }

    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn chars_equal(left: char, right: char) -> bool {
    left == right || left.eq_ignore_ascii_case(&right)
}

fn lex_line(line: &str) -> Result<Vec<String>, SshConfigError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut token_started = false;
    let mut quote = None;
    let mut escaped = false;

    for character in line.chars() {
        if escaped {
            current.push(character);
            token_started = true;
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            token_started = true;
            continue;
        }
        if let Some(active_quote) = quote {
            if character == active_quote {
                quote = None;
            } else {
                current.push(character);
            }
            continue;
        }
        match character {
            '"' | '\'' => {
                quote = Some(character);
                token_started = true;
            }
            '#' => break,
            value if value.is_whitespace() => {
                if token_started {
                    tokens.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            value => {
                current.push(value);
                token_started = true;
            }
        }
    }

    if escaped || quote.is_some() {
        return Err(SshConfigError::UnterminatedQuote);
    }
    if token_started {
        tokens.push(current);
    }
    Ok(tokens)
}

fn split_keyword(tokens: &[String]) -> Result<(String, Vec<String>), SshConfigError> {
    let first = tokens
        .first()
        .ok_or(SshConfigError::MalformedLine)?
        .as_str();
    if first.is_empty() {
        return Err(SshConfigError::MalformedLine);
    }

    if let Some(separator) = first.find('=') {
        let keyword = first[..separator].to_owned();
        if keyword.is_empty() {
            return Err(SshConfigError::MalformedLine);
        }
        let mut values = Vec::new();
        let first_value = &first[separator + 1..];
        if !first_value.is_empty() {
            values.push(first_value.to_owned());
        }
        values.extend(tokens[1..].iter().cloned());
        return Ok((keyword, values));
    }

    if tokens.len() > 1 {
        if tokens[1] == "=" {
            return Ok((first.to_owned(), tokens[2..].to_vec()));
        }
        if let Some(value) = tokens[1].strip_prefix('=') {
            let mut values = Vec::new();
            if !value.is_empty() {
                values.push(value.to_owned());
            }
            values.extend(tokens[2..].iter().cloned());
            return Ok((first.to_owned(), values));
        }
    }

    Ok((first.to_owned(), tokens[1..].to_vec()))
}

#[derive(Clone, Copy)]
enum ExpansionMode {
    HostName,
    General,
}

struct ExpansionContext<'a> {
    original_host: &'a str,
    hostname: &'a str,
    port: u16,
    user: &'a str,
}

fn expand_hostname(value: &str, original_host: &str) -> Result<String, SshConfigError> {
    let context = ExpansionContext {
        original_host,
        hostname: original_host,
        port: 22,
        user: "",
    };
    expand_tokens(
        value,
        &context,
        ExpansionMode::HostName,
        SubstitutionSafety::Text,
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SubstitutionSafety {
    /// Substituted text is configuration data, not a command argument.
    Text,
    /// Substituted text becomes part of `ProxyCommand` or `ProxyJump`.
    ShellSafe,
}

fn expand_optional(
    value: Option<String>,
    context: &ExpansionContext<'_>,
    safety: SubstitutionSafety,
) -> Result<Option<String>, SshConfigError> {
    match value {
        Some(value) => expand_tokens(&value, context, ExpansionMode::General, safety).map(Some),
        None => Ok(None),
    }
}

fn expand_values(
    values: Vec<String>,
    context: &ExpansionContext<'_>,
    safety: SubstitutionSafety,
) -> Result<Vec<String>, SshConfigError> {
    values
        .into_iter()
        .map(|value| expand_tokens(&value, context, ExpansionMode::General, safety))
        .collect()
}

fn expand_tokens(
    value: &str,
    context: &ExpansionContext<'_>,
    mode: ExpansionMode,
    safety: SubstitutionSafety,
) -> Result<String, SshConfigError> {
    let mut expanded = String::with_capacity(value.len().min(MAX_EXPANDED_TOKEN_BYTES));
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            push_token_byte(&mut expanded, character)?;
            continue;
        }
        let token = characters.next().ok_or(SshConfigError::InvalidToken)?;
        match (mode, token) {
            (_, '%') => push_token_byte(&mut expanded, '%')?,
            (ExpansionMode::HostName, 'h') | (ExpansionMode::General, 'n') => {
                push_token_value(&mut expanded, context.original_host, safety, true)?;
            }
            (ExpansionMode::General, 'h') => {
                push_token_value(&mut expanded, context.hostname, safety, true)?;
            }
            (ExpansionMode::General, 'p') => {
                push_token_str(&mut expanded, &context.port.to_string())?;
            }
            (ExpansionMode::General, 'r') => {
                push_token_value(&mut expanded, context.user, safety, false)?;
            }
            _ => return Err(SshConfigError::InvalidToken),
        }
    }
    Ok(expanded)
}

/// Appends one literal character while enforcing [`MAX_EXPANDED_TOKEN_BYTES`].
fn push_token_byte(expanded: &mut String, character: char) -> Result<(), SshConfigError> {
    if expanded.len().saturating_add(character.len_utf8()) > MAX_EXPANDED_TOKEN_BYTES {
        return Err(SshConfigError::InvalidToken);
    }
    expanded.push(character);
    Ok(())
}

/// Appends a fixed string while enforcing [`MAX_EXPANDED_TOKEN_BYTES`].
fn push_token_str(expanded: &mut String, value: &str) -> Result<(), SshConfigError> {
    if expanded.len().saturating_add(value.len()) > MAX_EXPANDED_TOKEN_BYTES {
        return Err(SshConfigError::InvalidToken);
    }
    expanded.push_str(value);
    Ok(())
}

/// Validates and appends one token substitution.
fn push_token_value(
    expanded: &mut String,
    value: &str,
    safety: SubstitutionSafety,
    allow_colon: bool,
) -> Result<(), SshConfigError> {
    if safety == SubstitutionSafety::ShellSafe {
        validate_token_substitution(value, allow_colon)?;
    }
    push_token_str(expanded, value)
}

/// Rejects an empty, option-like, or shell-breaking token substitution.
fn validate_token_substitution(value: &str, allow_colon: bool) -> Result<(), SshConfigError> {
    if value.is_empty()
        || value.starts_with('-')
        || value.chars().any(|character| {
            character.is_ascii_control()
                || character.is_whitespace()
                || (!allow_colon && character == ':')
                || SHELL_METACHARACTERS.contains(&character)
        })
    {
        return Err(SshConfigError::InvalidToken);
    }
    Ok(())
}

/// Resolves `ProxyCommand`/`ProxyJump` precedence into a typed, validated route.
fn resolve_proxy_route(
    proxy_command: Option<&str>,
    proxy_jump: Option<&str>,
) -> Result<ResolvedProxyRoute, SshConfigError> {
    if let Some(command) = proxy_command {
        return Ok(ResolvedProxyRoute::Command(command.to_owned()));
    }
    match proxy_jump {
        Some(jump) => Ok(ResolvedProxyRoute::Jump(parse_proxy_hops(jump)?)),
        None => Ok(ResolvedProxyRoute::Direct),
    }
}

/// Parses and validates a comma-separated `ProxyJump` value.
fn parse_proxy_hops(value: &str) -> Result<Vec<ProxyHop>, SshConfigError> {
    let mut hops = Vec::new();
    for item in value.split(',') {
        if item.is_empty() {
            return Err(SshConfigError::InvalidProxyRoute);
        }
        let (user, endpoint) = match item.split_once('@') {
            Some((user, endpoint)) => {
                if endpoint.contains('@') {
                    return Err(SshConfigError::InvalidProxyRoute);
                }
                (Some(user), endpoint)
            }
            None => (None, item),
        };
        if let Some(user) = user {
            validate_route_component(user, false)?;
        }
        let (host, port) = parse_proxy_endpoint(endpoint)?;
        hops.push(ProxyHop {
            user: user.map(str::to_owned),
            host: host.to_owned(),
            port,
        });
    }
    if hops.is_empty() {
        return Err(SshConfigError::InvalidProxyRoute);
    }
    Ok(hops)
}

fn parse_proxy_endpoint(endpoint: &str) -> Result<(&str, u16), SshConfigError> {
    if let Some(inner) = endpoint.strip_prefix('[') {
        let close = inner.find(']').ok_or(SshConfigError::InvalidProxyRoute)?;
        let host = inner
            .get(..close)
            .ok_or(SshConfigError::InvalidProxyRoute)?;
        if host.contains('[') || host.contains(']') {
            return Err(SshConfigError::InvalidProxyRoute);
        }
        validate_route_component(host, true)?;
        let tail = inner
            .get(close.saturating_add(1)..)
            .ok_or(SshConfigError::InvalidProxyRoute)?;
        let port = if tail.is_empty() {
            22
        } else {
            let port = tail
                .strip_prefix(':')
                .ok_or(SshConfigError::InvalidProxyRoute)?;
            parse_route_port(port)?
        };
        return Ok((host, port));
    }
    let (host, port) = match endpoint.split_once(':') {
        Some((host, port)) => {
            if port.contains(':') {
                return Err(SshConfigError::InvalidProxyRoute);
            }
            (host, parse_route_port(port)?)
        }
        None => (endpoint, 22),
    };
    validate_route_component(host, true)?;
    Ok((host, port))
}

fn parse_route_port(value: &str) -> Result<u16, SshConfigError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SshConfigError::InvalidProxyRoute);
    }
    let port = value
        .parse::<u32>()
        .map_err(|_| SshConfigError::InvalidProxyRoute)?;
    if !(1..=u32::from(u16::MAX)).contains(&port) {
        return Err(SshConfigError::InvalidProxyRoute);
    }
    u16::try_from(port).map_err(|_| SshConfigError::InvalidProxyRoute)
}

fn validate_route_component(value: &str, allow_colon: bool) -> Result<(), SshConfigError> {
    if value.is_empty() || value.starts_with('-') || value.len() > 255 {
        return Err(SshConfigError::InvalidProxyRoute);
    }
    if value.chars().any(|character| {
        character.is_ascii_control()
            || character.is_whitespace()
            || (!allow_colon && character == ':')
            || SHELL_METACHARACTERS.contains(&character)
    }) {
        return Err(SshConfigError::InvalidProxyRoute);
    }
    Ok(())
}
