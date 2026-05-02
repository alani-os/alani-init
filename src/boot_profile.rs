//! Boot profile parsing, validation, and execution planning.
//!
//! A boot profile is the init-owned declaration of services to start after the
//! runtime enters userspace. The host-mode parser accepts deterministic
//! `key = value` text and borrows values from the input to avoid allocation.

use crate::error::{InitError, InitResult};
use crate::restart::{RestartMode, RestartPolicy};
use crate::service::{
    ServiceAuthority, ServiceDependencies, ServiceDescriptor, ServiceKind, ServicePriority,
    ServiceStage, StartMode, MAX_SERVICE_DEPENDENCIES,
};

/// Maximum boot profile length accepted by the default loader.
pub const DEFAULT_MAX_BOOT_PROFILE_LEN: usize = 16 * 1024;

/// Maximum services retained by a parsed boot profile.
pub const MAX_BOOT_PROFILE_SERVICES: usize = 32;

/// Default boot profile text used by host-mode smoke tests.
pub const HOST_BOOT_PROFILE: &str = "\
profile.name = mvk.host
profile.version = 0.1.0
profile.mode = host
service.0.name = runtime
service.0.command = /sbin/alani-runtime
service.0.kind = runtime
service.0.stage = early_runtime
service.0.start = required
service.0.priority = 10
service.0.authority = runtime.spawn,config.read,observability.emit,audit.append,service.supervise
service.0.restart = on_failure
service.0.max_restarts = 1
service.0.backoff_ticks = 1
service.1.name = audit
service.1.command = /svc/audit
service.1.kind = audit
service.1.stage = observability
service.1.start = required
service.1.priority = 20
service.1.after = runtime
service.1.authority = audit.append,observability.emit
service.1.restart = on_failure
service.1.max_restarts = 1
service.1.backoff_ticks = 1
service.2.name = terminal
service.2.command = /bin/alani-terminal
service.2.kind = terminal
service.2.stage = interactive
service.2.start = optional
service.2.priority = 30
service.2.after = runtime,audit
service.2.authority = observability.emit
service.2.restart = never
";

/// Boot profile operating mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootProfileMode {
    /// Host-mode profile for tests and simulation.
    Host,
    /// Emulator profile.
    Emulator,
    /// Hardware target profile.
    Hardware,
}

impl BootProfileMode {
    /// Parses a profile mode label.
    pub const fn from_label(label: &str) -> Option<Self> {
        match label.as_bytes() {
            b"host" | b"test" => Some(Self::Host),
            b"emulator" | b"qemu" => Some(Self::Emulator),
            b"hardware" | b"bare_metal" => Some(Self::Hardware),
            _ => None,
        }
    }

    /// Stable profile label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Emulator => "emulator",
            Self::Hardware => "hardware",
        }
    }
}

/// Service declaration retained by a boot profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceSpec<'a> {
    /// Stable service name.
    pub name: &'a str,
    /// Executable path, manifest URI, or host mock URI.
    pub command: &'a str,
    /// Service implementation kind.
    pub kind: ServiceKind,
    /// Startup stage.
    pub stage: ServiceStage,
    /// Start mode.
    pub start_mode: StartMode,
    /// Startup priority inside the stage.
    pub priority: ServicePriority,
    /// Authority propagated to this service.
    pub authority: ServiceAuthority,
    /// Restart policy.
    pub restart: RestartPolicy,
    /// Declared dependency names.
    pub dependencies: ServiceDependencies<'a>,
}

impl<'a> ServiceSpec<'a> {
    /// Empty service specification.
    pub const fn empty() -> Self {
        Self {
            name: "",
            command: "",
            kind: ServiceKind::System,
            stage: ServiceStage::Services,
            start_mode: StartMode::Required,
            priority: ServicePriority::new(ServicePriority::DEFAULT),
            authority: ServiceAuthority::EMPTY,
            restart: RestartPolicy::never(),
            dependencies: ServiceDependencies::empty(),
        }
    }

    /// Validates required fields and policy combinations.
    pub fn validate(self) -> InitResult<()> {
        self.descriptor()?;
        Ok(())
    }

    /// Converts this profile spec into a service descriptor.
    pub fn descriptor(self) -> InitResult<ServiceDescriptor<'a>> {
        ServiceDescriptor::new(
            self.name,
            self.command,
            self.kind,
            self.stage,
            self.start_mode,
            self.priority,
            self.authority,
            self.restart,
            self.dependencies,
        )
    }
}

/// Parsed boot profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootProfile<'a> {
    /// Stable profile name.
    pub name: &'a str,
    /// Profile version.
    pub version: &'a str,
    /// Profile mode.
    pub mode: BootProfileMode,
    services: [ServiceSpec<'a>; MAX_BOOT_PROFILE_SERVICES],
    service_count: usize,
}

impl<'a> BootProfile<'a> {
    /// Empty profile with conservative defaults.
    pub const fn empty() -> Self {
        Self {
            name: "",
            version: "",
            mode: BootProfileMode::Host,
            services: [ServiceSpec::empty(); MAX_BOOT_PROFILE_SERVICES],
            service_count: 0,
        }
    }

    /// Number of retained service specs.
    pub const fn service_count(&self) -> usize {
        self.service_count
    }

    /// Returns retained service specs.
    pub fn services(&self) -> &[ServiceSpec<'a>] {
        &self.services[..self.service_count]
    }

    /// Returns a service spec by name.
    pub fn service(&self, name: &str) -> InitResult<&ServiceSpec<'a>> {
        for service in self.services() {
            if service.name == name {
                return Ok(service);
            }
        }
        Err(InitError::NotFound)
    }

    /// Adds or updates a service spec at a profile index.
    pub fn service_mut_at(&mut self, index: usize) -> InitResult<&mut ServiceSpec<'a>> {
        if index >= MAX_BOOT_PROFILE_SERVICES {
            return Err(InitError::CapacityExceeded);
        }
        if index >= self.service_count {
            for slot in self.service_count..=index {
                self.services[slot] = ServiceSpec::empty();
            }
            self.service_count = index + 1;
        }
        Ok(&mut self.services[index])
    }

    /// Validates profile identity, service specs, and dependency references.
    pub fn validate(self) -> InitResult<()> {
        if self.name.is_empty() || self.version.is_empty() || self.service_count == 0 {
            return Err(InitError::MissingField);
        }
        for (index, service) in self.services().iter().enumerate() {
            service.validate()?;
            for earlier in &self.services()[..index] {
                if earlier.name == service.name {
                    return Err(InitError::Duplicate);
                }
            }
        }
        for service in self.services() {
            for dependency in service.dependencies.names() {
                if self.service(dependency).is_err() {
                    return Err(InitError::DependencyUnsatisfied);
                }
                if *dependency == service.name {
                    return Err(InitError::DependencyUnsatisfied);
                }
            }
        }
        Ok(())
    }

    /// Creates an ordered execution plan sorted by stage and priority.
    pub fn execution_plan(self) -> InitResult<BootExecutionPlan> {
        self.validate()?;
        let mut plan = BootExecutionPlan::new();
        for index in 0..self.service_count {
            plan.push(index)?;
        }
        for right in 1..plan.len {
            let value = plan.order[right];
            let mut left = right;
            while left > 0
                && service_precedes(self.services[value], self.services[plan.order[left - 1]])
            {
                plan.order[left] = plan.order[left - 1];
                left -= 1;
            }
            plan.order[left] = value;
        }
        Ok(plan)
    }
}

/// Ordered service-start plan for a boot profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootExecutionPlan {
    order: [usize; MAX_BOOT_PROFILE_SERVICES],
    len: usize,
}

impl BootExecutionPlan {
    /// Creates an empty execution plan.
    pub const fn new() -> Self {
        Self {
            order: [0; MAX_BOOT_PROFILE_SERVICES],
            len: 0,
        }
    }

    /// Number of ordered service indexes.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no services are in the plan.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns ordered profile indexes.
    pub fn indexes(&self) -> &[usize] {
        &self.order[..self.len]
    }

    fn push(&mut self, index: usize) -> InitResult<()> {
        if self.len == MAX_BOOT_PROFILE_SERVICES {
            return Err(InitError::CapacityExceeded);
        }
        self.order[self.len] = index;
        self.len += 1;
        Ok(())
    }
}

impl Default for BootExecutionPlan {
    fn default() -> Self {
        Self::new()
    }
}

/// Host-mode boot profile loader configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootProfileLoaderConfig {
    /// Maximum accepted profile length in bytes.
    pub max_profile_len: usize,
}

impl BootProfileLoaderConfig {
    /// Default loader configuration.
    pub const fn default() -> Self {
        Self {
            max_profile_len: DEFAULT_MAX_BOOT_PROFILE_LEN,
        }
    }
}

impl Default for BootProfileLoaderConfig {
    fn default() -> Self {
        Self {
            max_profile_len: DEFAULT_MAX_BOOT_PROFILE_LEN,
        }
    }
}

/// Boot profile loader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootProfileLoader {
    /// Loader configuration.
    pub config: BootProfileLoaderConfig,
}

impl BootProfileLoader {
    /// Creates a loader with default configuration.
    pub const fn new() -> Self {
        Self {
            config: BootProfileLoaderConfig::default(),
        }
    }

    /// Creates a loader with explicit configuration.
    pub const fn with_config(config: BootProfileLoaderConfig) -> Self {
        Self { config }
    }

    /// Parses a borrowed profile string.
    pub fn parse<'a>(&self, text: &'a str) -> InitResult<BootProfile<'a>> {
        if text.trim().is_empty() || text.len() > self.config.max_profile_len {
            return Err(InitError::InvalidProfile);
        }

        let mut profile = BootProfile::empty();
        for raw_line in text.lines() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            let (raw_key, raw_value) = line.split_once('=').ok_or(InitError::InvalidProfile)?;
            let key = raw_key.trim();
            let value = raw_value.trim();
            if key.is_empty() {
                return Err(InitError::InvalidProfile);
            }

            match key {
                "profile.name" | "name" => profile.name = value,
                "profile.version" | "version" => profile.version = value,
                "profile.mode" | "mode" => {
                    profile.mode =
                        BootProfileMode::from_label(value).ok_or(InitError::InvalidProfile)?;
                }
                _ if key.starts_with("service.") => {
                    parse_service_key(&mut profile, key, value)?;
                }
                _ => return Err(InitError::UnknownProfileKey),
            }
        }

        profile.validate()?;
        Ok(profile)
    }
}

impl Default for BootProfileLoader {
    fn default() -> Self {
        Self::new()
    }
}

/// Parses a boot profile using the default loader.
pub fn parse_boot_profile(text: &str) -> InitResult<BootProfile<'_>> {
    BootProfileLoader::new().parse(text)
}

/// Descriptor for the boot-profile component itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootProfileDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> BootProfileDescriptor<'a> {
    /// Creates a boot-profile component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}

fn service_precedes(left: ServiceSpec<'_>, right: ServiceSpec<'_>) -> bool {
    left.stage < right.stage
        || (left.stage == right.stage && left.priority.value() < right.priority.value())
}

fn parse_service_key<'a>(
    profile: &mut BootProfile<'a>,
    key: &str,
    value: &'a str,
) -> InitResult<()> {
    let rest = &key["service.".len()..];
    let (index_text, field) = rest.split_once('.').ok_or(InitError::InvalidProfile)?;
    let index = parse_usize(index_text)?;
    let service = profile.service_mut_at(index)?;

    match field {
        "name" => service.name = value,
        "command" | "entry" | "manifest" => service.command = value,
        "kind" => service.kind = ServiceKind::from_label(value).ok_or(InitError::InvalidProfile)?,
        "stage" => {
            service.stage = ServiceStage::from_label(value).ok_or(InitError::InvalidProfile)?;
        }
        "start" | "start_mode" => {
            service.start_mode = StartMode::from_label(value).ok_or(InitError::InvalidProfile)?;
        }
        "priority" => service.priority = ServicePriority::new(parse_u8(value)?),
        "authority" => service.authority = parse_authority(value)?,
        "restart" => {
            let mode = RestartMode::from_label(value).ok_or(InitError::InvalidProfile)?;
            service.restart.mode = mode;
        }
        "max_restarts" => service.restart.max_restarts = parse_u16(value)?,
        "backoff_ticks" => service.restart.backoff_ticks = parse_u64(value)?,
        "fail_closed" => service.restart.fail_closed = parse_bool(value)?,
        "after" | "depends_on" => service.dependencies = parse_dependencies(value)?,
        _ => return Err(InitError::UnknownProfileKey),
    }
    Ok(())
}

fn strip_comment(line: &str) -> &str {
    match line.as_bytes().iter().position(|byte| *byte == b'#') {
        Some(index) => &line[..index],
        None => line,
    }
}

fn parse_bool(value: &str) -> InitResult<bool> {
    match value.trim().as_bytes() {
        b"true" | b"1" | b"yes" | b"on" => Ok(true),
        b"false" | b"0" | b"no" | b"off" => Ok(false),
        _ => Err(InitError::InvalidProfile),
    }
}

fn parse_usize(value: &str) -> InitResult<usize> {
    let parsed = parse_u64(value)?;
    if parsed > usize::MAX as u64 {
        return Err(InitError::InvalidNumber);
    }
    Ok(parsed as usize)
}

fn parse_u8(value: &str) -> InitResult<u8> {
    let parsed = parse_u64(value)?;
    if parsed > u8::MAX as u64 {
        return Err(InitError::InvalidNumber);
    }
    Ok(parsed as u8)
}

fn parse_u16(value: &str) -> InitResult<u16> {
    let parsed = parse_u64(value)?;
    if parsed > u16::MAX as u64 {
        return Err(InitError::InvalidNumber);
    }
    Ok(parsed as u16)
}

fn parse_u64(value: &str) -> InitResult<u64> {
    let value = value.trim();
    if value.is_empty() {
        return Err(InitError::InvalidNumber);
    }

    let (radix, digits) = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => (16_u64, hex),
        None => (10_u64, value),
    };
    if digits.is_empty() {
        return Err(InitError::InvalidNumber);
    }

    let mut parsed = 0_u64;
    for byte in digits.bytes() {
        let digit = match byte {
            b'0'..=b'9' => (byte - b'0') as u64,
            b'a'..=b'f' => 10 + (byte - b'a') as u64,
            b'A'..=b'F' => 10 + (byte - b'A') as u64,
            _ => return Err(InitError::InvalidNumber),
        };
        if digit >= radix {
            return Err(InitError::InvalidNumber);
        }
        parsed = parsed
            .checked_mul(radix)
            .and_then(|value| value.checked_add(digit))
            .ok_or(InitError::InvalidNumber)?;
    }
    Ok(parsed)
}

fn parse_authority(value: &str) -> InitResult<ServiceAuthority> {
    let value = value.trim();
    if value.is_empty() || value == "none" {
        return Ok(ServiceAuthority::EMPTY);
    }
    if value == "all" {
        return Ok(ServiceAuthority::ALL);
    }

    let mut authority = ServiceAuthority::EMPTY;
    for token in value.split([',', '|', ' ']) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let next = if is_numeric_token(token) {
            ServiceAuthority::from_bits(parse_u64(token)?)?
        } else {
            ServiceAuthority::named(token).ok_or(InitError::InvalidAuthority)?
        };
        authority = authority.union(next);
    }
    Ok(authority)
}

fn parse_dependencies<'a>(value: &'a str) -> InitResult<ServiceDependencies<'a>> {
    let mut dependencies = ServiceDependencies::empty();
    let value = value.trim();
    if value.is_empty() || value == "none" {
        return Ok(dependencies);
    }

    for token in value.split([',', '|', ' ']) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if dependencies.len() == MAX_SERVICE_DEPENDENCIES {
            return Err(InitError::CapacityExceeded);
        }
        dependencies.push(token)?;
    }
    Ok(dependencies)
}

fn is_numeric_token(token: &str) -> bool {
    token.starts_with("0x")
        || token.starts_with("0X")
        || token.bytes().all(|byte| byte.is_ascii_digit())
}
