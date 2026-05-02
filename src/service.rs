//! Init-managed service descriptors and lifecycle registry.
//!
//! Services are the unit of work owned by `alani-init`: runtime services,
//! policy services, audit/observability services, terminal startup, and host
//! mock tasks. The registry is fixed-capacity and no-std-friendly.

use crate::error::{InitError, InitResult};
use crate::restart::RestartPolicy;

/// Runtime-assigned service identifier.
pub type ServiceId = u64;

/// Invalid service identifier.
pub const INVALID_SERVICE_ID: ServiceId = 0;

/// Maximum services in the host-mode registry.
pub const MAX_SERVICES: usize = 64;

/// Maximum dependencies retained per service declaration.
pub const MAX_SERVICE_DEPENDENCIES: usize = 8;

/// Maximum accepted service name length.
pub const MAX_SERVICE_NAME_LEN: usize = 64;

/// Maximum accepted command or manifest string length.
pub const MAX_SERVICE_COMMAND_LEN: usize = 256;

/// Authority to spawn through the runtime boundary.
pub const AUTH_RUNTIME_SPAWN: u64 = 1 << 0;
/// Authority to read typed config.
pub const AUTH_CONFIG_READ: u64 = 1 << 1;
/// Authority to evaluate policy.
pub const AUTH_POLICY_EVALUATE: u64 = 1 << 2;
/// Authority to emit observability events.
pub const AUTH_OBSERVABILITY_EMIT: u64 = 1 << 3;
/// Authority to append audit events.
pub const AUTH_AUDIT_APPEND: u64 = 1 << 4;
/// Authority to supervise services.
pub const AUTH_SERVICE_SUPERVISE: u64 = 1 << 5;
/// Authority to trigger controlled shutdown or fail-closed state.
pub const AUTH_SHUTDOWN: u64 = 1 << 6;

/// All authority bits known by this experimental init skeleton.
pub const KNOWN_AUTHORITY_BITS: u64 = AUTH_RUNTIME_SPAWN
    | AUTH_CONFIG_READ
    | AUTH_POLICY_EVALUATE
    | AUTH_OBSERVABILITY_EMIT
    | AUTH_AUDIT_APPEND
    | AUTH_SERVICE_SUPERVISE
    | AUTH_SHUTDOWN;

/// Authority bitset propagated from boot profiles to service records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceAuthority {
    bits: u64,
}

impl ServiceAuthority {
    /// Empty authority set.
    pub const EMPTY: Self = Self { bits: 0 };

    /// All authority bits known by this crate.
    pub const ALL: Self = Self {
        bits: KNOWN_AUTHORITY_BITS,
    };

    /// Creates an authority set from raw bits, rejecting unknown bits.
    pub const fn from_bits(bits: u64) -> InitResult<Self> {
        if bits & !KNOWN_AUTHORITY_BITS != 0 {
            return Err(InitError::InvalidAuthority);
        }
        Ok(Self { bits })
    }

    /// Returns the raw bitset.
    pub const fn bits(self) -> u64 {
        self.bits
    }

    /// Returns `true` when no authority bits are set.
    pub const fn is_empty(self) -> bool {
        self.bits == 0
    }

    /// Returns `true` when all required authority bits are present.
    pub const fn contains(self, required: Self) -> bool {
        self.bits & required.bits == required.bits
    }

    /// Returns the union of two authority sets.
    pub const fn union(self, other: Self) -> Self {
        Self {
            bits: self.bits | other.bits,
        }
    }

    /// Fails when the required authority bits are absent.
    pub const fn require(self, required: Self) -> InitResult<()> {
        if self.contains(required) {
            Ok(())
        } else {
            Err(InitError::MissingAuthority)
        }
    }

    /// Converts a stable authority label into a singleton set.
    pub const fn named(label: &str) -> Option<Self> {
        match label.as_bytes() {
            b"runtime.spawn" => Some(Self {
                bits: AUTH_RUNTIME_SPAWN,
            }),
            b"config.read" => Some(Self {
                bits: AUTH_CONFIG_READ,
            }),
            b"policy.evaluate" => Some(Self {
                bits: AUTH_POLICY_EVALUATE,
            }),
            b"observability.emit" => Some(Self {
                bits: AUTH_OBSERVABILITY_EMIT,
            }),
            b"audit.append" => Some(Self {
                bits: AUTH_AUDIT_APPEND,
            }),
            b"service.supervise" => Some(Self {
                bits: AUTH_SERVICE_SUPERVISE,
            }),
            b"shutdown" => Some(Self {
                bits: AUTH_SHUTDOWN,
            }),
            _ => None,
        }
    }
}

/// Service startup stage within a boot profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ServiceStage {
    /// Runtime handoff and basic userspace setup.
    EarlyRuntime,
    /// Configuration and policy loading.
    Policy,
    /// Audit and observability wiring.
    Observability,
    /// Regular system services.
    Services,
    /// User-visible shell, terminal, or interactive workloads.
    Interactive,
}

impl ServiceStage {
    /// Parses a profile stage label.
    pub const fn from_label(label: &str) -> Option<Self> {
        match label.as_bytes() {
            b"early" | b"early_runtime" | b"runtime" => Some(Self::EarlyRuntime),
            b"policy" | b"config" => Some(Self::Policy),
            b"observability" | b"audit" => Some(Self::Observability),
            b"services" | b"service" => Some(Self::Services),
            b"interactive" | b"terminal" => Some(Self::Interactive),
            _ => None,
        }
    }

    /// Stable profile label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::EarlyRuntime => "early_runtime",
            Self::Policy => "policy",
            Self::Observability => "observability",
            Self::Services => "services",
            Self::Interactive => "interactive",
        }
    }
}

/// Init-managed service implementation class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceKind {
    /// Runtime service or runtime adapter.
    Runtime,
    /// Configuration loader.
    Config,
    /// Policy service.
    Policy,
    /// Observability service.
    Observability,
    /// Audit service.
    Audit,
    /// Terminal or shell service.
    Terminal,
    /// Agent service.
    Agent,
    /// Generic system service.
    System,
}

impl ServiceKind {
    /// Parses a profile service kind label.
    pub const fn from_label(label: &str) -> Option<Self> {
        match label.as_bytes() {
            b"runtime" => Some(Self::Runtime),
            b"config" => Some(Self::Config),
            b"policy" => Some(Self::Policy),
            b"observability" | b"trace" => Some(Self::Observability),
            b"audit" => Some(Self::Audit),
            b"terminal" | b"shell" => Some(Self::Terminal),
            b"agent" => Some(Self::Agent),
            b"system" | b"service" => Some(Self::System),
            _ => None,
        }
    }

    /// Stable profile label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Config => "config",
            Self::Policy => "policy",
            Self::Observability => "observability",
            Self::Audit => "audit",
            Self::Terminal => "terminal",
            Self::Agent => "agent",
            Self::System => "system",
        }
    }
}

/// Service start mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartMode {
    /// Required service. Failure should fail closed after restart budget exhaustion.
    Required,
    /// Optional service. Failure may disable the service.
    Optional,
    /// Manual service. Init records it but does not auto-start it.
    Manual,
}

impl StartMode {
    /// Parses a profile start-mode label.
    pub const fn from_label(label: &str) -> Option<Self> {
        match label.as_bytes() {
            b"required" | b"auto" => Some(Self::Required),
            b"optional" => Some(Self::Optional),
            b"manual" => Some(Self::Manual),
            _ => None,
        }
    }

    /// Returns `true` when failure should fail closed.
    pub const fn is_required(self) -> bool {
        matches!(self, Self::Required)
    }

    /// Stable profile label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
            Self::Manual => "manual",
        }
    }
}

/// Service scheduling priority wrapper.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ServicePriority(u8);

impl ServicePriority {
    /// Default service priority.
    pub const DEFAULT: u8 = 128;

    /// Creates a priority from an integer.
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// Returns the numeric priority.
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl Default for ServicePriority {
    fn default() -> Self {
        Self::new(Self::DEFAULT)
    }
}

/// Service health signal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceHealth {
    /// No health signal has been observed yet.
    Unknown,
    /// Service reports healthy.
    Passing,
    /// Service reports degraded but usable.
    Degraded,
    /// Service reports failed.
    Failing,
}

/// Service lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceState {
    /// Descriptor exists but dependencies may not be satisfied.
    Declared,
    /// Service is waiting for dependencies.
    Waiting,
    /// Service start has been requested.
    Starting,
    /// Service is running.
    Running,
    /// Service is running and healthy.
    Healthy,
    /// Service is stopping.
    Stopping,
    /// Service exited cleanly.
    Exited,
    /// Service failed.
    Failed,
    /// Service was disabled by policy or restart exhaustion.
    Disabled,
}

impl ServiceState {
    /// Returns `true` when this state is terminal.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Exited | Self::Failed | Self::Disabled)
    }

    /// Returns `true` when the state can satisfy another service dependency.
    pub const fn satisfies_dependency(self) -> bool {
        matches!(self, Self::Running | Self::Healthy)
    }

    /// Returns `true` when a transition is valid.
    pub const fn can_transition_to(self, next: Self) -> bool {
        match self {
            Self::Declared => matches!(
                next,
                Self::Waiting | Self::Starting | Self::Disabled | Self::Failed
            ),
            Self::Waiting => matches!(next, Self::Starting | Self::Disabled | Self::Failed),
            Self::Starting => matches!(
                next,
                Self::Running | Self::Healthy | Self::Failed | Self::Disabled
            ),
            Self::Running => matches!(
                next,
                Self::Healthy | Self::Stopping | Self::Exited | Self::Failed | Self::Disabled
            ),
            Self::Healthy => matches!(
                next,
                Self::Running | Self::Stopping | Self::Exited | Self::Failed
            ),
            Self::Stopping => matches!(next, Self::Exited | Self::Failed | Self::Disabled),
            Self::Exited | Self::Failed | Self::Disabled => false,
        }
    }
}

/// Fixed dependency list for a service descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceDependencies<'a> {
    names: [&'a str; MAX_SERVICE_DEPENDENCIES],
    len: usize,
}

impl<'a> ServiceDependencies<'a> {
    /// Empty dependency list.
    pub const fn empty() -> Self {
        Self {
            names: [""; MAX_SERVICE_DEPENDENCIES],
            len: 0,
        }
    }

    /// Number of retained dependencies.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no dependencies are retained.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Adds a dependency by service name.
    pub fn push(&mut self, name: &'a str) -> InitResult<()> {
        validate_service_name(name)?;
        if self.contains(name) {
            return Err(InitError::Duplicate);
        }
        if self.len == MAX_SERVICE_DEPENDENCIES {
            return Err(InitError::CapacityExceeded);
        }
        self.names[self.len] = name;
        self.len += 1;
        Ok(())
    }

    /// Returns `true` when the dependency name is present.
    pub fn contains(&self, name: &str) -> bool {
        self.names().contains(&name)
    }

    /// Returns retained dependency names.
    pub fn names(&self) -> &[&'a str] {
        &self.names[..self.len]
    }
}

/// Service descriptor accepted by the init registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceDescriptor<'a> {
    /// Runtime-assigned service id. Zero means not assigned.
    pub id: ServiceId,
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

impl<'a> ServiceDescriptor<'a> {
    /// Empty descriptor for fixed-array initialization.
    pub const EMPTY: Self = Self {
        id: INVALID_SERVICE_ID,
        name: "",
        command: "",
        kind: ServiceKind::System,
        stage: ServiceStage::Services,
        start_mode: StartMode::Manual,
        priority: ServicePriority::new(ServicePriority::DEFAULT),
        authority: ServiceAuthority::EMPTY,
        restart: RestartPolicy::never(),
        dependencies: ServiceDependencies::empty(),
    };

    /// Creates a descriptor before a service id has been assigned.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &'a str,
        command: &'a str,
        kind: ServiceKind,
        stage: ServiceStage,
        start_mode: StartMode,
        priority: ServicePriority,
        authority: ServiceAuthority,
        restart: RestartPolicy,
        dependencies: ServiceDependencies<'a>,
    ) -> InitResult<Self> {
        let descriptor = Self {
            id: INVALID_SERVICE_ID,
            name,
            command,
            kind,
            stage,
            start_mode,
            priority,
            authority,
            restart,
            dependencies,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    /// Returns a copy with a runtime-assigned id.
    pub fn with_id(mut self, id: ServiceId) -> InitResult<Self> {
        if id == INVALID_SERVICE_ID {
            return Err(InitError::InvalidArgument);
        }
        self.id = id;
        self.validate()?;
        Ok(self)
    }

    /// Validates descriptor fields before registration.
    pub fn validate(self) -> InitResult<()> {
        validate_service_name(self.name)?;
        validate_command(self.command)?;
        ServiceAuthority::from_bits(self.authority.bits())?;
        self.restart.validate()?;
        for dependency in self.dependencies.names() {
            if *dependency == self.name {
                return Err(InitError::DependencyUnsatisfied);
            }
        }
        Ok(())
    }
}

/// Service record stored in the registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceRecord<'a> {
    /// Stable service descriptor.
    pub descriptor: ServiceDescriptor<'a>,
    /// Current service state.
    pub state: ServiceState,
    /// Last health signal.
    pub health: ServiceHealth,
    /// Optional exit code.
    pub exit_code: Option<i32>,
    /// Number of start attempts.
    pub start_count: u16,
    /// Last tick at which lifecycle state changed.
    pub last_transition_tick: u64,
}

impl<'a> ServiceRecord<'a> {
    /// Creates a declared service record.
    pub const fn declared(descriptor: ServiceDescriptor<'a>, tick: u64) -> Self {
        Self {
            descriptor,
            state: ServiceState::Declared,
            health: ServiceHealth::Unknown,
            exit_code: None,
            start_count: 0,
            last_transition_tick: tick,
        }
    }
}

/// Fixed-capacity service registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceRegistry<'a> {
    slots: [Option<ServiceRecord<'a>>; MAX_SERVICES],
    next_id: ServiceId,
    len: usize,
}

impl<'a> ServiceRegistry<'a> {
    /// Creates an empty service registry.
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_SERVICES],
            next_id: 1,
            len: 0,
        }
    }

    /// Number of registered services.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no services are registered.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum services retained by this registry.
    pub const fn capacity(&self) -> usize {
        MAX_SERVICES
    }

    /// Registers a validated service descriptor and returns the assigned id.
    pub fn register(
        &mut self,
        descriptor: ServiceDescriptor<'a>,
        tick: u64,
    ) -> InitResult<ServiceId> {
        descriptor.validate()?;
        if self.find_by_name(descriptor.name).is_ok() {
            return Err(InitError::Duplicate);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(InitError::CapacityExceeded)?;
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(InitError::Internal)?;
        let descriptor = descriptor.with_id(id)?;
        *slot = Some(ServiceRecord::declared(descriptor, tick));
        self.len += 1;
        Ok(id)
    }

    /// Returns a service record by id.
    pub fn record(&self, id: ServiceId) -> InitResult<&ServiceRecord<'a>> {
        for record in self.slots.iter().flatten() {
            if record.descriptor.id == id {
                return Ok(record);
            }
        }
        Err(InitError::NotFound)
    }

    /// Returns a mutable service record by id.
    pub fn record_mut(&mut self, id: ServiceId) -> InitResult<&mut ServiceRecord<'a>> {
        for record in self.slots.iter_mut().flatten() {
            if record.descriptor.id == id {
                return Ok(record);
            }
        }
        Err(InitError::NotFound)
    }

    /// Returns a service record by name.
    pub fn find_by_name(&self, name: &str) -> InitResult<&ServiceRecord<'a>> {
        for record in self.slots.iter().flatten() {
            if record.descriptor.name == name {
                return Ok(record);
            }
        }
        Err(InitError::NotFound)
    }

    /// Returns a service id by name.
    pub fn id_by_name(&self, name: &str) -> InitResult<ServiceId> {
        Ok(self.find_by_name(name)?.descriptor.id)
    }

    /// Returns the current state for a service.
    pub fn state(&self, id: ServiceId) -> InitResult<ServiceState> {
        Ok(self.record(id)?.state)
    }

    /// Returns `true` when every dependency for a service is running or healthy.
    pub fn dependencies_satisfied(&self, id: ServiceId) -> InitResult<bool> {
        let record = self.record(id)?;
        for dependency in record.descriptor.dependencies.names() {
            let dependency = self.find_by_name(dependency)?;
            if !dependency.state.satisfies_dependency() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Changes service state after validating the lifecycle transition.
    pub fn transition(&mut self, id: ServiceId, next: ServiceState, tick: u64) -> InitResult<()> {
        let record = self.record_mut(id)?;
        if !record.state.can_transition_to(next) {
            return Err(InitError::InvalidState);
        }
        record.state = next;
        record.last_transition_tick = tick;
        if next == ServiceState::Starting {
            record.start_count = record.start_count.saturating_add(1);
            record.exit_code = None;
            record.health = ServiceHealth::Unknown;
        }
        Ok(())
    }

    /// Marks a service waiting on dependencies.
    pub fn wait(&mut self, id: ServiceId, tick: u64) -> InitResult<()> {
        self.transition(id, ServiceState::Waiting, tick)
    }

    /// Starts a service if dependencies are satisfied.
    pub fn start(&mut self, id: ServiceId, tick: u64) -> InitResult<()> {
        if !self.dependencies_satisfied(id)? {
            if self.state(id)? != ServiceState::Waiting {
                self.transition(id, ServiceState::Waiting, tick)?;
            }
            return Err(InitError::DependencyUnsatisfied);
        }
        self.transition(id, ServiceState::Starting, tick)
    }

    /// Marks a service running.
    pub fn mark_running(&mut self, id: ServiceId, tick: u64) -> InitResult<()> {
        self.transition(id, ServiceState::Running, tick)
    }

    /// Updates service health and maps failing health to a failed state.
    pub fn update_health(
        &mut self,
        id: ServiceId,
        health: ServiceHealth,
        tick: u64,
    ) -> InitResult<()> {
        let state = self.record(id)?.state;
        if !matches!(state, ServiceState::Running | ServiceState::Healthy) {
            return Err(InitError::InvalidState);
        }
        let record = self.record_mut(id)?;
        record.health = health;
        record.last_transition_tick = tick;
        match health {
            ServiceHealth::Passing => {
                if record.state == ServiceState::Running {
                    record.state = ServiceState::Healthy;
                }
            }
            ServiceHealth::Failing => {
                record.state = ServiceState::Failed;
                record.exit_code = Some(1);
            }
            ServiceHealth::Unknown | ServiceHealth::Degraded => {}
        }
        Ok(())
    }

    /// Exits a running or stopping service.
    pub fn exit(&mut self, id: ServiceId, code: i32, tick: u64) -> InitResult<ServiceState> {
        let next = if code == 0 {
            ServiceState::Exited
        } else {
            ServiceState::Failed
        };
        self.transition(id, next, tick)?;
        self.record_mut(id)?.exit_code = Some(code);
        Ok(next)
    }

    /// Disables a non-terminal service.
    pub fn disable(&mut self, id: ServiceId, tick: u64) -> InitResult<()> {
        self.transition(id, ServiceState::Disabled, tick)
    }

    /// Removes a terminal service record and returns it.
    pub fn remove_terminal(&mut self, id: ServiceId) -> InitResult<ServiceRecord<'a>> {
        for slot in &mut self.slots {
            if let Some(record) = slot {
                if record.descriptor.id == id && record.state.is_terminal() {
                    let removed = *record;
                    *slot = None;
                    self.len -= 1;
                    return Ok(removed);
                }
                if record.descriptor.id == id {
                    return Err(InitError::InvalidState);
                }
            }
        }
        Err(InitError::NotFound)
    }

    /// Returns an iterator over occupied service records.
    pub fn records(&self) -> ServiceRecords<'_, 'a> {
        ServiceRecords {
            slots: &self.slots,
            index: 0,
        }
    }
}

impl Default for ServiceRegistry<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Iterator over occupied service records.
pub struct ServiceRecords<'table, 'a> {
    slots: &'table [Option<ServiceRecord<'a>>; MAX_SERVICES],
    index: usize,
}

impl<'table, 'a> Iterator for ServiceRecords<'table, 'a> {
    type Item = &'table ServiceRecord<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.slots.len() {
            let index = self.index;
            self.index += 1;
            if let Some(record) = &self.slots[index] {
                return Some(record);
            }
        }
        None
    }
}

fn validate_service_name(name: &str) -> InitResult<()> {
    if name.is_empty() || name.len() > MAX_SERVICE_NAME_LEN {
        return Err(InitError::MissingField);
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(InitError::InvalidArgument);
    }
    Ok(())
}

fn validate_command(command: &str) -> InitResult<()> {
    if command.is_empty() || command.len() > MAX_SERVICE_COMMAND_LEN {
        return Err(InitError::MissingField);
    }
    if command.starts_with('/')
        || command.starts_with("manifest://")
        || command.starts_with("mock://")
    {
        Ok(())
    } else {
        Err(InitError::InvalidArgument)
    }
}
