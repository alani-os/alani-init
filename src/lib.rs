#![cfg_attr(not(feature = "std"), no_std)]

//! First-userspace init and service-manager skeleton for the Alani MVK.
//!
//! This crate remains dependency-free while sibling APIs stabilize. It exposes
//! documented, no-std-friendly host-mode contracts for boot profile execution,
//! service lifecycle, restart policy, supervision, and lifecycle events.

pub mod boot_profile;
pub mod error;
pub mod restart;
pub mod service;
pub mod supervisor;

pub use boot_profile::{
    parse_boot_profile, BootExecutionPlan, BootProfile, BootProfileDescriptor, BootProfileLoader,
    BootProfileLoaderConfig, BootProfileMode, ServiceSpec, DEFAULT_MAX_BOOT_PROFILE_LEN,
    HOST_BOOT_PROFILE, MAX_BOOT_PROFILE_SERVICES,
};
pub use error::{InitError, InitResult, InitStatus};
pub use restart::{
    RestartCause, RestartController, RestartDecision, RestartDescriptor, RestartMode,
    RestartPolicy, RestartRecord, INVALID_RESTART_TARGET, MAX_RESTART_RECORDS,
};
pub use service::{
    ServiceAuthority, ServiceDependencies, ServiceDescriptor, ServiceHealth, ServiceId,
    ServiceKind, ServicePriority, ServiceRecord, ServiceRegistry, ServiceStage, ServiceState,
    StartMode, INVALID_SERVICE_ID, MAX_SERVICES, MAX_SERVICE_DEPENDENCIES,
};
pub use supervisor::{
    DataClass, LifecycleEvent, LifecycleEventKind, LifecycleLog, StartupScan, Supervisor,
    SupervisorDescriptor, MAX_LIFECYCLE_EVENTS,
};

/// Repository name.
pub const REPOSITORY: &str = "alani-init";

/// Crate version.
pub const VERSION: &str = "0.1.0";

/// Public module names exposed by this skeleton.
pub const MODULES: &[&str] = &["boot_profile", "error", "restart", "service", "supervisor"];

/// Implementation maturity marker for generated repository metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentStatus {
    /// API is present as a draft skeleton.
    Draft,
    /// API is implemented enough for host-mode experimentation.
    Experimental,
    /// API is compatible and stable.
    Stable,
}

/// Stable component identity record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentInfo {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Current implementation status.
    pub status: ComponentStatus,
}

/// Returns stable component identity metadata.
pub const fn component_info() -> ComponentInfo {
    ComponentInfo {
        repository: REPOSITORY,
        version: VERSION,
        status: ComponentStatus::Experimental,
    }
}

/// Returns the repository name.
pub const fn repository_name() -> &'static str {
    REPOSITORY
}

/// Returns public module names.
pub fn module_names() -> &'static [&'static str] {
    MODULES
}

/// Deterministic init phases from userspace entry to interactive readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitPhase {
    /// Init has not yet started.
    Created,
    /// Runtime handshake is in progress.
    RuntimeHandshake,
    /// Configuration and policy are being loaded.
    ProfileLoad,
    /// Boot profile services are installed.
    ServicesInstalled,
    /// Dependency-aware service startup is in progress.
    ServicesStarting,
    /// Init reached steady state.
    Ready,
    /// Init failed closed.
    FailedClosed,
}

impl InitPhase {
    /// Stable phase label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::RuntimeHandshake => "runtime_handshake",
            Self::ProfileLoad => "profile_load",
            Self::ServicesInstalled => "services_installed",
            Self::ServicesStarting => "services_starting",
            Self::Ready => "ready",
            Self::FailedClosed => "failed_closed",
        }
    }

    /// Returns `true` when a transition is valid.
    pub const fn can_transition_to(self, next: Self) -> bool {
        match self {
            Self::Created => matches!(next, Self::RuntimeHandshake | Self::FailedClosed),
            Self::RuntimeHandshake => matches!(next, Self::ProfileLoad | Self::FailedClosed),
            Self::ProfileLoad => matches!(next, Self::ServicesInstalled | Self::FailedClosed),
            Self::ServicesInstalled => matches!(next, Self::ServicesStarting | Self::FailedClosed),
            Self::ServicesStarting => matches!(next, Self::Ready | Self::FailedClosed),
            Self::Ready => matches!(next, Self::ServicesStarting | Self::FailedClosed),
            Self::FailedClosed => false,
        }
    }
}

/// Init runtime configuration for host-mode tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitConfig {
    /// Authority held by init itself.
    pub authority: ServiceAuthority,
    /// Whether required-service failures should move init to fail-closed phase.
    pub fail_closed_on_required_service: bool,
}

impl InitConfig {
    /// Default host-mode init configuration.
    pub const fn default() -> Self {
        Self {
            authority: ServiceAuthority::ALL,
            fail_closed_on_required_service: true,
        }
    }
}

impl Default for InitConfig {
    fn default() -> Self {
        Self {
            authority: ServiceAuthority::ALL,
            fail_closed_on_required_service: true,
        }
    }
}

/// Aggregated init/service-manager skeleton used by host-mode tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitSystem<'a> {
    /// Init configuration.
    pub config: InitConfig,
    /// Boot profile loader.
    pub profile_loader: BootProfileLoader,
    /// Service supervisor.
    pub supervisor: Supervisor<'a>,
    phase: InitPhase,
    clock_tick: u64,
}

impl<'a> InitSystem<'a> {
    /// Creates a new init skeleton with default host-mode configuration.
    pub const fn new() -> Self {
        Self {
            config: InitConfig::default(),
            profile_loader: BootProfileLoader::new(),
            supervisor: Supervisor::new(),
            phase: InitPhase::Created,
            clock_tick: 0,
        }
    }

    /// Creates a new init skeleton with explicit configuration.
    pub const fn with_config(config: InitConfig) -> Self {
        Self {
            config,
            profile_loader: BootProfileLoader::new(),
            supervisor: Supervisor::new(),
            phase: InitPhase::Created,
            clock_tick: 0,
        }
    }

    /// Returns the current init phase.
    pub const fn phase(&self) -> InitPhase {
        self.phase
    }

    /// Returns the current host-mode tick.
    pub const fn now(&self) -> u64 {
        self.clock_tick
    }

    /// Advances the host-mode clock and returns the new tick.
    pub fn tick(&mut self) -> u64 {
        self.clock_tick = self.clock_tick.saturating_add(1);
        self.clock_tick
    }

    /// Advances the init phase after validating deterministic ordering.
    pub fn transition_phase(&mut self, next: InitPhase) -> InitResult<()> {
        if !self.phase.can_transition_to(next) {
            return Err(InitError::InvalidState);
        }
        self.phase = next;
        Ok(())
    }

    /// Parses a boot profile through the configured loader.
    pub fn load_profile(&mut self, text: &'a str) -> InitResult<BootProfile<'a>> {
        if self.phase == InitPhase::Created {
            self.transition_phase(InitPhase::RuntimeHandshake)?;
        }
        if self.phase == InitPhase::RuntimeHandshake {
            self.transition_phase(InitPhase::ProfileLoad)?;
        }
        self.profile_loader.parse(text)
    }

    /// Parses and installs a boot profile.
    pub fn install_profile_text(&mut self, text: &'a str) -> InitResult<()> {
        let profile = self.load_profile(text)?;
        self.install_profile(profile)
    }

    /// Installs a parsed boot profile into the supervisor.
    pub fn install_profile(&mut self, profile: BootProfile<'a>) -> InitResult<()> {
        if self.phase != InitPhase::ProfileLoad {
            return Err(InitError::InvalidState);
        }
        self.supervisor.install_profile(profile, self.clock_tick)?;
        self.transition_phase(InitPhase::ServicesInstalled)
    }

    /// Performs one dependency-aware startup scan.
    pub fn start_ready_services(&mut self) -> InitResult<StartupScan> {
        if self.phase == InitPhase::ServicesInstalled {
            self.transition_phase(InitPhase::ServicesStarting)?;
        }
        if self.phase != InitPhase::ServicesStarting && self.phase != InitPhase::Ready {
            return Err(InitError::InvalidState);
        }
        let scan = self.supervisor.start_ready_services(self.clock_tick)?;
        if scan.waiting == 0 {
            self.phase = InitPhase::Ready;
        }
        Ok(scan)
    }

    /// Runs a deterministic host-mode demo boot profile install and first startup scan.
    pub fn run_host_demo(&mut self) -> InitResult<StartupScan> {
        self.install_profile_text(HOST_BOOT_PROFILE)?;
        self.start_ready_services()
    }

    /// Records service exit and applies fail-closed policy.
    pub fn record_service_exit(&mut self, id: ServiceId, code: i32) -> InitResult<RestartDecision> {
        let result = self.supervisor.record_exit(id, code, self.clock_tick);
        match result {
            Err(InitError::RequiredServiceFailed)
                if self.config.fail_closed_on_required_service =>
            {
                self.phase = InitPhase::FailedClosed;
                Err(InitError::RequiredServiceFailed)
            }
            other => other,
        }
    }
}

impl Default for InitSystem<'_> {
    fn default() -> Self {
        Self::new()
    }
}
