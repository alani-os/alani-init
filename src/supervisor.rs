//! Init supervisor and lifecycle event log.
//!
//! The supervisor coordinates service registration, dependency-aware startup,
//! restart decisions, and the lifecycle events that would later be emitted to
//! audit and observability repositories.

use crate::boot_profile::BootProfile;
use crate::error::{InitError, InitResult};
use crate::restart::{RestartCause, RestartController, RestartDecision};
use crate::service::{
    ServiceHealth, ServiceId, ServiceRegistry, ServiceState, StartMode, INVALID_SERVICE_ID,
};

/// Maximum lifecycle events retained by the host-mode supervisor.
pub const MAX_LIFECYCLE_EVENTS: usize = 128;

/// Data classification for lifecycle event fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataClass {
    /// Safe for public diagnostics.
    Public,
    /// Operational metadata for restricted diagnostics.
    Operational,
    /// Sensitive data requiring redaction.
    Sensitive,
    /// Secret data that should never be logged by default.
    Secret,
}

impl DataClass {
    /// Returns `true` when event payloads should be redacted.
    pub const fn requires_redaction(self) -> bool {
        matches!(self, Self::Sensitive | Self::Secret)
    }
}

/// Lifecycle event kind emitted by init.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleEventKind {
    /// Boot profile was installed.
    ProfileInstalled,
    /// Service was registered.
    ServiceRegistered,
    /// Service is waiting for dependencies.
    DependencyWait,
    /// Service start was requested.
    ServiceStarting,
    /// Service is running.
    ServiceRunning,
    /// Service health changed.
    HealthChanged,
    /// Service reached a terminal state.
    ServiceExited,
    /// Restart was scheduled.
    RestartScheduled,
    /// Restart was consumed.
    RestartConsumed,
    /// Service was disabled.
    ServiceDisabled,
    /// Required service failure was escalated.
    Escalated,
}

/// Lifecycle event record for audit and observability handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleEvent {
    /// Monotonic event sequence number.
    pub sequence: u64,
    /// Host-mode tick for the event.
    pub tick: u64,
    /// Event kind.
    pub kind: LifecycleEventKind,
    /// Related service id, if any.
    pub service_id: Option<ServiceId>,
    /// Related service name, if any.
    pub service_name: &'static str,
    /// Stable reason label.
    pub reason: &'static str,
    /// Data classification for event fields.
    pub data_class: DataClass,
}

/// Fixed-capacity lifecycle event log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LifecycleLog {
    events: [Option<LifecycleEvent>; MAX_LIFECYCLE_EVENTS],
    len: usize,
    next_sequence: u64,
}

impl LifecycleLog {
    /// Creates an empty lifecycle log.
    pub const fn new() -> Self {
        Self {
            events: [None; MAX_LIFECYCLE_EVENTS],
            len: 0,
            next_sequence: 1,
        }
    }

    /// Number of retained lifecycle events.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no events are retained.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the last retained event.
    pub const fn last(&self) -> Option<LifecycleEvent> {
        if self.len == 0 {
            None
        } else {
            self.events[self.len - 1]
        }
    }

    /// Records a lifecycle event.
    pub fn record(
        &mut self,
        tick: u64,
        kind: LifecycleEventKind,
        service_id: Option<ServiceId>,
        service_name: &'static str,
        reason: &'static str,
        data_class: DataClass,
    ) -> InitResult<LifecycleEvent> {
        if self.len == MAX_LIFECYCLE_EVENTS {
            return Err(InitError::CapacityExceeded);
        }
        let event = LifecycleEvent {
            sequence: self.next_sequence,
            tick,
            kind,
            service_id,
            service_name,
            reason,
            data_class,
        };
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(InitError::Internal)?;
        self.events[self.len] = Some(event);
        self.len += 1;
        Ok(event)
    }

    /// Returns an iterator over retained lifecycle events.
    pub fn events(&self) -> LifecycleEvents<'_> {
        LifecycleEvents {
            events: &self.events,
            index: 0,
            len: self.len,
        }
    }
}

impl Default for LifecycleLog {
    fn default() -> Self {
        Self::new()
    }
}

/// Iterator over retained lifecycle events.
pub struct LifecycleEvents<'a> {
    events: &'a [Option<LifecycleEvent>; MAX_LIFECYCLE_EVENTS],
    index: usize,
    len: usize,
}

impl Iterator for LifecycleEvents<'_> {
    type Item = LifecycleEvent;

    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.len {
            let index = self.index;
            self.index += 1;
            if let Some(event) = self.events[index] {
                return Some(event);
            }
        }
        None
    }
}

/// Result of a dependency-aware startup scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartupScan {
    /// Number of service start requests issued.
    pub started: usize,
    /// Number of services left waiting.
    pub waiting: usize,
    /// Number of manual services skipped.
    pub manual: usize,
}

/// Init service supervisor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Supervisor<'a> {
    /// Service registry.
    pub services: ServiceRegistry<'a>,
    /// Restart controller.
    pub restarts: RestartController,
    /// Lifecycle event log.
    pub events: LifecycleLog,
    profile_installed: bool,
}

impl<'a> Supervisor<'a> {
    /// Creates an empty supervisor.
    pub const fn new() -> Self {
        Self {
            services: ServiceRegistry::new(),
            restarts: RestartController::new(),
            events: LifecycleLog::new(),
            profile_installed: false,
        }
    }

    /// Returns `true` once a boot profile has been installed.
    pub const fn profile_installed(&self) -> bool {
        self.profile_installed
    }

    /// Installs a validated boot profile into the service registry.
    pub fn install_profile(&mut self, profile: BootProfile<'a>, tick: u64) -> InitResult<()> {
        profile.validate()?;
        let plan = profile.execution_plan()?;
        for index in plan.indexes() {
            let spec = profile.services()[*index];
            let id = self.services.register(spec.descriptor()?, tick)?;
            self.restarts.watch(id, spec.restart)?;
            self.events.record(
                tick,
                LifecycleEventKind::ServiceRegistered,
                Some(id),
                "",
                "service_registered",
                DataClass::Operational,
            )?;
        }
        self.profile_installed = true;
        self.events.record(
            tick,
            LifecycleEventKind::ProfileInstalled,
            None,
            "",
            "profile_installed",
            DataClass::Operational,
        )?;
        Ok(())
    }

    /// Performs one dependency-aware startup scan.
    pub fn start_ready_services(&mut self, tick: u64) -> InitResult<StartupScan> {
        if !self.profile_installed {
            return Err(InitError::InvalidState);
        }

        let mut ids = [INVALID_SERVICE_ID; crate::service::MAX_SERVICES];
        let mut count = 0;
        for record in self.services.records() {
            ids[count] = record.descriptor.id;
            count += 1;
        }

        let mut scan = StartupScan {
            started: 0,
            waiting: 0,
            manual: 0,
        };

        for id in &ids[..count] {
            let record = self.services.record(*id)?;
            if record.descriptor.start_mode == StartMode::Manual {
                scan.manual += 1;
                continue;
            }
            if !matches!(record.state, ServiceState::Declared | ServiceState::Waiting) {
                continue;
            }
            match self.services.start(*id, tick) {
                Ok(()) => {
                    scan.started += 1;
                    self.events.record(
                        tick,
                        LifecycleEventKind::ServiceStarting,
                        Some(*id),
                        "",
                        "service_starting",
                        DataClass::Operational,
                    )?;
                }
                Err(InitError::DependencyUnsatisfied) => {
                    scan.waiting += 1;
                    self.events.record(
                        tick,
                        LifecycleEventKind::DependencyWait,
                        Some(*id),
                        "",
                        "dependency_wait",
                        DataClass::Operational,
                    )?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(scan)
    }

    /// Marks a service running.
    pub fn mark_running(&mut self, id: ServiceId, tick: u64) -> InitResult<()> {
        self.services.mark_running(id, tick)?;
        self.events.record(
            tick,
            LifecycleEventKind::ServiceRunning,
            Some(id),
            "",
            "service_running",
            DataClass::Operational,
        )?;
        Ok(())
    }

    /// Updates service health and emits a lifecycle event.
    pub fn update_health(
        &mut self,
        id: ServiceId,
        health: ServiceHealth,
        tick: u64,
    ) -> InitResult<()> {
        self.services.update_health(id, health, tick)?;
        self.events.record(
            tick,
            LifecycleEventKind::HealthChanged,
            Some(id),
            "",
            health_reason(health),
            DataClass::Operational,
        )?;
        Ok(())
    }

    /// Records service exit and applies restart policy.
    pub fn record_exit(
        &mut self,
        id: ServiceId,
        code: i32,
        tick: u64,
    ) -> InitResult<RestartDecision> {
        let state = self.services.exit(id, code, tick)?;
        let cause = if state == ServiceState::Exited {
            RestartCause::CleanExit
        } else {
            RestartCause::Failure
        };
        self.handle_terminal(id, cause, tick)
    }

    /// Records a failing health check and applies restart policy.
    pub fn record_health_failure(
        &mut self,
        id: ServiceId,
        tick: u64,
    ) -> InitResult<RestartDecision> {
        self.services
            .update_health(id, ServiceHealth::Failing, tick)?;
        self.handle_terminal(id, RestartCause::HealthCheckFailed, tick)
    }

    /// Returns `true` when a restart is due.
    pub fn restart_due(&self, id: ServiceId, tick: u64) -> InitResult<bool> {
        self.restarts.restart_due(id, tick)
    }

    /// Marks a scheduled restart consumed and moves the service back to starting.
    pub fn consume_restart(&mut self, id: ServiceId, tick: u64) -> InitResult<()> {
        self.restarts.mark_restarted(id, tick)?;
        let record = self.services.record_mut(id)?;
        if record.state != ServiceState::Failed && record.state != ServiceState::Exited {
            return Err(InitError::InvalidState);
        }
        record.state = ServiceState::Starting;
        record.start_count = record.start_count.saturating_add(1);
        record.exit_code = None;
        record.health = ServiceHealth::Unknown;
        record.last_transition_tick = tick;
        self.events.record(
            tick,
            LifecycleEventKind::RestartConsumed,
            Some(id),
            "",
            "restart_consumed",
            DataClass::Operational,
        )?;
        Ok(())
    }

    fn handle_terminal(
        &mut self,
        id: ServiceId,
        cause: RestartCause,
        tick: u64,
    ) -> InitResult<RestartDecision> {
        self.events.record(
            tick,
            LifecycleEventKind::ServiceExited,
            Some(id),
            "",
            cause.reason(),
            DataClass::Operational,
        )?;

        let decision = self.restarts.observe_exit(id, cause, tick)?;
        match decision {
            RestartDecision::Restart { .. } => {
                self.events.record(
                    tick,
                    LifecycleEventKind::RestartScheduled,
                    Some(id),
                    "",
                    "restart_scheduled",
                    DataClass::Operational,
                )?;
            }
            RestartDecision::Disable { .. } => {
                let required = self
                    .services
                    .record(id)?
                    .descriptor
                    .start_mode
                    .is_required();
                self.events.record(
                    tick,
                    LifecycleEventKind::ServiceDisabled,
                    Some(id),
                    "",
                    "service_disabled",
                    DataClass::Operational,
                )?;
                if required && cause.is_failure() {
                    self.events.record(
                        tick,
                        LifecycleEventKind::Escalated,
                        Some(id),
                        "",
                        "required_service_failed",
                        DataClass::Operational,
                    )?;
                    return Err(InitError::RequiredServiceFailed);
                }
            }
            RestartDecision::Escalate { .. } => {
                self.events.record(
                    tick,
                    LifecycleEventKind::Escalated,
                    Some(id),
                    "",
                    "restart_budget_exhausted",
                    DataClass::Operational,
                )?;
                if self
                    .services
                    .record(id)?
                    .descriptor
                    .start_mode
                    .is_required()
                {
                    return Err(InitError::RequiredServiceFailed);
                }
            }
            RestartDecision::None => {}
        }
        Ok(decision)
    }
}

impl Default for Supervisor<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Descriptor for the supervisor component itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupervisorDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> SupervisorDescriptor<'a> {
    /// Creates a supervisor component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}

fn health_reason(health: ServiceHealth) -> &'static str {
    match health {
        ServiceHealth::Unknown => "health_unknown",
        ServiceHealth::Passing => "health_passing",
        ServiceHealth::Degraded => "health_degraded",
        ServiceHealth::Failing => "health_failing",
    }
}
