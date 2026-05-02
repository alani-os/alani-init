//! Restart policy and bounded restart tracking.
//!
//! `alani-init` owns service restart policy at the first-userspace boundary.
//! The controller here is deterministic and allocation-free so host-mode tests
//! can cover fail-closed behavior before a real runtime transport exists.

use crate::error::{InitError, InitResult};

/// Invalid restart target identifier.
pub const INVALID_RESTART_TARGET: u64 = 0;

/// Maximum restart records retained by the host-mode controller.
pub const MAX_RESTART_RECORDS: usize = 64;

/// Restart policy mode for init-managed services.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartMode {
    /// Never restart after a terminal state.
    Never,
    /// Restart only after failure-like causes.
    OnFailure,
    /// Restart after ordinary exits and failures.
    Always,
}

impl RestartMode {
    /// Parses a profile restart label.
    pub const fn from_label(label: &str) -> Option<Self> {
        match label.as_bytes() {
            b"never" | b"none" => Some(Self::Never),
            b"on_failure" | b"failure" => Some(Self::OnFailure),
            b"always" => Some(Self::Always),
            _ => None,
        }
    }

    /// Stable profile label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::OnFailure => "on_failure",
            Self::Always => "always",
        }
    }
}

/// Cause supplied when a service reaches a terminal state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartCause {
    /// Service exited cleanly.
    CleanExit,
    /// Service failed with a nonzero status or runtime error.
    Failure,
    /// Service was cancelled by init or policy.
    Cancelled,
    /// Health check crossed the failure threshold.
    HealthCheckFailed,
}

impl RestartCause {
    /// Returns `true` when the cause represents a failure.
    pub const fn is_failure(self) -> bool {
        matches!(self, Self::Failure | Self::HealthCheckFailed)
    }

    /// Stable reason label for lifecycle events.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::CleanExit => "clean_exit",
            Self::Failure => "failure",
            Self::Cancelled => "cancelled",
            Self::HealthCheckFailed => "health_check_failed",
        }
    }
}

/// Restart policy attached to a service declaration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestartPolicy {
    /// Restart mode.
    pub mode: RestartMode,
    /// Maximum restart attempts before escalation.
    pub max_restarts: u16,
    /// Backoff in host-mode ticks before restart is due.
    pub backoff_ticks: u64,
    /// Whether exhaustion should fail closed for required services.
    pub fail_closed: bool,
}

impl RestartPolicy {
    /// Never restart.
    pub const fn never() -> Self {
        Self {
            mode: RestartMode::Never,
            max_restarts: 0,
            backoff_ticks: 0,
            fail_closed: false,
        }
    }

    /// Restart failure causes with a bounded attempt count.
    pub const fn on_failure(max_restarts: u16, backoff_ticks: u64) -> Self {
        Self {
            mode: RestartMode::OnFailure,
            max_restarts,
            backoff_ticks,
            fail_closed: true,
        }
    }

    /// Restart clean exits and failures with a bounded attempt count.
    pub const fn always(max_restarts: u16, backoff_ticks: u64) -> Self {
        Self {
            mode: RestartMode::Always,
            max_restarts,
            backoff_ticks,
            fail_closed: true,
        }
    }

    /// Returns `true` when this policy can restart after the supplied cause.
    pub const fn should_restart(self, cause: RestartCause) -> bool {
        match self.mode {
            RestartMode::Never => false,
            RestartMode::OnFailure => cause.is_failure(),
            RestartMode::Always => !matches!(cause, RestartCause::Cancelled),
        }
    }

    /// Validates policy field combinations.
    pub const fn validate(self) -> InitResult<()> {
        if matches!(self.mode, RestartMode::Never) && self.max_restarts != 0 {
            return Err(InitError::InvalidArgument);
        }
        Ok(())
    }
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self::never()
    }
}

/// Restart decision produced after a terminal service event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartDecision {
    /// No restart action is required.
    None,
    /// Restart is scheduled after the supplied absolute tick.
    Restart {
        /// Target service id.
        target_id: u64,
        /// Absolute tick when restart is due.
        due_tick: u64,
        /// Restart attempt number.
        attempt: u16,
    },
    /// Service should be disabled because policy does not restart it.
    Disable {
        /// Target service id.
        target_id: u64,
        /// Stable reason label.
        reason: &'static str,
    },
    /// Restart budget is exhausted or fail-closed policy requires escalation.
    Escalate {
        /// Target service id.
        target_id: u64,
        /// Stable reason label.
        reason: &'static str,
    },
}

/// Restart state for one supervised service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestartRecord {
    /// Target service id.
    pub target_id: u64,
    /// Restart policy.
    pub policy: RestartPolicy,
    /// Attempts already scheduled.
    pub attempt_count: u16,
    /// Last terminal cause observed.
    pub last_cause: Option<RestartCause>,
    /// Absolute tick for the next restart.
    pub next_restart_tick: u64,
    /// Whether this record remains active.
    pub active: bool,
}

impl RestartRecord {
    /// Empty record for fixed-array initialization.
    pub const EMPTY: Self = Self {
        target_id: INVALID_RESTART_TARGET,
        policy: RestartPolicy::never(),
        attempt_count: 0,
        last_cause: None,
        next_restart_tick: 0,
        active: false,
    };

    /// Creates a new active record.
    pub const fn new(target_id: u64, policy: RestartPolicy) -> Self {
        Self {
            target_id,
            policy,
            attempt_count: 0,
            last_cause: None,
            next_restart_tick: 0,
            active: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RestartSlot {
    Empty,
    Occupied(RestartRecord),
}

/// Fixed-capacity restart controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestartController {
    slots: [RestartSlot; MAX_RESTART_RECORDS],
    len: usize,
}

impl RestartController {
    /// Creates an empty restart controller.
    pub const fn new() -> Self {
        Self {
            slots: [RestartSlot::Empty; MAX_RESTART_RECORDS],
            len: 0,
        }
    }

    /// Number of active restart records.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no restart records are active.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of records this controller can hold.
    pub const fn capacity(&self) -> usize {
        MAX_RESTART_RECORDS
    }

    /// Adds a target to restart tracking.
    pub fn watch(&mut self, target_id: u64, policy: RestartPolicy) -> InitResult<()> {
        if target_id == INVALID_RESTART_TARGET {
            return Err(InitError::InvalidArgument);
        }
        policy.validate()?;
        if self.record(target_id).is_ok() {
            return Err(InitError::Duplicate);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| matches!(slot, RestartSlot::Empty))
            .ok_or(InitError::CapacityExceeded)?;
        *slot = RestartSlot::Occupied(RestartRecord::new(target_id, policy));
        self.len += 1;
        Ok(())
    }

    /// Returns a restart record by target id.
    pub fn record(&self, target_id: u64) -> InitResult<&RestartRecord> {
        for slot in &self.slots {
            match slot {
                RestartSlot::Occupied(record) if record.target_id == target_id => {
                    return Ok(record);
                }
                _ => {}
            }
        }
        Err(InitError::NotFound)
    }

    /// Returns a mutable restart record by target id.
    pub fn record_mut(&mut self, target_id: u64) -> InitResult<&mut RestartRecord> {
        for slot in &mut self.slots {
            match slot {
                RestartSlot::Occupied(record) if record.target_id == target_id => {
                    return Ok(record);
                }
                _ => {}
            }
        }
        Err(InitError::NotFound)
    }

    /// Records a terminal cause and returns the restart decision.
    pub fn observe_exit(
        &mut self,
        target_id: u64,
        cause: RestartCause,
        tick: u64,
    ) -> InitResult<RestartDecision> {
        let record = self.record_mut(target_id)?;
        record.last_cause = Some(cause);

        if !record.policy.should_restart(cause) {
            record.active = false;
            return Ok(RestartDecision::Disable {
                target_id,
                reason: cause.reason(),
            });
        }

        if record.attempt_count >= record.policy.max_restarts {
            return Ok(RestartDecision::Escalate {
                target_id,
                reason: "restart_budget_exhausted",
            });
        }

        record.attempt_count = record.attempt_count.saturating_add(1);
        record.next_restart_tick = tick.saturating_add(record.policy.backoff_ticks);
        Ok(RestartDecision::Restart {
            target_id,
            due_tick: record.next_restart_tick,
            attempt: record.attempt_count,
        })
    }

    /// Returns `true` when a scheduled restart is due.
    pub fn restart_due(&self, target_id: u64, tick: u64) -> InitResult<bool> {
        let record = self.record(target_id)?;
        Ok(record.active && record.next_restart_tick != 0 && tick >= record.next_restart_tick)
    }

    /// Marks a scheduled restart consumed.
    pub fn mark_restarted(&mut self, target_id: u64, tick: u64) -> InitResult<()> {
        let record = self.record_mut(target_id)?;
        if record.next_restart_tick != 0 && tick < record.next_restart_tick {
            return Err(InitError::DeadlineExceeded);
        }
        record.active = true;
        record.last_cause = None;
        record.next_restart_tick = 0;
        Ok(())
    }

    /// Removes a target from restart tracking.
    pub fn unwatch(&mut self, target_id: u64) -> InitResult<RestartRecord> {
        for slot in &mut self.slots {
            match slot {
                RestartSlot::Occupied(record) if record.target_id == target_id => {
                    let removed = *record;
                    *slot = RestartSlot::Empty;
                    self.len -= 1;
                    return Ok(removed);
                }
                _ => {}
            }
        }
        Err(InitError::NotFound)
    }
}

impl Default for RestartController {
    fn default() -> Self {
        Self::new()
    }
}

/// Descriptor for the restart component itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestartDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> RestartDescriptor<'a> {
    /// Creates a restart component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}
