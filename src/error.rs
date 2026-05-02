//! Init status and typed error mapping.
//!
//! `alani-init` keeps a richer Rust error enum for host-mode tests while
//! preserving a compact status vocabulary suitable for future runtime, audit,
//! and observability contracts.

/// Stable status values exposed by init-facing APIs.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitStatus {
    /// Operation completed successfully.
    Ok = 0,
    /// The caller supplied malformed or out-of-range input.
    InvalidArgument = 1,
    /// The caller does not hold authority for the requested operation.
    PermissionDenied = 2,
    /// The requested profile, service, or lifecycle event does not exist.
    NotFound = 3,
    /// A fixed-capacity table or subsystem cannot currently make progress.
    Busy = 4,
    /// A declared startup deadline or restart backoff has not elapsed.
    DeadlineExceeded = 5,
    /// An internal invariant failed.
    Internal = 0xffff_ffff,
}

impl InitStatus {
    /// Converts a raw status value into a known init status.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::InvalidArgument),
            2 => Some(Self::PermissionDenied),
            3 => Some(Self::NotFound),
            4 => Some(Self::Busy),
            5 => Some(Self::DeadlineExceeded),
            0xffff_ffff => Some(Self::Internal),
            _ => None,
        }
    }

    /// Returns `true` when this status represents success.
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }
}

/// Init/service-manager error taxonomy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitError {
    /// A general argument validation check failed.
    InvalidArgument,
    /// A boot profile failed structural validation.
    InvalidProfile,
    /// A required profile or service field was absent or empty.
    MissingField,
    /// A boot profile key is not part of the current contract.
    UnknownProfileKey,
    /// A decimal or hexadecimal field could not be parsed.
    InvalidNumber,
    /// Capability, authority, or policy labels contained unknown rights.
    InvalidAuthority,
    /// Reserved bits or fields were set.
    ReservedBits,
    /// The caller lacks a required authority bit.
    MissingAuthority,
    /// Access was denied by policy.
    PermissionDenied,
    /// The requested profile, service, or event was not found.
    NotFound,
    /// A bounded table has no free slots.
    CapacityExceeded,
    /// A subsystem is temporarily unable to make progress.
    Busy,
    /// A declared deadline or restart backoff has not elapsed.
    DeadlineExceeded,
    /// A lifecycle transition is invalid for the target service.
    InvalidState,
    /// A duplicate service, dependency, or watch key was supplied.
    Duplicate,
    /// A service dependency was invalid, missing, or not yet satisfied.
    DependencyUnsatisfied,
    /// A required service failed and init must fail closed.
    RequiredServiceFailed,
    /// The operation is intentionally not available in this skeleton.
    Unsupported,
    /// An internal invariant failed.
    Internal,
}

impl InitError {
    /// Maps the internal error to a stable status code.
    pub const fn status(self) -> InitStatus {
        match self {
            Self::InvalidArgument
            | Self::InvalidProfile
            | Self::MissingField
            | Self::UnknownProfileKey
            | Self::InvalidNumber
            | Self::InvalidAuthority
            | Self::ReservedBits
            | Self::InvalidState
            | Self::Duplicate
            | Self::DependencyUnsatisfied => InitStatus::InvalidArgument,
            Self::MissingAuthority | Self::PermissionDenied | Self::RequiredServiceFailed => {
                InitStatus::PermissionDenied
            }
            Self::NotFound => InitStatus::NotFound,
            Self::CapacityExceeded | Self::Busy => InitStatus::Busy,
            Self::DeadlineExceeded => InitStatus::DeadlineExceeded,
            Self::Unsupported | Self::Internal => InitStatus::Internal,
        }
    }

    /// Short stable reason label for diagnostics, audit, and tests.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid_argument",
            Self::InvalidProfile => "invalid_profile",
            Self::MissingField => "missing_field",
            Self::UnknownProfileKey => "unknown_profile_key",
            Self::InvalidNumber => "invalid_number",
            Self::InvalidAuthority => "invalid_authority",
            Self::ReservedBits => "reserved_bits",
            Self::MissingAuthority => "missing_authority",
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::Busy => "busy",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::InvalidState => "invalid_state",
            Self::Duplicate => "duplicate",
            Self::DependencyUnsatisfied => "dependency_unsatisfied",
            Self::RequiredServiceFailed => "required_service_failed",
            Self::Unsupported => "unsupported",
            Self::Internal => "internal",
        }
    }
}

impl From<InitError> for InitStatus {
    fn from(error: InitError) -> Self {
        error.status()
    }
}

/// Result alias used by init subsystem APIs.
pub type InitResult<T> = Result<T, InitError>;
