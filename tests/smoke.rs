use alani_init::service::{
    AUTH_AUDIT_APPEND, AUTH_CONFIG_READ, AUTH_RUNTIME_SPAWN, AUTH_SERVICE_SUPERVISE,
};
use alani_init::{
    parse_boot_profile, BootProfileMode, ComponentStatus, DataClass, InitError, InitPhase,
    InitSystem, LifecycleEventKind, RestartController, RestartDecision, RestartMode, RestartPolicy,
    ServiceAuthority, ServiceDescriptor, ServiceHealth, ServiceKind, ServicePriority,
    ServiceRegistry, ServiceStage, ServiceState, StartMode, Supervisor,
};

const PROFILE: &str = r#"
profile.name = mvk.test
profile.version = 0.1.0
profile.mode = host
service.0.name = runtime
service.0.command = /sbin/alani-runtime
service.0.kind = runtime
service.0.stage = early_runtime
service.0.start = required
service.0.priority = 10
service.0.authority = runtime.spawn,config.read,service.supervise
service.0.restart = on_failure
service.0.max_restarts = 1
service.0.backoff_ticks = 2
service.1.name = audit
service.1.command = /svc/audit
service.1.kind = audit
service.1.stage = observability
service.1.start = required
service.1.priority = 20
service.1.after = runtime
service.1.authority = audit.append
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
service.2.authority = none
service.2.restart = never
"#;

#[test]
fn repository_identity_is_stable() {
    assert_eq!(alani_init::repository_name(), "alani-init");
    assert_eq!(
        alani_init::component_info().status,
        ComponentStatus::Experimental
    );
    assert_eq!(
        alani_init::module_names(),
        &["boot_profile", "error", "restart", "service", "supervisor"]
    );
}

#[test]
fn boot_profile_loader_parses_services_authority_and_plan() {
    let profile = parse_boot_profile(PROFILE).unwrap();

    assert_eq!(profile.name, "mvk.test");
    assert_eq!(profile.mode, BootProfileMode::Host);
    assert_eq!(profile.service_count(), 3);

    let runtime = profile.service("runtime").unwrap();
    assert_eq!(runtime.kind, ServiceKind::Runtime);
    assert_eq!(runtime.stage, ServiceStage::EarlyRuntime);
    assert_eq!(runtime.start_mode, StartMode::Required);
    assert_eq!(runtime.priority.value(), 10);
    assert_eq!(runtime.restart.mode, RestartMode::OnFailure);
    assert!(runtime.authority.contains(
        ServiceAuthority::from_bits(AUTH_RUNTIME_SPAWN | AUTH_CONFIG_READ | AUTH_SERVICE_SUPERVISE)
            .unwrap()
    ));

    let terminal = profile.service("terminal").unwrap();
    assert_eq!(terminal.dependencies.names(), &["runtime", "audit"]);

    let plan = profile.execution_plan().unwrap();
    let ordered: [&str; 3] = [
        profile.services()[plan.indexes()[0]].name,
        profile.services()[plan.indexes()[1]].name,
        profile.services()[plan.indexes()[2]].name,
    ];
    assert_eq!(ordered, ["runtime", "audit", "terminal"]);
}

#[test]
fn boot_profile_loader_rejects_unknown_keys_authority_and_dependencies() {
    let unknown = "profile.name = bad\nprofile.version = 1\nprofile.surprise = true\n";
    assert_eq!(
        parse_boot_profile(unknown).unwrap_err(),
        InitError::UnknownProfileKey
    );

    let bad_authority = "profile.name = bad\nprofile.version = 1\nservice.0.name = app\nservice.0.command = /bin/app\nservice.0.authority = root\n";
    assert_eq!(
        parse_boot_profile(bad_authority).unwrap_err(),
        InitError::InvalidAuthority
    );

    let missing_dep = "profile.name = bad\nprofile.version = 1\nservice.0.name = app\nservice.0.command = /bin/app\nservice.0.after = absent\n";
    assert_eq!(
        parse_boot_profile(missing_dep).unwrap_err(),
        InitError::DependencyUnsatisfied
    );

    let duplicate = "profile.name = bad\nprofile.version = 1\nservice.0.name = app\nservice.0.command = /bin/app\nservice.1.name = app\nservice.1.command = /bin/other\n";
    assert_eq!(
        parse_boot_profile(duplicate).unwrap_err(),
        InitError::Duplicate
    );
}

#[test]
fn service_registry_enforces_dependencies_and_lifecycle() {
    let profile = parse_boot_profile(PROFILE).unwrap();
    let runtime = profile.service("runtime").unwrap().descriptor().unwrap();
    let audit = profile.service("audit").unwrap().descriptor().unwrap();

    let mut registry = ServiceRegistry::new();
    let runtime_id = registry.register(runtime, 1).unwrap();
    let audit_id = registry.register(audit, 1).unwrap();
    assert_eq!(
        registry.register(runtime, 1).unwrap_err(),
        InitError::Duplicate
    );

    assert_eq!(
        registry.start(audit_id, 2).unwrap_err(),
        InitError::DependencyUnsatisfied
    );
    assert_eq!(registry.state(audit_id).unwrap(), ServiceState::Waiting);

    registry.start(runtime_id, 3).unwrap();
    registry.mark_running(runtime_id, 4).unwrap();
    registry
        .update_health(runtime_id, ServiceHealth::Passing, 5)
        .unwrap();
    assert_eq!(registry.state(runtime_id).unwrap(), ServiceState::Healthy);

    registry.start(audit_id, 6).unwrap();
    registry.mark_running(audit_id, 7).unwrap();
    assert_eq!(registry.exit(audit_id, 1, 8).unwrap(), ServiceState::Failed);
    assert_eq!(
        registry.start(audit_id, 9).unwrap_err(),
        InitError::InvalidState
    );
}

#[test]
fn restart_controller_schedules_due_and_escalates() {
    let mut restarts = RestartController::new();
    restarts.watch(10, RestartPolicy::on_failure(1, 3)).unwrap();

    assert_eq!(
        restarts
            .observe_exit(10, alani_init::RestartCause::Failure, 4)
            .unwrap(),
        RestartDecision::Restart {
            target_id: 10,
            due_tick: 7,
            attempt: 1
        }
    );
    assert!(!restarts.restart_due(10, 6).unwrap());
    assert!(restarts.restart_due(10, 7).unwrap());
    restarts.mark_restarted(10, 7).unwrap();

    assert_eq!(
        restarts
            .observe_exit(10, alani_init::RestartCause::HealthCheckFailed, 8)
            .unwrap(),
        RestartDecision::Escalate {
            target_id: 10,
            reason: "restart_budget_exhausted"
        }
    );

    let mut never = RestartController::new();
    never.watch(11, RestartPolicy::never()).unwrap();
    assert_eq!(
        never
            .observe_exit(11, alani_init::RestartCause::CleanExit, 1)
            .unwrap(),
        RestartDecision::Disable {
            target_id: 11,
            reason: "clean_exit"
        }
    );
}

#[test]
fn supervisor_installs_profile_starts_services_and_emits_events() {
    let profile = parse_boot_profile(PROFILE).unwrap();
    let mut supervisor = Supervisor::new();
    supervisor.install_profile(profile, 1).unwrap();
    assert!(supervisor.profile_installed());
    assert_eq!(supervisor.services.len(), 3);

    let first = supervisor.start_ready_services(2).unwrap();
    assert_eq!(first.started, 1);
    assert_eq!(first.waiting, 2);

    let runtime_id = supervisor.services.id_by_name("runtime").unwrap();
    let audit_id = supervisor.services.id_by_name("audit").unwrap();
    let terminal_id = supervisor.services.id_by_name("terminal").unwrap();

    supervisor.mark_running(runtime_id, 3).unwrap();
    supervisor
        .update_health(runtime_id, ServiceHealth::Passing, 4)
        .unwrap();
    let second = supervisor.start_ready_services(5).unwrap();
    assert_eq!(second.started, 1);
    assert_eq!(second.waiting, 1);

    supervisor.mark_running(audit_id, 6).unwrap();
    let third = supervisor.start_ready_services(7).unwrap();
    assert_eq!(third.started, 1);
    assert_eq!(third.waiting, 0);
    supervisor.mark_running(terminal_id, 8).unwrap();

    assert_eq!(
        supervisor.record_exit(terminal_id, 0, 9).unwrap(),
        RestartDecision::Disable {
            target_id: terminal_id,
            reason: "clean_exit"
        }
    );
    assert!(supervisor.events.len() >= 10);
    assert_eq!(
        supervisor.events.last().unwrap().kind,
        LifecycleEventKind::ServiceDisabled
    );
    assert!(!DataClass::Operational.requires_redaction());
}

#[test]
fn init_system_runs_host_demo_and_fail_closes_required_service() {
    let mut init = InitSystem::new();
    let scan = init.run_host_demo().unwrap();
    assert_eq!(init.phase(), InitPhase::ServicesStarting);
    assert_eq!(scan.started, 1);
    assert_eq!(scan.waiting, 2);

    let runtime_id = init.supervisor.services.id_by_name("runtime").unwrap();
    init.supervisor
        .mark_running(runtime_id, init.now())
        .unwrap();
    assert_eq!(
        init.record_service_exit(runtime_id, 1).unwrap(),
        RestartDecision::Restart {
            target_id: runtime_id,
            due_tick: 1,
            attempt: 1
        }
    );

    init.tick();
    init.supervisor
        .consume_restart(runtime_id, init.now())
        .unwrap();
    init.supervisor
        .mark_running(runtime_id, init.now())
        .unwrap();
    assert_eq!(
        init.record_service_exit(runtime_id, 1).unwrap_err(),
        InitError::RequiredServiceFailed
    );
    assert_eq!(init.phase(), InitPhase::FailedClosed);

    assert!(ServiceAuthority::from_bits(AUTH_AUDIT_APPEND)
        .unwrap()
        .contains(ServiceAuthority::from_bits(AUTH_AUDIT_APPEND).unwrap()));

    let descriptor = ServiceDescriptor::new(
        "manual",
        "/bin/manual",
        ServiceKind::System,
        ServiceStage::Services,
        StartMode::Manual,
        ServicePriority::default(),
        ServiceAuthority::EMPTY,
        RestartPolicy::never(),
        alani_init::ServiceDependencies::empty(),
    )
    .unwrap();
    assert_eq!(descriptor.name, "manual");
}
