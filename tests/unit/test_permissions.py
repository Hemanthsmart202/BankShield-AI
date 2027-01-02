from bankshield.analyst_authentication import AuthenticatedAnalyst
from bankshield.permissions import Permission, has_permission


def test_analyst_can_view_alerts():
    analyst = AuthenticatedAnalyst(
        tenant_id="bankshield-demo",
        analyst_id="analyst-001",
        role="analyst",
    )

    assert has_permission(analyst, Permission.VIEW_ALERTS)


def test_analyst_can_update_alert_status():
    analyst = AuthenticatedAnalyst(
        tenant_id="bankshield-demo",
        analyst_id="analyst-001",
        role="analyst",
    )

    assert has_permission(analyst, Permission.UPDATE_ALERT_STATUS)


def test_analyst_cannot_manage_analyst_accounts():
    analyst = AuthenticatedAnalyst(
        tenant_id="bankshield-demo",
        analyst_id="analyst-001",
        role="analyst",
    )

    assert not has_permission(analyst, Permission.MANAGE_ANALYSTS)


def test_analyst_cannot_manage_tenant_configuration():
    analyst = AuthenticatedAnalyst(
        tenant_id="bankshield-demo",
        analyst_id="analyst-001",
        role="analyst",
    )

    assert not has_permission(
        analyst,
        Permission.MANAGE_TENANT_CONFIGURATION,
    )


def test_admin_can_manage_analyst_accounts():
    admin = AuthenticatedAnalyst(
        tenant_id="bankshield-demo",
        analyst_id="admin-001",
        role="admin",
    )

    assert has_permission(admin, Permission.MANAGE_ANALYSTS)


def test_admin_can_manage_tenant_configuration():
    admin = AuthenticatedAnalyst(
        tenant_id="bankshield-demo",
        analyst_id="admin-001",
        role="admin",
    )

    assert has_permission(
        admin,
        Permission.MANAGE_TENANT_CONFIGURATION,
    )


def test_admin_can_view_alerts():
    admin = AuthenticatedAnalyst(
        tenant_id="bankshield-demo",
        analyst_id="admin-001",
        role="admin",
    )

    assert has_permission(admin, Permission.VIEW_ALERTS)


def test_invalid_identity_is_rejected():
    assert not has_permission(
        "admin",
        Permission.MANAGE_ANALYSTS,
    )


def test_invalid_permission_is_rejected():
    analyst = AuthenticatedAnalyst(
        tenant_id="bankshield-demo",
        analyst_id="analyst-001",
        role="analyst",
    )

    assert not has_permission(analyst, "manage_analysts")
