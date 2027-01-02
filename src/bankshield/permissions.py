from enum import StrEnum

from bankshield.analyst_authentication import AuthenticatedAnalyst


class Permission(StrEnum):
    VIEW_ALERTS = "view_alerts"
    VIEW_INVESTIGATION = "view_investigation"
    UPDATE_ALERT_STATUS = "update_alert_status"
    ADD_INVESTIGATION_NOTE = "add_investigation_note"
    MANAGE_ANALYSTS = "manage_analysts"
    MANAGE_TENANT_CONFIGURATION = "manage_tenant_configuration"


ROLE_PERMISSIONS = {
    "analyst": frozenset(
        {
            Permission.VIEW_ALERTS,
            Permission.VIEW_INVESTIGATION,
            Permission.UPDATE_ALERT_STATUS,
            Permission.ADD_INVESTIGATION_NOTE,
        }
    ),
    "admin": frozenset(Permission),
}


def has_permission(
    analyst: AuthenticatedAnalyst,
    permission: Permission,
) -> bool:
    """Check whether an authenticated analyst has a permission."""

    if not isinstance(analyst, AuthenticatedAnalyst):
        return False

    if not isinstance(permission, Permission):
        return False

    return permission in ROLE_PERMISSIONS.get(analyst.role, frozenset())
