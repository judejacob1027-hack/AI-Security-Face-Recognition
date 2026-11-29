ROLES = {
    "ADMIN",
    "SECURITY_OFFICER",
    "VIEWER",
    "USER",
}

PERMISSIONS = {
    "ADMIN": {
        "scan", "register_face", "delete_face",
        "view_profiles", "view_attendance",
        "view_events", "view_incidents",
        "manage_accounts",
    },
    "SECURITY_OFFICER": {
        "scan", "view_profiles",
        "view_attendance", "view_events",
        "view_incidents",
    },
    "VIEWER": {
        "view_profiles", "view_attendance",
        "view_events", "view_incidents",
    },
    "USER": set(),
}


def has_permission(role, permission):
    if not isinstance(role, str):
        return False

    return permission in PERMISSIONS.get(
        role.upper(), set()
    )
