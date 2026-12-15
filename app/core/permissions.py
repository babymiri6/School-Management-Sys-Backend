from typing import Dict, List

# Central role-to-permissions mapping across all 15 staff roles (#0 through #14)
PERMISSIONS: Dict[str, List[str]] = {
    "director": [
        "approve_accounts",
        "create_student_accounts",
        "manage_academics",
        "manage_classes",
        "view_attendance",
        "view_grades",
        "view_finance",
        "view_reports",
        "manage_announcements",
    ],
    "super_admin": [
        "manage_users",
        "approve_accounts",
        "create_student_accounts",
        "manage_roles",
        "manage_academics",
        "manage_classes",
        "manage_attendance",
        "manage_grades",
        "manage_finance",
        "view_reports",
        "manage_announcements",
        "manage_system_settings",
    ],
    "proprietor": [
        "approve_accounts",
        "create_student_accounts",
        "manage_academics",
        "manage_classes",
        "view_attendance",
        "view_grades",
        "manage_finance",
        "view_reports",
        "manage_announcements",
    ],
    "head_teacher": [
        "approve_accounts",
        "create_student_accounts",
        "manage_academics",
        "manage_classes",
        "manage_attendance",
        "view_grades",
        "view_reports",
        "manage_announcements",
    ],
    "general_manager": [
        "approve_accounts",
        "create_student_accounts",
        "manage_classes",
        "view_attendance",
        "view_grades",
        "view_finance",
        "view_reports",
        "manage_announcements",
    ],
    "academic_consultant": [
        "manage_academics",
        "view_classes",
        "view_attendance",
        "view_grades",
        "view_reports",
    ],
    "head_of_pre_school": [
        "view_classes",
        "manage_attendance",
        "manage_grades",
        "view_reports",
        "post_announcements",
    ],
    "head_of_primary": [
        "view_classes",
        "manage_attendance",
        "manage_grades",
        "view_reports",
        "post_announcements",
    ],
    "head_of_jhs": [
        "view_classes",
        "manage_attendance",
        "manage_grades",
        "view_reports",
        "post_announcements",
    ],
    "pre_school_admin": [
        "approve_accounts",
        "create_student_accounts",
        "manage_classes",
        "view_attendance",
        "view_reports",
    ],
    "primary_and_jhs_admin": [
        "approve_accounts",
        "create_student_accounts",
        "manage_classes",
        "view_attendance",
        "view_reports",
    ],
    "finance_officer": [
        "manage_finance",
        "approve_payments",
        "view_reports",
    ],
    "it_head": [
        "manage_users",
        "create_student_accounts",
        "manage_system_settings",
        "view_reports",
    ],
    "teacher": [
        "view_classes",
        "manage_attendance",
        "manage_grades",
        "post_announcements",
    ],
    "support_staff": [
        "view_announcements",
    ],
}


def get_permissions_for_role(role: str) -> List[str]:
    """Return the permission list for a staff role (normalized to lowercase)."""
    # Normalize role labels such as "Primary & JHS Admin" or "Head of Pre-School"
    normalized_role = (
        role.strip()
        .lower()
        .replace("&", "and")
        .replace("-", "_")
        .replace(" ", "_")
    )
    return PERMISSIONS.get(normalized_role, [])


def has_permission(role: str, permission: str) -> bool:
    """Return True if the given staff role includes the requested permission key."""
    # Check normalized role permissions so endpoint guards stay clean and centralized
    return permission in get_permissions_for_role(role)
