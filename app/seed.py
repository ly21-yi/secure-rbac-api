# app/seed.py

from sqlalchemy.orm import Session
from .models import Role, Permission


def seed_defaults(db: Session):
    """
    Create default roles and permissions.
    This function is SAFE to run multiple times (idempotent).
    """

    # ---------------- Permissions ----------------
    permission_defs = [
        ("user:read", "Read user information"),
        ("role:read", "Read roles"),
        ("role:write", "Create and modify roles"),
        ("perm:read", "Read permissions"),
        ("perm:write", "Create permissions"),
        ("admin:assign_role", "Assign roles to users"),
    ]

    permissions = {}
    for code, desc in permission_defs:
        perm = db.query(Permission).filter(Permission.code == code).first()
        if not perm:
            perm = Permission(code=code, description=desc)
            db.add(perm)
            db.flush()
        permissions[code] = perm

    # ---------------- Roles ----------------
    roles_def = {
        "user": ["user:read"],
        "admin": [
            "user:read",
            "role:read",
            "role:write",
            "perm:read",
            "perm:write",
            "admin:assign_role",
        ],
    }

    for role_name, perm_codes in roles_def.items():
        role = db.query(Role).filter(Role.name == role_name).first()
        if not role:
            role = Role(name=role_name)
            db.add(role)
            db.flush()

        for code in perm_codes:
            perm = permissions.get(code)
            if perm and perm not in role.permissions:
                role.permissions.append(perm)

    db.commit()
