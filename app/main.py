# app/main.py

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from .database import engine, Base, get_db, SessionLocal
from .models import User, Role, Permission
from .schemas import (
    RegisterRequest,
    LoginRequest,
    TokenResponse,
    UserPublic,
    RoleCreate,
    RolePublic,
    PermissionCreate,
    PermissionPublic,
    RoleAddPermission,
    UserAssignRole,
)
from .security import hash_password, verify_password, create_access_token
from .deps import get_current_user, require_permission
from .seed import seed_defaults

app = FastAPI(title="RBAC Engine API")

# -------------------- DB INIT --------------------
Base.metadata.create_all(bind=engine)


@app.on_event("startup")
def startup_seed():
    db = SessionLocal()
    try:
        seed_defaults(db)
    finally:
        db.close()


# -------------------- ROOT --------------------
@app.get("/")
def root():
    return {"status": "RBAC Engine API running"}


# -------------------- AUTH --------------------
@app.post("/auth/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    # 1) Block duplicate emails
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    # 2) If this is the first user ever, make them admin
    is_first_user = db.query(User).count() == 0

    default_role = db.query(Role).filter(Role.name == "user").first()
    admin_role = db.query(Role).filter(Role.name == "admin").first()

    roles = []
    if default_role:
        roles.append(default_role)
    if is_first_user and admin_role:
        roles.append(admin_role)

    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        roles=roles
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return UserPublic(id=user.id, email=user.email, roles=[r.name for r in user.roles])


@app.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(user.id)
    return TokenResponse(access_token=token)


@app.post("/auth/token", response_model=TokenResponse)
def token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.email == form_data.username).first()
    if not user or not verify_password(form_data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(user.id)
    return TokenResponse(access_token=token)


@app.get("/me", response_model=UserPublic)
def me(current_user: User = Depends(get_current_user)):
    return UserPublic(
        id=current_user.id,
        email=current_user.email,
        roles=[r.name for r in current_user.roles],
    )


# -------------------- PERMISSIONS --------------------
@app.post(
    "/rbac/permissions",
    response_model=PermissionPublic,
    dependencies=[Depends(require_permission("perm:write"))],
)
def create_permission(payload: PermissionCreate, db: Session = Depends(get_db)):
    if db.query(Permission).filter(Permission.code == payload.code).first():
        raise HTTPException(status_code=400, detail="Permission already exists")

    perm = Permission(code=payload.code, description=payload.description)
    db.add(perm)
    db.commit()
    db.refresh(perm)
    return perm


@app.get(
    "/rbac/permissions",
    response_model=list[PermissionPublic],
    dependencies=[Depends(require_permission("perm:read"))],
)
def list_permissions(db: Session = Depends(get_db)):
    return db.query(Permission).order_by(Permission.code).all()


# -------------------- ROLES --------------------
@app.post(
    "/rbac/roles",
    response_model=RolePublic,
    dependencies=[Depends(require_permission("role:write"))],
)
def create_role(payload: RoleCreate, db: Session = Depends(get_db)):
    if db.query(Role).filter(Role.name == payload.name).first():
        raise HTTPException(status_code=400, detail="Role already exists")

    role = Role(name=payload.name)
    db.add(role)
    db.commit()
    db.refresh(role)

    return RolePublic(id=role.id, name=role.name, permissions=[])


@app.get(
    "/rbac/roles",
    response_model=list[RolePublic],
    dependencies=[Depends(require_permission("role:read"))],
)
def list_roles(db: Session = Depends(get_db)):
    roles = db.query(Role).order_by(Role.name).all()
    return [
        RolePublic(
            id=r.id,
            name=r.name,
            permissions=[p.code for p in r.permissions],
        )
        for r in roles
    ]


@app.post(
    "/rbac/roles/{role_name}/add-permission",
    response_model=RolePublic,
    dependencies=[Depends(require_permission("role:write"))],
)
def add_permission_to_role(
    role_name: str,
    payload: RoleAddPermission,
    db: Session = Depends(get_db),
):
    role = db.query(Role).filter(Role.name == role_name).first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")

    perm = db.query(Permission).filter(
        Permission.code == payload.permission_code
    ).first()
    if not perm:
        raise HTTPException(status_code=404, detail="Permission not found")

    if perm not in role.permissions:
        role.permissions.append(perm)
        db.commit()
        db.refresh(role)

    return RolePublic(
        id=role.id,
        name=role.name,
        permissions=[p.code for p in role.permissions],
    )


# -------------------- ADMIN --------------------
@app.get(
    "/admin/users",
    response_model=list[UserPublic],
    dependencies=[Depends(require_permission("user:read"))],
)
def list_users(db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.id).all()
    return [
        UserPublic(
            id=u.id,
            email=u.email,
            roles=[r.name for r in u.roles],
        )
        for u in users
    ]


@app.post(
    "/admin/users/{user_id}/assign-role",
    response_model=UserPublic,
    dependencies=[Depends(require_permission("admin:assign_role"))],
)
def assign_role(
    user_id: int,
    payload: UserAssignRole,
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    role = db.query(Role).filter(Role.name == payload.role_name).first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")

    if role not in user.roles:
        user.roles.append(role)
        db.commit()
        db.refresh(user)

    return UserPublic(
        id=user.id,
        email=user.email,
        roles=[r.name for r in user.roles],
    )
