from typing import List, Optional
from pydantic import BaseModel, EmailStr, Field, ConfigDict


# ---------- AUTH ----------
class RegisterRequest(BaseModel):
    email: EmailStr
    # keep <= 72 characters to avoid bcrypt surprises
    password: str = Field(min_length=12, max_length=72)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    roles: List[str] = []


# ---------- RBAC ----------
class RoleCreate(BaseModel):
    name: str = Field(min_length=2, max_length=32)


class RolePublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    permissions: List[str] = []


class PermissionCreate(BaseModel):
    code: str = Field(min_length=3, max_length=64)
    description: Optional[str] = Field(default=None, max_length=200)


class PermissionPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    code: str
    description: Optional[str] = None


class RoleAddPermission(BaseModel):
    permission_code: str


class UserAssignRole(BaseModel):
    role_name: str
