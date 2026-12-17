"""Pydantic schemas for console user registration, JWT login, and RBAC."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AuthRegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=200)
    full_name: str = Field(default="Incident Manager", max_length=160)
    password: str = Field(..., min_length=6, max_length=128)
    role: Literal["Incident Manager", "Viewer"] = "Incident Manager"


class AuthLoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=200)
    password: str = Field(..., min_length=1, max_length=128)


class AuthUserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    created_at: datetime


class AuthLoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: AuthUserRead
    message: str


class AuthStatusResponse(BaseModel):
    has_users: bool
    total_users: int


class AuthRoleUpdateRequest(BaseModel):
    role: Literal["Incident Manager", "Viewer"]
