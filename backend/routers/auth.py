from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from config import settings
from dependencies import get_db, rate_limit_by_ip
from models.user import User
from schemas.auth import (
    CurrentUserResponse,
    TokenResponse,
    UserCreatedResponse,
    UserLogin,
    UserRegister,
)
from services.auth_service import (
    DUMMY_PASSWORD_HASH,
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])

_auth_rate_limit = rate_limit_by_ip("auth", settings.rate_limit_auth_per_minute)


@router.post(
    "/register",
    response_model=UserCreatedResponse,
    status_code=201,
    dependencies=[Depends(_auth_rate_limit)],
)
def register(user: UserRegister, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == user.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    new_user = User(email=user.email, hashed_password=hash_password(user.password))
    db.add(new_user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="Email already registered")

    db.refresh(new_user)
    return UserCreatedResponse(message="User created", id=new_user.id)


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(_auth_rate_limit)],
)
def login(user: UserLogin, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.email == user.email).first()
    if not db_user:
        # Equalize response timing to reduce user enumeration side channels
        verify_password(user.password, DUMMY_PASSWORD_HASH)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if not db_user.is_active or not verify_password(user.password, db_user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(subject=db_user.email)
    return TokenResponse(access_token=token, token_type="bearer")


@router.get("/me", response_model=CurrentUserResponse)
def read_current_user(current_user: User = Depends(get_current_user)):
    return CurrentUserResponse(id=current_user.id, email=current_user.email)
