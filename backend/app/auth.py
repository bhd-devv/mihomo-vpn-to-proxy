import hmac
from datetime import timedelta
from typing import Annotated

import jwt
from fastapi import Depends, Header, HTTPException, status

from .config import Settings, get_settings
from .db import utcnow

_ALGORITHM = "HS256"


def _signing_key(settings: Settings) -> str:
    return "session:" + settings.secret_key.get_secret_value()


def check_credentials(settings: Settings, username: str, password: str) -> bool:
    user_ok = hmac.compare_digest(username.encode(), settings.admin_username.encode())
    pass_ok = hmac.compare_digest(
        password.encode(), settings.admin_password.get_secret_value().encode()
    )
    return user_ok and pass_ok


def issue_token(settings: Settings) -> tuple[str, int]:
    ttl = timedelta(hours=settings.session_ttl_hours)
    now = utcnow()
    token = jwt.encode(
        {"sub": settings.admin_username, "iat": now, "exp": now + ttl},
        _signing_key(settings),
        algorithm=_ALGORITHM,
    )
    return token, int(ttl.total_seconds())


def require_user(
    authorization: Annotated[str | None, Header()] = None,
    settings: Annotated[Settings, Depends(get_settings)] = None,  # type: ignore[assignment]
) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    try:
        claims = jwt.decode(
            authorization.removeprefix("Bearer "),
            _signing_key(settings),
            algorithms=[_ALGORITHM],
            options={"require": ["exp", "sub"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired") from None
    if claims.get("sub") != settings.admin_username:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired")
    return settings.admin_username
