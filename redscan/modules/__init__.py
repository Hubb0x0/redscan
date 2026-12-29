"""Detection modules. Each subclasses BaseModule and is auto-registered."""

# Import side-effects register every module.
from . import (  # noqa: F401
    cmdi,
    cors,
    crlf,
    dom_xss,
    exposure,
    host_header,
    open_redirect,
    path_traversal,
    security_headers,
    sqli,
    ssrf,
    ssti,
    xss_reflected,
)
from .base import BaseModule, all_modules, get_modules

__all__ = ["BaseModule", "all_modules", "get_modules"]
