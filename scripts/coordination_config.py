"""Private transient service configuration shared by installers and disposable tests."""

import hashlib
import re

IMAGE = (
    "valkey/valkey:9.2.2-alpine3.25@sha256:ae04a5023e8dcdcf6aee74542ca38e1e55769bad888e7b2fb99c232b6a63b21a"
)


def configuration(namespace: str, password: str, health_password: str) -> str:
    if not re.fullmatch(r"[a-z0-9-]{8,64}", namespace):
        raise ValueError("Invalid coordination namespace")
    if min(len(password), len(health_password)) < 32 or password == health_password:
        raise ValueError("Separate generated coordination secrets are required")
    app_hash = hashlib.sha256(password.encode()).hexdigest()
    health_hash = hashlib.sha256(health_password.encode()).hexdigest()
    return f"""bind 0.0.0.0
protected-mode yes
port 6379
save ""
appendonly no
dir /tmp
maxmemory 128mb
maxmemory-policy noeviction
maxclients 160
timeout 30
tcp-keepalive 15
slowlog-log-slower-than -1
acllog-max-len 0
latency-monitor-threshold 0
loglevel warning
enable-debug-command no
enable-protected-configs no
user default off
user core on #{app_hash} ~xarionix:{namespace}:v1:* -@all +ping +time +get +set +del +eval +client|setinfo
user health on #{health_hash} -@all +ping +client|setinfo
"""
