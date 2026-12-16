`auth.trusted_proxy_hops` (`FORGE_AUTH__TRUSTED_PROXY_HOPS`) says how many
trusted proxies a request passes. Forge took every `X-Forwarded-For` address
inside `auth.trusted_proxy_cidrs` for a proxy, so on Kubernetes, where the
gateway's pods and the clients' pods share the pod network, every request
from inside the cluster was counted as the gateway's own address: one client
for the login lockout and one line in the traffic statistics. With the count
set (`1` behind a single gateway), the address the last counted proxy
appended is the client, whatever range it lies in. Unset, nothing changes.
