**Admin → Traffic** shows clients with a private address (`10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`, link-local and
loopback) as **Internal** instead of an unknown country and network. Days
counted before the upgrade show it too, as long as client addresses were
recorded. `country=internal` filters `GET /admin/traffic` for them.
