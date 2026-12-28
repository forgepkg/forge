**Admin → Traffic** tells apart the requests that addressed no repository,
which were one line, "No repository (web UI, APIs, sign-in)". They have a list
of their own: the web UI, the admin, browse and account APIs, and each way to
sign in (password, single sign-on, command line, Docker, CI, invitation). A
second list shows their URLs with the status each was answered with, without
query or secrets. Open an area, a URL or a status to see which clients made
its requests, and when. `GET /admin/traffic` answers them as `areas` and
`paths` and takes `area`, `path` and `status` filters, and the Parquet files
have a column for each. Requests counted before the upgrade stay one line
until they expire.
