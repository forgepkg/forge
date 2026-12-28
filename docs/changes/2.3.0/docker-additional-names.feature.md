A Docker repository can have additional names: with `"additional_names":
["registry"]`, a group `docker-group` also serves its images as
`<server>/registry/<image>`, for pulls and pushes. Set them in the web UI
(Admin → Repositories → the repository → **Registry addresses**) or with the
admin API, up to 20 per repository. They also keep the old name of a renamed
repository working. A name belongs to one repository: creating a repository
with an additional name of another one, or renaming one to it, answers 409.
