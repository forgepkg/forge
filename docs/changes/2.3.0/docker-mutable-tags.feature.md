A Docker repository with immutable tags can name the tags that may still
move: `mutable_tags` (*Allow moving other tags* in the web UI) takes tags such
as `10.0`, of every image or of one (`team/app:10.0`), and patterns such as
`10.*` and `team/*:*`. Before, only `latest` could be excepted, so base images
that are rebuilt under the same tag needed a repository of their own.
