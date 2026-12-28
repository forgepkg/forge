A Docker repository with immutable tags can name the tags that may still
move: `mutable_tags` (*Allow moving other tags* in the web UI) takes patterns
such as `10.*`, a tag of any image, and `team/*:*`, every tag of the images
under `team/`. Before, only `latest` could be excepted, so base images that
are rebuilt under the same tag needed a repository of their own.
