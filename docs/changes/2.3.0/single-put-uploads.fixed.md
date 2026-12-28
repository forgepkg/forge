Pushing large docker layers and packages to an object store on slow storage
took far longer than writing them once. Files of 8 MiB and more went up as
multipart uploads, and a gateway that keeps objects as plain files
(versitygw's posix backend) copies all parts into a new file at the end, so
every byte was written twice. Files under 1 GiB now go up in one PUT.
Storage that pauses for a few seconds, or needs more than two minutes for a
large file, no longer makes Forge send the file again from its start: an
upload may take longer the larger it is, and may pause for a minute.
