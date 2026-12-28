`s3.multipart_threshold` is now 1 GiB by default (it was 8 MiB), so the
object store receives request bodies of up to that size. A proxy in front of
it that limits the size of a request body must allow them, or set
`FORGE_S3__MULTIPART_THRESHOLD=8388608` to keep the former behavior. A
configuration that sets the old value, which the example files did, keeps
multipart uploads: remove it to get the faster ones. Values above 5 GiB,
the most S3 takes in one PUT, count as 5 GiB.
