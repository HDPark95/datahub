"""URI scheme -> DataHub platform mapping.

Its own module, with no imports from the rest of the plugin, because both `_config` (to
canonicalise configured connection keys) and `_connection_mapping` (to canonicalise keys
derived from URIs) need it. Keeping it here lets both import at module scope instead of
one of them hiding a function-local import to dodge a cycle.
"""

# Shared by every writer that names a dataset, so one `[datahub] asset_connections` entry
# serves them all. This matters because the same connection is spelled differently by
# each: an Airflow Asset uses the SQLAlchemy-style `postgresql://`, while an OpenLineage
# namespace uses `postgres://`. Canonicalising the scheme before building the lookup key
# means the user configures `postgres://host:5432` once.
SCHEME_TO_PLATFORM = {
    # object stores / filesystems
    "s3": "s3",
    "s3a": "s3",
    "gs": "gcs",
    "gcs": "gcs",
    "file": "file",
    "hdfs": "hdfs",
    "abfs": "adls",
    "abfss": "adls",
    # warehouses / databases
    "postgresql": "postgres",
    "postgres": "postgres",
    "mysql": "mysql",
    "bigquery": "bigquery",
    "snowflake": "snowflake",
    "redshift": "redshift",
    "trino": "trino",
    "sqlserver": "mssql",
    "awsathena": "athena",
}


# Schemes whose authority legitimately contains `@`: ADLS Gen2 URIs are
# `abfs://<filesystem>@<account>.dfs.core.windows.net/...`, so the part before the `@`
# is the filesystem, not userinfo, and must survive both key building and log redaction.
AUTHORITY_CONTAINS_AT = frozenset({"abfs", "abfss"})


def platform_for_scheme(scheme: str) -> str:
    return SCHEME_TO_PLATFORM.get(scheme.lower(), scheme.lower())


def strip_userinfo(scheme: str, authority: str) -> str:
    """Authority without `login:password@`, for mapping keys, names and logs.

    Airflow's `Connection.get_uri()` emits `type://login:password@host:port/schema` by
    design. Left in, the userinfo defeats connection-mapping lookups (the configured key
    carries no credentials) and lands secrets in dataset names and logs. Splitting on the
    last `@` rather than using `urlparse().hostname` matters: hostname lowercases and
    drops the port, both wrong for platforms where the authority is a name segment
    (bigquery). ADLS schemes are exempt — see AUTHORITY_CONTAINS_AT.
    """
    if scheme.lower() in AUTHORITY_CONTAINS_AT:
        return authority
    return authority.rsplit("@", 1)[-1]


def scheme_of(uri: object) -> str:
    """Scheme prefix of a URI, without parsing it.

    Groups warnings for URIs that cannot be parsed at all, where no connection key can be
    derived. Coerces to `str` first: `uri` comes from a user-authored Asset, and a
    non-string must not raise inside an error handler.
    """
    # Lowercased so dedup keys built from it are case-insensitive: S3:// and s3:// are the
    # same cause and should not warn twice.
    return str(uri).split("://", maxsplit=1)[0][:40].lower()


def redact_userinfo(uri: object) -> str:
    """Copy of a URI safe to log: `user:password@host` becomes `***@host`.

    Airflow's `Connection.get_uri()` emits `type://login:password@host:port/schema` by
    design, and asset URIs are user-authored, so any URI that reaches a log line must be
    assumed to carry credentials. Coerces to `str` for the same reason as `scheme_of`.
    """
    s = str(uri)
    scheme, sep, rest = s.partition("://")
    if not sep or scheme.lower() in AUTHORITY_CONTAINS_AT:
        return s
    authority, slash, tail = rest.partition("/")
    if "@" not in authority:
        return s
    return f"{scheme}{sep}***@{authority.rsplit('@', 1)[-1]}{slash}{tail}"
