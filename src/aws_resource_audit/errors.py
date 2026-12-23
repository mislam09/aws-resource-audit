class AuditError(Exception):
    """A problem the user can fix: bad configuration or an unreadable input file."""

    exit_code = 2


class AccessError(AuditError):
    """AWS could not be used at all, so there is nothing to report."""

    exit_code = 4
