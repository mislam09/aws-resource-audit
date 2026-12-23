class AuditError(Exception):
    """A problem the user can fix: bad configuration, unreadable input, no AWS access."""
