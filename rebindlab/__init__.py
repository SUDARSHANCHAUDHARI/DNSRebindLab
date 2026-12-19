"""DNSRebindLab: a local-only lab for DNS rebinding. Everything binds to 127.0.0.1."""

LOOPBACK = "127.0.0.1"
LAB_HOSTNAME = "rebind.lab.test"


def require_loopback(host):
    """Refuse any bind or connect address other than 127.0.0.1."""
    if host != LOOPBACK:
        raise ValueError("this lab only uses %s, refusing %r" % (LOOPBACK, host))
    return host
