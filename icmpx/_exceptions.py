class SocketPermissionError(PermissionError):
    """No ICMP socket could be opened: no ping socket, and the process is not root and lacks CAP_NET_RAW."""
