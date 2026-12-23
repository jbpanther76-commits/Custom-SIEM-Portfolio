"""Pure collector recovery decision logic."""

def reconcile(network_ok, firewall_ok, recovery_enabled, get_state, service_action):
    safe = network_ok and firewall_ok
    state = get_state()
    if not safe:
        if state != 'inactive':
            service_action('stop')
        if get_state() != 'inactive':
            return 'STOP_FAILED'
        return 'SECURITY_STOP'
    if not recovery_enabled:
        return 'RECOVERY_DISABLED'
    if state == 'active':
        return 'ALREADY_ACTIVE'
    if state not in ('inactive', 'failed'):
        return 'DEFERRED'
    service_action('start')
    if get_state() == 'active':
        return 'RECOVERED'
    return 'START_FAILED'
