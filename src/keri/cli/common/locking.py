# -*- encoding: utf-8 -*-
"""
keri.cli.common.locking module

CLI adapter for the keystore lease (ADR-005 §3): acquires the profile's
claims inside the invocation budget and maps lease failures to typed
errors. The lease is released by the entrypoint after the legacy handler
has finished (legacy handlers never close their stores, so the lease is
held until process exit for them).
"""
import time

from ..services.locking import Lease, LeaseBusy, LeaseCancelled, LeaseUnsafe
from . import errors
from .errors import Category, KliError


def acquire_lease(profile, *, budget, lock_timeout):
    """Acquire every claim of the profile, in identity order, waiting at
    most lock_timeout seconds (None: the whole budget; 0: one attempt).
    Honours the budget's cancellation while waiting."""
    if not profile.claims:
        return None
    if budget.expired():
        # W-17 G14: an expired budget acquires nothing, not even a free lock, and a
        # zero lock timeout is not an exemption from the budget.
        raise errors.timeout_error()
    deadline = budget.deadline
    if lock_timeout is not None:
        deadline = min(deadline, time.monotonic() + lock_timeout)
    lease = Lease(profile.lock_root, profile.claims)
    try:
        lease.acquire(deadline=deadline, once=lock_timeout == 0, cancel=budget.cancel)
    except LeaseBusy:
        raise KliError("KEYSTORE_BUSY", Category.LOCK,
                       "another kli process holds the keystore; retry when it has finished",
                       retryable=True, resource_type="keystore",
                       suggested_action="wait for the other kli process or raise --lock-timeout") from None
    except LeaseCancelled:
        raise errors.interrupted_error() from None
    except LeaseUnsafe:
        raise KliError("LOCK_UNSAFE", Category.AUTH,
                       "the lock directory is not a private directory owned by you",
                       suggested_action="remove or repair the keri/locks directory beside the keystore") from None
    return lease
