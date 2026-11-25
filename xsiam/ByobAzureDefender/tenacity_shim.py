"""Minimal stand-in for the subset of ``tenacity`` used by byob_core.

The stock demisto/python3 image does not ship tenacity. The XSIAM build embeds
this module as ``tenacity`` only when the real package cannot be imported, so
byob_core's ``@retry(...)`` decorators keep their retry behaviour unchanged.

Supported: retry(stop=, wait=, retry=, reraise=), stop_after_attempt,
wait_exponential, retry_if_not_exception_type. After the final attempt the
original exception is always re-raised (tenacity's ``reraise=True`` behaviour).
"""
import functools
import time


class stop_after_attempt:
    def __init__(self, max_attempt_number):
        self.max_attempt_number = max_attempt_number

    def __call__(self, attempt_number):
        return attempt_number >= self.max_attempt_number


class wait_exponential:
    def __init__(self, multiplier=1, max=4611686018427387903, exp_base=2, min=0):  # noqa: A002
        self.multiplier = multiplier
        self.min = min
        self.max = max
        self.exp_base = exp_base

    def __call__(self, attempt_number):
        try:
            result = self.multiplier * self.exp_base ** (attempt_number - 1)
        except OverflowError:
            return self.max
        return max(max(0, self.min), min(result, self.max))


class retry_if_not_exception_type:
    def __init__(self, exception_types=Exception):
        self.exception_types = exception_types

    def __call__(self, exc):
        return not isinstance(exc, self.exception_types)


def _retry_any_exception(exc):
    return True


def retry(stop=None, wait=None, retry=None, reraise=False, sleep=None):
    stop = stop or (lambda attempt_number: False)
    wait = wait or (lambda attempt_number: 0)
    should_retry = retry or _retry_any_exception

    def decorator(func):
        @functools.wraps(func)
        def wrapped(*args, **kwargs):
            attempt_number = 0
            while True:
                attempt_number += 1
                try:
                    return func(*args, **kwargs)
                except Exception as exc:
                    if not should_retry(exc) or stop(attempt_number):
                        raise
                    (sleep or time.sleep)(wait(attempt_number))

        return wrapped

    return decorator
