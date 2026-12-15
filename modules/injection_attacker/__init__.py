from typing import Callable, Optional
import threading

from .core import InjectionAttacker

__all__ = ["InjectionAttacker", "run"]


def run(
    target: str,
    discovery: Optional[dict] = None,
    stop_event: Optional[threading.Event] = None,
    log_callback: Optional[Callable[[str], None]] = None,
    progress_callback: Optional[Callable[[float], None]] = None,
    **_ignored,
) -> list[dict]:
    with InjectionAttacker(
        target=target,
        discovery=discovery,
        stop_event=stop_event,
        log_callback=log_callback,
        progress_callback=progress_callback,
    ) as attacker:
        return attacker.run_all()
