# Copyright (c) 2026 IIST Inc. All rights reserved.
#
# This software is the proprietary intellectual property of IIST Inc.
#
# Access to this source code is granted only to authorized recipients under
# explicit agreement with IIST Inc.
#
# You may:
# - Use this software internally for evaluation and integration with IIST
#   products
#
# You may NOT:
# - Copy, distribute, publish, or disclose this software to any third party
# - Use this software for commercial purposes without a valid commercial
#   license from IIST Inc.
# - Modify or adapt this software for the purpose of creating competing
#   products or services
# - Use this software with non-IIST hardware or platforms
#
# Any unauthorized use is strictly prohibited.
#
# This software is provided "as is", without warranty of any kind.
#
# Contact IIST Inc. for licensing and commercial use.

import threading
import traceback
import weakref
from typing import Any, Callable, List, Union


class Signal:
    def __init__(self) -> None:
        self._slots: List[Union[weakref.WeakMethod, Callable[..., Any]]] = []
        self._lock = threading.RLock()

    def connect(self, slot: Callable) -> None:
        with self._lock:
            try:
                ref = weakref.WeakMethod(slot)
                self._slots.append(ref)
            except TypeError:
                self._slots.append(slot)

    def disconnect(self, slot: Callable) -> None:
        with self._lock:
            keep: List[Union[weakref.WeakMethod, Callable[..., Any]]] = []
            for s in self._slots:
                if isinstance(s, weakref.WeakMethod):
                    fn = s()
                    if fn is None or fn != slot:
                        keep.append(s)
                else:
                    if s != slot:
                        keep.append(s)
            self._slots = keep

    def emit(self, *args: Any, **kwargs: Any) -> None:
        with self._lock:
            slots_snapshot = list(self._slots)

        dead_idx = []
        for i, s in enumerate(slots_snapshot):
            try:
                if isinstance(s, weakref.WeakMethod):
                    fn = s()
                    if fn is None:
                        dead_idx.append(i)
                        continue
                    fn(*args, **kwargs)
                else:
                    s(*args, **kwargs)
            except Exception:
                traceback.print_exc()

        if dead_idx:
            with self._lock:
                for i in reversed(dead_idx):
                    try:
                        self._slots.remove(slots_snapshot[i])
                    except ValueError:
                        pass
