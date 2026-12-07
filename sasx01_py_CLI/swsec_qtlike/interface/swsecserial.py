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
import time
import traceback
from typing import Optional

import serial

from swsec_qtlike.qtlike import Signal


class SWSecSerial:
    def __init__(self, port: str, baudrate: int = 115200, timeout: float = 0.1, verbose: bool = False) -> None:
        self.dev_rsp = Signal()
        self.status = Signal()
        self.port: str = port
        self.baudrate: int = baudrate
        self.timeout: float = timeout
        self._running: bool = False
        self.ser: Optional[serial.Serial] = None
        self.verbose = verbose
        self._run: Optional[threading.Thread] = None
        self._ser_lock = threading.Lock()

    def start(self) -> None:
        if self._run and self._run.is_alive():
            return
        self._run = threading.Thread(target=self.run, name='serial')
        self._run.start()

    def run(self) -> None:
        try:
            self.ser = serial.Serial(self.port, self.baudrate, timeout=self.timeout)
            self.status.emit(True)
            self._running = True
            while self._running and self.ser.is_open:
                try:
                    if self.ser.in_waiting:
                        rx: bytes = self.ser.read(self.ser.in_waiting)
                        if rx:
                            self.dev_rsp.emit(rx)
                except Exception:
                    self._running = False
                    if self.verbose:
                        traceback.print_exc()
                time.sleep(0.01)

        except Exception:
            if self.verbose:
                traceback.print_exc()
        finally:
            self.close_serial()
            self.status.emit(False)

    def stop(self) -> None:
        self._running = False

    def close(self) -> None:
        self.stop()
        if self._run and self._run.is_alive():
            self._run.join(timeout=2.0)
        self.close_serial()

    def close_serial(self) -> None:
        if self.ser:
            try:
                if self.ser.is_open:
                    self.ser.close()
            except Exception:
                if self.verbose:
                    traceback.print_exc()
            self.ser = None

    def send_to_dev(self, data: bytes) -> None:
        try:
            with self._ser_lock:
                if self.ser and self.ser.is_open:
                    self.ser.write(data)
        except Exception:
            if self.verbose:
                traceback.print_exc()
