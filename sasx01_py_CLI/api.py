#!/usr/bin/env python3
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

# -*- coding: utf-8 -*-
"""
SASe Key API — pure Python (no PyQt)
- transport: swsec_qtlike.transceiver + swsec_qtlike.interface.SWSecSerial
- signals:   swsec_qtlike.qtlike.Signal (同名 API: sig_connected/sig_log/sig_pkt)
- sync RPC:  threading.Event 取代 QEventLoop/QTimer
"""

from __future__ import annotations

import contextlib
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from serial.tools import list_ports

from swsec_qtlike.interface.swsecserial import SWSecSerial
from swsec_qtlike.qtlike import Signal
from swsec_qtlike.transceiver import PktStatus, Transceiver

# ────────────── core ──────────────
CMD_GET_INFO = 0x00
CMD_TRNG = 0x01
CMD_SECURE = 0x02
CMD_CHECK_MODE = 0x03
CMD_SWITCH_MODE = 0x04

# ────────────── App ──────────────
CMD_PIN_STATUS = 0x10
CMD_SET_PIN = 0x11
CMD_CHANGE_PIN = 0x12
CMD_IS_ACTIVATED = 0x13
CMD_ACTIVATE = 0x14
CMD_DEACTIVATE = 0x15
CMD_RESET_APP = 0x16

# API KEY
CMD_API_LIST = 0x30
CMD_API_GET = 0x31
CMD_API_ADD = 0x32
CMD_API_DEL = 0x33

# Password Manager
CMD_PM_LIST = 0x30
CMD_PM_GET = 0x31
CMD_PM_ADD = 0x32
CMD_PM_DEL = 0x33

# OTP Manager (Now TOTP only)
CMD_OTP_LIST = 0x30
CMD_OTP_GET = 0x31
CMD_OTP_ADD = 0x32
CMD_OTP_DEL = 0x33

# BYO
CMD_BYO_KEY_STATUS = 0x30
CMD_BYO_GEN = 0x31
CMD_BYO_DEL = 0x32
CMD_BYO_SET_IV = 0x33
CMD_BYO_ENC = 0x34
CMD_BYO_DEC = 0x35
CMD_BYO_GET_KEY = 0x36
CMD_BYO_EDGE_ENC = 0x37
CMD_BYO_EDGE_DEC = 0x38
CMD_BYO_PAIR_INIT = 0x39
CMD_BYO_PAIR = 0x3A
CMD_BYO_SECRET_STATUS = 0x3B
CMD_BYO_READ_SECRET = 0x3C
CMD_BYO_SAVE_SECRET = 0x3D
CMD_BYO_DEL_SECRET = 0x3E
CMD_BYO_SIGNKEY_STATUS = 0x40
CMD_BYO_SIGN = 0x41
CMD_BYO_GEN_SIGNKEY = 0x42
CMD_BYO_DEL_SIGNKEY = 0x43
CMD_BYO_VERIFY = 0x44
CMD_BYO_GET_VERIFY_KEY = 0x45
CMD_BYO_MLDSA_KEY_STATUS = 0x60
CMD_BYO_MLDSA_SIGN = 0x61
CMD_BYO_MLDSA_GEN_KEY = 0x62
CMD_BYO_MLDSA_DEL_KEY = 0x63
CMD_BYO_MLDSA_GET_PUBLIC_KEY = 0x65
CMD_BYO_MLKEM_KEY_STATUS = 0x70
CMD_BYO_MLKEM_ENCAPSULATE = 0x71
CMD_BYO_MLKEM_DEL_KEY = 0x72
CMD_BYO_MLKEM_PAIR_INIT = 0x79
CMD_BYO_MLKEM_PAIR_FINAL = 0x7A

MLDSA65_PUBLIC_KEY_SIZE = 1952
MLDSA65_SIGNATURE_SIZE = 3309
MLKEM768_PUBLIC_KEY_SIZE = 1184
MLKEM768_CIPHERTEXT_SIZE = 1088
BYO_PQC_TIMEOUT_MS = 120_000
PQC_COMMANDS = frozenset({0x60, 0x61, 0x62, 0x63, 0x65, 0x70, 0x71, 0x72, 0x79, 0x7A})


ALLOWED_VID: Optional[int] = 0x38AE


def _ascii_to_bytes(txt: str) -> bytes:
    return txt.encode("ascii", "ignore") + b"\x00"


def _bytes_to_ascii(b: bytes) -> str:
    return b.decode("ascii", "ignore").rstrip("\x00")


def _utc_ts4(timestamp: Optional[int] = None) -> bytes:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    return ts.to_bytes(4, "little", signed=False)


@dataclass
class PmMeta:
    ts: int
    title: str
    name: str


@dataclass
class OtpMeta:
    ts: int  # last interact time (epoch)
    typ: int  # 0x01 TOTP; all other values are reserved/unsupported
    title: str
    name: str


class SaseApi:
    sig_connected = Signal()  # (bool)
    sig_log = Signal()  # (bytes payload, bool outgoing)
    sig_pkt = Signal()  # (PktStatus, bytes)

    def __init__(self) -> None:
        self._xcv: Optional[Transceiver] = None
        self._connected: bool = False
        self._firmware_version: Optional[Tuple[int, int, int]] = None

        # pending RPC
        self._pending_expect: Optional[int] = None
        self._pending_result: Optional[bytes] = None
        self._pending_evt = threading.Event()
        self._rpc_lock = threading.Lock()

        # 連線狀態事件（connect_port 時使用）
        self._status_evt = threading.Event()

    # ─────────── Transceiver events ───────────
    def _on_xcvr_pkt(self, status: PktStatus, payload: bytes) -> None:
        # 轉拋給 CLI 作為 verbose/monitor
        self.sig_pkt.emit(status, payload)

    def _on_status(self, ok: bool) -> None:
        self._connected = bool(ok)
        if not ok:
            self._firmware_version = None
        if ok:
            self._status_evt.set()
        self.sig_connected.emit(ok)

    def _on_pkt_rpc(self, status: PktStatus, payload: bytes) -> None:
        # 僅 DATA 參與同步 RPC
        if status is not PktStatus.DATA or not payload:
            return
        cmd = payload[0]
        # 沒指定期望 cmd -> 預設比對第一個 byte
        if self._pending_expect is None or cmd == self._pending_expect:
            self._pending_result = payload
            self._pending_evt.set()

    # ─────────── 底層 I/O ───────────
    @property
    def connected(self) -> bool:
        return self._connected

    def set_verbose(self, enabled: bool) -> None:
        if self._xcv and hasattr(self._xcv, "set_verbose"):
            self._xcv.set_verbose(bool(enabled))

    def connect_port(
        self, port: str, *, baudrate: int = 921600, timeout: float = 0.5
    ) -> bool:
        # VID 檢查（如不需要可把 ALLOWED_VID 設 None）
        info = next(
            (p for p in list_ports.comports() if p.device.lower() == port.lower()), None
        )
        if info is None:
            raise ValueError(f"Port not found: {port}")
        # if ALLOWED_VID is not None and getattr(info, "vid", None) is not None:
        #     if info.vid != ALLOWED_VID:
        #         raise ValueError(f"VID mismatch: got 0x{info.vid:04X}")

        # 斷開舊連線
        self.disconnect_port()

        # 建立 transceiver
        self._xcv = Transceiver(SWSecSerial, port, baudrate=baudrate, timeout=timeout)
        # 1) 命令回覆（只有 DATA 參與同步 RPC）
        self._xcv.data_to_host.connect(self._on_pkt_rpc)
        # 2) 全部封包事件（PKT_OUT/PKT_IN/DATA）轉拋給 CLI
        self._xcv.data_to_host.connect(self._on_xcvr_pkt)
        # 3) 連線狀態
        self._xcv.status.connect(self._on_status)

        self._status_evt.clear()
        self._xcv.start()

        # 等待狀態 ready（最多 ~timeout 秒）
        # The per-read timeout is not a suitable USB-enumeration timeout.
        # Windows can need several seconds to finish opening a newly flashed
        # CDC device, so follow the transceiver's startup allowance here.
        startup_timeout = max(
            0.05,
            timeout,
            float(getattr(Transceiver, "INTERFACE_START_TIMEOUT", timeout)),
        )
        self._status_evt.wait(startup_timeout)
        return self._connected

    def disconnect_port(self) -> None:
        self._firmware_version = None
        if self._xcv:
            with contextlib.suppress(Exception):
                self._xcv.stop()
                self._xcv.close()
            self._xcv = None
        if self._connected:
            self._connected = False
            self.sig_connected.emit(False)

    def _send(self, data: bytes, expected_response_len: int = 0) -> None:
        if not self._xcv:
            raise RuntimeError("Device not connected")
        # 永遠 emit TX（CLI 即使沒 verbose 也可以印 >>）
        self.sig_log.emit(data, True)
        self._xcv.send_to_dev(data, expected_response_len)

    def _rpc(
        self,
        req: bytes,
        *,
        expect_cmd: Optional[int] = None,
        timeout_ms: int = 5000,
        expected_response_len: int = 0,
    ) -> bytes:
        if req and (req[0] & 0x7F) in PQC_COMMANDS:
            self._require_pqc_firmware()
        with self._rpc_lock:
            if self._pending_evt.is_set():
                # 清前一次殘留
                self._pending_evt.clear()
            self._pending_expect = (
                expect_cmd if expect_cmd is not None else (req[0] if req else None)
            )
            self._pending_result = None

            self._send(req, expected_response_len)
            ok = self._pending_evt.wait(timeout_ms / 1000.0)

            # 清理
            self._pending_evt.clear()
            self._pending_expect = None

            if not ok or self._pending_result is None:
                raise TimeoutError("Timeout waiting for device response")
            return self._pending_result

    def _require_pqc_firmware(self) -> None:
        if self._firmware_version is None:
            try:
                self.get_device_info(silent=True)
            except (TimeoutError, RuntimeError):
                pass
        version = self._firmware_version
        # The first component identifies the product family; PQC starts at x.17.0.
        if version is None or version[1] < 17:
            label = ".".join(map(str, version)) if version else "unknown"
            raise RuntimeError(
                f"Warning: firmware {label} is not compatible with PQC; "
                "requires x.17.0 or later. No PQC command sent."
            )

    def rpc_raw(
        self, req: bytes, expect_cmd: int | None = None, timeout_ms: int = 3000
    ) -> bytes:
        return self._rpc(req, expect_cmd=expect_cmd, timeout_ms=timeout_ms)

    def flush_buffers(self) -> None:
        """目前 transceiver 沒有顯式 flush；保留介面以相容 CLI。"""
        return

    # ───────── 通用命令 ─────────
    def deactivate(self) -> bool:
        res = self._rpc(
            bytes([CMD_DEACTIVATE]), expect_cmd=CMD_DEACTIVATE, timeout_ms=2000
        )
        return len(res) >= 2 and res[1] == 0x00

    def trng(self):
        res = self._rpc(bytes([CMD_TRNG]), expect_cmd=CMD_TRNG, timeout_ms=2000)
        if len(res) >= 2 and res[1] == 0x00:
            return True, res[2:]
        return False, None

    def check_mode(self) -> Tuple[bool, int]:
        res = self._rpc(
            bytes([CMD_CHECK_MODE]), expect_cmd=CMD_CHECK_MODE, timeout_ms=2000
        )
        if len(res) >= 3 and res[1] == 0x00:
            return True, res[2]
        return False, -1

    def is_activated(self) -> bool:
        res = self._rpc(
            bytes([CMD_IS_ACTIVATED]), expect_cmd=CMD_IS_ACTIVATED, timeout_ms=2000
        )
        return len(res) >= 3 and res[1] == 0x00 and res[2] == 0x00

    def change_mode(self, code: int) -> bool:
        res = self._rpc(
            bytes([CMD_SWITCH_MODE, code]), expect_cmd=CMD_SWITCH_MODE, timeout_ms=2000
        )
        return len(res) >= 2 and res[1] == 0x00

    def get_device_info(self, *, silent: bool = False) -> Dict[str, str]:
        self._firmware_version = None
        try:
            res = self._rpc(
                bytes([CMD_GET_INFO]), expect_cmd=CMD_GET_INFO, timeout_ms=2000
            )
        except TimeoutError:
            if silent:
                return {}
            raise

        # res[0] = CMD_GET_INFO
        # res[1] = status (0x00 = OK)
        if len(res) < 2 or res[1] != 0x00:
            # 回傳格式怪怪或失敗，直接給空 dict
            return {}

        pd = res
        info: Dict[str, str] = {}

        try:
            off = 2  # 從 payload 開始
            model_end = pd.find(b"\x00", off)
            if model_end < 0:
                return {}
            model_len = model_end - off + 1

            # Model is variable-length and NUL-terminated. Name, UID, and FW
            # have fixed widths; SESIP is the optional remaining suffix.
            fixed_tail_len = 32 + 32 + 3
            if len(pd) < off + model_len + fixed_tail_len:
                return {}

            model_b = pd[off : off + model_len]
            off += model_len

            name_b = pd[off : off + 32]
            off += 32

            uid_b = pd[off : off + 32]
            off += 32

            fw_b = pd[off : off + 3]
            off += 3

            sesip_b = pd[off:]

            info["model"] = model_b.decode("ascii", "ignore").strip("\x00 ")
            info["name"] = name_b.decode("ascii", "ignore").strip("\x00 ")
            info["uid"] = "".join(f"{b:02x}" for b in uid_b)
            info["fw"] = ".".join(str(b) for b in fw_b)
            self._firmware_version = tuple(fw_b)
            info["sesip"] = sesip_b.decode("ascii", "ignore").strip("\x00 ")

        except Exception:
            if not info and silent:
                return {}
            pass

        return info

    def secure_channel(self) -> bool:
        res = self._rpc(bytes([CMD_SECURE]), expect_cmd=CMD_SECURE, timeout_ms=2000)
        return len(res) >= 2 and res[1] == 0x00

    # ───────── App 共通 ─────────
    def app_pin_status(self) -> Tuple[bool, int]:
        res = self._rpc(
            bytes([CMD_PIN_STATUS]), expect_cmd=CMD_PIN_STATUS, timeout_ms=2000
        )
        if len(res) >= 2:
            if res[1] == 0x00 and len(res) >= 3:
                return True, res[2]
            elif res[1] == 0x01:
                return False, 0
        return False, 0

    def app_set_pin(self, pin: bytes, *, touch_timeout_ms: int = 12000) -> bool:
        res = self._rpc(
            bytes([CMD_SET_PIN]) + pin,
            expect_cmd=CMD_SET_PIN,
            timeout_ms=touch_timeout_ms,
        )
        return len(res) >= 2 and res[1] == 0x00

    def app_activate(self, pin: bytes) -> Tuple[bool, int]:
        res = self._rpc(
            bytes([CMD_ACTIVATE]) + pin, expect_cmd=CMD_ACTIVATE, timeout_ms=3500
        )
        if len(res) == 2 and res[1] == 0x00:
            return True, 0
        if len(res) >= 2 and res[1] == 0x01:
            isset, retries = self.app_pin_status()
            return (False, retries) if isset else (False, -1)
        return False, -1

    def app_change_pin(
        self, old_pin: bytes, new_pin: bytes, *, touch_timeout_ms: int = 12000
    ) -> bool:
        payload = (
            bytes([CMD_CHANGE_PIN, len(old_pin)])
            + old_pin
            + bytes([len(new_pin)])
            + new_pin
        )
        res = self._rpc(payload, expect_cmd=CMD_CHANGE_PIN, timeout_ms=touch_timeout_ms)
        return len(res) >= 2 and res[1] == 0x00

    def app_reset(self, *, touch_timeout_ms: int = 12000) -> bool:
        res = self._rpc(
            bytes([CMD_RESET_APP]),
            expect_cmd=CMD_RESET_APP,
            timeout_ms=touch_timeout_ms,
        )
        return len(res) >= 2 and res[1] == 0x00

    # ───────── API Key Manager ─────────
    def akm_list(self) -> List[str]:
        res = self._rpc(bytes([CMD_API_LIST]), expect_cmd=CMD_API_LIST, timeout_ms=2000)
        if len(res) >= 3 and res[1] == 0x00:
            cnt = res[2]
            titles = [_bytes_to_ascii(t) for t in res[3:].split(b"\x00") if t][:cnt]
            return titles
        return []

    def akm_add(self, title: str, api_key: str) -> bool:
        payload = (
            bytes([CMD_API_ADD]) + _ascii_to_bytes(title) + _ascii_to_bytes(api_key)
        )
        res = self._rpc(payload, expect_cmd=CMD_API_ADD, timeout_ms=3000)
        return len(res) >= 2 and res[1] == 0x00

    def akm_get(self, title: str) -> Tuple[bool, str]:
        payload = bytes([CMD_API_GET]) + _ascii_to_bytes(title)
        res = self._rpc(payload, expect_cmd=CMD_API_GET, timeout_ms=3000)
        if len(res) >= 2 and res[1] == 0x00:
            return True, _bytes_to_ascii(res[2:])
        return False, ""

    def akm_delete(self, title: str) -> bool:
        payload = bytes([CMD_API_DEL]) + _ascii_to_bytes(title)
        res = self._rpc(payload, expect_cmd=CMD_API_DEL, timeout_ms=3000)
        return len(res) >= 2 and res[1] == 0x00

    # ───────── Password Manager ─────────
    def pm_list(self) -> List[PmMeta]:
        res = self._rpc(bytes([CMD_PM_LIST]), expect_cmd=CMD_PM_LIST, timeout_ms=3000)
        metas: List[PmMeta] = []
        if len(res) >= 3 and res[1] == 0x00:
            cnt = res[2]
            buf = res[3:]
            idx = 0
            while idx < len(buf) and len(metas) < cnt:
                if idx + 4 > len(buf):
                    break
                ts = int.from_bytes(buf[idx : idx + 4], "little")
                idx += 4
                try:
                    nxt = buf.index(0x00, idx)
                except ValueError:
                    break
                title_b = buf[idx:nxt]
                idx = nxt + 1
                try:
                    nxt = buf.index(0x00, idx)
                except ValueError:
                    break
                name_b = buf[idx:nxt]
                idx = nxt + 1
                metas.append(
                    PmMeta(ts, _bytes_to_ascii(title_b), _bytes_to_ascii(name_b))
                )
        return metas

    def pm_add(
        self, title: str, name: str, password: str, *, timestamp: Optional[int] = None
    ) -> bool:
        ts = _utc_ts4(timestamp)
        payload = (
            bytes([CMD_PM_ADD])
            + ts
            + _ascii_to_bytes(title)
            + _ascii_to_bytes(name)
            + _ascii_to_bytes(password)
        )
        res = self._rpc(payload, expect_cmd=CMD_PM_ADD, timeout_ms=3000)
        return len(res) >= 2 and res[1] == 0x00

    def pm_get(self, title: str, name: str) -> Tuple[bool, str]:
        ts = _utc_ts4()
        payload = (
            bytes([CMD_PM_GET]) + ts + _ascii_to_bytes(title) + _ascii_to_bytes(name)
        )
        res = self._rpc(payload, expect_cmd=CMD_PM_GET, timeout_ms=3000)
        if len(res) >= 2 and res[1] == 0x00:
            return True, _bytes_to_ascii(res[2:])
        return False, ""

    def pm_delete(self, title: str, name: str) -> bool:
        payload = bytes([CMD_PM_DEL]) + _ascii_to_bytes(title) + _ascii_to_bytes(name)
        res = self._rpc(payload, expect_cmd=CMD_PM_DEL, timeout_ms=3000)
        return len(res) >= 2 and res[1] == 0x00

    # ───────── OTP Manager ─────────
    def otp_list(self) -> List[OtpMeta]:
        res = self._rpc(bytes([CMD_OTP_LIST]), expect_cmd=CMD_OTP_LIST, timeout_ms=3000)
        metas: List[OtpMeta] = []
        if len(res) >= 3 and res[1] == 0x00:
            cnt = res[2]
            buf = res[3:]
            idx = 0
            while idx < len(buf) and len(metas) < cnt:
                if idx + 4 > len(buf):
                    break
                ts = int.from_bytes(buf[idx : idx + 4], "little")
                idx += 4
                if idx >= len(buf):
                    break
                typ = buf[idx]
                idx += 1
                try:
                    nxt = buf.index(0x00, idx)
                except ValueError:
                    break
                title_b = buf[idx:nxt]
                idx = nxt + 1
                try:
                    nxt = buf.index(0x00, idx)
                except ValueError:
                    break
                name_b = buf[idx:nxt]
                idx = nxt + 1
                metas.append(
                    OtpMeta(ts, typ, _bytes_to_ascii(title_b), _bytes_to_ascii(name_b))
                )
        return metas

    def otp_get_totp(self, title: str, name: str) -> Tuple[bool, str]:
        ts = _utc_ts4()
        payload = (
            bytes([CMD_OTP_GET]) + ts + _ascii_to_bytes(title) + _ascii_to_bytes(name)
        )
        res = self._rpc(payload, expect_cmd=CMD_OTP_GET, timeout_ms=3000)
        if len(res) >= 2 and res[1] == 0x00:
            return True, _bytes_to_ascii(res[2:])
        return False, ""

    def otp_new_totp(
        self, lencode: int, timestep: int, title: str, name: str, secret_bytes: bytes
    ) -> bool:
        if not (1 <= lencode <= 10):
            raise ValueError("lencode must be 1~10")
        if not (0 <= timestep <= 255):
            raise ValueError("timestep must be 0~255")
        if not (1 <= len(secret_bytes) <= 32):
            raise ValueError("secret key length must be 1~32 bytes")
        ts = _utc_ts4()
        payload = (
            bytes([CMD_OTP_ADD])
            + ts
            + bytes([lencode, timestep])
            + _ascii_to_bytes(title)
            + _ascii_to_bytes(name)
            + secret_bytes
        )
        res = self._rpc(payload, expect_cmd=CMD_OTP_ADD, timeout_ms=4000)
        return len(res) == 2 and res[1] == 0x00

    def otp_delete(self, title: str, name: str) -> bool:
        payload = bytes([CMD_OTP_DEL]) + _ascii_to_bytes(title) + _ascii_to_bytes(name)
        res = self._rpc(payload, expect_cmd=CMD_OTP_DEL, timeout_ms=3000)
        return len(res) >= 2 and res[1] == 0x00

    # ───────── BYO App ─────────
    def byo_key_status(self) -> Tuple[bool, int]:
        res = self._rpc(
            bytes([CMD_BYO_KEY_STATUS]), expect_cmd=CMD_BYO_KEY_STATUS, timeout_ms=3000
        )
        if len(res) >= 3 and res[1] == 0x00:
            return True, res[2]
        return False, 0

    def byo_generate_shared(self, idx: int, host_pub64: bytes) -> Tuple[bool, bytes]:
        payload = bytes([CMD_BYO_GEN, idx]) + host_pub64
        res = self._rpc(payload, expect_cmd=CMD_BYO_GEN, timeout_ms=3000)
        if len(res) >= 66 and res[1] == 0x00:
            return True, res[2:66]
        return False, b""

    def byo_delete_shared(self, idx: int) -> bool:
        res = self._rpc(
            bytes([CMD_BYO_DEL, idx]), expect_cmd=CMD_BYO_DEL, timeout_ms=2000
        )
        return len(res) >= 2 and res[1] == 0x00

    def byo_set_iv(self, iv16: bytes) -> bool:
        res = self._rpc(
            bytes([CMD_BYO_SET_IV]) + iv16, expect_cmd=CMD_BYO_SET_IV, timeout_ms=2000
        )
        return len(res) >= 2 and res[1] == 0x00

    def byo_encrypt(self, idx: int, pt: bytes) -> Tuple[bool, bytes]:
        """不限制 pt 長度，交由韌體決定"""
        res = self._rpc(
            bytes([CMD_BYO_ENC, idx]) + pt, expect_cmd=CMD_BYO_ENC, timeout_ms=2000
        )
        if (len(res) > 1) and (res[1] == 0x00):
            return True, res[2:]
        return False, b""

    def byo_decrypt(self, idx: int, ct: bytes) -> Tuple[bool, bytes]:
        """不限制 ct 長度，交由韌體決定"""
        res = self._rpc(
            bytes([CMD_BYO_DEC, idx]) + ct, expect_cmd=CMD_BYO_DEC, timeout_ms=2000
        )
        if (len(res) > 1) and (res[1] == 0x00):
            return True, res[2:]
        return False, b""

    def byo_get_key_from_seed(self, seed32: bytes) -> Tuple[bool, bytes]:
        res = self._rpc(
            bytes([CMD_BYO_GET_KEY]) + seed32,
            expect_cmd=CMD_BYO_GET_KEY,
            timeout_ms=2000,
        )
        if len(res) >= 34 and res[1] == 0x00:
            return True, res[2:34]
        return False, b""

    def byo_edge_encrypt(self, pt32: bytes) -> Tuple[bool, bytes]:
        res = self._rpc(
            bytes([CMD_BYO_EDGE_ENC]) + pt32,
            expect_cmd=CMD_BYO_EDGE_ENC,
            timeout_ms=2000,
        )
        if len(res) >= 34 and res[1] == 0x00:
            return True, res[2:34]
        return False, b""

    def byo_edge_decrypt(self, ct32: bytes) -> Tuple[bool, bytes]:
        res = self._rpc(
            bytes([CMD_BYO_EDGE_DEC]) + ct32,
            expect_cmd=CMD_BYO_EDGE_DEC,
            timeout_ms=2000,
        )
        if len(res) >= 34 and res[1] == 0x00:
            return True, res[2:34]
        return False, b""

    def byo_pairing_init(self) -> Tuple[bool, bytes]:
        res = self._rpc(
            bytes([CMD_BYO_PAIR_INIT]), expect_cmd=CMD_BYO_PAIR_INIT, timeout_ms=3000
        )
        if len(res) >= 66 and res[1] == 0x00:
            return True, res[2:66]
        return False, b""

    def byo_pairing(self, idx: int, peer_pub64: bytes) -> bool:
        res = self._rpc(
            bytes([CMD_BYO_PAIR, idx]) + peer_pub64,
            expect_cmd=CMD_BYO_PAIR,
            timeout_ms=3000,
        )
        return len(res) >= 2 and res[1] == 0x00

    def byo_secret_status(self) -> Tuple[bool, int]:
        res = self._rpc(
            bytes([CMD_BYO_SECRET_STATUS]),
            expect_cmd=CMD_BYO_SECRET_STATUS,
            timeout_ms=3000,
        )
        if len(res) >= 3 and res[1] == 0x00:
            return True, res[2]
        return False, 0

    def byo_read_secret(self, idx: int) -> Tuple[bool, bytes]:
        res = self._rpc(
            bytes([CMD_BYO_READ_SECRET, idx]),
            expect_cmd=CMD_BYO_READ_SECRET,
            timeout_ms=3000,
        )
        if len(res) >= 2 and res[1] == 0x00:
            return True, res[2:]
        return False, b""

    def byo_save_secret(self, idx: int, data: bytes) -> bool:
        res = self._rpc(
            bytes([CMD_BYO_SAVE_SECRET, idx]) + data,
            expect_cmd=CMD_BYO_SAVE_SECRET,
            timeout_ms=3000,
        )
        return len(res) >= 2 and res[1] == 0x00

    def byo_delete_secret(self, idx: int) -> bool:
        res = self._rpc(
            bytes([CMD_BYO_DEL_SECRET, idx]),
            expect_cmd=CMD_BYO_DEL_SECRET,
            timeout_ms=2000,
        )
        return len(res) >= 2 and res[1] == 0x00

    def byo_signkey_status(self) -> Tuple[bool, int]:
        res = self._rpc(
            bytes([CMD_BYO_SIGNKEY_STATUS]),
            expect_cmd=CMD_BYO_SIGNKEY_STATUS,
            timeout_ms=3000,
        )
        if len(res) >= 3 and res[1] == 0x00:
            return True, res[2]
        return False, 0

    def byo_sign_key(self, idx: int, ms32: bytes) -> Tuple[bool, bytes]:
        res = self._rpc(
            bytes([CMD_BYO_SIGN, idx]) + ms32, expect_cmd=CMD_BYO_SIGN, timeout_ms=2000
        )
        if len(res) >= 66 and res[1] == 0x00:
            return True, res[2:66]
        return False, b""

    def byo_gen_signkey(self, idx: int) -> bool:
        res = self._rpc(
            bytes([CMD_BYO_GEN_SIGNKEY, idx]),
            expect_cmd=CMD_BYO_GEN_SIGNKEY,
            timeout_ms=2000,
        )
        return len(res) == 2 and res[1] == 0x00

    def byo_del_signkey(self, idx: int) -> bool:
        res = self._rpc(
            bytes([CMD_BYO_DEL_SIGNKEY, idx]),
            expect_cmd=CMD_BYO_DEL_SIGNKEY,
            timeout_ms=2000,
        )
        return len(res) == 2 and res[1] == 0x00

    def byo_verify(self, idx: int, ms32: bytes, sig64: bytes) -> Tuple[bool, bool]:
        res = self._rpc(
            bytes([CMD_BYO_VERIFY, idx]) + ms32 + sig64,
            expect_cmd=CMD_BYO_VERIFY,
            timeout_ms=3000,
        )
        if len(res) >= 2:
            if res[1] == 0x00:
                return True, True
            if res[1] == 0x01:
                return True, False
            if res[1] == 0x02:
                return False, False
        return False, False

    def byo_get_verify_key(self, idx: int) -> Tuple[bool, bytes]:
        res = self._rpc(
            bytes([CMD_BYO_GET_VERIFY_KEY, idx]),
            expect_cmd=CMD_BYO_GET_VERIFY_KEY,
            timeout_ms=2000,
        )
        if len(res) >= 66 and res[1] == 0x00:
            return True, res[2:66]
        return False, b""

    def byo_mldsa_key_status(self) -> Tuple[bool, int]:
        res = self._rpc(
            bytes([CMD_BYO_MLDSA_KEY_STATUS]),
            expect_cmd=CMD_BYO_MLDSA_KEY_STATUS,
            timeout_ms=3000,
        )
        if len(res) == 3 and res[1] == 0x00:
            return True, res[2]
        return False, 0

    def byo_mldsa_generate_key(self, idx: int) -> bool:
        if not 0 <= idx <= 7:
            return False
        res = self._rpc(
            bytes([CMD_BYO_MLDSA_GEN_KEY, idx]),
            expect_cmd=CMD_BYO_MLDSA_GEN_KEY,
            timeout_ms=BYO_PQC_TIMEOUT_MS,
        )
        return len(res) == 2 and res[1] == 0x00

    def byo_mldsa_delete_key(self, idx: int) -> bool:
        if not 0 <= idx <= 7:
            return False
        res = self._rpc(
            bytes([CMD_BYO_MLDSA_DEL_KEY, idx]),
            expect_cmd=CMD_BYO_MLDSA_DEL_KEY,
            timeout_ms=BYO_PQC_TIMEOUT_MS,
        )
        return len(res) == 2 and res[1] == 0x00

    def byo_mldsa_sign(self, idx: int, digest32: bytes) -> Tuple[bool, bytes]:
        if not 0 <= idx <= 7 or len(digest32) != 32:
            return False, b""
        res = self._rpc(
            bytes([CMD_BYO_MLDSA_SIGN, idx]) + digest32,
            expect_cmd=CMD_BYO_MLDSA_SIGN,
            timeout_ms=BYO_PQC_TIMEOUT_MS,
            expected_response_len=2 + MLDSA65_SIGNATURE_SIZE,
        )
        if len(res) == 2 + MLDSA65_SIGNATURE_SIZE and res[1] == 0x00:
            return True, res[2:]
        return False, b""

    def byo_mldsa_get_public_key(self, idx: int) -> Tuple[bool, bytes]:
        if not 0 <= idx <= 7:
            return False, b""
        res = self._rpc(
            bytes([CMD_BYO_MLDSA_GET_PUBLIC_KEY, idx]),
            expect_cmd=CMD_BYO_MLDSA_GET_PUBLIC_KEY,
            timeout_ms=BYO_PQC_TIMEOUT_MS,
            expected_response_len=2 + MLDSA65_PUBLIC_KEY_SIZE,
        )
        if len(res) == 2 + MLDSA65_PUBLIC_KEY_SIZE and res[1] == 0x00:
            return True, res[2:]
        return False, b""

    def byo_mlkem_key_status(self) -> Tuple[bool, int]:
        res = self._rpc(
            bytes([CMD_BYO_MLKEM_KEY_STATUS]),
            expect_cmd=CMD_BYO_MLKEM_KEY_STATUS,
            timeout_ms=3000,
        )
        if len(res) == 3 and res[1] == 0x00:
            return True, res[2]
        return False, 0

    def byo_mlkem_encapsulate(
        self, idx: int, peer_public_key1184: bytes
    ) -> Tuple[bool, bytes]:
        if not 0 <= idx <= 7 or len(peer_public_key1184) != MLKEM768_PUBLIC_KEY_SIZE:
            return False, b""
        res = self._rpc(
            bytes([CMD_BYO_MLKEM_ENCAPSULATE, idx]) + peer_public_key1184,
            expect_cmd=CMD_BYO_MLKEM_ENCAPSULATE,
            timeout_ms=BYO_PQC_TIMEOUT_MS,
            expected_response_len=2 + MLKEM768_CIPHERTEXT_SIZE,
        )
        if len(res) == 2 + MLKEM768_CIPHERTEXT_SIZE and res[1] == 0x00:
            return True, res[2:]
        return False, b""

    def byo_mlkem_delete_key(self, idx: int) -> bool:
        if not 0 <= idx <= 7:
            return False
        res = self._rpc(
            bytes([CMD_BYO_MLKEM_DEL_KEY, idx]),
            expect_cmd=CMD_BYO_MLKEM_DEL_KEY,
            timeout_ms=BYO_PQC_TIMEOUT_MS,
        )
        return len(res) == 2 and res[1] == 0x00

    def byo_mlkem_pairing_init(self) -> Tuple[bool, bytes]:
        res = self._rpc(
            bytes([CMD_BYO_MLKEM_PAIR_INIT]),
            expect_cmd=CMD_BYO_MLKEM_PAIR_INIT,
            timeout_ms=BYO_PQC_TIMEOUT_MS,
            expected_response_len=2 + MLKEM768_PUBLIC_KEY_SIZE,
        )
        if len(res) == 2 + MLKEM768_PUBLIC_KEY_SIZE and res[1] == 0x00:
            return True, res[2:]
        return False, b""

    def byo_mlkem_pairing_final(self, idx: int, ciphertext1088: bytes) -> bool:
        if not 0 <= idx <= 7 or len(ciphertext1088) != MLKEM768_CIPHERTEXT_SIZE:
            return False
        res = self._rpc(
            bytes([CMD_BYO_MLKEM_PAIR_FINAL, idx]) + ciphertext1088,
            expect_cmd=CMD_BYO_MLKEM_PAIR_FINAL,
            timeout_ms=BYO_PQC_TIMEOUT_MS,
        )
        return len(res) == 2 and res[1] == 0x00
