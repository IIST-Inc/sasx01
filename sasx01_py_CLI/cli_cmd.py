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
SASe Terminal — Typed Command Shell (cli_cmd.py)
"""

from __future__ import annotations

import argparse
import atexit
import contextlib
import hashlib
import os
import shlex
import signal
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from serial.tools import list_ports

from api import (
    MLDSA65_PUBLIC_KEY_SIZE,
    MLDSA65_SIGNATURE_SIZE,
    MLKEM768_CIPHERTEXT_SIZE,
    MLKEM768_PUBLIC_KEY_SIZE,
    SaseApi,
)
from swsec_qtlike.transceiver import PktStatus


# Windows terminals commonly use a legacy code page such as cp950. Preserve
# that encoding, but never let status symbols terminate an otherwise
# successful device command with UnicodeEncodeError.
for _console_stream in (sys.stdout, sys.stderr):
    with contextlib.suppress(AttributeError, OSError, ValueError):
        _console_stream.reconfigure(errors="replace")

# ───────────── Mode map ─────────────
MODE_CODES: Dict[str, int] = {
    "API Key Manager": 0x01,
    "Password Manager": 0x02,
    "OTP Manager": 0x03,
    "BYO App": 0x04,
}
REV_MODE_CODES: Dict[int, str] = {v: k for k, v in MODE_CODES.items()}


MODE_ALIASES = {
    "akm": "API Key Manager",
    "api": "API Key Manager",
    "password": "Password Manager",  # nosec B105
    "pm": "Password Manager",
    "otp": "OTP Manager",
    "byo": "BYO App",
}


# ───────────── 小工具 ─────────────
def ports_list() -> List[tuple[str, str]]:
    items: List[tuple[str, str]] = []
    for p in list_ports.comports():
        items.append((p.device, p.description or "USB Serial Device"))
    return items


def to_hex(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)


def parse_hex(s: str) -> Optional[bytes]:
    text = s.strip()
    if not text:
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def ask(prompt: str) -> str:
    return input(prompt).strip()


def ensure_ascii_len(label: str, s: str, lo: int, hi: int) -> str:
    if not (lo <= len(s) <= hi):
        raise ValueError(f"{label} length must be {lo}~{hi}")
    return s


def ensure_int_range(label: str, v: int, lo: int, hi: int) -> int:
    if not (lo <= v <= hi):
        raise ValueError(f"{label} must be in {lo}~{hi}")
    return v


def ensure_hex_exact(label: str, s: str, nbytes: int) -> bytes:
    b = parse_hex(s)
    if b is None:
        raise ValueError(f"{label}: invalid hex")
    if len(b) != nbytes:
        raise ValueError(f"{label}: must be {nbytes} bytes hex")
    return b


def ensure_hex_upto(label: str, s: str, max_bytes: int) -> bytes:
    b = parse_hex(s)
    if b is None:
        raise ValueError(f"{label}: invalid hex")
    if not (1 <= len(b) <= max_bytes):
        raise ValueError(f"{label}: length must be 1..{max_bytes} bytes")
    return b


def pop_flag(
    argv: List[str], names: Tuple[str, ...]
) -> Tuple[Optional[str], List[str]]:
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in names:
            if i + 1 >= len(argv):
                raise ValueError(f"{a} requires a value (若值含空白請用雙引號包住)")
            start = i + 1
            end = start
            while end < len(argv) and not argv[end].startswith("-"):
                end += 1
            if end == start:
                raise ValueError(f"{a} requires a value (若值含空白請用雙引號包住)")
            val = " ".join(argv[start:end])
            return val, argv[:i] + argv[end:]
        i += 1
    return None, argv


def pop_int_flag(
    argv: List[str], names: Tuple[str, ...], lo: int, hi: int, label: str
) -> Tuple[Optional[int], List[str]]:
    v, rest = pop_flag(argv, names)
    if v is None:
        return None, argv
    try:
        iv = int(v, 0)
    except ValueError:
        raise ValueError(f"{label} must be integer")
    return ensure_int_range(label, iv, lo, hi), rest


def pop_switch(argv: List[str], name: str) -> Tuple[bool, List[str]]:
    if name not in argv:
        return False, argv
    return True, [item for item in argv if item != name]


def read_exact_file(path_text: str, expected_len: int, label: str) -> bytes:
    path = Path(path_text)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"unable to read {label} '{path}': {exc}") from exc
    if len(data) != expected_len:
        raise ValueError(
            f"{label} '{path}' must contain exactly {expected_len} bytes; got {len(data)}"
        )
    return data


def ensure_output_available(path: Path, force: bool) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing symbolic-link output: '{path}'")
    if path.exists() and not force:
        raise ValueError(f"output exists: '{path}' (use --force to overwrite it)")
    if not path.parent.is_dir():
        raise ValueError(f"output directory does not exist: '{path.parent}'")


def write_binary_output(path: Path, data: bytes, force: bool) -> None:
    ensure_output_available(path, force)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor: Optional[int] = None
    try:
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = None
            if stream.write(data) != len(data):
                raise OSError("short write")
            stream.flush()
    except OSError as exc:
        raise ValueError(f"unable to write output '{path}': {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
    print(f"Wrote {len(data)} bytes to {path}.")


# ───────────── 跨程序序列埠鎖 ─────────────
class PortLock:
    def __init__(self, port: str):
        base = port.replace("\\", "_").replace("/", "_").replace(":", "_")
        h = hashlib.sha256(port.encode("utf-8", "ignore")).hexdigest()[:8]
        self.path = Path(tempfile.gettempdir()) / f"sase_{base}_{h}.lock"
        self._fh = None

    def acquire(self, *, force: bool = False, disable: bool = False) -> bool:
        if disable:
            return True
        try:
            if self.path.exists() and not force:
                return False
            if self.path.exists() and force:
                with contextlib.suppress(Exception):
                    self.path.unlink()
            self._fh = open(self.path, "x", encoding="utf-8")
            self._fh.write(str(os.getpid()))
            self._fh.flush()
            return True
        except FileExistsError:
            return False
        except Exception:
            return False

    def release(self):
        with contextlib.suppress(Exception):
            if self._fh:
                self._fh.close()
            if self.path.exists():
                self.path.unlink()


# ───────────── 安全呼叫（不因 Timeout 當機；可靜音） ─────────────
def safe_call(
    fn: Callable[..., Any], *args, quiet: bool = False, **kwargs
) -> Tuple[bool, Any]:
    try:
        return True, fn(*args, **kwargs)
    except KeyboardInterrupt:
        if not quiet:
            print("^C (cancelled)")
        return False, None
    except TimeoutError:
        if not quiet:
            print("⏳ No response (maybe not activated / wrong mode).")
        return False, None
    except Exception as e:
        if not quiet:
            print(f"❌ Error: {e}")
        return False, None


# ───────────── Shell  ─────────────
class SaseShell:
    def __init__(self, api: SaseApi, verbose: bool = False):
        self.api = api
        self.verbose = bool(verbose)
        self.cur_mode: Optional[str] = None
        self.activated: Dict[str, bool] = {k: False for k in MODE_CODES.keys()}
        self._port_lock: Optional[PortLock] = None
        self.last_ciphertext: Optional[str] = None
        self.last_plaintext: Optional[str] = None
        self.last_signature: Optional[str] = None
        self.api.sig_log.connect(self._on_log)
        self.api.sig_pkt.connect(self._on_xcvr_pkt)
        self.api.set_verbose(self.verbose)

    # TX log
    def _on_log(self, payload: bytes, outgoing: bool):
        if outgoing and self.verbose:
            print(">>", to_hex(payload))

    def _on_xcvr_pkt(self, status, data: bytes):
        try:
            if isinstance(status, PktStatus):
                st = status
            elif isinstance(status, int):
                st = PktStatus(status)
            elif isinstance(status, str):
                st = PktStatus[status]
            else:
                st = PktStatus.DATA
        except Exception:
            st = PktStatus.DATA

        hexs = to_hex(data)
        if st == PktStatus.DATA:
            print("<< DATA |", hexs)
            return
        if not self.verbose:
            return
        if st == PktStatus.PKT_OUT:
            print("PKT OUT |", hexs)
        elif st == PktStatus.PKT_IN:
            print("PKT IN  |", hexs)
        elif st == PktStatus.PKT_IN_ACK:
            print("PKT ACK |", hexs)
        elif st == PktStatus.PKT_IN_NACK:
            print("PKT NACK|", hexs)
        elif st == PktStatus.ERROR:
            print("ERROR   |", hexs)
        elif st == PktStatus.TIMEOUT:
            print("TIMEOUT")

    def _remember_hex(self, attr: str, payload: bytes) -> None:
        setattr(self, attr, to_hex(payload))

    def _expand_placeholders(self, line: str) -> str:
        expanded = line
        mapping = {
            "{{LAST_CIPHERTEXT}}": self.last_ciphertext,
            "{{LAST_PLAINTEXT}}": self.last_plaintext,
            "{{LAST_SIGNATURE}}": self.last_signature,
        }
        for token, value in mapping.items():
            if token not in expanded:
                continue
            if not value:
                raise ValueError(f"{token[2:-2]} is not available yet")
            expanded = expanded.replace(token, value)
        return expanded

    # —— 連線 / 列口
    def cmd_ports(self, argv: List[str]):
        """ports"""
        items = ports_list()
        if not items:
            print("(no ports)")
            return
        for i, (dev, lab) in enumerate(items, 1):
            print(f"{i:2d}) {dev:<12} {lab}")

    def _try_flush_serial(self):
        """RX/TX"""
        fb = getattr(self.api, "flush_buffers", None)
        if callable(fb):
            with contextlib.suppress(Exception):
                fb()
                return

    # def _hard_resync(self, *, startup: bool = False):
    #     if startup:
    #         self._try_flush_serial()
    #         return
    #     self._try_flush_serial()
    #     safe_call(self.api.check_mode, quiet=True)

    def cmd_open(self, argv: List[str]):
        """open [--force] [--no-lock] <PORT> [BAUD=921600]"""
        if not argv:
            raise ValueError("Usage: open [--force] [--no-lock] <PORT> [BAUD]")

        args = list(argv)
        force = False
        disable_lock = False
        while args and args[0].startswith("--"):
            flag = args.pop(0)
            if flag == "--force":
                force = True
            elif flag == "--no-lock":
                disable_lock = True
            else:
                raise ValueError("Usage: open [--force] [--no-lock] <PORT> [BAUD]")

        if not args:
            raise ValueError("Usage: open [--force] [--no-lock] <PORT> [BAUD]")

        port = args[0]
        baud = int(args[1], 0) if len(args) >= 2 else 921600

        if self._port_lock:
            self._port_lock.release()
            self._port_lock = None

        lock = PortLock(port)
        if not lock.acquire(force=force, disable=disable_lock):
            print(f"⚠ Port {port} appears to be in use by another process.")
            return

        with contextlib.suppress(Exception):
            self.api.disconnect_port()

        ok, _ = safe_call(self.api.connect_port, port, baudrate=baud, timeout=0.5)
        if ok:
            if disable_lock:
                lock.release()
                self._port_lock = None
            else:
                self._port_lock = lock
        else:
            lock.release()

    def cmd_clear(self, argv: list[str]):
        """clear — 清掉螢幕 (alias: cls)"""
        with contextlib.suppress(Exception):
            if sys.stdout.isatty():
                sys.stdout.write("\033[2J\033[H")
                sys.stdout.flush()
                return
        print("\n" * 100, end="")

    # —— 基本 / 模式 / 安全
    def cmd_info(self, argv: List[str]):
        """info — 讀取裝置資訊"""
        ok, info = safe_call(self.api.get_device_info, silent=False)
        if ok and info:
            print(f"Model: {info.get('model', '?')}")
            print(f"Name : {info.get('name', '?')}")
            print(f"UID  : {info.get('uid', '?')}")
            print(f"FW   : {info.get('fw', '?')}")
            print(f"SESIP: {info.get('sesip', '?')}")

    def cmd_trng(self, argv: List[str]):
        ok, res = safe_call(self.api.trng)
        if ok and res:
            status, trng = res
            if status:
                print("32 Bytes TRNG:")
                print(to_hex(trng))
            else:
                print("Fail to generate TRNG")

    def cmd_deactivate(self, argv: List[str]):
        """deactivate"""
        self.api.deactivate()
        print("✅ Deactivated")

    def cmd_secure(self, argv: List[str]):
        ok, res = safe_call(self.api.secure_channel)
        if ok:
            status = res
            if status:
                print("Establish secure channel successfully")
            else:
                print("fail to launch secure channel")

    def _norm_mode(self, name: str) -> str:
        name = name.strip()
        if name in MODE_CODES:
            return name
        k = name.lower().replace("-", " ").replace("_", " ").strip()
        if k in MODE_ALIASES:
            return MODE_ALIASES[k]
        for full in MODE_CODES:
            if full.lower().startswith(k):
                return full
        raise ValueError(f"Unknown mode: {name}")

    def cmd_change_mode(self, argv: List[str]):
        """change-mode <MODE> — 切換模式（akm/pm/otp/byo 或全名）"""
        if not argv:
            raise ValueError("Usage: change-mode <MODE>")
        name = self._norm_mode(argv[0])
        code = MODE_CODES[name]
        ok, r = safe_call(self.api.change_mode, code)
        if ok and r:
            print(f"✅ Entered {name}")
            return

        # Some firmware revisions return a non-zero switch status when the
        # requested mode is already selected. Verify the resulting state before
        # reporting a failure.
        check_ok, checked = safe_call(self.api.check_mode, quiet=True)
        if check_ok and checked:
            response_ok, current_code = checked
            if response_ok and current_code == code:
                print(f"✅ Current mode is already {name}")
                return
        print("❌ Failed to change mode")

    def cmd_check_mode(self, argv: List[str]):
        ok, res = safe_call(self.api.check_mode, quiet=True)
        if not (ok and res):
            return None
        ok2, code = res
        if not ok2:
            return None
        name = REV_MODE_CODES.get(code)
        if name:
            print(f"Current mode: {name}")
        else:
            print("❌ Check mode failed")

    def cmd_is_activated(self, argv: List[str]):
        ok2, res2 = safe_call(self.api.is_activated, quiet=True)
        if not ok2:
            print("❌ Check failed")
            return
        if res2:
            print("Current mode is activated")
        else:
            print("Current mode is not activated")

    def cmd_pin_status(self, argv: List[str]):
        """pin-status — 顯示當前模式 PIN 是否已設定與剩餘重試"""
        ok, res = safe_call(self.api.app_pin_status)
        if ok and res:
            isset, retries = res
            if isset:
                print(f"PIN is set, retries left: {retries}")
            else:
                print("PIN is NOT set")
        else:
            print("❌ Read failed (not in a secure app mode?)")

    def cmd_activate(self, argv: List[str]):
        """activate <PIN> — 啟用目前模式"""
        if not argv:
            raise ValueError("Usage: activate <PIN>")
        pin = ensure_ascii_len("PIN", argv[0], 1, 32).encode("ascii", "ignore")
        ok, res = safe_call(self.api.app_activate, pin)
        if ok and res:
            status, retries = res
            if status:
                print("✅ Activate OK")
            else:
                if retries >= 0:
                    print(f"❌ Activate failed, retries left: {retries}")
                else:
                    print("❌ Activate failed, PIN is not set")

    def cmd_set_pin(self, argv: List[str]):
        """set-pin <NEWPIN> — 設定 PIN（需觸碰）"""
        if not argv:
            raise ValueError("Usage: set-pin <NEWPIN>")
        pin = ensure_ascii_len("New PIN", argv[0], 1, 32).encode("ascii", "ignore")
        ok, r = safe_call(self.api.app_set_pin, pin)
        print("✅ Set PIN OK" if ok and r else "❌ Set PIN failed (maybe already set)")

    def cmd_change_pin(self, argv: List[str]):
        """change-pin <OLDPIN> <NEWPIN> — 變更 PIN（需觸碰）"""
        if len(argv) < 2:
            raise ValueError("Usage: change-pin <OLDPIN> <NEWPIN>")
        old = ensure_ascii_len("Old PIN", argv[0], 1, 32).encode("ascii", "ignore")
        new = ensure_ascii_len("New PIN", argv[1], 1, 32).encode("ascii", "ignore")
        ok, r = safe_call(self.api.app_change_pin, old, new)
        if ok and r:
            print("✅ Change PIN OK — please activate again")
        else:
            print("❌ Change PIN failed (current PIN incorrect)")

    def cmd_reset_app(self, argv: List[str]):
        """reset-app — 重置目前模式資料（需觸碰）"""
        ok, r = safe_call(self.api.app_reset)
        if ok and r:
            print("✅ Reset OK")
        else:
            print("❌ Reset failed")

    def cmd_reset_all(self, argv: List[str]):
        """reset-all [--skip <MODE> ...] — 依序切到每個模式並重置（每個步驟都需觸碰）"""
        # 解析可選的 --skip，接受別名（akm/pm/otp/byo）或全名
        skips: set[str] = set()
        args = list(argv)
        while True:
            v, args = pop_flag(args, ("--skip",))
            if v is None:
                break
            try:
                skips.add(self._norm_mode(v))
            except Exception:
                print(f"⚠ 跳過參數無法辨識: {v}")

        # 先嘗試 deactivate（忽略錯誤）
        safe_call(self.api.deactivate, quiet=True)
        print("🔄 將依序切換每個模式並重置（請每次依提示觸碰裝置）")

        for name, code in MODE_CODES.items():
            if name in skips:
                print(f"⏭ 跳過 {name}")
                continue

            print(f"→ 切換到 {name} …")
            ok, r = safe_call(self.api.change_mode, code)
            if not (ok and r):
                print(f"   ❌ 無法切到 {name}，略過")
                continue

            print(f"   請觸碰裝置以重置 {name} ……")
            ok, r = safe_call(self.api.app_reset)  # 內建 12s 觸碰等待
            if ok and r:
                print(f"   ✅ {name} 重置完成")
            else:
                print(f"   ❌ {name} 重置失敗（可能未觸碰或未啟用）")
            time.sleep(0.5)

    def cmd_verbose(self, argv: List[str]):
        if not argv or argv[0].lower() not in ("on", "off"):
            raise ValueError("Usage: verbose on|off")
        want = argv[0].lower() == "on"
        self.verbose = want
        with contextlib.suppress(Exception):
            self.api.set_verbose(want)  #  Transceiver PKT_IN/OUT
        print(f"verbose = {self.verbose}")

    # —— Raw
    def cmd_raw(self, argv: List[str]):
        if not argv:
            raise ValueError("Usage: raw <HEX...> ")
        expect: Optional[int] = None
        b = parse_hex(" ".join(argv))
        if b is None:
            raise ValueError("raw: invalid hex")
        default_expect = b[0] if b else 0

        safe_call(
            self.api.rpc_raw,
            b,
            expect_cmd=(expect if expect is not None else default_expect),
            timeout_ms=3000,
        )

    # === Usage for each app (supports <app> --help and <app> <sub> --help) ========
    def _usage_akm(self, sub: str | None = None) -> str:
        base = (
            "API Key Manager commands:\n"
            "  akm --help\n"
            "  akm list\n"
            '  akm add -t/--title "<Title>" --key "<API key>"\n'
            '  akm get -t/--title  "<Title>"\n'
            '  akm del -t/--title  "<Title>"\n'
        )
        detail = {
            "list": "akm list  — List all titles.",
            "add": 'akm add -t/--title  "<Title>" --key "<API key>"  — Add an entry; API key length 1..1024.',
            "get": 'akm get -t/--title  "<Title>"  — Show the API key for the specified title.',
            "del": 'akm del -t/--title  "<Title>"  — Delete the specified title.',
        }
        return base if not sub else detail.get(sub, base)

    def _usage_pm(self, sub: str | None = None) -> str:
        base = (
            "Password Manager commands:\n"
            "  pm --help\n"
            "  pm list\n"
            '  pm add -t/--title  "<Title>" -n/--name "<Name>" --password "<Password>"\n'
            '  pm get -t/--title  "<Title>" -n/--name "<Name>"\n'
            '  pm del -t/--title  "<Title>" -n/--name "<Name>"\n'
        )
        detail = {
            "list": "pm list  — List entries by last access time (newest first).",
            "add": 'pm add -t/--title  "<Title>" -n/--name "<Name>" --password/-p "<Password>". Password length 1..32 ASCII characters.',
            "get": 'pm get -t/--title  "<Title>" -n/--name "<Name>"  — Show the password.',
            "del": 'pm del -t/--title  "<Title>" -n/--name "<Name>"  — Delete the entry.',
        }
        return base if not sub else detail.get(sub, base)

    def _usage_otp(self, sub: str | None = None) -> str:
        base = (
            "OTP Manager commands:\n"
            "  otp --help\n"
            "  otp list\n"
            '  otp get -t/--title  "<Title>" -n/--name "<Name>"\n'
            '  otp add --len <6..8> --ts/--timestep  <5..90> -t/--title  "<Title>" -n/--name "<Name>" --secret "AA BB ..."\n'
            '  otp del -t/--title  "<Title>" -n/--name "<Name>"\n'
        )
        detail = {
            "list": "otp list  — List TOTP entries ",
            "get": 'otp get -t/--title  "<Title>" -n/--name "<Name>"  — Get the TOTP one-time code.',
            "add": 'otp add --len <6..8> --ts/--timestep  <5..90> -t/--title  "<Title>" -n/--name "<Name>" --secret "AA BB ..."',
            "del": 'otp del -t/--title  "<Title>" -n/--name "<Name>"  — Delete the entry.',
        }
        return base if not sub else detail.get(sub, base)

    def _usage_byo(self, sub: str | None = None) -> str:
        base = (
            "BYO App commands:\n"
            "  byo --help\n"
            "  byo status\n"
            '  byo gen --idx <0..7> --pub "<Hex64>"\n'
            "  byo del --idx <0..7>\n"
            '  byo set-iv --iv "<Hex16>"\n'
            '  byo enc --idx <0..7> --pt/--plaintext "<Hex32>"\n'
            '  byo dec --idx <0..7> --ct/--ciphertext "<Hex32>"\n'
            '  byo get-key --seed "<ASCII(<=32, auto-pad)>"\n'
            '  byo edge-enc --pt/--plaintext  "<Hex32>"\n'
            '  byo edge-dec --ct/--ciphertext "<Hex32>"\n'
            "  byo secret-status\n"
            '  byo save --idx <0..3> --data "<Hex<=250>"\n'
            "  byo read --idx <0..3>\n"
            "  byo del-secret --idx <0..3>\n"
            "  byo pair-init\n"
            '  byo pair --idx <0..7> --peer "<Hex64>"\n'
            "  byo sign-status\n"
            "  byo sign-gen --idx <0..7>\n"
            "  byo sign-del --idx <0..7>\n"
            '  byo sign --idx <0..7> --msg/--message "<Hex32>"\n'
            '  byo verify --idx <0..7> --msg/--message "<Hex32>" --sig/--signature "<Hex64>"\n'
            "  byo get-verify-key --idx <0..7>\n"
            "  byo mldsa-status\n"
            "  byo mldsa-gen --idx <0..7>\n"
            "  byo mldsa-del --idx <0..7>\n"
            '  byo mldsa-sign --idx <0..7> (--digest "<Hex32>"|--digest-file <FILE>) --out <FILE> [--force]\n'
            "  byo mldsa-public --idx <0..7> --out <FILE> [--force]\n"
            "  byo mlkem-status\n"
            "  byo mlkem-encap --idx <0..7> --peer-public <FILE> --out <FILE> [--force]\n"
            "  byo mlkem-del --idx <0..7>\n"
            "  byo mlkem-pair-init --out <FILE> [--force]\n"
            "  byo mlkem-pair-final --idx <0..7> --ciphertext <FILE>\n"
        )
        detail = {
            "status": "byo status — Read the existence bitmap of 8 shared-key indexs.",
            "gen": 'byo gen --idx <0..7> --pub "<Hex64>" — Generate a shared key and return the dongle public key (64B).',
            "del": "byo del --idx <0..7> — Delete the shared-key index.",
            "set-iv": 'byo set-iv --iv "<Hex16>" — Set the IV.',
            "enc": 'byo enc --idx <0..7> --pt/--plaintext  "<Hex32>" — Encrypt a 32B plaintext with the shared key.',
            "dec": 'byo dec --idx <0..7> --ct/--ciphertext "<Hex32>" — Decrypt a 32B ciphertext with the shared key.',
            "get-key": 'byo get-key --seed "<ASCII(<=32)>" — Derive a 32B key from the seed.',
            "edge-enc": 'byo edge-enc --pt/--plaintext  "<Hex32>" — Edge encrypt.',
            "edge-dec": 'byo edge-dec --ct/--ciphertext "<Hex32>" — Edge decrypt.',
            "secret-status": "byo secret-status - check secret status ",
            "save": 'byo save --idx <0..3> --data "<Hex<=250>" — Edge encrypt & save.',
            "read": "byo read --idx <0..3> — Read & edge decrypt.",
            "del-secret": "byo del-secret --idx <0..3> — Delete the stored secret.",
            "pair-init": "byo pair-init — Get the dongle public key (64B).",
            "pair": 'byo pair --idx <0..7> --peer "<Hex64>" — Pair by index.',
            "sign-status": "byo sign-status  — Read the signing-key bitmap of 8 indexs.",
            "sign-gen": "byo sign-gen --idx <0..7>  — Generate signing key in index.",
            "sign-del": "byo sign-del --idx <0..7>  — Delete signing key in index.",
            "sign": 'byo sign --idx <0..7> --msg/--message "<Hex32>"  — Sign 32B message; returns 64B signature.',
            "verify": 'byo verify --idx <0..7> --msg/--message "<Hex32>" --sig/--signature "<Hex64>"  — Verify signature with on-device key.',
            "get-verify-key": "byo get-verify-key --idx <0..7>  — Read 64B public key for verification.",
        }
        return base if not sub else detail.get(sub, base)

    # —— API Key Manager
    def cmd_akm(self, argv: List[str]):
        """
        akm list
        akm add -t/--title  "<Title>" --key "<API key>"
        akm get -t/--title  "<Title>"
        akm del -t/--title  "<Title>"
        """

        if (not argv) or argv[0] in ("--help", "-h", "help"):
            print(self._usage_akm())
            return
        if len(argv) >= 2 and argv[1] in ("--help", "-h", "help"):
            print(self._usage_akm(argv[0].lower()))
            return

        sub = argv[0].lower()
        args = argv[1:]
        if sub == "list":
            ok, titles = safe_call(self.api.akm_list)
            if ok and titles is not None:
                print("(empty)" if not titles else "\n".join(titles))
        elif sub == "add":
            title, args = pop_flag(args, ("-t", "--title"))
            key, args = pop_flag(args, ("-k", "--key"))
            if not title:
                raise ValueError(
                    'akm add: require -t/--title  "<Title>"（若含空白，請用雙引號）'
                )
            if not key:
                raise ValueError(
                    'akm add: require --key "<API key>"（可含空白，用雙引號）'
                )
            title = ensure_ascii_len("Title", title, 1, 32)
            key = ensure_ascii_len("API Key", key, 1, 1024)
            ok, r = safe_call(self.api.akm_add, title, key)
            print("✅ Added" if ok and r else "❌ Add failed")
        elif sub == "get":
            title, args = pop_flag(args, ("-t", "--title"))
            if not title:
                raise ValueError('akm get: require -t/--title  "<Title>"')
            ok, res = safe_call(self.api.akm_get, title)
            if ok and res:
                ok2, v = res
                if ok2:
                    print("API Key:")
                    print(v)
                else:
                    print("❌ Get failed")
        elif sub in ("del", "delete", "rm"):
            title, args = pop_flag(args, ("-t", "--title"))
            if not title:
                raise ValueError('akm del: require -t/--title  "<Title>"')
            ok, r = safe_call(self.api.akm_delete, title)
            print("✅ Deleted" if ok and r else "❌ Delete failed")
        else:
            print(self._usage_akm())
            raise ValueError("akm subcommands: list|add|get|del")

    # —— Password Manager
    def cmd_pm(self, argv: List[str]):
        """
        pm list
        pm add -t/--title  "<Title>" -n/--name "<Name>" --password "<Password>"
        pm get -t/--title  "<Title>" -n/--name "<Name>"
        pm del -t/--title  "<Title>" -n/--name "<Name>"
        """
        if (not argv) or argv[0] in ("--help", "-h", "help"):
            print(self._usage_pm())
            return
        if len(argv) >= 2 and argv[1] in ("--help", "-h", "help"):
            print(self._usage_pm(argv[0].lower()))
            return

        sub = argv[0].lower()
        args = argv[1:]
        if sub == "list":
            ok, metas = safe_call(self.api.pm_list)
            if ok and metas is not None:
                metas.sort(key=lambda m: m.ts, reverse=True)
                print("Last Access Time / Title / Name")
                for m in metas:
                    tstr = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(m.ts))
                    print(f"{tstr} / {m.title} / {m.name}")
        elif sub == "add":
            title, args = pop_flag(args, ("-t", "--title"))
            name, args = pop_flag(args, ("-n", "--name"))
            password, args = pop_flag(args, ("-p", "--password"))
            if not title or not name or not password:
                raise ValueError(
                    'pm add: 需 -t/--title  "<Title>" -n/--name "<Name>" --password "<Password>"（含空白請用雙引號）'
                )
            t = ensure_ascii_len("Title", title, 1, 32)
            n = ensure_ascii_len("Name", name, 1, 64)
            p = ensure_ascii_len("Password", password, 1, 32)
            ok, r = safe_call(self.api.pm_add, t, n, p)
            print("✅ Added" if ok and r else "❌ Add failed")
        elif sub == "get":
            title, args = pop_flag(args, ("-t", "--title"))
            name, args = pop_flag(args, ("-n", "--name"))
            if not title or not name:
                raise ValueError('pm get: 需 -t/--title  "<Title>" -n/--name "<Name>"')
            ok, res = safe_call(self.api.pm_get, title, name)
            if ok and res:
                ok2, pwd = res
                if ok2:
                    print("Password: ")
                    print(pwd)
                else:
                    print("❌ Get failed")
        elif sub in ("del", "delete", "rm"):
            title, args = pop_flag(args, ("-t", "--title"))
            name, args = pop_flag(args, ("-n", "--name"))
            if not title or not name:
                raise ValueError('pm del: 需 -t/--title  "<Title>" -n/--name "<Name>"')
            ok, r = safe_call(self.api.pm_delete, title, name)
            print("✅ Deleted" if ok and r else "❌ Delete failed")
        else:
            print(self._usage_pm())
            raise ValueError("pm subcommands: list|add|get|del")

    # —— OTP Manager
    def cmd_otp(self, argv: List[str]):
        """
        otp list
        otp get -t "<Title>" -n/--name "<Name>"
        otp add --len <6..8> --ts/--timestep  <5..90> -t "<Title>" -n/--name "<Name>" --secret "AA BB ..."`
        otp del -t "<Title>" -n/--name "<Name>"
        """
        if (not argv) or argv[0] in ("--help", "-h", "help"):
            print(self._usage_otp())
            return
        if len(argv) >= 2 and argv[1] in ("--help", "-h", "help"):
            print(self._usage_otp(argv[0].lower()))
            return

        sub = argv[0].lower()
        args = argv[1:]
        if sub == "list":
            ok, metas = safe_call(self.api.otp_list)
            if ok and metas is not None:
                metas.sort(key=lambda m: m.ts, reverse=True)
                print("Last Access Time / Type / Title / Name")
                for m in metas:
                    tstr = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(m.ts))
                    typ = "TOTP" if m.typ == 0x01 else f"unsupported-0x{m.typ:02X}"
                    print(f"{tstr} / {typ:<4} / {m.title} / {m.name}")
        elif sub == "get":
            title, args = pop_flag(args, ("-t", "--title"))
            name, args = pop_flag(args, ("-n", "--name"))
            if not title or not name:
                raise ValueError('otp get: 需 -t "<Title>" -n/--name "<Name>"')
            ok, res = safe_call(self.api.otp_get_totp, title, name)
            if ok and res:
                ok2, code = res
                if ok2:
                    print("TOTP:")
                    print(code)
                else:
                    print("❌ Get TOTP failed")
        elif sub == "add":
            length, args = pop_int_flag(args, ("--len",), 6, 8, "length")
            ts, args = pop_int_flag(args, ("--ts", "--timestep"), 5, 90, "timestep")
            title, args = pop_flag(args, ("-t", "--title"))
            name, args = pop_flag(args, ("-n", "--name"))
            secret, args = pop_flag(args, ("-s", "--secret"))
            if length is None or ts is None or not title or not name or not secret:
                raise ValueError(
                    'otp add: 需 --len <6..8> --ts/--timestep  <5..90> -t/--title  "<Title>" -n/--name "<Name>" --secret "AA BB ..."（整串十六進位請用雙引號）'
                )
            length = ensure_int_range("length", int(length), 6, 8)
            ts = ensure_int_range("timestep", int(ts), 5, 90)
            title = ensure_ascii_len("Title", title, 1, 32)
            name = ensure_ascii_len("Name", name, 1, 64)
            secret_b = ensure_hex_upto("SecretHex", secret, 32)
            ok, r = safe_call(self.api.otp_new_totp, length, ts, title, name, secret_b)
            print("✅ Added" if ok and r else "❌ Add failed")
        elif sub in ("del", "delete", "rm"):
            title, args = pop_flag(args, ("-t", "--title"))
            name, args = pop_flag(args, ("-n", "--name"))
            if not title or not name:
                raise ValueError('otp del: 需 -t/--title  "<Title>" -n/--name "<Name>"')
            ok, r = safe_call(self.api.otp_delete, title, name)
            print("✅ Deleted" if ok and r else "❌ Delete failed")
        else:
            print(self._usage_otp())
            raise ValueError("otp subcommands: list|get|add|del")

    # —— BYO App
    def cmd_byo(self, argv: List[str]):
        """
        byo status
        byo gen --idx <0..7> --pub "<Hex64>"
        byo del --idx <0..7>
        byo set-iv --iv "<Hex16>"
        byo enc --idx <0..7> --pt "<Hex32>"
        byo dec --idx <0..7> --ct "<Hex32>"
        byo get-key --seed "<ASCII (<=32)>"
        byo edge-enc --pt "<Hex32>"
        byo edge-dec --ct "<Hex32>"
        byo pair-init
        byo pair --idx <0..7> --pub "<Hex64>"
        byo secret-status
        byo save --idx <0..3> --data "<Hex<=250>"
        byo read --idx <0..3>
        byo del-secret --idx <0..3>
        byo sign-status
        byo sign-gen --idx <0..7>
        byo sign-del --idx <0..7>
        byo sign --idx <0..7> --msg/--message "<Hex32>"
        byo verify --idx <0..7> --msg/--message "<Hex32>" --sig/--signature "<Hex64>"
        byo get-verify-key --idx <0..7>
        """
        if (not argv) or argv[0] in ("--help", "-h", "help"):
            print(self._usage_byo())
            return
        if len(argv) >= 2 and argv[1] in ("--help", "-h", "help"):
            print(self._usage_byo(argv[0].lower()))
            return

        sub = argv[0].lower()
        args = argv[1:]

        if sub == "status":
            ok, res = safe_call(self.api.byo_key_status, quiet=True)
            if ok and res:
                ok2, s = res
                if ok2:
                    bits = [(s >> i) & 1 for i in range(8)]
                    print(
                        "Status:",
                        ", ".join(f"{i}:{'✅' if bits[i] else '—'}" for i in range(8)),
                    )
            else:
                print("❌ Read failed")

        elif sub == "gen":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            host, args = pop_flag(args, ("--pub", "-H"))
            if idx is None or not host:
                raise ValueError(
                    'byo gen: 需 --idx <0..7> --pub "<Hex64>"（整串十六進位請用雙引號）'
                )
            host_b = ensure_hex_exact("HostPubHex64", host, 64)
            ok, res = safe_call(self.api.byo_generate_shared, idx, host_b)
            if ok and res:
                ok2, dpub = res
                if ok2:
                    print("Public key from Dongle for generating shared key:")
                    print(to_hex(dpub))
                else:
                    print("❌ Generate failed")

        elif sub == "del":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            if idx is None:
                raise ValueError("byo del : 需 --idx <0..7>")
            ok, r = safe_call(self.api.byo_delete_shared, idx)
            print("✅ Deleted" if ok and r else "❌ Delete failed")

        elif sub == "set-iv":
            iv, args = pop_flag(args, ("--iv",))
            if not iv:
                raise ValueError(
                    'byo set-iv: 需 --iv "<Hex16>"（整串十六進位請用雙引號）'
                )
            iv_b = ensure_hex_exact("IV", iv, 16)
            ok, r = safe_call(self.api.byo_set_iv, iv_b)
            print("✅ Set IV OK" if ok and r else "❌ Set IV failed")

        elif sub == "enc":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            pt, args = pop_flag(args, ("--pt", "--plaintext"))
            if idx is None or not pt:
                raise ValueError(
                    'byo enc: 需 --idx <0..7> --pt/--plaintext  "<Hex32>"（整串十六進位請用雙引號）'
                )
            pt_b = ensure_hex_exact("PT", pt, 32)
            ok, res = safe_call(self.api.byo_encrypt, idx, pt_b)
            if ok and res:
                ok2, ct = res
                if ok2:
                    print("Ciphertext:")
                    self._remember_hex("last_ciphertext", ct)
                    print(to_hex(ct))
                else:
                    print("❌ Encrypt failed")

        elif sub == "dec":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            ct, args = pop_flag(args, ("--ct", "--ciphertext"))
            if idx is None or not ct:
                raise ValueError(
                    'byo dec: 需 --idx <0..7> --ct/--ciphertext "<Hex32>"（整串十六進位請用雙引號）'
                )
            ct_b = ensure_hex_exact("CT", ct, 32)
            ok, res = safe_call(self.api.byo_decrypt, idx, ct_b)
            if ok and res:
                ok2, pt = res
                if ok2:
                    print("Plaintext:")
                    self._remember_hex("last_plaintext", pt)
                    print(to_hex(pt))
                else:
                    print("❌ Decrypt failed")

        elif sub == "get-key":
            seed, args = pop_flag(args, ("--seed",))
            if seed is None:
                raise ValueError(
                    'byo get-key: 需 --seed "<ASCII>"（可含空白，用雙引號）'
                )
            seed_b = seed.encode("ascii", "ignore")[:32].ljust(32, b"\x00")
            ok, res = safe_call(self.api.byo_get_key_from_seed, seed_b)
            if ok and res:
                ok2, key = res
                if ok2:
                    print("Key from seed:")
                    print(to_hex(key))
                else:
                    print("❌ Get key failed")

        elif sub == "edge-enc":
            pt, args = pop_flag(args, ("--pt", "--plaintext"))
            if pt is None:
                raise ValueError(
                    'byo edge-enc: 需 --pt/--plaintext  "<Hex32>"（整串十六進位請用雙引號）'
                )
            pt_b = ensure_hex_exact("PT", pt, 32)
            ok, res = safe_call(self.api.byo_edge_encrypt, pt_b)
            if ok and res:
                ok2, ct = res
                if ok2:
                    print("Ciphertext:")
                    self._remember_hex("last_ciphertext", ct)
                    print(to_hex(ct))
                else:
                    print("❌ Edge encrypt failed")

        elif sub == "edge-dec":
            ct, args = pop_flag(args, ("--ct", "--ciphertext"))
            if ct is None:
                raise ValueError(
                    'byo edge-dec: 需 --ct/--ciphertext "<Hex32>"（整串十六進位請用雙引號）'
                )
            ct_b = ensure_hex_exact("CT", ct, 32)
            ok, res = safe_call(self.api.byo_edge_decrypt, ct_b)
            if ok and res:
                ok2, pt = res
                if ok2:
                    print("Plaintext:")
                    self._remember_hex("last_plaintext", pt)
                    print(to_hex(pt))
                else:
                    print("❌ Edge decrypt failed")
        elif sub == "secret-status":
            ok, res = safe_call(self.api.byo_secret_status, quiet=True)
            if ok and res:
                ok2, s = res
                if ok2:
                    bits = [(s >> i) & 1 for i in range(8)]
                    print(
                        "Status:",
                        ", ".join(f"{i}:{'✅' if bits[i] else '—'}" for i in range(4)),
                    )
            else:
                print("❌ Read failed")
        elif sub == "save":
            idx, args = pop_int_flag(args, ("--idx",), 0, 3, "index")
            data, args = pop_flag(args, ("--data",))
            if idx is None or data is None:
                raise ValueError(
                    'byo save: 需 --idx <0-3> --data "<Hex<=250>"（整串十六進位請用雙引號）'
                )
            data_b = ensure_hex_upto("SecretHex", data, 250)
            ok, r = safe_call(self.api.byo_save_secret, idx, data_b)
            print("✅ Saved" if ok and r else "❌ Save failed")

        elif sub == "read":
            idx, args = pop_int_flag(args, ("--idx",), 0, 3, "index")
            if idx is None:
                raise ValueError("byo read: 需 --idx <0-3>")
            ok, res = safe_call(self.api.byo_read_secret, idx)
            if ok and res:
                ok2, data = res
                if ok2:
                    print("Read and decrypt:")
                    print(to_hex(data))
                else:
                    print("❌ Read failed")

        elif sub == "del-secret":
            idx, args = pop_int_flag(args, ("--idx",), 0, 3, "index")
            if idx is None:
                raise ValueError("byo del-secret: 需 --idx <0-3>")
            ok, r = safe_call(self.api.byo_delete_secret, idx)
            print("✅ Deleted" if ok and r else "❌ Delete failed")

        elif sub == "pair-init":
            ok, res = safe_call(self.api.byo_pairing_init)
            if ok and res:
                ok2, pub = res
                if ok2:
                    print("Public key from Dongle for generating shared key")
                    print(to_hex(pub))
                else:
                    print("❌ Init failed")

        elif sub == "pair":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            peer, args = pop_flag(args, ("--peer",))
            if idx is None or peer is None:
                raise ValueError(
                    'byo pair: 需 --idx <0..7> --peer "<Hex64>"（整串十六進位請用雙引號）'
                )
            peer_b = ensure_hex_exact("PeerPubHex64", peer, 64)
            ok, r = safe_call(self.api.byo_pairing, idx, peer_b)
            print("✅ Pair OK" if ok and r else "❌ Pair failed")

        # === ECDSH ===

        elif sub in ("sign-status", "signkey-status"):
            ok, res = safe_call(self.api.byo_signkey_status)
            if ok and res:
                ok2, s = res
                if ok2:
                    bits = [(s >> i) & 1 for i in range(8)]
                    print(
                        "Status:",
                        ", ".join(f"{i}:{'✅' if bits[i] else '—'}" for i in range(8)),
                    )
                else:
                    print("❌ Read failed")
            else:
                print("❌ Read failed")

        elif sub == "sign-gen":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            if idx is None:
                raise ValueError("byo sig-gen : 需 --idx <0..7>")
            ok, r = safe_call(self.api.byo_gen_signkey, idx)
            print(
                "✅ Generate signing key OK"
                if ok and r
                else "❌ Generate signing key failed"
            )

        elif sub == "sign-del":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            if idx is None:
                raise ValueError("byo sig-del : 需 --idx <0..7>")
            ok, r = safe_call(self.api.byo_del_signkey, idx)
            print(
                "✅ Delete signing key OK"
                if ok and r
                else "❌ Delete signing key failed"
            )

        elif sub == "sign":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            if idx is None:
                raise ValueError("byo sign : 需 --idx <0..7>")
            msg, args = pop_flag(args, ("--msg", "--message"))
            if not msg:
                raise ValueError(
                    'byo sign: 需 --msg/--message "<Hex32>"（用空白分隔 32 bytes）'
                )
            ms32 = ensure_hex_exact("message", msg, 32)
            ok, res = safe_call(self.api.byo_sign_key, idx, ms32)
            if ok and res:
                ok2, sig = res
                if ok2 and len(sig) == 64:
                    print("Signature (64B):")
                    self._remember_hex("last_signature", sig)
                    print(to_hex(sig))
                else:
                    print("❌ Sign failed")
            else:
                print("❌ Sign failed")

        elif sub == "verify":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            if idx is None:
                raise ValueError("byo verify : 需 --idx <0..7>")
            msg, args = pop_flag(args, ("--msg", "--message"))
            sig, args = pop_flag(args, ("--sig", "--signature"))
            if not msg or not sig:
                raise ValueError(
                    'byo verify: 需 --msg/--message "<Hex32>" --sig/--signature "<Hex64>"（用空白分隔 bytes）'
                )
            ms32 = ensure_hex_exact("message", msg, 32)
            sg64 = ensure_hex_exact("signature", sig, 64)
            ok, res = safe_call(self.api.byo_verify, idx, ms32, sg64)
            if ok and res:
                ok2, verified = res
                if ok2 and verified:
                    print("✅ Verify PASS")
                else:
                    print("❌ Verify failed ,either key doesn't exist in the index or ")

        elif sub == "get-verify-key":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            if idx is None:
                raise ValueError("byo get-verify-key : 需 --idx <0..7>")
            ok, res = safe_call(self.api.byo_get_verify_key, idx)
            if ok and res:
                ok2, pub = res
                if ok2 and len(pub) == 64:
                    print("Verify Public Key (64B):")
                    print(to_hex(pub))
                else:
                    print("❌ Get verifying key failed")
            else:
                print("❌ Get verifying key failed")

        elif sub == "mldsa-status":
            ok, res = safe_call(self.api.byo_mldsa_key_status)
            if ok and res:
                ok2, bitmap = res
                if ok2:
                    print(
                        "ML-DSA slots:",
                        ", ".join(
                            f"{index}:{'Y' if bitmap & (1 << index) else '-'}"
                            for index in range(8)
                        ),
                    )
                else:
                    print("ML-DSA key-status read failed")
            else:
                print("ML-DSA key-status read failed")

        elif sub in ("mldsa-gen", "mldsa-del"):
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            if idx is None:
                raise ValueError(f"byo {sub} requires --idx <0..7>")
            operation = (
                self.api.byo_mldsa_generate_key
                if sub == "mldsa-gen"
                else self.api.byo_mldsa_delete_key
            )
            ok, result = safe_call(operation, idx)
            action = "generation" if sub == "mldsa-gen" else "deletion"
            print(
                f"ML-DSA-65 key {action} complete"
                if ok and result
                else f"ML-DSA-65 key {action} failed"
            )

        elif sub == "mldsa-sign":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            digest_text, args = pop_flag(args, ("--digest", "--msg"))
            digest_file, args = pop_flag(args, ("--digest-file",))
            out_text, args = pop_flag(args, ("--out", "-o"))
            force, args = pop_switch(args, "--force")
            if idx is None or not out_text or bool(digest_text) == bool(digest_file):
                raise ValueError(
                    "byo mldsa-sign requires --idx <0..7>, exactly one of "
                    "--digest <Hex32>/--digest-file <FILE>, and --out <FILE>"
                )
            digest = (
                ensure_hex_exact("digest", digest_text, 32)
                if digest_text is not None
                else read_exact_file(digest_file, 32, "digest")
            )
            out_path = Path(out_text)
            ensure_output_available(out_path, force)
            ok, res = safe_call(self.api.byo_mldsa_sign, idx, digest)
            if ok and res:
                ok2, signature = res
                if ok2 and len(signature) == MLDSA65_SIGNATURE_SIZE:
                    write_binary_output(out_path, signature, force)
                else:
                    print("ML-DSA-65 signing failed")
            else:
                print("ML-DSA-65 signing failed")

        elif sub == "mldsa-public":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            out_text, args = pop_flag(args, ("--out", "-o"))
            force, args = pop_switch(args, "--force")
            if idx is None or not out_text:
                raise ValueError(
                    "byo mldsa-public requires --idx <0..7> --out <FILE> [--force]"
                )
            out_path = Path(out_text)
            ensure_output_available(out_path, force)
            ok, res = safe_call(self.api.byo_mldsa_get_public_key, idx)
            if ok and res:
                ok2, public_key = res
                if ok2 and len(public_key) == MLDSA65_PUBLIC_KEY_SIZE:
                    write_binary_output(out_path, public_key, force)
                else:
                    print("ML-DSA-65 public-key export failed")
            else:
                print("ML-DSA-65 public-key export failed")

        elif sub == "mlkem-status":
            ok, res = safe_call(self.api.byo_mlkem_key_status)
            if ok and res:
                ok2, bitmap = res
                if ok2:
                    print(
                        "ML-KEM/AES slots:",
                        ", ".join(
                            f"{index}:{'Y' if bitmap & (1 << index) else '-'}"
                            for index in range(8)
                        ),
                    )
                else:
                    print("ML-KEM key-status read failed")
            else:
                print("ML-KEM key-status read failed")

        elif sub == "mlkem-encap":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            peer_text, args = pop_flag(args, ("--peer-public",))
            out_text, args = pop_flag(args, ("--out", "-o"))
            force, args = pop_switch(args, "--force")
            if idx is None or not peer_text or not out_text:
                raise ValueError(
                    "byo mlkem-encap requires --idx <0..7> --peer-public <FILE> "
                    "--out <FILE> [--force]"
                )
            peer_key = read_exact_file(
                peer_text, MLKEM768_PUBLIC_KEY_SIZE, "ML-KEM peer public key"
            )
            out_path = Path(out_text)
            ensure_output_available(out_path, force)
            ok, res = safe_call(self.api.byo_mlkem_encapsulate, idx, peer_key)
            if ok and res:
                ok2, ciphertext = res
                if ok2 and len(ciphertext) == MLKEM768_CIPHERTEXT_SIZE:
                    write_binary_output(out_path, ciphertext, force)
                else:
                    print("ML-KEM-768 encapsulation failed")
            else:
                print("ML-KEM-768 encapsulation failed")

        elif sub == "mlkem-del":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            if idx is None:
                raise ValueError("byo mlkem-del requires --idx <0..7>")
            ok, result = safe_call(self.api.byo_mlkem_delete_key, idx)
            print(
                "ML-KEM-derived AES key deleted"
                if ok and result
                else "ML-KEM-derived AES-key deletion failed"
            )

        elif sub == "mlkem-pair-init":
            out_text, args = pop_flag(args, ("--out", "-o"))
            force, args = pop_switch(args, "--force")
            if not out_text:
                raise ValueError(
                    "byo mlkem-pair-init requires --out <FILE> [--force]"
                )
            out_path = Path(out_text)
            ensure_output_available(out_path, force)
            ok, res = safe_call(self.api.byo_mlkem_pairing_init)
            if ok and res:
                ok2, public_key = res
                if ok2 and len(public_key) == MLKEM768_PUBLIC_KEY_SIZE:
                    write_binary_output(out_path, public_key, force)
                    print(
                        "Pairing state is live; run mlkem-pair-final in this "
                        "same activated session."
                    )
                else:
                    print("ML-KEM-768 pairing initialization failed")
            else:
                print("ML-KEM-768 pairing initialization failed")

        elif sub == "mlkem-pair-final":
            idx, args = pop_int_flag(args, ("--idx",), 0, 7, "index")
            ciphertext_text, args = pop_flag(args, ("--ciphertext",))
            if idx is None or not ciphertext_text:
                raise ValueError(
                    "byo mlkem-pair-final requires --idx <0..7> --ciphertext <FILE>"
                )
            ciphertext = read_exact_file(
                ciphertext_text, MLKEM768_CIPHERTEXT_SIZE, "ML-KEM ciphertext"
            )
            ok, result = safe_call(
                self.api.byo_mlkem_pairing_final, idx, ciphertext
            )
            print(
                "ML-KEM-768 pairing complete"
                if ok and result
                else "ML-KEM-768 pairing finalization failed"
            )

        else:
            print(self._usage_byo())
            raise ValueError("unsupported BYO subcommand; run 'byo --help'")

    # —— help
    def cmd_help(self, argv: List[str]):
        print("""Commands:
  # connect/basic info
  ports
  open [--force] [--no-lock] <PORT> [BAUD]
  raw <HEX...> 
  verbose on|off
  clear | cls
  help
  quit | exit

  # core
  info
  trng
  secure
  check-mode
  change-mode <MODE>  (akm / pm / otp / byo or full name)
  
              
  # Application control           
  pin-status
  set-pin <PIN>
  change-pin <OLD PIN> <NEW PIN>
  is-activated
  activate <PIN>
  deactivate
  reset-app/reset
  reset-all [--skip <MODE> ...]
              

  # API Key Manager 
  akm list
  akm add -t/--title  "<Title>" --key "<API Key>"
  akm get -t/--title  "<Title>"
  akm del -t/--title  "<Title>"

  # Password Manager 
  pm  list
  pm  add -t/--title  "<Title>" -n/--name "<Name>" --password/-p "<Password>"
  pm  get -t/--title  "<Title>" -n/--name "<Name>"
  pm  del -t/--title  "<Title>" -n/--name "<Name>"

  # OTP Manager 
  otp list
  otp get -t/--title  "<Title>" -n/--name "<Name>"
  otp add --len <6..8> --ts/--timestep <5..90> -t/--title "<Title>" -n/--name "<Name>" --secret "AA BB ..."
  otp del -t/--title  "<Title>" -n/--name "<Name>"

  # BYO App
  byo status
  byo gen --idx <0..7> --pub "<Hex(64)>"
  byo del --idx <0..7>
  byo set-iv --iv "<Hex16>"
  byo enc --idx <0..7> --pt/--plaintext "<Hex(32)>"
  byo dec --idx <0..7> --ct/--ciphertext "<Hex(32)>"
  byo get-key --seed "< <=ASCII(32) >"
  byo edge-enc --pt/--plaintext "<Hex(32)>"
  byo edge-dec --ct/--ciphertext "<Hex(32)>"
  byo secret-status 
  byo save --idx <0-3> --data "< <=Hex(250) >"
  byo read --idx <0-3>
  byo del-secret --idx <0-3>
  byo pair-init
  byo pair --idx <0..7> --peer "<Hex(64)>"
  byo sign-status
  byo sign-gen --idx <0..7>
  byo sign-del --idx <0..7>
  byo sign --idx <0..7> --msg/--message "<Hex(32)>"
  byo verify --idx <0..7> --msg/--message "<Hex(32)>" --sig/--signature "<Hex(64)>"
  byo get-verify-key --idx <0..7>

MODE name：'API Key Manager', 'Password Manager', 'OTP Manager', 'BYO App'
or ：akm / pm / otp / byo
""")

    def run_line(self, line: str) -> bool:
        if line is None or not line.strip():
            return True
        if line.lower() in ("quit", "exit"):
            return False

        # input error
        try:
            parts = shlex.split(line)
        except ValueError as e:
            print(
                f"✱ Parse error: {e}. 可能是引號不完整或跳脫字元錯誤；若參數含空白，請用成對的雙引號包住。"
            )
            return True

        if not parts:
            return True

        cmd, args = parts[0].lower(), parts[1:]

        # Command Table
        table = {
            "ports": self.cmd_ports,
            "open": self.cmd_open,
            "trng": self.cmd_trng,
            "info": self.cmd_info,
            "clear": self.cmd_clear,
            "cls": self.cmd_clear,
            "deactivate": self.cmd_deactivate,
            "check-mode": self.cmd_check_mode,
            "is-activated": self.cmd_is_activated,
            "checkmode": self.cmd_check_mode,
            "change-mode": self.cmd_change_mode,
            "changemode": self.cmd_change_mode,
            "mode": self.cmd_change_mode,
            "pin-status": self.cmd_pin_status,
            "activate": self.cmd_activate,
            "set-pin": self.cmd_set_pin,
            "changepin": self.cmd_change_pin,
            "change-pin": self.cmd_change_pin,
            "reset-app": self.cmd_reset_app,
            "reset": self.cmd_reset_app,
            "reset-all": self.cmd_reset_all,
            "verbose": self.cmd_verbose,
            "secure": self.cmd_secure,
            "raw": self.cmd_raw,
            "akm": self.cmd_akm,
            "pm": self.cmd_pm,
            "otp": self.cmd_otp,
            "byo": self.cmd_byo,
            "help": self.cmd_help,
            "?": self.cmd_help,
        }
        fn = table.get(cmd)
        if not fn:
            print("Unknown command. Type: help")
            return True
        try:
            fn(args)
        except ValueError as ve:
            print("✱", ve)
        return True

    def run_script(self, path: str) -> bool:
        try:
            lines = Path(path).read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            print(f"✱ Unable to read command file '{path}': {exc}")
            return False

        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                expanded = self._expand_placeholders(line)
            except ValueError as exc:
                print("✱", exc)
                return False
            print(f">>> {expanded}")
            if not self.run_line(expanded):
                return True
        return True


# —— 全域清理：確保離開前一定斷線 + 釋放鎖 —— #
_CLEANUP_DONE = threading.Event()


def _cleanup(api: Optional[SaseApi], shell: Optional["SaseShell"]):
    if _CLEANUP_DONE.is_set():
        return
    _CLEANUP_DONE.set()
    # 先斷線
    with contextlib.suppress(Exception):
        if api:
            api.disconnect_port()
    # 再釋放跨程序鎖
    with contextlib.suppress(Exception):
        if shell and shell._port_lock:
            shell._port_lock.release()
            shell._port_lock = None


def _install_clean_exit(api: SaseApi, shell: "SaseShell"):
    # 正常結束 / sys.exit / 未處理例外
    atexit.register(lambda: _cleanup(api, shell))

    # 訊號：SIGHUP / SIGTERM
    def _sig_handler(signum, frame):
        _cleanup(api, shell)
        sys.exit(0)

    for sig_name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            with contextlib.suppress(Exception):
                signal.signal(sig, _sig_handler)

    if sys.platform.startswith("win"):
        with contextlib.suppress(Exception):
            import win32api  # type: ignore

            def _win_handler(ctrl_type):
                _cleanup(api, shell)
                return False  # 繼續讓系統關閉

            win32api.SetConsoleCtrlHandler(_win_handler, True)

    old_hook = sys.excepthook

    def _excepthook(exc_type, exc, tb):
        try:
            _cleanup(api, shell)
        finally:
            old_hook(exc_type, exc, tb)

    sys.excepthook = _excepthook


# ───────────── main ─────────────
def main():
    ap = argparse.ArgumentParser(
        description="SASe Typed CLI — type commands like: 'change-mode pm', 'activate 1234', 'pm --help'"
    )
    ap.add_argument("--port", help="Serial port (e.g. COM7, /dev/ttyUSB0)")
    ap.add_argument("--baud", type=int, default=921600)
    ap.add_argument("--timeout", type=float, default=0.5)
    ap.add_argument(
        "-v", "--verbose", action="store_true", help="Print framed packets (PKT IN/OUT)"
    )
    ap.add_argument("--cmd", help="Run a single command then exit (quote the command)")
    ap.add_argument("--cmd-file", help="Run commands from a file in one persistent session")
    ap.add_argument(
        "--no-auto",
        action="store_true",
        help="Do not auto-open any serial port on startup",
    )
    args = ap.parse_args()

    if args.cmd and args.cmd_file:
        ap.error("use either --cmd or --cmd-file, not both")

    api = SaseApi()
    shell = SaseShell(api, verbose=args.verbose)
    _install_clean_exit(api, shell)

    def should_auto_open() -> bool:
        if args.no_auto:
            return False
        if os.getenv("SASECLI_NO_AUTO") == "1":
            return False
        try:
            return sys.stdin.isatty()
        except Exception:
            return False

    def _connect_now(port: str) -> bool:
        start_lock = PortLock(port)
        # 一律強制搶鎖（清除殘留鎖檔）
        if not start_lock.acquire(force=True, disable=False):
            print(f"⚠ Port {port} appears to be in use by another process.")
            return False
        shell._port_lock = start_lock

        ok, _ = safe_call(
            api.connect_port, port, baudrate=args.baud, timeout=args.timeout
        )
        if not ok:
            if start_lock:
                start_lock.release()
            return False
        if args.cmd is None:
            print(f"🔌 Connected to {port}")
        return True

    did_connect = False
    if args.port:
        did_connect = _connect_now(args.port)
    elif should_auto_open():
        lst = ports_list()
        if lst:
            port = lst[0][0]
            print(f"(auto) using port {port}")
            did_connect = _connect_now(port)
        else:
            print("(no ports) — type 'ports' to list, then 'open <PORT> [BAUD]'")
    else:
        print("(no auto-open) type 'ports' to list, then 'open <PORT> [BAUD]'")

    try:
        if args.cmd:
            shell.run_line(args.cmd)
            return
        if args.cmd_file:
            if not shell.run_script(args.cmd_file):
                raise SystemExit(1)
            return
        # REPL
        shell.cmd_help([])
        while True:
            try:
                line = ask("> ")  # 這裡 Ctrl+D 會丟 EOFError
            except EOFError:
                print()  # 美觀換行
                break
            except KeyboardInterrupt:
                # Ctrl+C 在輸入行：取消當次輸入，不退出；清緩衝避免殘包
                print("^C (cancelled)")
                shell._try_flush_serial()
                continue

            try:
                if not shell.run_line(line):
                    break
            except KeyboardInterrupt:
                # Ctrl+C 在命令執行過程：取消本次、不退出；清緩衝
                print("^C (cancelled)")
                shell._try_flush_serial()
                continue
    finally:
        _cleanup(api, shell)


if __name__ == "__main__":
    main()
