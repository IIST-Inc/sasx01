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

import math
import os
import threading
import time
import traceback
from dataclasses import dataclass
from enum import Enum, auto
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from swsec_qtlike.interface.swsecserial import SWSecSerial
from swsec_qtlike.qtlike import Signal


SESSION_CURVE = ec.SECP256R1()
SESSION_KEY_SIZE = 32
SESSION_PUBLIC_KEY_SIZE = SESSION_KEY_SIZE * 2


def encode_public_key(public_key: ec.EllipticCurvePublicKey) -> bytes:
    public_numbers = public_key.public_numbers()
    return public_numbers.x.to_bytes(SESSION_KEY_SIZE, byteorder='big') + public_numbers.y.to_bytes(SESSION_KEY_SIZE, byteorder='big')


def decode_public_key(raw_key: bytes) -> ec.EllipticCurvePublicKey:
    if len(raw_key) != SESSION_PUBLIC_KEY_SIZE:
        raise ValueError(f'Unexpected session public key length: {len(raw_key)}')
    return ec.EllipticCurvePublicKey.from_encoded_point(SESSION_CURVE, b'\x04' + raw_key)


class PktStatus(Enum):
    DATA = auto()
    ERROR = auto()
    TIMEOUT = auto()
    PKT_OUT = auto()
    PKT_IN = auto()
    PKT_IN_ACK = auto()
    PKT_IN_NACK = auto()


class AckStatus(Enum):
    NONE = auto()
    ACK = auto()
    NACK = auto()
    TIMEOUT = auto()


@dataclass(frozen=True)
class Pkt:
    ACK_PKT = b'\x00\x00\xff\x00\xff\x00'
    NACK_PKT = b'\x00\x00\xff\xff\x00\x00'
    PKT_HDR = b'\x00\x00\xff'
    ACK_SZ = 6
    HDR_SZ = 3
    IV_SZ = 16
    LEN_IDX = 3
    LCS_IDX = 4
    TFI_IDX = 5
    DAT_IDX = 6
    DCS_OFS = 5
    FIX_LEN = 7
    SC_FIX_LEN = 24
    DAT_MAX_LEN = 254
    SEQDAT_MAX_LEN = 253

    @dataclass(frozen=True)
    class Data:
        TFI_IDX = 0
        RSP_IDX = 1
        SEQNUM_IDX = 2
        SEQDAT_IDX = 3
        SEQFLG = 0x80
        RSP_MSK = 0x7F

    @dataclass(frozen=True)
    class SeqData:
        TFI_IDX = 0
        PKT_IDX = 1
        SEQDAT_IDX = 2

    @dataclass(frozen=True)
    class DevTfi:
        DAT = 0xD5
        SEQDAT = 0xD7
        ERR = 0x7F
        VALID = (DAT, SEQDAT, ERR)

    @dataclass(frozen=True)
    class Session:
        CMD = 0x02
        RSP_LEN = 67
        PK_OFS = 2


class Transceiver:
    # Windows can take more than 0.5 seconds to finish opening a newly
    # enumerated USB CDC interface, especially immediately after flashing.
    INTERFACE_START_TIMEOUT = 5.0
    ACK_TIMEOUT = 0.5

    def __init__(self, interface: type[SWSecSerial], *configs: Any, **kwconfigs: Any) -> None:
        self.data_to_host = Signal()
        self.status = Signal()
        self._running: bool = False  # running
        self._seq_idx: int = 0  # sequential packet index
        self._seq_num: int = 0  # sequential packet number
        self._dfd: bytes = b''  # data from device
        self._dfh: list[tuple[bytes, int]] = []  # data and expected response length
        self._bth: bytes = b''  # buffer to host
        self._expected_response_len: int = 0
        self._ack: AckStatus = AckStatus.NONE  # acknowledge
        self._intf_rdy: bool = False  # interface ready
        self._priv_key: ec.EllipticCurvePrivateKey = ec.generate_private_key(SESSION_CURVE)  # private key
        self._pub_key: bytes = encode_public_key(self._priv_key.public_key())  # public key
        self._ses_key: bytes = b''  # session key
        self._verb: bool = False  # verbose
        self._run: Optional[threading.Thread] = None
        self._tx_lock = threading.Lock()  # protect _dfh
        self._rx_lock = threading.Lock()  # protect _dfd, _ack
        self._intf: Optional[SWSecSerial] = None
        if interface is SWSecSerial:
            self._intf = interface(*configs, **kwconfigs)
            self._intf.status.connect(self.on_interface_status_updated)
            self._intf.dev_rsp.connect(self.send_to_host)
        else:
            print(f'Interface {interface} is not supported')

    def start(self) -> None:
        if self._run and self._run.is_alive():
            return
        self._run = threading.Thread(target=self.run, name='transceiver')
        self._run.start()
        pass

    def run(self) -> None:
        try:
            if self._intf:
                self._intf.start()
                start = time.time()
                while time.time() - start < self.INTERFACE_START_TIMEOUT:
                    if self._intf_rdy:
                        break
                    time.sleep(0.001)
                else:
                    raise TimeoutError('Interface start error')
            self._running = True
            self.status.emit(True)
            while self._running:
                if not self._intf_rdy:
                    break
                with self._tx_lock:
                    if self._dfh:
                        payload, expected_response_len = self._dfh.pop(0)
                    else:
                        payload = None
                        expected_response_len = 0

                if self._intf and self._intf_rdy and payload:
                    self._expected_response_len = expected_response_len
                    packets = self.wrap_packet(payload)
                    pkt_idx = 0
                    while pkt_idx < len(packets):
                        self._intf.send_to_dev(packets[pkt_idx])
                        if self._verb:
                            self.data_to_host.emit(PktStatus.PKT_OUT, packets[pkt_idx])
                        self.wait_for_ack()
                        if self._ack == AckStatus.ACK:
                            self._ack = AckStatus.NONE
                            pkt_idx += 1
                        elif self._ack == AckStatus.NACK:
                            self._ack = AckStatus.NONE
                            continue
                        elif self._ack == AckStatus.TIMEOUT:
                            self.data_to_host.emit(PktStatus.TIMEOUT, b'')
                            self._ack = AckStatus.NONE
                            break
                else:
                    self.handle_raw_response()
                    time.sleep(0.0005)
        except Exception:
            traceback.print_exc()
        finally:
            if self._intf:
                self._intf.close()
            self.status.emit(False)

    def stop(self) -> None:
        self._running = False

    def close(self) -> None:
        self.stop()
        if self._run and self._run.is_alive():
            self._run.join(timeout=2.0)
        if self._intf:
            self._intf.close()

    def on_interface_status_updated(self, status: bool) -> None:
        self._intf_rdy = status

    def send_to_dev(self, data: bytes, expected_response_len: int = 0) -> None:
        if expected_response_len < 0:
            raise ValueError('Expected response length cannot be negative')
        with self._tx_lock:
            self._dfh.append((data, expected_response_len))

    def send_to_host(self, data: bytes) -> None:
        with self._rx_lock:
            self._dfd += data

    def set_verbose(self, enabled: bool) -> None:
        self._verb = enabled

    def handle_raw_response(self) -> None:
        with self._rx_lock:
            if len(self._dfd) < Pkt.ACK_SZ:
                return
            if (self._dfd[: Pkt.ACK_SZ]) == Pkt.ACK_PKT:
                self._ack = AckStatus.ACK
                if self._verb:
                    self.data_to_host.emit(PktStatus.PKT_IN_ACK, self._dfd[: Pkt.ACK_SZ])
                self.trim_leading(Pkt.ACK_SZ)
                return
            if (self._dfd[: Pkt.ACK_SZ]) == Pkt.NACK_PKT:
                self._ack = AckStatus.NACK
                if self._verb:
                    self.data_to_host.emit(PktStatus.PKT_IN_NACK, self._dfd[: Pkt.ACK_SZ])
                self.trim_leading(Pkt.ACK_SZ)
                return
            if (self._dfd[: Pkt.HDR_SZ]) == Pkt.PKT_HDR:
                if not self.check_sum_valid(self._dfd[Pkt.LEN_IDX : Pkt.LCS_IDX + 1]):  # packet len validation check
                    self.trim_leading(Pkt.HDR_SZ)
                    return
                data_len = self._dfd[Pkt.LEN_IDX]
                dcs_idx = Pkt.DCS_OFS + data_len
                pkt_len = Pkt.FIX_LEN + data_len if self._dfd[Pkt.TFI_IDX] == Pkt.DevTfi.ERR or not self._ses_key else Pkt.SC_FIX_LEN + data_len
                if len(self._dfd) < pkt_len:  # packet len check
                    return
                if (
                    self._dfd[pkt_len - 1] != 0x00  # Postamble
                    or self._dfd[Pkt.TFI_IDX] not in Pkt.DevTfi.VALID  # TFI
                    or not self.check_sum_valid(self._dfd[Pkt.TFI_IDX : dcs_idx + 1])
                ):  # packet validation check
                    self.trim_leading(Pkt.HDR_SZ)
                    return
                if self._verb:
                    self.data_to_host.emit(PktStatus.PKT_IN, self._dfd[:pkt_len])
                data = self._dfd[Pkt.TFI_IDX : dcs_idx]
                if self._ses_key and self._dfd[Pkt.TFI_IDX] != Pkt.DevTfi.ERR:
                    iv_idx = dcs_idx + 1
                    ivcs_idx = iv_idx + Pkt.IV_SZ
                    if not self.check_sum_valid(self._dfd[iv_idx : ivcs_idx + 1]):
                        self.trim_leading(pkt_len)
                        return
                    iv = self._dfd[iv_idx:ivcs_idx]
                    cipher = Cipher(algorithms.AES(self._ses_key), modes.CTR(iv))
                    decryptor = cipher.decryptor()
                    if data[Pkt.Data.TFI_IDX] == Pkt.DevTfi.DAT:
                        pt = decryptor.update(data[Pkt.Data.RSP_IDX :]) + decryptor.finalize()
                        data = data[Pkt.Data.TFI_IDX : Pkt.Data.TFI_IDX + 1] + pt
                    elif data[Pkt.Data.TFI_IDX] == Pkt.DevTfi.SEQDAT:
                        pt = decryptor.update(data[Pkt.Data.RSP_IDX + 1 :]) + decryptor.finalize()
                        data = data[Pkt.Data.TFI_IDX : Pkt.Data.RSP_IDX + 1] + pt
                if data[Pkt.Data.TFI_IDX] == Pkt.DevTfi.DAT:  # seq start
                    if data[Pkt.Data.RSP_IDX] & Pkt.Data.SEQFLG:
                        self._seq_num = data[Pkt.Data.SEQNUM_IDX]
                        self._seq_idx = 0
                        self._bth = bytes([data[Pkt.Data.RSP_IDX] & Pkt.Data.RSP_MSK])
                        self._bth += data[Pkt.Data.SEQDAT_IDX :]
                    elif (
                        self._expected_response_len > len(data) - Pkt.Data.RSP_IDX
                        and len(data) > Pkt.Data.RSP_IDX + 1
                        and data[Pkt.Data.RSP_IDX + 1] == 0
                    ):
                        self._seq_idx = 0
                        self._seq_num = math.ceil(
                            (
                                self._expected_response_len
                                - (len(data) - Pkt.Data.RSP_IDX)
                            )
                            / Pkt.SEQDAT_MAX_LEN
                        )
                        self._bth = data[Pkt.Data.RSP_IDX :]
                    else:  # single data
                        # set session key
                        if not self._ses_key and data[Pkt.Data.RSP_IDX] == Pkt.Session.CMD and data_len == Pkt.Session.RSP_LEN:
                            rpk = decode_public_key(data[Pkt.Data.RSP_IDX + Pkt.Session.PK_OFS :])
                            self._ses_key = self._priv_key.exchange(ec.ECDH(), rpk)
                            data = data[: Pkt.Data.RSP_IDX + Pkt.Session.PK_OFS]
                        self.data_to_host.emit(PktStatus.DATA, data[Pkt.Data.RSP_IDX :])
                        self._expected_response_len = 0
                elif data[Pkt.Data.TFI_IDX] == Pkt.DevTfi.SEQDAT:  # seq
                    if data[Pkt.SeqData.PKT_IDX] == self._seq_idx:
                        self._bth += data[Pkt.SeqData.SEQDAT_IDX :]
                        self._seq_idx += 1
                        if self._seq_idx == self._seq_num:  # seq end
                            self.data_to_host.emit(PktStatus.DATA, self._bth)
                            self._seq_num = 0
                            self._bth = b''
                            self._expected_response_len = 0
                else:
                    self.data_to_host.emit(PktStatus.ERROR, data[Pkt.Data.RSP_IDX :])
                self.trim_leading(pkt_len)
            else:
                self.trim_leading()

    def check_sum_valid(self, data: bytes) -> bool:
        return sum(data) % 0x100 == 0

    def trim_leading(self, num: int = 0) -> None:
        if num:
            self._dfd = self._dfd[num:]
            return
        if len(self._dfd) < Pkt.HDR_SZ:
            return
        idx = self._dfd.find(Pkt.PKT_HDR)
        if idx == -1:  # no packet
            self._dfd = self._dfd[-(Pkt.HDR_SZ - 1) :]
        else:  # next possible packet
            self._dfd = self._dfd[idx:]

    def wait_for_ack(self) -> None:
        start = time.time()
        while time.time() - start < self.ACK_TIMEOUT:
            self.handle_raw_response()
            with self._rx_lock:
                if self._ack == AckStatus.ACK or self._ack == AckStatus.NACK:
                    return
            time.sleep(0.0005)
        with self._rx_lock:
            self._ack = AckStatus.TIMEOUT

    def gen_data_packet(self, data: bytes | bytearray, seq: bool = False, seq_idx: int = 0, key: bytes = b'') -> bytes:
        data = list(data)
        if seq:
            tfi = 0xD6
            ret = bytes(
                [0x00, 0x00, 0xFF, len(data) + 2, 0xFF - len(data) - 1, tfi]
                + [seq_idx]
                + data
                + [(0x100 - ((tfi + seq_idx + sum(data)) & 0xFF)) & 0xFF, 0x00]
            )
            if self._ses_key:
                iv = os.urandom(16)
                cipher = Cipher(algorithms.AES(self._ses_key), modes.CTR(iv))
                encryptor = cipher.encryptor()
                pt = ret[7:-2]
                ct = encryptor.update(pt) + encryptor.finalize()
                ret = (
                    ret[:7] + ct + bytes([(0x100 - (tfi + seq_idx + sum(ct)) % 0x100) & 0xFF]) + iv + bytes([(0x100 - sum(iv) % 0x100) & 0xFF, 0x00])
                )
        else:
            tfi = 0xD4
            ret = bytes([0x00, 0x00, 0xFF, len(data) + 1, 0xFF - len(data), tfi] + data + [(0x100 - ((tfi + sum(data)) & 0xFF)) & 0xFF, 0x00])
            if self._ses_key:
                iv = os.urandom(16)
                cipher = Cipher(algorithms.AES(self._ses_key), modes.CTR(iv))
                encryptor = cipher.encryptor()
                pt = ret[6:-2]
                ct = encryptor.update(pt) + encryptor.finalize()
                ret = ret[:6] + ct + bytes([(0x100 - (tfi + sum(ct)) % 0x100) & 0xFF]) + iv + bytes([(0x100 - sum(iv) % 0x100) & 0xFF, 0x00])

        return ret

    def wrap_packet(self, data: bytes) -> list[bytes]:
        max_payload = (Pkt.DAT_MAX_LEN - 1) + (0xFF * Pkt.SEQDAT_MAX_LEN)
        if not data or len(data) > max_payload:
            raise ValueError(f'Payload length must be 1..{max_payload} bytes')
        if len(data) <= Pkt.DAT_MAX_LEN:
            if not self._ses_key and data == bytes([Pkt.Session.CMD]):
                data = data + self._pub_key
            return [self.gen_data_packet(data)]
        arr = bytearray(data)
        spkt_num = math.ceil((len(data) + 1 - Pkt.DAT_MAX_LEN) / Pkt.SEQDAT_MAX_LEN)
        if not 1 <= spkt_num <= 0xFF:
            raise ValueError('Too many request continuation packets')
        arr.insert(1, spkt_num)
        arr[0] |= Pkt.Data.SEQFLG
        data = bytes(arr)

        ret = [self.gen_data_packet(data[: Pkt.DAT_MAX_LEN])]
        data = data[Pkt.DAT_MAX_LEN :]
        seq_idx = 0
        while len(data) > 0:
            if len(data) > Pkt.SEQDAT_MAX_LEN:
                ret.append(self.gen_data_packet(data[: Pkt.SEQDAT_MAX_LEN], seq=True, seq_idx=seq_idx))
                seq_idx = seq_idx + 1
                data = data[Pkt.SEQDAT_MAX_LEN :]
            else:
                ret.append(self.gen_data_packet(data, seq=True, seq_idx=seq_idx))
                break

        return ret
