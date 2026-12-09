import argparse
import getpass
import json
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from .builder import build, issue_license
from .crypto import canonical, digest
from .device import SimulatedDevice
from .serial_device import AnkhorDevice, Transport, parse_info


def read_json(path):
    if Path(path).stat().st_size > 24 * 1024 * 1024:
        raise ValueError("Input record too large")
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_new(path, data):
    with Path(path).open("xb") as stream:
        stream.write(data)


def private_key(path):
    return ed25519.Ed25519PrivateKey.from_private_bytes(Path(path).read_bytes())


def device_arguments(parser):
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--port")
    group.add_argument("--simulator", type=Path)
    parser.add_argument("--allow-simulator", action="store_true")
    parser.add_argument("--slot", type=int, default=0)
    parser.add_argument("--pin-file", type=Path, help="For unattended lab use; root can read this file")


def get_device(args):
    if args.simulator:
        if not args.allow_simulator:
            raise ValueError("Add --allow-simulator for insecure software-only testing")
        return SimulatedDevice(args.simulator)
    pin = args.pin_file.read_bytes().rstrip(b"\r\n") if args.pin_file else getpass.getpass("Ankhor BYO PIN (one attempt): ").encode()
    return AnkhorDevice.connect(args.port, pin, args.slot)


def close_device(device):
    if hasattr(device, "close"):
        device.close()


def builder_main():
    parser = argparse.ArgumentParser(description="Ankhor encrypted delivery proof of concept")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init-vendor")
    init.add_argument("--directory", type=Path, required=True)
    init.add_argument("--demo", action="store_true", help="Generate a local test issuer with a production warning")
    customer = sub.add_parser('demo-release', help='Manufacturer step. Bind a customer release to the connected key')
    customer.add_argument('--port', required=True)
    customer.add_argument('--slot', type=int, default=0)
    customer.add_argument('--payload', type=Path, required=True)
    customer.add_argument('--vendor-directory', type=Path, required=True)
    customer.add_argument('--output', type=Path, required=True)
    customer.add_argument('--release', default='licensed-demo-0.1')
    customer.add_argument('--deployment', required=True)
    customer.add_argument('--hours', type=int, default=24)
    sim = sub.add_parser("init-simulator")
    sim.add_argument("--file", type=Path, required=True)
    provision = sub.add_parser("provision-signing-slot", help="Create ONE unused signing slot on an already PIN-provisioned key")
    provision.add_argument("--port", required=True)
    provision.add_argument("--slot", type=int, required=True)
    package = sub.add_parser("build")
    device_arguments(package)
    package.add_argument("--payload", type=Path, required=True)
    package.add_argument("--vendor-key", type=Path, required=True)
    package.add_argument("--output", type=Path, required=True)
    package.add_argument("--release", required=True)
    package.add_argument("--deployment", required=True)
    lic = sub.add_parser("license")
    lic.add_argument("--bundle", type=Path, required=True)
    lic.add_argument("--vendor-key", type=Path, required=True)
    lic.add_argument("--output", type=Path, required=True)
    lic.add_argument("--hours", type=int, default=24)
    args = parser.parse_args()
    if args.command == 'demo-release':
        from .manufacturer import DEMO_WARNING, demo_issuer, customer_release
        print(DEMO_WARNING)
        if args.output.exists(): parser.error('Use a new output directory for each release')
        if args.hours <= 0 or args.payload.stat().st_size > 16 * 1024 * 1024:
            parser.error('Use positive license hours and a payload no larger than 16 MiB')
        issuer = demo_issuer(args.vendor_directory)
        print('The selected empty signing slot will be provisioned. An occupied slot will be preserved.')
        device = AnkhorDevice.connect(args.port, getpass.getpass('Existing BYO PIN (one attempt, no default): ').encode(),
                                      args.slot, create_if_missing=True)
        try:
            report = customer_release(args.payload.read_bytes(), device, issuer, args.output,
                                      release=args.release, deployment=args.deployment, hours=args.hours)
            print(json.dumps(report, indent=2))
            print('Customer delivery context:', args.output)
        finally:
            device.close()
    elif args.command == "init-vendor" and args.demo:
        from .manufacturer import DEMO_WARNING, demo_issuer
        demo_issuer(args.directory)
        print(DEMO_WARNING)
        print('Local demo issuer ready. Never distribute vendor.key.')
    elif args.command == "init-vendor":
        args.directory.mkdir(parents=True, exist_ok=False)
        key = ed25519.Ed25519PrivateKey.generate()
        write_new(args.directory / "vendor.key", key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        write_new(args.directory / "vendor.pub", key.public_key().public_bytes_raw())
        print("Created vendor identity. Keep vendor.key on the trusted packaging machine.")
    elif args.command == "init-simulator":
        SimulatedDevice.create(args.file)
        print("Created INSECURE SOFTWARE simulator. It provides no hardware protection.")
    elif args.command == "provision-signing-slot":
        device = AnkhorDevice.connect(args.port, getpass.getpass("Existing BYO PIN (one attempt): ").encode(), args.slot, initialize_slot=True)
        try:
            print("Signing identity SHA-256:", digest(device.public_key()).hex())
        finally:
            device.close()
    elif args.command == "build":
        if args.payload.stat().st_size > 16 * 1024 * 1024:
            raise ValueError("Payload exceeds 16 MiB")
        device = get_device(args)
        try:
            bundle = build(args.payload.read_bytes(), device, private_key(args.vendor_key), release=args.release, deployment=args.deployment)
            write_new(args.output, canonical(bundle))
            print("Created encrypted release. Confidential execution: NO.")
        finally:
            close_device(device)
    else:
        now = int(time.time())
        record = issue_license(read_json(args.bundle), private_key(args.vendor_key), not_before=now, expires_at=now + args.hours * 3600)
        write_new(args.output, canonical(record))
        print("Created signed entitlement. Host-clock expiry is not rollback resistant.")


def agent_main():
    import uvicorn
    from .agent import Agent, create_app
    p = argparse.ArgumentParser(description="Host-side Ankhor agent; no root confidentiality")
    device_arguments(p)
    p.add_argument("--bundle", required=True)
    p.add_argument("--license", required=True)
    p.add_argument("--vendor-public-key", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--listen-port", type=int, default=8091)
    args = p.parse_args()
    device = get_device(args)
    try:
        agent = Agent(device, Path(args.vendor_public_key).read_bytes(), read_json(args.bundle), read_json(args.license), allow_simulator=args.allow_simulator)
        app = create_app(agent, Path(args.token_file).read_text().strip())
        uvicorn.run(app, host=args.host, port=args.listen_port, access_log=False)
    finally:
        close_device(device)


def gateway_main():
    import uvicorn
    from .gateway import Gateway, create_app
    p = argparse.ArgumentParser(description="Standard WebAuthn gateway, single-admin POC")
    p.add_argument("--database", required=True)
    p.add_argument("--rp-id", default="localhost")
    p.add_argument("--origin", default="http://localhost:8080")
    p.add_argument("--enrollment-token-file", required=True)
    p.add_argument("--upstream", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--listen-port", type=int, default=8080)
    p.add_argument("--hardware-url")
    p.add_argument("--hardware-token-file")
    p.add_argument("--enable-demo-reset", action="store_true")
    p.add_argument("--hardware-directory")
    args = p.parse_args()
    from .hardware import RemoteHardware
    hardware=RemoteHardware(args.hardware_url,Path(args.hardware_token_file).read_text().strip()) if args.hardware_url else None
    gateway = Gateway(args.database, rp_id=args.rp_id, origin=args.origin, enrollment_token=Path(args.enrollment_token_file).read_text().strip(), upstream=args.upstream,hardware=hardware,enable_demo_reset=args.enable_demo_reset,hardware_directory=args.hardware_directory)
    try:
        uvicorn.run(create_app(gateway), host=args.host, port=args.listen_port, access_log=False)
    finally:
        gateway.db.close()


def inspect_main():
    from serial.tools.list_ports import comports
    p = argparse.ArgumentParser(description="List ports or read GET_INFO only; no provisioning")
    p.add_argument("--port")
    args = p.parse_args()
    if args.port:
        t = Transport(args.port)
        try:
            print(json.dumps(parse_info(t.rpc(0x00)), indent=2))
        finally:
            t.close()
    else:
        print(json.dumps([{"port": p.device, "vid": p.vid, "pid": p.pid} for p in comports() if p.vid == 0x38AE], indent=2))


def cdc_main():
    from .hardware import HardwareController, LicensedHardwareController, RemoteHardware, create_hardware_app
    import uvicorn
    p=argparse.ArgumentParser(description="Ankhor key1 USB CDC CLI; TRNG is command 0x01 with no software fallback")
    sub=p.add_subparsers(dest="command",required=True)
    trng=sub.add_parser("trng")
    trng.add_argument("--port")
    trng.add_argument("--service-url")
    trng.add_argument("--access-token-file")
    trng.add_argument("--output",required=True)
    serve=sub.add_parser("serve")
    serve.add_argument("--port",required=True)
    serve.add_argument("--directory",required=True)
    serve.add_argument("--payload")
    serve.add_argument("--vendor-key")
    serve.add_argument('--release-directory', help='Customer mode. Load a manufacturer release with only its public key')
    serve.add_argument("--slot",type=int,default=0)
    serve.add_argument("--access-token-file",required=True)
    serve.add_argument("--host",default="127.0.0.1")
    serve.add_argument("--listen-port",type=int,default=8093)
    args=p.parse_args()
    if args.command=="trng":
        if args.service_url:
            token=RemoteHardware(args.service_url,Path(args.access_token_file).read_text().strip()).trng_token()
        else:
            if not args.port: p.error("--port or --service-url is required")
            controller=HardwareController(args.port,".",".",".")
            try: token=controller.trng_token()
            finally: controller.close()
        write_new(args.output,token.encode())
        print("Saved a 256-bit Ankhor USB CDC TRNG enrollment token (43 URL-safe characters).")
    else:
        if args.release_directory:
            if args.payload or args.vendor_key: p.error('Customer mode does not accept plaintext or private issuer keys')
            controller=LicensedHardwareController(args.port,args.directory,args.release_directory)
        else:
            if not args.payload or not args.vendor_key: p.error('Use --release-directory for the customer demo')
            controller=HardwareController(args.port,args.directory,args.payload,args.vendor_key,args.slot)
        try: uvicorn.run(create_hardware_app(controller,Path(args.access_token_file).read_text().strip()),host=args.host,port=args.listen_port,access_log=False)
        finally: controller.close()
