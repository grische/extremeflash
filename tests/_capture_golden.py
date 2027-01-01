"""One-shot script that captures golden byte sequences from `boot_via_tftp` for each
supported model.

`tests/test_boot_via_tftp.py` compares the current code with these fixtures. Run the
script again only if the sequence is meant to change. Without such a change a re-run
produces identical files.

Run from repo root with `poetry run python -m tests._capture_golden`. Writes one
fixture file per supported model into `tests/fixtures/boot_via_tftp_<model>.bytes`.
The leading underscore keeps pytest from auto-collecting the file.

AP3715 has no fixture. Its sequence is written out in `tests/test_boot_via_tftp.py`.
"""

import ipaddress
import threading
import time
from pathlib import Path
from unittest.mock import patch

from extremeflash.flash_steps import boot_via_tftp
from extremeflash.models import SUPPORTED_MODELS, ApModel

from .fakes import FakeSerial


def capture_for_model(model: ApModel) -> bytes:
    # boot_via_tftp issues several `write_to_serial` calls before the TFTP-watch
    # loop, each of which calls `ser.readline()` to log the device's echo. Those
    # readlines consume from the same scripted queue, so we provide a generous
    # supply of placeholder lines and place the "Bytes transferred" marker after
    # the 5 setenv/tftpboot writes that precede the wait loop.
    fake = FakeSerial(timeout=0.01)
    placeholder = b"\r\n"
    for _ in range(5):
        fake.inject(placeholder)
    fake.inject(b"Bytes transferred = 6291456 (600000 hex)\r\n")
    for _ in range(20):  # generous tail for any post-wait readlines
        fake.inject(placeholder)
    tftp_ip = ipaddress.ip_interface("192.168.1.70/24")
    new_ap_ip = ipaddress.ip_interface("192.168.1.254/24")
    cancel = threading.Event()  # never set; loop terminates on "Bytes transferred"
    # Skip real-world sleeps to keep capture fast.
    with patch.object(time, "sleep", lambda *_args, **_kwargs: None):
        boot_via_tftp(fake, tftp_ip, "openwrt-initramfs.bin", new_ap_ip, model, cancel)
    return b"".join(fake.writes)


def main() -> None:
    out_dir = Path(__file__).parent / "fixtures"
    out_dir.mkdir(exist_ok=True)
    for model in SUPPORTED_MODELS:
        if model.name == "AP3715":
            print(f"skipping {model.name} (its sequence is written out in tests/test_boot_via_tftp.py)")
            continue
        bytes_out = capture_for_model(model)
        target = out_dir / f"boot_via_tftp_{model.name}.bytes"
        target.write_bytes(bytes_out)
        print(f"wrote {target} ({len(bytes_out)} bytes)")


if __name__ == "__main__":
    main()
