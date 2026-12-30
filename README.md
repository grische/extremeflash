# Extreme Flash

This tool allows flashing Enterasys / Extreme Networks access points fully automatically, using OpenWRT's initramfs image.

## Installation

Install the tool:

```commandline
pipx install extremeflash
```

or

```commandline
pip install extremeflash
```

## Usage

### Prerequisites

1. connect a USB serial device to the local machine and to the serial port of the Enterasys AP
2. identify the IP configured on the local machine that will be used to connect to the Enterasys AP
3. download an OpenWRT initramfs-kernel image, e.g. [for the WS-AP3710i](https://openwrt.org/toh/enterasys/ws-ap3710i#installation)
4. download an OpenWRT-based squashfs-sysupgrade, e.g. [for the WS-AP3710i](https://openwrt.org/toh/enterasys/ws-ap3710i#installation)

**Note**: While it is generally recommended to use the same version for initramfs-kernel and squashfs-sysupgrade, the process
can work with different versions. This is especially important if a downstream OpenWRT firmware (e.g. Gluon) with a different
version should be installed on the router.

**Note**: The tool runs a TFTP server on UDP port 69 of the local IP. Binding this port usually requires root or, on Linux,
the capability `CAP_NET_BIND_SERVICE`. The tool stops with an error message if the port cannot be used.

### Run the tool

1. Make sure that the serial cable is connected to the access point, but it is not powered on yet

1. Run the tool. The access point model is detected automatically.
    * let it autodetect the serial port:

       ```commandline
       extremeflash --local-ip 192.168.1.70/24 \
       -i ~/Downloads/openwrt-23.05.0-mpc85xx-p1020-enterasys_ws-ap3710i-initramfs-kernel.bin \
       -j ~/Downloads/openwrt-22.03.3-mpc85xx-p1020-enterasys_ws-ap3710i-squashfs-sysupgrade.bin
       ```

    * or manually specify the serial port:

       ```commandline
       extremeflash  --port /dev/ttyUSB0 --local-ip 192.168.1.70/24 \
       -i ~/Downloads/openwrt-23.05.0-mpc85xx-p1020-enterasys_ws-ap3710i-initramfs-kernel.bin \
       -j ~/Downloads/openwrt-22.03.3-mpc85xx-p1020-enterasys_ws-ap3710i-squashfs-sysupgrade.bin
       ```

    * For more information run:

       ```commandline
       extremeflash --help
       ```

1. Power the access point and connect the LAN cable to power the AP.\
   **Note**: for APs with two or more LAN ports, make sure the local machine is connected to port 2, not port 1.

1. The tool will flash the access point automatically. When it finishes, the access point
   can be reached via `192.168.1.1` (OpenWRT's default IP).

## Contributing

### Install dependencies

Run `poetry install` to create an environment with all necessary dependencies. Prefix a command with `poetry run` to run it
in this environment.

### Running modified code

After modifying the code, run the tool by executing `poetry run python -m extremeflash` inside the repository's folder. For example:

```commandline
poetry run python -m extremeflash --help
```

### Running tests and linters

The CI runs the following checks on every pull request:

```commandline
poetry run pytest tests
poetry run pylint extremeflash
poetry run mypy extremeflash tests
poetry run ruff check extremeflash tests
poetry run ruff format --check extremeflash tests
```

The tests need neither an access point nor root permissions.

### Code layout

The modules in `extremeflash/`, ordered so that each one only imports modules listed above it:

* `exceptions.py`: the exceptions. `FlashError` is the base class of all failures that are reported to the user.
* `ip_planning.py`: derives the IP addresses of the access point and the local machine from the arguments.
* `serial_console.py`: reads from and writes to the serial console.
* `models.py`: the supported access point models and their U-Boot commands. New models are added here.
* `flash_steps.py`: the steps of the serial conversation, from interrupting U-Boot to the final reboot.
* `ssh_flasher.py`: uploads the sysupgrade image over SSH and runs `sysupgrade`.
* `tftp_server.py`: serves the initramfs image to U-Boot.
* `flash_session.py`: runs one flash. Coordinates the serial thread, the SSH thread and the TFTP server.
* `__main__.py`: the command line interface with argument parsing and exit codes.
