# AMD XDNA™️ Driver for Linux®️
This repository is for the AMD XDNA™️ Driver (amdxdna.ko) for Linux®️ and XRT SHIM library development.

## Table of Contents
- [Introduction](#introduction)
- [System Requirements](#system-requirements)
- [Linux compilation and installation](#linux-compilation-and-installation)
- [Clone](#clone)
- [Build](#build)
- [Test](#test)
- [Q&A](#qa)
- [Contributor Guidelines](#contributor-guidelines)

## Introduction
This repository is for supporting XRT on AMD XDNA devices. From this repository, you can build a XRT plugin DEB package.
On a machine with XDNA device, with both XRT and XRT plugin packages installed, user can start using XDNA device on Linux.

## System Requirements
To run AI applications, your system needs
* Processor:
  - To run AI applications (test machine): RyzenAI processor
  - To build this repository (build machine): Any x86 processors, but recommend AMD processor :wink:
* Operating System:
  - Ubuntu >= 22.04
  - Arch Linux
  - Fedora >= 44
* Linux Kernel: v6.10 or above. (See [Linux compilation and installation](#linux-compilation-and-installation))
  - Due to Linux API change, XDNA driver doesn't always keep supporting old version.
* Installed XRT base package (or you can install it along the
  following recipe)
  - To make sure the XRT base package works with the plug-in package, better build it from `xrt` submodule in this repo (`<root-of-source-tree>/xrt`)
  - Refer to https://github.com/Xilinx/XRT for more detailed information.

## Linux compilation and installation

### Ubuntu 25.04

Ubuntu 25.04 includes [Linux kernel 6.14](https://kernelnewbies.org/Linux_6.14) that incorporates the amdxdna driver for AMD NPUs :partying_face:. 

> The XRT SHIM library is still needed from this repository.

### Ubuntu 24.10

Ubuntu 24.10 includes Linux kernel 6.11 that meets the requirements for the xdna-driver. 

### Ubuntu 24.04

If you are using Ubuntu 24.04 you may need to update the Linux kernel. You can update to Linux 6.11 by installing the Hardware Enablement (HWE) stack:

  ```bash
  sudo apt update 
  sudo apt install --install-recommends linux-generic-hwe-24.04
  sudo reboot
  ```

### Ubuntu 22.04

Since Linux v6.10 officially supports AMD IOMMU SVA, we can work with upstream Linux kernel source.
If your system has Linux v6.10 or above installed, check if `CONFIG_AMD_IOMMU` and `CONFIG_DRM_ACCEL` are set. If not, the system is not good for XDNA driver.

If you want to manually build Linux kernel, follow below steps.
```  bash
# Assuming you have knowledge of kernel compilation,
# this is just refreshing up a few key points.

# Clone Linux source code from your favorite repository, for example
git clone --depth=1 --branch v6.10 git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git

# Usually, when people compile kernel from source code, they use current config
cp /boot/config-`uname -r` <your_build_dir>/.config   # (Option step, if you know how to do it better)
# Open <your_build_dir>/.config and add "CONFIG_DRM_ACCEL=y" #Required by XDNA Driver
# Or run instead
scripts/config --file .config --enable DRM_ACCEL
scripts/config --file .config --enable AMD_IOMMU # Option step, if you know this is not set

# Use below command to build kernel packages. Once build is done, DEB packages are at the parent directory of <your_build_dir>
make -j `nproc` bindeb-pkg
# The exact names will depend on your configuration
sudo apt reinstall ../linux-headers-6.10.0_6.10.0-1_amd64.deb ../linux-image-6.10.0_6.10.0-1_amd64.deb ../linux-libc-dev_6.10.0-1_amd64.deb
```

## Clone

The `vtd` submodule stores binary archives via Git LFS. Install `git-lfs`
and run `git lfs install` once before cloning (or before running
`git submodule update`):
``` bash
# Ubuntu/Debian
sudo apt-get install git-lfs
# Fedora/RHEL
sudo dnf install git-lfs
# Arch Linux
sudo pacman -S git-lfs

# Register LFS hooks globally (once per machine)
git lfs install
```

```
git clone git@github.com:amd/xdna-driver.git
cd <root-of-source-tree>
# get code for submodules
git submodule update --init --recursive
```

## Build

### Prerequisite

* If this is your first time building this module,
  follow below steps to resolve the dependencies (or at least look at
  the file content if you're not on a distro with apt-get)
``` bash
#requires root permissions to run the script
sudo su
cd <root-of-source-tree>
./tools/amdxdna_deps.sh
# exit from root
exit
```

### Steps to create release build DEB package (Ubuntu/Debian):

``` bash
cd <root-of-source-tree>/build

# If you do not have XRT installed yet:
cd xrt/build
./build.sh -npu -opt
# Then follow the installation guide in test

# Then build the xdna driver 
cd ../../build

# Start XDNA driver release build and create release DEB package
./build.sh -release
```
Follow the installation guide in the [Test](#test)  to install and test.

### Steps to create release build packages (Arch Linux):

``` bash
cd <root-of-source-tree>

# Install dependencies (requires sudo)
sudo ./tools/amdxdna_deps.sh

# Get submodules
git submodule update --init --recursive

# Build XRT
cd xrt/build
./build.sh -npu -opt

# Build XRT packages using pacman
# PKGBUILDs are in xrt/build/arch/
cd arch
makepkg -p PKGBUILD-xrt-base
makepkg -p PKGBUILD-xrt-npu

# Build XDNA driver
cd ../../../build
./build.sh -release

# Build the AMDXDNA driver first (separate package for the
# DKMS-based kernel module). The plugin depends on this package.
cd arch
makepkg -p PKGBUILD-amdxdna-driver

# Build the XDNA plugin package
makepkg -p PKGBUILD-xrt-plugin-amdxdna
```
Follow the installation guide in the [Test](#test) to install and test. Arch users are also advised to configure [memory limits](#test) required for NPU access.

**Note for Arch Linux users**: The build system generates `.tar.gz` packages which are repackaged into proper Arch packages (`.pkg.tar.zst`) using the provided PKGBUILDs:
- XRT packages: `xrt/build/arch/` (PKGBUILD-xrt-base, PKGBUILD-xrt-npu)
- AMDXDNA driver: `build/arch/` (PKGBUILD-amdxdna-driver)
- XDNA plugin: `build/arch/` (PKGBUILD-xrt-plugin-amdxdna)

This ensures proper integration with pacman for installation, upgrades, and removal.

### Driver in the plugin package

The kernel driver lives in `drivers/accel/amdxdna/`, mirrored from the
Linux kernel staging tree.

`./build.sh -release` builds the driver and packages it into the plugin DEB:

* `amdxdna.ko` — built from the upstream (staging) tree. DKMS compiles it
  on install and `modprobe` loads it automatically.

You will find `xrt_plugin.<version>_<distro-version>-<arch>-amdxdna.deb` (Ubuntu/Debian) or `xrt_plugin.<version>_-<arch>-amdxdna.tar.gz` (Arch Linux) in the `Release/` folder. This package includes:
* The `.so` library files, which will be installed into `/opt/xilinx/xrt/lib` folder
* The XDNA driver source and DKMS script that build, install, and load `amdxdna.ko` on the target machine.
* The firmware binary files, which will be installed to `/usr/lib/firmware/amdnpu` folder



### Steps to create release build packages (Fedora)

``` bash
cd <root-of-source-tree>

# Install dependencies (requires sudo)
sudo ./tools/amdxdna_deps.sh

# Get submodules
git submodule update --init --recursive

# Build XRT
cd xrt/build
./build.sh -npu -opt

# Build XDNA driver
cd ../../build
./build.sh -release
```
Follow the installation guide in the [Test](#test) to install and test.

## Test

If you haven't read [System Requirements](#system-requirements), double check it. Install the driver (if not already) and the plugin package generated during Build for your platform, then validate.

**Ubuntu/Debian:**

```bash
sudo apt reinstall ./Release/xrt_plugin.2.19.0_ubuntu22.04-x86_64-amdxdna.deb
```

**Arch Linux:**

```bash
# 1. Install XRT packages first
sudo pacman -U xrt-base-*.pkg.tar.zst
sudo pacman -U xrt-npu-*.pkg.tar.zst

# 2. Install the driver
sudo pacman -U amdxdna-driver-*.pkg.tar.zst

# 3. Then install the plugin
sudo pacman -U xrt-plugin-amdxdna-*.pkg.tar.zst

# Configure memory limits (required for NPU access)
# Using limits.d drop-in file (survives package upgrades)
sudo mkdir -p /etc/security/limits.d
sudo tee /etc/security/limits.d/99-amdxdna.conf > /dev/null << 'EOF'
* soft memlock unlimited
* hard memlock unlimited
EOF

# Log out and log back in (or reboot) for memory limit changes to take effect 
```

**Fedora:**

```bash
# Install XRT packages first (build-time dependency)
sudo dnf install ./Release/xrt-*.rpm

# Then install the plugin
sudo dnf install ./Release/xrt_plugin-*.rpm
```

If `xrt-smi validate` below fails with a memlock-related error (e.g. `failed to allocate BO` or `Lock limit exceeded`), see [How to allocate huge size BO?](#q-how-to-allocate-huge-size-bo) — Fedora usually needs an extra `systemd --user` limit on top of `limits.d`.

**All platforms:**

```bash
source /opt/xilinx/xrt/setup.sh

# Validate installation
xrt-smi validate

# Examine installation and your NPU
xrt-smi examine
```

## Q&A

### Q: How should an application arrange a private copy of the XRT userspace runtime?

A: Preserve the XRT prefix layout. Put the matching `libxrt_coreutil.so.2`,
`libxrt_core.so.2`, and `libxrt_driver_xdna.so.2` in the prefix's `lib/`
directory and resolve the application dependencies from there. With XRT 2.27
on Linux, locating `libxrt_coreutil.so.2` only solves the initial ELF load.
XRT also looks up the core and XDNA shim at runtime relative to the detected
prefix. If XRT reports a missing `<prefix>/lib/libxrt_core.so.2` even though
the application starts, check the directory layout as well as its ELF search
path.

Use the kernel driver and firmware installed for the target system. Test the
application with the system XRT prefix out of its library search path to
verify that it actually uses the private runtime.

### Q: I want to debug my application, how to build library with `-g`?

A: We have debug version of library, which is compiled with `-g` option. You can run `./build.sh -debug` or `./build.sh` which should also create debug DEB package.

### Q: I'm developing amdxdna.ko driver module. How to enable XDNA_DBG() print?

A: XDNA_DBG() relies on Linux's CONFIG_DYNAMIC_DEBUG framework, see Linux's [dynamic debug howto page](https://www.kernel.org/doc/html/v6.8/admin-guide/dynamic-debug-howto.html) for details.
TL;DR, run `sudo insmod amdxdna.ko dyndbg=+pf` to enable XDNA_DBG() globally, where +pf means enable debug printing and print the function name.

### Q: When install XRT plugin DEB package, apt-get/dpkg tool failed. What to do next?

A: Create a debug DEB package, see above question. Then install debug DEB package in your environment. This time, you will have more verbose log. Share this log with us.

### Q: Can I use NPU for accelerate ML training?

A: You can use NPU to accelerate ML inference. But NPU is not designed for ML training.

### Q: How to allocate huge size BO?

A: There is no limit for BO size from the XRT and NPU device.
An application can fail to allocate a huge BO, once it hits the Linux resource limit.
In our test, the "max locked memory" is the key. You can follow below steps to check and change configure.
``` bash
ulimit -l # The result is in kbytes

# Create a drop-in file in /etc/security/limits.d/ (survives package upgrades)
sudo mkdir -p /etc/security/limits.d
sudo tee /etc/security/limits.d/99-amdxdna.conf > /dev/null << 'EOF'
* soft memlock <max-size-in-kbytes>
* hard memlock <max-size-in-kbytes>
EOF
# Use "unlimited" instead of a numeric value if unsure

# Log out and log back in (or reboot), then check if the limit changed
ulimit -l
```
**Note (Fedora)**: if `ulimit -l` still reports a low value (e.g. `8192`) after setting the
drop-in file above, Fedora's `systemd --user` may also need a higher memlock limit:

``` bash
sudo systemctl edit user@.service
```

Add:
```ini
[Service]
LimitMEMLOCK=infinity
```

Log out and log back in (or reboot), then verify:
``` bash
ulimit -l
xrt-smi examine
```


### Q: `xrt-smi` enumerates the NPU, but commands abort (`ERT_CMD_STATE_ABORT`) or the mailbox times out right after load. What's wrong?

A: This is almost always a **firmware/driver version mismatch** — a stale NPU firmware
(`npu.sbin`) left over from a previous or distro install does not match the loaded `amdxdna.ko`.
The plugin package ships the matching firmware to `/usr/lib/firmware/amdnpu/<device>/`; make sure
that copy is the one in use (re-install the plugin package, or remove a stale firmware you placed
by hand), then reload the driver. Mixing a firmware version from one source with a driver from
another is the common cause of post-load command aborts.

### Q: The device enumerates, but telemetry/array queries fail with "Operation not supported" or `EINVAL` (e.g. `GET_ARRAY`, `QUERY_TELEMETRY`). Why?

A: Your XRT/plugin is newer than the loaded kernel driver. A distro **in-tree** `amdxdna` can
predate ioctls that the current XRT SHIM issues, so those calls return `EOPNOTSUPP`/`EINVAL` while
basic BO/exec paths still work. Use the driver built and shipped from this repo (the staging
`amdxdna.ko` — see [Driver in the plugin package](#driver-in-the-plugin-package),
which implements the matching ioctls, rather than an older in-tree module.

## Contributor Guidelines
1. Read [Getting Started](#getting-started)
2. Read [System Requirements](#system-requirements)
3. Run Linux checkpatch.pl before commit and create pull request, see [Checkpatch](#checkpatch)

### Checkpatch
* There is a pre-commit script to run checkpatch.pl automatically.
``` bash
# How to setup the auto pre-commit check
cd <workspace of this repo>/
cp tools/pre-commit .git/hooks/
```
`git commit` will reject the commit if error/warning is found, until you make `checkpatch.pl` happy.

* There is shell script that scan all the source code in a folder
``` bash
cd <workspace of this repo>/
./tools/codingsty_check.sh <DIR>
```

