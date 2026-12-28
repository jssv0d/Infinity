# Infinity Firmware Security Analyzers

A collection of passive, read-only EDK2 firmware security analysis modules for x86_64 platforms (tested on OVMF / QEMU Q35). Each module inspects hardware registers, architectural capabilities, firmware tables, and memory/SMM protections across PEI, DXE, and SMM phases, reporting structured telemetry exclusively through EDK2 `DEBUG` logs without modifying platform state.

## Modules Overview

| Module | Firmware Phase | Primary Scope |
| :--- | :--- | :--- |
| **IOMMU Analyzer** | `PEI` | Intel VT-d remapping engine detection (`VER`, `CAP`, `ECAP`, `GCMD`, `GSTS`, `RTADDR`, `FSTS`, `PMEN`), translation/interrupt-remapping/queued-invalidation/PMR status, and multi-engine consistency checks. |
| **CPU Security Analyzer** | `PEI` + `DXE` | CPUID vendor/brand/signature/microcode revision, `CR0`/`CR3`/`CR4`/`IA32_EFER` control bits (`WP`, `SMEP`, `SMAP`, `PKE`, `CET`, `NXE`, `VMXE`, `SMXE`), security & mitigation CPUID leaves, `IA32_FEATURE_CONTROL`, `IA32_SPEC_CTRL`, `IA32_ARCH_CAPABILITIES`, `TME`, `SMRR`, and DXE MP topology. |
| **PCIe Security Analyzer** | `DXE` | Post-enumeration PCI/PCIe device walk (`EFI_PCI_IO_PROTOCOL`), PCI header & `Command`/`BridgeControl` (`BME`, `SERR`), PCIe Capability (`PortType`, `FLR`, `DevCtrl`, `LinkSpeed`/`LinkWidth`, `ARI`, `LTR`), and Extended Capabilities (`AER`, `ACS`, `ARI`, `ATS`, `SR-IOV`, `DPC`, `DSN`). |
| **ACPI Analyzer** | `DXE` | RSDP/XSDT/RSDT discovery and 8-bit checksum verification (`CalculateSum8`) across all ACPI tables, plus deep inspection of `FADT` (`SmiCmd`, `Flags`, `BootArch`, `DSDT`/`FACS`), `MADT`, `MCFG`, `DMAR` (`DRHD`/`RMRR`/`ATSR`), and `TPM2`. |
| **Memory Security Analyzer** | `PEI` + `DXE` | Paging/protection bits, `IA32_PAT`, variable MTRR ranges, PEI HOBs (`PHIT`, `ResourceDescriptor`, reserved `MemoryAllocation`, `gEfiSmmSmramMemoryGuid`), DXE UEFI Memory Map (`RO`/`XP`/`RP`/`RT`), GCD Memory Space Map, and `EFI_MEMORY_ATTRIBUTES_TABLE`. |
| **SMM Security Analyzer** | `SMM` + `DXE` | Inside SMM (`Init` and `SmmReadyToLock`): `gSmst` CPU topology, SMM `CR0`/`CR3`/`CR4`/`EFER` protections, `SMRR` MSRs, `SmmCpu`/`SmmSwDispatch2` protocols. From DXE (`ReadyToBoot`): `EFI_SMM_ACCESS2_PROTOCOL` (`LockState`, `OpenState`, SMRAM/TSEG regions), SMRAM HOBs, `EFI_SMM_CONTROL2_PROTOCOL`, and Q35 MCH `SMRAMC`/`ESMRAMC`/`TSEGMB` lock registers. |

## Directory Structure

```text
Infinity/
├── README.md
└── Analyzer/
    ├── AcpiAnalyzer/
    │   ├── AcpiAnalyzerDxe.c
    │   └── AcpiAnalyzerDxe.inf
    ├── CpuSecurityAnalyzer/
    │   ├── CpuSecurityAnalyzerCommon.c
    │   ├── CpuSecurityAnalyzerCommon.h
    │   ├── CpuSecurityAnalyzerDxe.c
    │   ├── CpuSecurityAnalyzerDxe.inf
    │   ├── CpuSecurityAnalyzerPei.c
    │   └── CpuSecurityAnalyzerPei.inf
    ├── IommuAnalyzer/
    │   ├── IommuAnalyzer.c
    │   └── IommuAnalyzer.inf
    ├── MemorySecurityAnalyzer/
    │   ├── MemorySecurityAnalyzerCommon.c
    │   ├── MemorySecurityAnalyzerCommon.h
    │   ├── MemorySecurityAnalyzerDxe.c
    │   ├── MemorySecurityAnalyzerDxe.inf
    │   ├── MemorySecurityAnalyzerPei.c
    │   └── MemorySecurityAnalyzerPei.inf
    ├── PcieSecurityAnalyzer/
    │   ├── PcieSecurityAnalyzerDxe.c
    │   └── PcieSecurityAnalyzerDxe.inf
    └── SmmSecurityAnalyzer/
        ├── SmmSecurityAnalyzerDxe.c
        ├── SmmSecurityAnalyzerDxe.inf
        ├── SmmSecurityAnalyzerSmm.c
        └── SmmSecurityAnalyzerSmm.inf
```

## Prerequisites

- An **EDK2** workspace (`edk2` root directory) with `MdePkg` and `OvmfPkg`
- **Ubuntu / WSL2 (or native Linux)** build toolchain:
  - `build-essential`, `uuid-dev`, `iasl` (ACPICA), `nasm`, `python3`
  - `qemu-system-x86` (for emulation testing)

## Integration into `OvmfPkgX64`

Place the `Infinity` directory inside your EDK2 root (`edk2/Infinity`), then register the modules in `OvmfPkg/OvmfPkgX64.dsc` and `OvmfPkg/OvmfPkgX64.fdf`.

### 1. `OvmfPkg/OvmfPkgX64.dsc`

Add the PEI modules under `[Components.IA32]`:

```ini
  Infinity/Analyzer/IommuAnalyzer/IommuAnalyzer.inf
  Infinity/Analyzer/CpuSecurityAnalyzer/CpuSecurityAnalyzerPei.inf
  Infinity/Analyzer/MemorySecurityAnalyzer/MemorySecurityAnalyzerPei.inf
```

Add the DXE modules under `[Components.X64]`:

```ini
  Infinity/Analyzer/CpuSecurityAnalyzer/CpuSecurityAnalyzerDxe.inf
  Infinity/Analyzer/PcieSecurityAnalyzer/PcieSecurityAnalyzerDxe.inf
  Infinity/Analyzer/AcpiAnalyzer/AcpiAnalyzerDxe.inf
  Infinity/Analyzer/MemorySecurityAnalyzer/MemorySecurityAnalyzerDxe.inf
  Infinity/Analyzer/SmmSecurityAnalyzer/SmmSecurityAnalyzerDxe.inf
```

Add the SMM module inside the `!if $(SMM_REQUIRE) == TRUE` / `!else` (traditional SMM) section of `[Components.X64]`:

```ini
  Infinity/Analyzer/SmmSecurityAnalyzer/SmmSecurityAnalyzerSmm.inf
```

### 2. `OvmfPkg/OvmfPkgX64.fdf`

Add the PEI modules under `[FV.PEIFV]`:

```ini
INF  Infinity/Analyzer/IommuAnalyzer/IommuAnalyzer.inf
INF  Infinity/Analyzer/CpuSecurityAnalyzer/CpuSecurityAnalyzerPei.inf
INF  Infinity/Analyzer/MemorySecurityAnalyzer/MemorySecurityAnalyzerPei.inf
```

Add the DXE modules under `[FV.DXEFV]`:

```ini
INF  Infinity/Analyzer/CpuSecurityAnalyzer/CpuSecurityAnalyzerDxe.inf
INF  Infinity/Analyzer/PcieSecurityAnalyzer/PcieSecurityAnalyzerDxe.inf
INF  Infinity/Analyzer/AcpiAnalyzer/AcpiAnalyzerDxe.inf
INF  Infinity/Analyzer/MemorySecurityAnalyzer/MemorySecurityAnalyzerDxe.inf
INF  Infinity/Analyzer/SmmSecurityAnalyzer/SmmSecurityAnalyzerDxe.inf
```

Add the SMM module inside the `!if $(SMM_REQUIRE) == TRUE` / `!else` section of `[FV.DXEFV]`:

```ini
INF  Infinity/Analyzer/SmmSecurityAnalyzer/SmmSecurityAnalyzerSmm.inf
```

## Building

From the EDK2 root directory on Ubuntu / WSL2:

```bash
source edksetup.sh
build -a IA32 -a X64 -p OvmfPkg/OvmfPkgX64.dsc -t GCC -b DEBUG -D SMM_REQUIRE=TRUE
```

> **Note:** Use `-t GCC` instead of `-t GCC5` if your EDK2 `Conf/tools_def.txt` uses the unified `GCC` toolchain tag. `-D SMM_REQUIRE=TRUE` is required to enable SMM and Q35 TSEG/SMRAM support.

## Running with QEMU

Boot the built OVMF image on QEMU Q35 with SMM enabled and capture all firmware `DEBUG` output via `isa-debugcon` (`0x402`) into `debug.log`:

```bash
cp Build/OvmfX64/DEBUG_GCC/FV/OVMF_VARS.fd /tmp/OVMF_VARS.fd

qemu-system-x86_64 \
  -machine q35,smm=on \
  -cpu host \
  -enable-kvm \
  -m 2048 \
  -smp 4 \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,unit=0,file=Build/OvmfX64/DEBUG_GCC/FV/OVMF_CODE.fd,readonly=on \
  -drive if=pflash,format=raw,unit=1,file=/tmp/OVMF_VARS.fd \
  -debugcon file:debug.log \
  -global isa-debugcon.iobase=0x402 \
  -nographic
```

If `/dev/kvm` is unavailable (for example, nested virtualization disabled in WSL2), replace `-cpu host -enable-kvm` with `-cpu max`.

## Sample Output (`debug.log`)

```text
CPU PEI Vendor=GenuineIntel MaxStdLeaf=0x0000001C MaxExtLeaf=0x80000008
CPU PEI CR0=0x0000000080000033 PE=1 WP=0 NW=0 CD=0 PG=1
CPU PEI IA32_FEATURE_CONTROL=0x0000000000100005 Lock=1 VmxInSmx=0 VmxOutSmx=1 SenterGlobal=0 SgxGlobal=0 SgxLc=0 Lmce=0
CPU PEI IA32_ARCH_CAPABILITIES=0x400000000C10E06F RDCL_NO=1 IBRS_ALL=1 RSBA=1 SKIP_L1DFL=1 SSB_NO=0 MDS_NO=1
PCIe 0000:00:03.0 ExtCap ACS (0x148 v1) Cap=0x005F Ctrl=0x0000 SV=0 TB=0 RR=0 CR=0 UF=0 EC=0 DT=0
ACPI RSDP Addr=0x000000007BED1014 Rev=2 OemId=BOCHS  RSDT=0x7BED0074 XSDT=0x000000007BED00E8 V1Checksum=Valid ExtChecksum=Valid
Memory DXE MemoryAttributesTable Version=0x2 Flags=0x0 Entries=24 RO=11 XP=14 RP=0
SMM ReadyToLock SMST Revision=0x00010050 NumberOfCpus=4 CurrentCpu=0 TableEntries=2
SMM DXE SmmAccess2 LockState=1 OpenState=0
SMM DXE Q35 MCH SMRAMC=0x1A (G_SMRAME=1 D_LCK=1 D_CLS=0 D_OPEN=0) ESMRAMC=0x3F (T_EN=1 TSEG_SZ=0x3 H_SMRAME=0) TSEGMB=0x7C000000
```

## License

All files in this project are licensed under `BSD-2-Clause-Patent`.
