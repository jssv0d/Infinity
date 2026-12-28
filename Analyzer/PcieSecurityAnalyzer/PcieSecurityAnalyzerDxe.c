/** @file
  PCIe Security Analyzer DXE driver.
  Enumerates PCI/PCIe devices after PCI enumeration completes, inspects
  configuration headers, PCIe capabilities, and extended security capabilities
  such as ACS, AER, ATS, SR-IOV, and DPC.

  Copyright (c) 2026, Infinity. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiDxe.h>
#include <IndustryStandard/Pci.h>
#include <IndustryStandard/PciExpress21.h>
#include <Protocol/PciEnumerationComplete.h>
#include <Protocol/PciIo.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiLib.h>

#define PCIE_MAX_STD_CAPABILITIES  48U
#define PCIE_MAX_EXT_CAPABILITIES  64U
#define PCIE_EXT_CAP_START_OFFSET  0x100U
#define PCIE_CONFIG_SPACE_SIZE     0x1000U

#define PCIE_EXT_CAP_ID_ATS  0x000FU
#define PCIE_EXT_CAP_ID_DPC  0x001DU

/**
  Convert PCIe Device/Port Type field into a human-readable string.

  @param[in] DeviceType  4-bit Device/Port Type from PCIe Capabilities register.

  @return Pointer to a constant ASCII description string.
**/
STATIC
CONST CHAR8 *
GetPcieDeviceTypeString (
  IN UINT8  DeviceType
  )
{
  switch (DeviceType) {
    case 0x0:
      return "Endpoint";
    case 0x1:
      return "LegacyEndpoint";
    case 0x4:
      return "RootPort";
    case 0x5:
      return "UpstreamSwitchPort";
    case 0x6:
      return "DownstreamSwitchPort";
    case 0x7:
      return "PcieToPciBridge";
    case 0x8:
      return "PciToPcieBridge";
    case 0x9:
      return "RootComplexIntegratedEndpoint";
    case 0xA:
      return "RootComplexEventCollector";
    default:
      return "Unknown";
  }
}

/**
  Inspect PCIe Capability structure (ID 0x10) and log device, link, and error
  reporting configuration.

  @param[in] PciIo      Pointer to EFI_PCI_IO_PROTOCOL for the device.
  @param[in] Seg        PCI segment number.
  @param[in] Bus        PCI bus number.
  @param[in] Dev        PCI device number.
  @param[in] Func       PCI function number.
  @param[in] CapOffset  Offset of the PCIe capability in configuration space.
**/
STATIC
VOID
AnalyzePcieCapability (
  IN EFI_PCI_IO_PROTOCOL  *PciIo,
  IN UINTN                Seg,
  IN UINTN                Bus,
  IN UINTN                Dev,
  IN UINTN                Func,
  IN UINT8                CapOffset
  )
{
  EFI_STATUS  Status;
  UINT16      PcieCaps;
  UINT32      DevCap;
  UINT16      DevCtrl;
  UINT16      DevStatus;
  UINT32      LinkCap;
  UINT16      LinkStatus;
  UINT32      DevCap2;
  UINT16      DevCtrl2;
  UINT8       PortType;
  UINT8       Version;

  Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, CapOffset + 0x02U, 1, &PcieCaps);
  if (EFI_ERROR (Status)) {
    return;
  }

  Version  = (UINT8)(PcieCaps & 0x0FU);
  PortType = (UINT8)((PcieCaps >> 4) & 0x0FU);

  Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, CapOffset + 0x04U, 1, &DevCap);
  if (EFI_ERROR (Status)) {
    DevCap = 0;
  }
  Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, CapOffset + 0x08U, 1, &DevCtrl);
  if (EFI_ERROR (Status)) {
    DevCtrl = 0;
  }
  Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, CapOffset + 0x0AU, 1, &DevStatus);
  if (EFI_ERROR (Status)) {
    DevStatus = 0;
  }

  DEBUG ((
    DEBUG_INFO,
    "PCIe %04x:%02x:%02x.%x Capability v%u Type=%a Slot=%u FLR=%u DevCtrl=0x%04x DevSts=0x%04x CorrErrRep=%u NonFatalRep=%u FatalRep=%u URRep=%u\n",
    (UINT32)Seg,
    (UINT32)Bus,
    (UINT32)Dev,
    (UINT32)Func,
    Version,
    GetPcieDeviceTypeString (PortType),
    ((PcieCaps & BIT8) != 0) ? 1 : 0,
    ((DevCap & BIT28) != 0) ? 1 : 0,
    DevCtrl,
    DevStatus,
    ((DevCtrl & BIT0) != 0) ? 1 : 0,
    ((DevCtrl & BIT1) != 0) ? 1 : 0,
    ((DevCtrl & BIT2) != 0) ? 1 : 0,
    ((DevCtrl & BIT3) != 0) ? 1 : 0
    ));

  Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, CapOffset + 0x0CU, 1, &LinkCap);
  if (!EFI_ERROR (Status)) {
    Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, CapOffset + 0x12U, 1, &LinkStatus);
    if (!EFI_ERROR (Status)) {
      DEBUG ((
        DEBUG_INFO,
        "PCIe %04x:%02x:%02x.%x Link MaxSpeed=Gen%u MaxWidth=x%u CurrentSpeed=Gen%u CurrentWidth=x%u ASPM=0x%x\n",
        (UINT32)Seg,
        (UINT32)Bus,
        (UINT32)Dev,
        (UINT32)Func,
        LinkCap & 0x0FU,
        (LinkCap >> 4) & 0x3FU,
        LinkStatus & 0x0FU,
        (LinkStatus >> 4) & 0x3FU,
        (LinkCap >> 10) & 0x03U
        ));
    }
  }

  if (Version >= 2U) {
    Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, CapOffset + 0x24U, 1, &DevCap2);
    if (!EFI_ERROR (Status)) {
      Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, CapOffset + 0x28U, 1, &DevCtrl2);
      if (!EFI_ERROR (Status)) {
        DEBUG ((
          DEBUG_INFO,
          "PCIe %04x:%02x:%02x.%x DevCap2=0x%08x DevCtrl2=0x%04x ARI=%u LTR=%u\n",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          DevCap2,
          DevCtrl2,
          ((DevCtrl2 & BIT5) != 0) ? 1 : 0,
          ((DevCtrl2 & BIT10) != 0) ? 1 : 0
          ));
      }
    }
  }
}

/**
  Walk PCIe extended capabilities (starting at offset 0x100) and inspect
  security-critical capabilities including AER, ACS, ARI, ATS, SR-IOV, and DPC.

  @param[in] PciIo  Pointer to EFI_PCI_IO_PROTOCOL for the device.
  @param[in] Seg    PCI segment number.
  @param[in] Bus    PCI bus number.
  @param[in] Dev    PCI device number.
  @param[in] Func   PCI function number.
**/
STATIC
VOID
AnalyzePcieExtendedCapabilities (
  IN EFI_PCI_IO_PROTOCOL  *PciIo,
  IN UINTN                Seg,
  IN UINTN                Bus,
  IN UINTN                Dev,
  IN UINTN                Func
  )
{
  EFI_STATUS  Status;
  UINT16      Offset;
  UINT32      Header;
  UINT16      CapId;
  UINT8       CapVer;
  UINT16      NextOffset;
  UINTN       Steps;
  UINT16      AcsCap;
  UINT16      AcsCtrl;
  UINT32      AerUncorr;
  UINT32      AerCorr;
  UINT16      AtsCap;
  UINT16      AtsCtrl;
  UINT32      SriovCap;
  UINT16      SriovCtrl;
  UINT16      TotalVfs;
  UINT16      NumVfs;
  UINT16      DpcCap;
  UINT16      DpcCtrl;
  UINT32      DsnLow;
  UINT32      DsnHigh;

  Offset = PCIE_EXT_CAP_START_OFFSET;
  Steps  = 0;

  while ((Offset >= PCIE_EXT_CAP_START_OFFSET) &&
         (Offset < PCIE_CONFIG_SPACE_SIZE) &&
         (Steps < PCIE_MAX_EXT_CAPABILITIES))
  {
    Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, Offset, 1, &Header);
    if (EFI_ERROR (Status) || (Header == 0U) || (Header == MAX_UINT32)) {
      break;
    }

    CapId      = (UINT16)(Header & 0xFFFFU);
    CapVer     = (UINT8)((Header >> 16) & 0x0FU);
    NextOffset = (UINT16)((Header >> 20) & 0xFFFU);

    switch (CapId) {
      case PCI_EXPRESS_EXTENDED_CAPABILITY_ADVANCED_ERROR_REPORTING_ID:
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, Offset + 0x04U, 1, &AerUncorr);
        if (EFI_ERROR (Status)) {
          AerUncorr = 0;
        }
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, Offset + 0x10U, 1, &AerCorr);
        if (EFI_ERROR (Status)) {
          AerCorr = 0;
        }
        DEBUG ((
          DEBUG_INFO,
          "PCIe %04x:%02x:%02x.%x ExtCap AER (0x%03x v%u) UncorrSts=0x%08x CorrSts=0x%08x\n",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          Offset,
          CapVer,
          AerUncorr,
          AerCorr
          ));
        break;

      case PCI_EXPRESS_EXTENDED_CAPABILITY_ACS_EXTENDED_ID:
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x04U, 1, &AcsCap);
        if (EFI_ERROR (Status)) {
          AcsCap = 0;
        }
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x06U, 1, &AcsCtrl);
        if (EFI_ERROR (Status)) {
          AcsCtrl = 0;
        }
        DEBUG ((
          DEBUG_INFO,
          "PCIe %04x:%02x:%02x.%x ExtCap ACS (0x%03x v%u) Cap=0x%04x Ctrl=0x%04x SV=%u TB=%u RR=%u CR=%u UF=%u EC=%u DT=%u\n",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          Offset,
          CapVer,
          AcsCap,
          AcsCtrl,
          ((AcsCtrl & BIT0) != 0) ? 1 : 0,
          ((AcsCtrl & BIT1) != 0) ? 1 : 0,
          ((AcsCtrl & BIT2) != 0) ? 1 : 0,
          ((AcsCtrl & BIT3) != 0) ? 1 : 0,
          ((AcsCtrl & BIT4) != 0) ? 1 : 0,
          ((AcsCtrl & BIT5) != 0) ? 1 : 0,
          ((AcsCtrl & BIT6) != 0) ? 1 : 0
          ));
        break;

      case PCI_EXPRESS_EXTENDED_CAPABILITY_ARI_CAPABILITY_ID:
        DEBUG ((
          DEBUG_INFO,
          "PCIe %04x:%02x:%02x.%x ExtCap ARI (0x%03x v%u)\n",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          Offset,
          CapVer
          ));
        break;

      case PCIE_EXT_CAP_ID_ATS:
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x04U, 1, &AtsCap);
        if (EFI_ERROR (Status)) {
          AtsCap = 0;
        }
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x06U, 1, &AtsCtrl);
        if (EFI_ERROR (Status)) {
          AtsCtrl = 0;
        }
        DEBUG ((
          DEBUG_INFO,
          "PCIe %04x:%02x:%02x.%x ExtCap ATS (0x%03x v%u) Cap=0x%04x Ctrl=0x%04x Enable=%u\n",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          Offset,
          CapVer,
          AtsCap,
          AtsCtrl,
          ((AtsCtrl & BIT15) != 0) ? 1 : 0
          ));
        break;

      case PCI_EXPRESS_EXTENDED_CAPABILITY_SRIOV_ID:
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, Offset + 0x04U, 1, &SriovCap);
        if (EFI_ERROR (Status)) {
          SriovCap = 0;
        }
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x08U, 1, &SriovCtrl);
        if (EFI_ERROR (Status)) {
          SriovCtrl = 0;
        }
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x0EU, 1, &TotalVfs);
        if (EFI_ERROR (Status)) {
          TotalVfs = 0;
        }
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x10U, 1, &NumVfs);
        if (EFI_ERROR (Status)) {
          NumVfs = 0;
        }
        DEBUG ((
          DEBUG_INFO,
          "PCIe %04x:%02x:%02x.%x ExtCap SR-IOV (0x%03x v%u) Cap=0x%08x Ctrl=0x%04x VFEnable=%u TotalVFs=%u NumVFs=%u\n",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          Offset,
          CapVer,
          SriovCap,
          SriovCtrl,
          ((SriovCtrl & BIT0) != 0) ? 1 : 0,
          TotalVfs,
          NumVfs
          ));
        break;

      case PCIE_EXT_CAP_ID_DPC:
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x04U, 1, &DpcCap);
        if (EFI_ERROR (Status)) {
          DpcCap = 0;
        }
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, Offset + 0x06U, 1, &DpcCtrl);
        if (EFI_ERROR (Status)) {
          DpcCtrl = 0;
        }
        DEBUG ((
          DEBUG_INFO,
          "PCIe %04x:%02x:%02x.%x ExtCap DPC (0x%03x v%u) Cap=0x%04x Ctrl=0x%04x TriggerEnable=0x%x\n",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          Offset,
          CapVer,
          DpcCap,
          DpcCtrl,
          DpcCtrl & 0x03U
          ));
        break;

      case PCI_EXPRESS_EXTENDED_CAPABILITY_SERIAL_NUMBER_ID:
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, Offset + 0x04U, 1, &DsnLow);
        if (EFI_ERROR (Status)) {
          DsnLow = 0;
        }
        Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint32, Offset + 0x08U, 1, &DsnHigh);
        if (EFI_ERROR (Status)) {
          DsnHigh = 0;
        }
        DEBUG ((
          DEBUG_INFO,
          "PCIe %04x:%02x:%02x.%x ExtCap DSN (0x%03x v%u) Serial=%08x-%08x\n",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          Offset,
          CapVer,
          DsnHigh,
          DsnLow
          ));
        break;

      default:
        break;
    }

    if ((NextOffset == 0U) || (NextOffset == Offset)) {
      break;
    }

    Offset = NextOffset;
    Steps++;
  }
}

/**
  Inspect a single PCI/PCIe device via its EFI_PCI_IO_PROTOCOL instance.

  @param[in] PciIo  Pointer to EFI_PCI_IO_PROTOCOL.
**/
STATIC
VOID
AnalyzeSinglePciDevice (
  IN EFI_PCI_IO_PROTOCOL  *PciIo
  )
{
  EFI_STATUS       Status;
  UINTN            Seg;
  UINTN            Bus;
  UINTN            Dev;
  UINTN            Func;
  PCI_TYPE00       PciHeader;
  UINT16           BridgeControl;
  UINT8            CapOffset;
  UINT16           CapWord;
  UINT8            CapId;
  UINT8            NextCap;
  UINTN            Steps;
  BOOLEAN          IsPcie;

  Status = PciIo->GetLocation (PciIo, &Seg, &Bus, &Dev, &Func);
  if (EFI_ERROR (Status)) {
    return;
  }

  Status = PciIo->Pci.Read (
                        PciIo,
                        EfiPciIoWidthUint32,
                        0,
                        sizeof (PciHeader) / sizeof (UINT32),
                        &PciHeader
                        );
  if (EFI_ERROR (Status)) {
    return;
  }

  DEBUG ((
    DEBUG_INFO,
    "PCI %04x:%02x:%02x.%x Vendor=0x%04x Device=0x%04x Class=%02x.%02x.%02x Rev=0x%02x Header=0x%02x Cmd=0x%04x (IO=%u Mem=%u BME=%u SERR=%u IntDis=%u) Sts=0x%04x\n",
    (UINT32)Seg,
    (UINT32)Bus,
    (UINT32)Dev,
    (UINT32)Func,
    PciHeader.Hdr.VendorId,
    PciHeader.Hdr.DeviceId,
    PciHeader.Hdr.ClassCode[2],
    PciHeader.Hdr.ClassCode[1],
    PciHeader.Hdr.ClassCode[0],
    PciHeader.Hdr.RevisionID,
    PciHeader.Hdr.HeaderType,
    PciHeader.Hdr.Command,
    ((PciHeader.Hdr.Command & EFI_PCI_COMMAND_IO_SPACE) != 0) ? 1 : 0,
    ((PciHeader.Hdr.Command & EFI_PCI_COMMAND_MEMORY_SPACE) != 0) ? 1 : 0,
    ((PciHeader.Hdr.Command & EFI_PCI_COMMAND_BUS_MASTER) != 0) ? 1 : 0,
    ((PciHeader.Hdr.Command & EFI_PCI_COMMAND_SERR) != 0) ? 1 : 0,
    ((PciHeader.Hdr.Command & BIT10) != 0) ? 1 : 0,
    PciHeader.Hdr.Status
    ));

  if ((PciHeader.Hdr.HeaderType & HEADER_LAYOUT_CODE) == HEADER_TYPE_PCI_TO_PCI_BRIDGE) {
    Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, 0x3EU, 1, &BridgeControl);
    if (!EFI_ERROR (Status)) {
      DEBUG ((
        DEBUG_INFO,
        "PCI %04x:%02x:%02x.%x BridgeControl=0x%04x ParityErr=%u SerrEn=%u IsaEn=%u VgaEn=%u\n",
        (UINT32)Seg,
        (UINT32)Bus,
        (UINT32)Dev,
        (UINT32)Func,
        BridgeControl,
        ((BridgeControl & BIT0) != 0) ? 1 : 0,
        ((BridgeControl & BIT1) != 0) ? 1 : 0,
        ((BridgeControl & BIT2) != 0) ? 1 : 0,
        ((BridgeControl & BIT3) != 0) ? 1 : 0
        ));
    }
  }

  IsPcie = FALSE;
  if ((PciHeader.Hdr.Status & EFI_PCI_STATUS_CAPABILITY) != 0) {
    CapOffset = PciHeader.Device.CapabilityPtr & 0xFCU;
    Steps     = 0;

    while ((CapOffset >= 0x40U) && (Steps < PCIE_MAX_STD_CAPABILITIES)) {
      Status = PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, CapOffset, 1, &CapWord);
      if (EFI_ERROR (Status) || (CapWord == 0xFFFFU)) {
        break;
      }

      CapId   = (UINT8)(CapWord & 0xFFU);
      NextCap = (UINT8)((CapWord >> 8) & 0xFCU);

      if (CapId == EFI_PCI_CAPABILITY_ID_PCIEXP) {
        IsPcie = TRUE;
        AnalyzePcieCapability (PciIo, Seg, Bus, Dev, Func, CapOffset);
      }

      if ((NextCap == 0U) || (NextCap == CapOffset)) {
        break;
      }

      CapOffset = NextCap;
      Steps++;
    }
  }

  if (IsPcie) {
    AnalyzePcieExtendedCapabilities (PciIo, Seg, Bus, Dev, Func);
  }
}

/**
  Enumerate all installed EFI_PCI_IO_PROTOCOL handles and inspect each device.
**/
STATIC
VOID
AnalyzeAllPciDevices (
  VOID
  )
{
  EFI_STATUS           Status;
  UINTN                HandleCount;
  EFI_HANDLE           *HandleBuffer;
  UINTN                Index;
  EFI_PCI_IO_PROTOCOL  *PciIo;

  HandleCount  = 0;
  HandleBuffer = NULL;

  Status = gBS->LocateHandleBuffer (
                  ByProtocol,
                  &gEfiPciIoProtocolGuid,
                  NULL,
                  &HandleCount,
                  &HandleBuffer
                  );
  if (EFI_ERROR (Status)) {
    return;
  }

  DEBUG ((DEBUG_INFO, "PCIe DeviceCount=%u\n", (UINT32)HandleCount));

  for (Index = 0; Index < HandleCount; Index++) {
    Status = gBS->HandleProtocol (
                    HandleBuffer[Index],
                    &gEfiPciIoProtocolGuid,
                    (VOID **)&PciIo
                    );
    if (!EFI_ERROR (Status) && (PciIo != NULL)) {
      AnalyzeSinglePciDevice (PciIo);
    }
  }

  if (HandleBuffer != NULL) {
    FreePool (HandleBuffer);
  }
}

/**
  Notification callback invoked when PCI enumeration completes.

  @param[in] Event    Event whose notification function is being invoked.
  @param[in] Context  Pointer to the notification function's context.
**/
STATIC
VOID
EFIAPI
OnPciEnumerationComplete (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  EFI_STATUS  Status;
  VOID        *Interface;

  Status = gBS->LocateProtocol (
                  &gEfiPciEnumerationCompleteProtocolGuid,
                  NULL,
                  &Interface
                  );
  if (EFI_ERROR (Status)) {
    return;
  }

  AnalyzeAllPciDevices ();
  gBS->CloseEvent (Event);
}

/**
  Entry point for the PCIe Security Analyzer DXE driver.

  @param[in] ImageHandle  The firmware allocated handle for the EFI image.
  @param[in] SystemTable  A pointer to the EFI System Table.

  @retval EFI_SUCCESS     Driver registered or executed analysis successfully.
**/
EFI_STATUS
EFIAPI
PcieSecurityAnalyzerDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  VOID        *Interface;
  VOID        *Registration;

  Status = gBS->LocateProtocol (
                  &gEfiPciEnumerationCompleteProtocolGuid,
                  NULL,
                  &Interface
                  );
  if (!EFI_ERROR (Status)) {
    AnalyzeAllPciDevices ();
    return EFI_SUCCESS;
  }

  EfiCreateProtocolNotifyEvent (
    &gEfiPciEnumerationCompleteProtocolGuid,
    TPL_CALLBACK,
    OnPciEnumerationComplete,
    NULL,
    &Registration
    );

  return EFI_SUCCESS;
}
