// QEMU-only boot selector. Use a mode advertised and allocated by ramfb.
// This application neither synthesizes GOP fields nor provides framebuffer memory.
#include <Uefi.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/LoadedImage.h>

STATIC EFI_STATUS
SelectMode(EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop, UINT32 Width, UINT32 Height)
{
    UINT32 Index;
    for (Index = 0; Index < Gop->Mode->MaxMode; ++Index) {
        EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info = NULL;
        UINTN Size = 0;
        EFI_STATUS Status = Gop->QueryMode(Gop, Index, &Size, &Info);
        if (EFI_ERROR(Status)) continue;
        BOOLEAN Match = Size >= sizeof(*Info) && Info->HorizontalResolution == Width &&
                        Info->VerticalResolution == Height && Info->PixelFormat == PixelBlueGreenRedReserved8BitPerColor;
        FreePool(Info);
        if (!Match) continue;
        Status = Gop->SetMode(Gop, Index);
        if (EFI_ERROR(Status)) return Status;
        return (Gop->Mode->Info->HorizontalResolution == Width &&
                Gop->Mode->Info->VerticalResolution == Height && Gop->Mode->FrameBufferBase &&
                Gop->Mode->Info->PixelsPerScanLine == Width &&
                !(Gop->Mode->FrameBufferBase & (SIZE_16KB-1)) &&
                Gop->Mode->FrameBufferSize >= ALIGN_VALUE ((UINTN)Width * Height * 4, SIZE_16KB))
               ? EFI_SUCCESS : EFI_DEVICE_ERROR;
    }
    return EFI_UNSUPPORTED;
}

EFI_STATUS EFIAPI
UefiMain(EFI_HANDLE Image, EFI_SYSTEM_TABLE *Table)
{
    EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;
    EFI_LOADED_IMAGE_PROTOCOL *Loaded = NULL;
    EFI_STATUS Status = gBS->HandleProtocol(Image, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded);
    if (EFI_ERROR(Status)) return Status;
    Status = gBS->HandleProtocol(Table->ConsoleOutHandle, &gEfiGraphicsOutputProtocolGuid, (VOID **)&Gop);
    if (EFI_ERROR(Status)) {
        Status = gBS->LocateProtocol(&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
        if (EFI_ERROR(Status)) return Status;
    }
    // The test harness installs exactly one unchanged release UniXNU application.
    for (UINT32 Panel = 1; Panel <= 2; ++Panel) {
        EFI_DEVICE_PATH_PROTOCOL *Path = FileDevicePath(Loaded->DeviceHandle,
            Panel == 1 ? L"\\EFI\\BOOT\\DSI1.EFI" : L"\\EFI\\BOOT\\DSI2.EFI");
        if (Path == NULL) return EFI_OUT_OF_RESOURCES;
        EFI_HANDLE Child = NULL;
        Status = gBS->LoadImage(FALSE, Image, Path, NULL, 0, &Child);
        FreePool(Path);
        if (Status == EFI_NOT_FOUND) continue;
        if (EFI_ERROR(Status)) return Status;
        Status = Panel == 1 ? SelectMode(Gop, 1208, 2624) : SelectMode(Gop, 596, 976);
        if (EFI_ERROR(Status)) {
            gBS->UnloadImage(Child);
            return Status;
        }
        return gBS->StartImage(Child, NULL, NULL);
    }
    return EFI_NOT_FOUND;
}
